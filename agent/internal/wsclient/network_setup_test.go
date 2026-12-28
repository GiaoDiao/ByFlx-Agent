package wsclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/transport"
	"fluxnet/pkg/protocol"
)

func testPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestInstallWizard(t *testing.T) {
	port := testPort(t)
	for port == platformDefaultPort {
		port = testPort(t)
	}
	number := strconv.Itoa(port)
	policy := protocol.InstallNetwork{Default: port, Min: 1024, Max: 65535, Blocked: []int{3306}}
	ip4 := routeInfo{4, true, policy}
	ip6 := routeInfo{6, true, policy}
	nat := routeInfo{4, false, policy}
	none := routeInfo{}
	for _, tt := range []struct {
		label             string
		a, b              routeInfo
		explicit, answers string
		interactive       bool
		want              NetworkSettings
		fail              bool
	}{
		{"public4", ip4, none, "", "", true, NetworkSettings{port, port, 0}, false},
		{"public6", none, ip6, "", "", false, NetworkSettings{port, port, 0}, false},
		{"dual", ip4, ip6, "", "", true, NetworkSettings{port, port, 0}, false},
		{"mixed", nat, ip6, "", "", true, NetworkSettings{port, port, 6}, false},
		{"mixed mapped", nat, ip6, "45277:" + number, "", false, NetworkSettings{port, 45277, 4}, false},
		{"nat retry", nat, none, "", "not-a-port\n3306\n2233\n3000:0\n45678:" + number + "\n", true, NetworkSettings{port, 45678, 0}, false},
		{"nat same", nat, none, "", number + "\n", true, NetworkSettings{port, port, 0}, false},
		{"nat blank accepts default", nat, none, "", "\n", true, NetworkSettings{port, port, 0}, false},
		{"outbound", nat, none, "", "0\n", true, NetworkSettings{}, false},
		{"no terminal", nat, none, "", "", false, NetworkSettings{}, true},
		{"unknown", none, none, "", "0\n", true, NetworkSettings{}, false},
		{"unknown unattended", none, none, "", "", false, NetworkSettings{}, true},
		{"cancel", nat, none, "", "", true, NetworkSettings{}, true},
		{"noninteractive", nat, none, "auto", "", false, NetworkSettings{port, port, 0}, false},
		{"port outside policy", nat, none, "65000:1", "", false, NetworkSettings{}, true},
	} {
		t.Run(tt.label, func(t *testing.T) {
			var output bytes.Buffer
			w := NetworkWizard{Dir: t.TempDir(), Mode: "install", Interactive: tt.interactive, Port: tt.explicit, SSHPort: 2233, In: strings.NewReader(tt.answers), Out: &output}
			got, err := w.choose(tt.a, tt.b)
			if (err != nil) != tt.fail || got != tt.want {
				t.Fatalf("%+v %v %s", got, err, output.String())
			}
		})
	}
}

func TestWizardRandomizesBuiltInDefault(t *testing.T) {
	policy := protocol.InstallNetwork{Default: platformDefaultPort, Min: 1024, Max: 65535, Blocked: []int{65535}}
	public6 := routeInfo{6, true, policy}
	nat := routeInfo{4, false, policy}
	for _, tt := range []struct {
		name    string
		v4, v6  routeInfo
		port    string
		answers string
		family  int
	}{
		{name: "IPv6", v6: public6},
		{name: "IPv4 NAT with IPv6", v4: nat, v6: public6, family: 6},
		{name: "NAT accepts default", v4: nat, answers: "\n"},
		{name: "unknown auto", port: "auto"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := NetworkWizard{Mode: "install", Dir: t.TempDir(), Port: tt.port, SSHPort: 65534, Interactive: tt.answers != "", In: strings.NewReader(tt.answers), Out: &bytes.Buffer{}}
			got, err := w.choose(tt.v4, tt.v6)
			if err != nil || got.Listen < 40000 || got.Listen > 65535 || got.Listen == w.SSHPort || got.Listen != got.Advertise || got.Family != tt.family {
				t.Fatalf("got %+v, err %v", got, err)
			}
			if (tt.v4.family != 0 || tt.v6.family != 0) && got.Listen == 65535 {
				t.Fatal("selected a platform-blocked port")
			}
		})
	}
}

func TestRandomPortRejectsOccupiedAndSSHPorts(t *testing.T) {
	occupied, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port
	policy := protocol.InstallNetwork{Min: port, Max: port}
	if _, err := pickRandomPort(policy, 0); err == nil {
		t.Fatal("accepted occupied TCP port")
	}
	policy.Min = testPort(t)
	policy.Max = policy.Min
	if _, err := pickRandomPort(policy, policy.Min); err == nil {
		t.Fatal("accepted SSH port")
	}
	policy.Blocked = []int{policy.Min}
	if _, err := pickRandomPort(policy, 0); err == nil {
		t.Fatal("accepted a platform-blocked port")
	}
}

func TestRandomPortPrefersRangeBelow49152(t *testing.T) {
	policy := protocol.InstallNetwork{Min: 1024, Max: 49000}
	for range 5 {
		got, err := pickRandomPort(policy, 0)
		if err != nil || got.Listen < 40000 || got.Listen > policy.Max {
			t.Fatalf("got %+v, err %v", got, err)
		}
	}
}

func TestInitializeNetworkPersistsDefault(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	dir := t.TempDir()
	got, err := InitializeNetwork("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws/agent", dir, 0)
	if err != nil || got.Listen < 40000 || got.Listen > 65535 || got.Listen != got.Advertise {
		t.Fatalf("got %+v, err %v", got, err)
	}
	if saved, err := LoadNetwork(dir); err != nil || saved != got {
		t.Fatalf("saved %+v, err %v", saved, err)
	}
}

func TestNetworkCheckUsesOnlyOwnOrigin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != "/ws/agent?network=1" || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected request %s", r.RequestURI)
		}
		_ = json.NewEncoder(w).Encode(protocol.InstallNetwork{IP: "8.8.8.8", Default: 45000, Min: 30000, Max: 60000, Blocked: []int{45678}})
	}))
	defer srv.Close()
	v4, v6 := detectRoutes("ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/agent?unused=test")
	if v4.family != 4 || v4.direct || v4.policy.Default != 45000 || v6.family != 0 {
		t.Fatalf("%+v %+v", v4, v6)
	}
	for _, bad := range []string{"45678", "45678:55000", "33000:45678", "29999", "60001", "0:0", "30000:", "30 000", "+30000", "30000:40000:50000"} {
		if _, err := parsePorts(bad, v4.policy, 0); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestFreshInstallRequiresConfirmationAndIgnoresOldNetwork(t *testing.T) {
	dir := t.TempDir()
	saved := NetworkSettings{44444, 45555, 4}
	if err := saved.save(dir); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	w := NetworkWizard{Dir: dir, Mode: "install", Out: &out}
	if _, e := w.choose(routeInfo{}, routeInfo{}); e == nil || !strings.Contains(e.Error(), "交互确认") {
		t.Fatal("non-interactive reinstall was not blocked", e)
	}
	w.Interactive = true
	w.In = strings.NewReader("n\n")
	if _, e := w.choose(routeInfo{}, routeInfo{}); e == nil {
		t.Fatal("cancel ignored")
	}
	w.In = strings.NewReader("\n0\n")
	if got, e := w.choose(routeInfo{}, routeInfo{}); e != nil || got != (NetworkSettings{}) {
		t.Fatal(got, e)
	}
	if got, e := LoadNetwork(dir); e != nil || got != saved {
		t.Fatal("wizard mutated old network before installer reset", got, e)
	}
	WriteStatusSnapshot(dir, StatusSnapshot{PortManaged: true})
	w.Mode = "edit"
	w.In = strings.NewReader("0\n")
	if _, e := w.choose(routeInfo{}, routeInfo{}); e == nil {
		t.Fatal("managed port change not blocked")
	}
}

func TestFreshInstallConfirmationVariants(t *testing.T) {
	for _, tt := range []struct {
		name    string
		answer  string
		wantErr bool
	}{
		{name: "default yes", answer: "\n0\n"},
		{name: "yes", answer: "yes\n0\n"},
		{name: "uppercase yes", answer: "Y\n0\n"},
		{name: "chinese yes", answer: "是\n0\n"},
		{name: "no", answer: "no\n", wantErr: true},
		{name: "uppercase no", answer: "N\n", wantErr: true},
		{name: "chinese no", answer: "否\n", wantErr: true},
		{name: "invalid then yes", answer: "maybe\ny\n0\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			saved := NetworkSettings{44444, 45555, 4}
			if err := saved.save(dir); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			w := NetworkWizard{
				Dir:         dir,
				Mode:        "install",
				Interactive: true,
				In:          strings.NewReader(tt.answer),
				Out:         &out,
			}
			got, err := w.choose(routeInfo{}, routeInfo{})
			if (err != nil) != tt.wantErr {
				t.Fatalf("got=%+v err=%v output=%s", got, err, out.String())
			}
			if savedGot, loadErr := LoadNetwork(dir); loadErr != nil || savedGot != saved {
				t.Fatalf("old network changed: got=%+v err=%v", savedGot, loadErr)
			}
			if strings.HasPrefix(tt.name, "invalid") && !strings.Contains(out.String(), "请输入 Y/是") {
				t.Fatalf("invalid input was not explained: %s", out.String())
			}
		})
	}
}

func TestNetworkHotSwitchPersistence(t *testing.T) {
	dir := t.TempDir()
	id := &identity.Identity{NodeID: "test-port-node"}
	tr := transport.NewEngine(id, nil, "")
	defer tr.Close()
	c := &Client{cfg: Config{DataDir: dir, InstallMode: "script"}, id: id, transport: tr}
	change := func(lp, ap int) string {
		return c.handleHotPortSwitch(context.Background(), make(chan []byte, 1), 1, lp, &ap)
	}
	port := testPort(t)
	for _, adv := range []int{45871, 45872} {
		if e := change(port, adv); e != "" {
			t.Fatal(e)
		}
		if n, e := LoadNetwork(dir); e != nil || n.Listen != port || n.Advertise != adv {
			t.Fatal(n, e)
		}
	}
	occupied, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	busy := occupied.Addr().(*net.TCPAddr).Port
	if e := change(busy, busy); e == "" {
		t.Fatal("occupied port accepted")
	}
	if n, e := LoadNetwork(dir); e != nil || n.Listen != port || n.Advertise != 45872 {
		t.Fatal(n, e)
	}
	c.cfg.DataDir = filepath.Join(dir, "missing")
	if e := change(0, 0); e == "" {
		t.Fatal("failed save acknowledged")
	}
	if l, e := net.Listen("tcp", fmt.Sprintf(":%d", port)); e == nil {
		l.Close()
		t.Fatal("listener lost on persistence failure")
	}
	c.cfg.DataDir = dir
	if e := change(0, 0); e != "" {
		t.Fatal(e)
	}
	if n, e := LoadNetwork(dir); e != nil || n != (NetworkSettings{}) {
		t.Fatal(n, e)
	}
	if err := os.WriteFile(filepath.Join(dir, "network.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, e := LoadNetwork(dir); e == nil {
		t.Fatal("empty configuration must not mean outbound-only")
	}
}
