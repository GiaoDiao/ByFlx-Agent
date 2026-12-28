package wsclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"fluxnet/agent/internal/transport"
	"fluxnet/pkg/protocol"
)

const (
	platformDefaultPort = 49152
	preferredPortMin    = 40000
)

// Only native installations use this file. Zero is an explicit outbound-only
// choice, never an instruction to bind an ephemeral port.
type NetworkSettings struct {
	Listen    int `json:"listen_port"`
	Advertise int `json:"advertise_port"`
	Family    int `json:"prefer_family,omitempty"`
}

func (n NetworkSettings) valid() bool {
	return (n.Family == 0 || n.Family == 4 || n.Family == 6) &&
		((n.Listen == 0 && n.Advertise == 0) || (n.Listen >= 1024 && n.Listen <= 65535 && n.Advertise >= 1024 && n.Advertise <= 65535))
}

func LoadNetwork(dir string) (NetworkSettings, error) {
	var n NetworkSettings
	n.Listen, n.Advertise = -1, -1
	raw, err := os.ReadFile(filepath.Join(dir, "network.json"))
	if err != nil {
		return n, err
	}
	if json.Unmarshal(raw, &n) != nil || !n.valid() {
		return n, errors.New("端口配置无效，请重新配置网络")
	}
	return n, nil
}

func (n NetworkSettings) save(dir string) error {
	if !n.valid() {
		return errors.New("invalid network settings")
	}
	f, err := os.CreateTemp(dir, ".network-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = errors.Join(json.NewEncoder(f).Encode(n), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, "network.json"))
}

// InitializeNetwork selects and saves a port when a native Agent starts without
// network.json. The saved port is reused on subsequent starts.
func InitializeNetwork(server, dir string, sshPort int) (NetworkSettings, error) {
	w := NetworkWizard{Mode: "startup", Port: "auto", Server: server, Dir: dir, SSHPort: sshPort, Out: io.Discard}
	n, err := w.Run()
	if err == nil {
		err = n.save(dir)
	}
	return n, err
}

type routeInfo struct {
	family int
	direct bool
	policy protocol.InstallNetwork
}

// Compare the actual source of this connection, not the first network
// interface (often a bridge, VPN or container). Never send a ticket.
func detectRoute(ctx context.Context, endpoint string, family int) routeInfo {
	var local netip.Addr
	client := familyClient(family)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if addr, ok := info.Conn.LocalAddr().(*net.TCPAddr); ok {
			local = addr.AddrPort().Addr().Unmap()
		}
	}})
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return routeInfo{}
	}
	resp, err := client.Do(req)
	if err != nil {
		return routeInfo{}
	}
	defer resp.Body.Close()
	var p protocol.InstallNetwork
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&p) != nil ||
		p.Min < 1024 || p.Max > 65535 || p.Default < p.Min || p.Default > p.Max || slices.Contains(p.Blocked, p.Default) {
		return routeInfo{}
	}
	ip, err := netip.ParseAddr(p.IP)
	if err != nil || !local.IsValid() || !transport.IsPublicGlobalUnicast(ip) || ip.Unmap().Is4() != local.Is4() {
		return routeInfo{}
	}
	return routeInfo{family: family, direct: local == ip.Unmap(), policy: p}
}

func detectRoutes(server string) (routeInfo, routeInfo) {
	u, err := url.Parse(server)
	if err != nil || u.User != nil {
		return routeInfo{}, routeInfo{}
	}
	if u.Scheme == "wss" {
		u.Scheme = "https"
	} else {
		u.Scheme = "http"
	}
	u.RawQuery = "network=1"
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	results := make(chan routeInfo, 2)
	for _, f := range []int{4, 6} {
		go func() { results <- detectRoute(ctx, u.String(), f) }()
	}
	var v4, v6 routeInfo
	for range 2 {
		result := <-results
		switch result.family {
		case 4:
			v4 = result
		case 6:
			v6 = result
		}
	}
	return v4, v6
}

func parsePorts(input string, p protocol.InstallNetwork, ssh int) (NetworkSettings, error) {
	var n NetworkSettings
	if input == "0" {
		return n, nil
	}
	adv, local, pair := strings.Cut(input, ":")
	if !pair {
		local = adv
	}
	for _, s := range []string{adv, local} {
		if len(s) == 0 || len(s) > 5 || strings.Trim(s, "0123456789") != "" {
			return n, errors.New("请填写数字端口、外网端口:本机端口，或 0")
		}
		port, _ := strconv.Atoi(s)
		if port < p.Min || port > p.Max || slices.Contains(p.Blocked, port) {
			return n, fmt.Errorf("端口 %d 不可用，请选择 %d–%d 内未禁用的端口", port, p.Min, p.Max)
		}
		if port == ssh {
			return n, errors.New("请勿使用当前 SSH 端口")
		}
	}
	n.Listen, _ = strconv.Atoi(local)
	n.Advertise, _ = strconv.Atoi(adv)
	return n, nil
}

func checkLocalPort(port int, status StatusSnapshot) error {
	if port == 0 || status.Online && status.ListenPort == port && time.Since(status.UpdatedAt) < 90*time.Second {
		return nil
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return fmt.Errorf("本机 TCP %d 已占用或无法监听，请更换端口", port)
	}
	_ = ln.Close()
	return nil
}

func pickRandomPort(p protocol.InstallNetwork, ssh int) (NetworkSettings, error) {
	// Try the preferred range before lower ports allowed by policy.
	for _, span := range [][2]int{{max(p.Min, preferredPortMin), p.Max}, {p.Min, min(p.Max, preferredPortMin-1)}} {
		first, last := span[0], span[1]
		for _, offset := range rand.Perm(max(0, last-first+1)) {
			port := first + offset
			if port == ssh || slices.Contains(p.Blocked, port) {
				continue
			}
			if checkLocalPort(port, StatusSnapshot{}) == nil {
				return NetworkSettings{Listen: port, Advertise: port}, nil
			}
		}
	}
	return NetworkSettings{}, errors.New("无法随机选择可用 TCP 端口，请手动指定端口或使用 0 仅出站")
}

type NetworkWizard struct {
	Mode, Port, Dir, Server string
	SSHPort                 int
	Interactive             bool
	In                      io.Reader
	Out                     io.Writer
}

func (w NetworkWizard) Run() (NetworkSettings, error) {
	fmt.Fprintln(w.Out, "正在检测 IPv4 / IPv6 出口及平台端口策略…")
	v4, v6 := detectRoutes(w.Server)
	return w.choose(v4, v6)
}

func (w NetworkWizard) choose(v4, v6 routeInfo) (NetworkSettings, error) {
	var zero NetworkSettings
	route := v4
	if v4.family == 0 || (!v4.direct && v6.direct) {
		route = v6
	}
	p := route.policy
	switch {
	case route.family == 0:
		fmt.Fprintln(w.Out, "无法确认网络环境，将使用本地默认值，最终以主站入站验证为准。")
		p = protocol.InstallNetwork{Min: 1024, Max: 65535, Default: platformDefaultPort}
	case v4.direct && v6.direct:
		fmt.Fprintln(w.Out, "网络环境：公网 IPv4 + IPv6")
	case v6.direct && v4.family == 4:
		fmt.Fprintln(w.Out, "网络环境：IPv4 NAT + 公网 IPv6，优先尝试 IPv6。")
	case route.direct:
		fmt.Fprintf(w.Out, "网络环境：公网 IPv%d\n", route.family)
	default:
		fmt.Fprintln(w.Out, "网络环境：疑似 NAT（本机地址与出口地址不同）")
	}
	randomDefault := p.Default == platformDefaultPort
	if randomDefault {
		fmt.Fprintln(w.Out, "默认 TCP 端口：随机选择可用端口")
	} else {
		fmt.Fprintf(w.Out, "平台默认 TCP 端口：%d\n", p.Default)
	}
	if w.Mode == "check" {
		return zero, nil
	}
	reader := bufio.NewScanner(w.In)
	ask := func(prompt string) (string, error) {
		fmt.Fprint(w.Out, prompt)
		if !reader.Scan() {
			return "", errors.New("未收到输入，已取消，原配置不变")
		}
		return strings.TrimSpace(reader.Text()), nil
	}
	var status StatusSnapshot
	raw, _ := os.ReadFile(filepath.Join(w.Dir, statusFilename))
	_ = json.Unmarshal(raw, &status)
	if w.Mode != "install" && status.PortManaged {
		fmt.Fprintln(w.Out, "该节点的端口由控制台托管，主站配置优先。")
		if w.Mode == "startup" {
			n := NetworkSettings{Listen: status.ListenPort, Advertise: status.AdvertisePort}
			if n.valid() {
				return n, nil
			}
		}
		if w.Mode == "edit" || w.Port != "" {
			return zero, errors.New("请从控制台修改端口")
		}
	}
	if w.Mode == "install" {
		// A normal install is deliberately a fresh install. Do not reuse an old
		// network.json, status snapshot or managed-port marker: the installer
		// will replace the data directory after this confirmation and the new
		// ticket must create a new node identity.
		existing := false
		for _, name := range []string{"network.json", "status.json", "install.ticket", "fluxnet.key"} {
			if _, e := os.Stat(filepath.Join(w.Dir, name)); e == nil {
				existing = true
				break
			}
		}
		if existing {
			if !w.Interactive {
				return zero, errors.New("检测到已有安装，全新覆盖需要交互确认")
			}
			for {
				choice, e := ask("检测到已有安装，是否覆盖安装？[Y/n]：")
				if e != nil {
					return zero, e
				}
				switch strings.ToLower(choice) {
				case "", "y", "yes", "是":
					// Continue with the normal fresh-install transaction below.
					goto confirmed
				case "n", "no", "否":
					return zero, errors.New("已取消覆盖安装，原配置不变")
				default:
					fmt.Fprintln(w.Out, "请输入 Y/是 表示覆盖，或 N/否 表示取消。")
				}
			}
		confirmed:
		}
		status = StatusSnapshot{}
	}
	old, err := NetworkSettings{}, os.ErrNotExist
	if w.Mode != "install" {
		old, err = LoadNetwork(w.Dir)
	}
	if errors.Is(err, os.ErrNotExist) {
		// Older Agents did not save settings separately. Recover a previously
		// active listener, but do not mistake a failed bind for user opt-out.
		old = NetworkSettings{Listen: status.ListenPort, Advertise: status.AdvertisePort}
		if old.valid() && (old.Listen > 0 || status.PortManaged) {
			err = nil
		}
	}
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && w.Mode == "install" && w.Port == "" {
			return zero, errors.New("已有端口配置无法读取，请检查 network.json 或指定端口重新配置")
		}
		old = zero
	}
	input := w.Port
	// Install mode intentionally ignores old network settings. The fresh
	// install confirmation above is the only path that can replace an existing
	// installation; edit mode remains the explicit in-place port editor.
	if w.Mode == "install" {
		old = zero
		err = os.ErrNotExist
	}
	automatic := input == "auto" || input == "" && w.Mode == "install" && route.direct
	for {
		if input == "" && !automatic {
			if !w.Interactive {
				return zero, errors.New("无交互终端，请指定 --port（Windows: -Port）：映射端口、0 或 auto")
			}
			fmt.Fprintln(w.Out, "请输入服务商分配的 TCP 端口，不要填写 SSH 端口。\n  45871        内外端口相同\n  45871:30000  公网端口:本机端口\n  0            无映射，仅出站")
			prompt := fmt.Sprintf("端口（回车使用默认端口 %d）：", p.Default)
			if randomDefault {
				prompt = "端口（回车随机选择可用端口）："
			}
			input, err = ask(prompt)
			if err != nil {
				return zero, err
			}
			automatic = input == ""
		}
		var n NetworkSettings
		var e error
		if automatic && randomDefault {
			n, e = pickRandomPort(p, w.SSHPort)
		} else {
			if automatic {
				input = strconv.Itoa(p.Default)
			}
			n, e = parsePorts(input, p, w.SSHPort)
			if e == nil {
				e = checkLocalPort(n.Listen, status)
			}
		}
		if e == nil {
			if n.Listen != 0 && v4.family == 4 && v6.family == 6 && v4.direct != v6.direct {
				n.Family = route.family
				if !automatic && !v4.direct {
					n.Family = 4
				}
			}
			fmt.Fprintf(w.Out, "端口配置：公网 %d → 本机 %d\n", n.Advertise, n.Listen)
			return n, nil
		}
		if w.Port != "" || !w.Interactive {
			return zero, e
		}
		fmt.Fprintln(w.Out, e)
		input = ""
		automatic = false
	}
}
