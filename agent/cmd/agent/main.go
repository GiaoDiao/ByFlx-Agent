package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	_ "time/tzdata"

	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/quota"
	"fluxnet/agent/internal/transport"
	"fluxnet/agent/internal/updater"
	"fluxnet/agent/internal/wsclient"
	"fluxnet/pkg/protocol"
)

// Injected via -ldflags in .github/workflows/release-agent.yml
var (
	Version           = "1.8.6-dev"
	GitCommit         = "local"
	BuildTime         = ""
	DefaultGitHubRepo = "GiaoDiao/ByFlx-Agent"
)

func main() {
	var (
		showVersion        = flag.Bool("version", false, "Print ByFlx Agent version and exit")
		runHealthcheck     = flag.Bool("healthcheck", false, "Check local status.json health (for Docker HEALTHCHECK) and exit")
		runUpgrade         = flag.Bool("upgrade", false, "Self-upgrade binary from GitHub Releases and exit")
		upgradeVersion     = flag.String("upgrade-version", "latest", "Target release tag for -upgrade (e.g. v1.8.0 or latest)")
		upgradeManifest    = flag.String("upgrade-manifest", "", "Optional explicit GitHub manifest.json URL for -upgrade")
		upgradeForce       = flag.Bool("upgrade-force", false, "Force reinstall / allow manual downgrade for -upgrade")
		githubRepo         = flag.String("github-repo", envOr("GITHUB_REPO", DefaultGitHubRepo), "GitHub repo hosting agent releases (owner/repo)")
		allowRemoteUpgrade = flag.Bool("allow-remote-upgrade", envBool("ALLOW_REMOTE_UPGRADE", true), "Allow remote upgrade_push commands from Coordinator")

		serverURL     = flag.String("server", envOr("SERVER_URL", "wss://edge.byflx.com/ws/agent"), "Coordinator WSS URL")
		devMode       = flag.Bool("dev", envBool("DEV_MODE", false), "Enable dev mode (allows ws:// and disables coordinator pubkey pin)")
		listenHost    = flag.String("listen-host", os.Getenv("LISTEN_HOST"), "Optional reachable host override (dev testing)")
		advertiseHost = flag.String("advertise-host", os.Getenv("ADVERTISE_HOST"), "Optional public host override")
		tlsCertFile   = flag.String("tls-cert", os.Getenv("TLS_CERT_FILE"), "Optional custom TLS certificate PEM file (BYOC mode)")
		tlsKeyFile    = flag.String("tls-key", os.Getenv("TLS_KEY_FILE"), "Optional custom TLS private key PEM file (BYOC mode)")
		coordProbeIPs = flag.String("coord-probe-ips", os.Getenv("COORD_PROBE_IPS"), "Optional comma-separated Coordinator outbound probe IPs (for CDN/reverse-proxy setups)")
		dataDir       = flag.String("data-dir", envOr("DATA_DIR", "./data"), "Persistent node identity and quota directory")
		prepareTicket = flag.Bool("prepare-ticket", false, "Read single-use installation ticket from stdin for a Docker volume")
		managed       = flag.Bool("managed", false, "Wait for explicit service restart after access rejection")
		geoHint       = flag.String("geo-hint", os.Getenv("GEO_HINT"), "Optional city geo hint for local dev")
	)
	flag.Parse()
	if *prepareTicket {
		if err := prepareBinding(*dataDir, os.Stdin); err != nil {
			log.Fatal(err)
		}
		return
	}

	if *showVersion {
		fmt.Printf("byflx-agent %s (commit=%s, platform=%s/%s, repo=%s)\n",
			Version, GitCommit, runtime.GOOS, runtime.GOARCH, *githubRepo)
		return
	}

	if *runHealthcheck {
		if err := wsclient.CheckHealth(*dataDir); err != nil {
			fmt.Fprintf(os.Stderr, "unhealthy: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("ok")
		return
	}

	if *runUpgrade {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		res, err := updater.Perform(ctx, updater.Config{
			CurrentVersion:        Version,
			GitHubRepo:            *githubRepo,
			DataDir:               *dataDir,
			AllowDowngradeOnForce: true,
		}, protocol.UpgradePushPayload{
			TargetVersion: *upgradeVersion,
			ManifestURL:   *upgradeManifest,
			Force:         *upgradeForce,
		}, func(stage, msg string) {
			log.Printf("[upgrade:%s] %s", stage, msg)
		})
		if err != nil {
			log.Fatalf("[upgrade] failed: %v", err)
		}
		log.Printf("[upgrade] done: %s", res.Message)
		return
	}

	if rolledBack, rbErr := updater.CheckAndRollbackIfUnhealthy(*dataDir); rbErr != nil {
		log.Printf("[upgrade] pending rollback check warning: %v", rbErr)
	} else if rolledBack {
		log.Fatalf("[upgrade] detected repeated startup failure after self-upgrade; rolled back to .bak — restarting")
	}

	// Auto-infer dev mode if running a "-dev" build against loopback ws:// without explicit -dev=false,
	// while strictly blocking non-loopback ws:// unless -dev is explicitly enabled (§4.7.6).
	effectiveDev := *devMode || (strings.HasSuffix(Version, "-dev") && (strings.HasPrefix(*serverURL, "ws://127.0.0.1") || strings.HasPrefix(*serverURL, "ws://localhost")))
	if err := wsclient.ValidateControlServerURL(*serverURL, effectiveDev); err != nil {
		log.Fatalf("control URL security check failed: %v", err)
	}

	ticketPath := filepath.Join(*dataDir, "install.ticket")
	raw, err := os.ReadFile(ticketPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Fatalf("read install ticket: %v", err)
	}
	key := strings.TrimSpace(string(raw))
	if key != "" && (!strings.HasPrefix(key, "bt1_") || wsclient.ValidateAccessKeyFormat(key) != nil) {
		log.Fatal("invalid install ticket; copy a new command from the console")
	}
	if _, err := os.Stat(filepath.Join(*dataDir, "fluxnet.key")); errors.Is(err, os.ErrNotExist) {
		if key == "" {
			log.Fatal("first installation requires a console install ticket")
		}
		for _, name := range []string{"quota.json", "pending_receipts.json", "endpoint.key"} {
			if _, e := os.Stat(filepath.Join(*dataDir, name)); !errors.Is(e, os.ErrNotExist) {
				log.Fatal("node identity missing in existing data directory; restore it before continuing")
			}
		}
	}
	id, err := identity.LoadOrCreateWithOptions(*dataDir, *tlsCertFile, *tlsKeyFile)
	if err != nil {
		log.Fatalf("identity init failed: %v", err)
	}

	detectedTZ := wsclient.DetectIANATimezone()
	q := quota.NewGuard(*dataDir, protocol.LocalLimits{QuotaTimezone: detectedTZ})
	listenAddr := ":49152"
	if ip := net.ParseIP(*listenHost); effectiveDev && ip.IsLoopback() {
		listenAddr = net.JoinHostPort(ip.String(), "49152")
	}
	if wsclient.DetectInstallMode() == "docker" {
		listenAddr = ""
	}
	tr := transport.NewEngine(id, q, listenAddr)
	tr.SetDevMode(effectiveDev)
	actualPort, err := tr.StartListener()
	if err != nil {
		log.Printf("[agent] listener unavailable, continuing outbound-only: %v", err)
		actualPort = 0
	}
	defer tr.Close()
	effAdvPort := actualPort
	ipStack := wsclient.DetectIPStack()
	installMode := wsclient.DetectInstallMode()
	if *managed && installMode == "manual" {
		installMode = "script"
	}
	runAsRoot := wsclient.IsRunningAsRoot()

	if runAsRoot {
		log.Printf("[agent %s] SECURITY WARNING: running as root! Prefer dedicated non-root user 'byflx' or non-root Docker USER 10001", id.NodeID[:8])
	}
	log.Printf("[agent %s] started version=%s (tls_port=%d, adv_port=%d, stack=%s, mode=%s, root=%v, remote_upgrade=%v, repo=%s)",
		id.NodeID[:8], Version, actualPort, effAdvPort, ipStack, installMode, runAsRoot, *allowRemoteUpgrade, *githubRepo)

	cli := wsclient.NewClient(wsclient.Config{
		ServerURL:          *serverURL,
		FluxToken:          key,
		DataDir:            *dataDir,
		ListenPort:         actualPort,
		AdvertisePort:      effAdvPort,
		ListenHost:         *listenHost,
		AdvertiseHost:      *advertiseHost,
		IPStack:            ipStack,
		Version:            Version,
		InstallMode:        installMode,
		RunAsRoot:          runAsRoot,
		Timezone:           detectedTZ,
		GeoHint:            *geoHint,
		GitHubRepo:         *githubRepo,
		CoordProbeIPs:      splitCSV(*coordProbeIPs),
		AllowRemoteUpgrade: *allowRemoteUpgrade,
		DevMode:            effectiveDev,
	}, id, q, tr)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if err := cli.Run(ctx); err != nil && ctx.Err() == nil {
		var denied *wsclient.Rejection
		if errors.As(err, &denied) {
			tr.Close()
			log.Printf("[agent] access rejected (%s); transfer listener closed. Check account access, then restart or reinstall with a new ticket.", denied.Code)
			// Service managers (including Docker unless-stopped) may restart even
			// successful exits. Stay quiescent until an explicit service restart.
			if installMode == "docker" || installMode == "script" {
				<-ctx.Done()
				return
			}
			// The reason code was logged above. The remote message may contain private data.
			os.Exit(1)
		}
		log.Fatalf("[agent %s] exited: %v", id.NodeID[:8], err)
	}
}

func prepareBinding(dir string, in io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(in, 128))
	if err != nil {
		return err
	}
	ticket := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(ticket, "bt1_") || wsclient.ValidateAccessKeyFormat(ticket) != nil {
		return errors.New("invalid installation ticket")
	}
	f, err := os.CreateTemp(dir, ".ticket-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(ticket); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, "install.ticket")); err != nil {
		return err
	}
	wsclient.WriteStatusSnapshot(dir, wsclient.StatusSnapshot{State: "pending"})
	return nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func envBool(k string, def bool) bool {
	if v := strings.TrimSpace(strings.ToLower(os.Getenv(k))); v != "" {
		switch v {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return def
}
