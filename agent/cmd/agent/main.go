package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strconv"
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
	Version           = "1.8.1-dev"
	GitCommit         = "local"
	BuildTime         = ""
	DefaultGitHubRepo = "GiaoDiao/ByFlx-Agent"
)

func main() {
	var (
		showVersion        = flag.Bool("version", false, "Print ByFlx Agent version and exit")
		showKey            = flag.Bool("show-key", false, "Print the saved account access key to stdout and exit")
		runHealthcheck     = flag.Bool("healthcheck", false, "Check local status.json health (for Docker HEALTHCHECK) and exit")
		runUpgrade         = flag.Bool("upgrade", false, "Self-upgrade binary from GitHub Releases and exit")
		upgradeVersion     = flag.String("upgrade-version", "latest", "Target release tag for -upgrade (e.g. v1.8.0 or latest)")
		upgradeManifest    = flag.String("upgrade-manifest", "", "Optional explicit GitHub manifest.json URL for -upgrade")
		upgradeForce       = flag.Bool("upgrade-force", false, "Force reinstall / allow manual downgrade for -upgrade")
		githubRepo         = flag.String("github-repo", envOr("GITHUB_REPO", DefaultGitHubRepo), "GitHub repo hosting agent releases (owner/repo)")
		allowRemoteUpgrade = flag.Bool("allow-remote-upgrade", envBool("ALLOW_REMOTE_UPGRADE", true), "Allow remote upgrade_push commands from Coordinator")

		serverURL      = flag.String("server", envOr("SERVER_URL", "ws://127.0.0.1:18080/ws/agent"), "Coordinator WSS URL")
		devMode        = flag.Bool("dev", envBool("DEV_MODE", false), "Enable dev mode (allows ws:// and disables coordinator pubkey pin)")
		fluxKey        = flag.String("key", "", "Account access key (required on first run; register at https://byflx.com; env: BYFLX_KEY / FLUX_KEY; keyless auto-registration is disabled)")
		fluxToken      = flag.String("token", "", "Alias for -key (required on first run; env: FLUX_TOKEN)")
		listenPort     = flag.Int("port", envInt("LISTEN_PORT", 49152), "Inbound TLS data-plane port (0 for NAT outbound-only)")
		advertisePort  = flag.Int("advertise-port", envInt("ADVERTISE_PORT", 0), "Public port advertised to peers (defaults to -port; set for Docker/NAT port forwarding)")
		listenHost     = flag.String("listen-host", os.Getenv("LISTEN_HOST"), "Optional reachable host override (dev testing)")
		advertiseHost  = flag.String("advertise-host", os.Getenv("ADVERTISE_HOST"), "Optional public host override")
		tlsCertFile    = flag.String("tls-cert", os.Getenv("TLS_CERT_FILE"), "Optional custom TLS certificate PEM file (BYOC mode)")
		tlsKeyFile     = flag.String("tls-key", os.Getenv("TLS_KEY_FILE"), "Optional custom TLS private key PEM file (BYOC mode)")
		coordProbeIPs  = flag.String("coord-probe-ips", os.Getenv("COORD_PROBE_IPS"), "Optional comma-separated Coordinator outbound probe IPs (for CDN/reverse-proxy setups)")
		dataDir        = flag.String("data-dir", envOr("DATA_DIR", "./data"), "Directory for access.key, fluxnet.key, endpoint.key, tls.crt, and quota.json")
		dailyGB        = flag.Float64("daily-gb", envFloat("DAILY_LIMIT_GB", 3.0), "Local hard daily limit in GiB (0 = unlimited)")
		monthlyGB      = flag.Float64("monthly-gb", envFloat("MONTHLY_LIMIT_GB", 60.0), "Local hard monthly limit in GiB (0 = unlimited)")
		perTaskMB      = flag.Int("per-task-mb", envInt("PER_TASK_LIMIT_MB", 50), "Local hard per-task limit in MiB")
		maxBwMbps      = flag.Int("max-bw-mbps", envInt("MAX_BANDWIDTH_MBPS", 20), "Local hard bandwidth limit in Mbps (0 = unlimited)")
		minInterval    = flag.Int("min-interval", envInt("MIN_INTERVAL_SEC", 10), "Minimum cooldown interval between tasks (sec)")
		resetDay       = flag.Int("reset-day", envInt("MONTHLY_RESET_DAY", 1), "Monthly quota billing reset day (1-28)")
		overheadFactor = flag.Float64("overhead-factor", envFloat("QUOTA_OVERHEAD_FACTOR", quota.DefaultOverheadFactor), "L2-L4/TLS wire overhead multiplier for quota accounting (1.00-1.50)")
		paceMode       = flag.String("pace-mode", envOr("PACE_MODE", "burst"), "Initial pace mode (burst | even)")
		explicitLimits = flag.Bool("explicit-limits", envBool("EXPLICIT_LOCAL_LIMITS", false), "Mark startup local limits/pace as explicit install overrides (takes priority over account FleetPolicy)")
		geoHint        = flag.String("geo-hint", os.Getenv("GEO_HINT"), "Optional city geo hint for local dev")
	)
	flag.Parse()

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

	if *showKey {
		key, err := wsclient.ReadSavedAccessKey(*dataDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "show key: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(key)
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

	suppliedKey := cmp.Or(
		strings.TrimSpace(*fluxKey),
		strings.TrimSpace(*fluxToken),
		strings.TrimSpace(os.Getenv("BYFLX_KEY")),
		strings.TrimSpace(os.Getenv("FLUX_KEY")),
		strings.TrimSpace(os.Getenv("FLUX_TOKEN")),
	)
	if suppliedKey != "" {
		if err := wsclient.ValidateAccessKeyFormat(suppliedKey); err != nil {
			log.Fatalf("access key validation failed: %v (register at https://byflx.com to obtain a valid 32-character key)", err)
		}
	}
	key, err := wsclient.LoadAccessKey(*dataDir, suppliedKey)
	if err != nil {
		log.Fatalf("access key init failed: %v", err)
	}
	id, err := identity.LoadOrCreateWithOptions(*dataDir, *tlsCertFile, *tlsKeyFile)
	if err != nil {
		log.Fatalf("identity init failed: %v", err)
	}

	const giB = 1024 * 1024 * 1024
	const miB = 1024 * 1024
	detectedTZ := wsclient.DetectIANATimezone()
	effResetDay := *resetDay
	if effResetDay < 1 || effResetDay > 28 {
		effResetDay = 1
	}
	normalizedPace := normalizePaceMode(*paceMode)
	localLimits := protocol.LocalLimits{
		QuotaTimezone:          detectedTZ,
		MinTaskIntervalSec:     max(*minInterval, 0),
		LimitPerTaskBytes:      uint64(max(*perTaskMB, 1)) * miB,
		LimitDailyBytes:        uint64(max(*dailyGB, 0) * giB),
		LimitMonthlyBytes:      uint64(max(*monthlyGB, 0) * giB),
		MonthlyResetDay:        effResetDay,
		BandwidthThresholdMbps: max(*maxBwMbps, 0),
	}
	isExplicitLimits := hasExplicitLocalLimits(*explicitLimits, *dailyGB, *monthlyGB, *perTaskMB, *maxBwMbps, *minInterval, effResetDay, normalizedPace)

	q := quota.NewGuardWithOptions(*dataDir, localLimits, quota.Options{OverheadFactor: *overheadFactor})

	listenAddr := ""
	if *listenPort > 0 {
		listenAddr = fmt.Sprintf(":%d", *listenPort)
	}
	tr := transport.NewEngine(id, q, listenAddr)
	tr.SetDevMode(effectiveDev)
	actualPort, err := tr.StartListener()
	if err != nil {
		log.Fatalf("start TLS listener failed: %v", err)
	}
	defer tr.Close()

	effAdvPort := *advertisePort
	if actualPort == 0 {
		effAdvPort = 0
	} else if effAdvPort <= 0 {
		effAdvPort = actualPort
	}
	ipStack := wsclient.DetectIPStack()
	installMode := wsclient.DetectInstallMode()
	runAsRoot := wsclient.IsRunningAsRoot()

	if runAsRoot {
		log.Printf("[agent %s] SECURITY WARNING: running as root! Prefer dedicated non-root user 'byflx' or non-root Docker USER 10001", id.NodeID[:8])
	}
	log.Printf("[agent %s] started version=%s (tls_port=%d, adv_port=%d, stack=%s, mode=%s, root=%v, remote_upgrade=%v, repo=%s)",
		id.NodeID[:8], Version, actualPort, effAdvPort, ipStack, installMode, runAsRoot, *allowRemoteUpgrade, *githubRepo)

	cli := wsclient.NewClient(wsclient.Config{
		ServerURL:             *serverURL,
		FluxToken:             key,
		DataDir:               *dataDir,
		ListenPort:            actualPort,
		AdvertisePort:         effAdvPort,
		ListenHost:            *listenHost,
		AdvertiseHost:         *advertiseHost,
		IPStack:               ipStack,
		Version:               Version,
		InstallMode:           installMode,
		RunAsRoot:             runAsRoot,
		PaceMode:              normalizedPace,
		Timezone:              detectedTZ,
		GeoHint:               *geoHint,
		GitHubRepo:            *githubRepo,
		CoordProbeIPs:         splitCSV(*coordProbeIPs),
		AllowRemoteUpgrade:    *allowRemoteUpgrade,
		DevMode:               effectiveDev,
		LocalLimits:           localLimits,
		ExplicitLocalLimits:   isExplicitLimits,
		ExplicitQuotaTimezone: strings.TrimSpace(os.Getenv("TZ")) != "",
	}, id, q, tr)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if err := cli.Run(ctx); err != nil && ctx.Err() == nil {
		log.Fatalf("[agent %s] exited: %v", id.NodeID[:8], err)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envFloat(k string, def float64) float64 {
	if v := os.Getenv(k); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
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

func normalizePaceMode(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "even") {
		return "even"
	}
	return "burst"
}

func hasExplicitLocalLimits(explicitFlag bool, dailyGB, monthlyGB float64, perTaskMB, maxBwMbps, minInterval, resetDay int, paceMode string) bool {
	if explicitFlag {
		return true
	}
	return dailyGB != 3.0 ||
		monthlyGB != 60.0 ||
		perTaskMB != 50 ||
		maxBwMbps != 20 ||
		minInterval != 10 ||
		resetDay != 1 ||
		normalizePaceMode(paceMode) != "burst"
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
