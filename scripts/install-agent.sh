#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# ByFlx Agent — Hardened GitHub Releases Installer & Upgrader (byflx.com · v1.8+)
# Runs as dedicated non-root user with strict systemd sandboxing.
#
# Mainnet Usage:
#   As root, download the installer and then run it. Use sudo bash as a non-root user.
#   curl -fsSL https://github.com/GiaoDiao/ByFlx-Agent/releases/latest/download/install-agent.sh -o install-agent.sh &&
#     bash install-agent.sh --server "wss://edge.byflx.com/ws/agent" --key "<32_CHAR_BYFLX_KEY>"
# Local Dev Usage:
#   sudo bash install-agent.sh --dev --server "ws://127.0.0.1:18080/ws/agent" --key "<32_CHAR_BYFLX_KEY>"
# ==============================================================================

DEFAULT_REPO="__BYFLX_GITHUB_REPO__"
if [ "${DEFAULT_REPO}" = "__BYFLX_GITHUB_""REPO__" ] || [ -z "${DEFAULT_REPO}" ]; then
  DEFAULT_REPO="GiaoDiao/ByFlx-Agent"
fi

DEFAULT_RELEASE_PUBKEY_HEX="__BYFLX_RELEASE_PUBKEY_HEX__"
if [ "${DEFAULT_RELEASE_PUBKEY_HEX}" = "__BYFLX_RELEASE_""PUBKEY_HEX__" ]; then
  DEFAULT_RELEASE_PUBKEY_HEX=""
fi

DEFAULT_RELEASE_PUBKEY_2_HEX="__BYFLX_RELEASE_PUBKEY_2_HEX__"
if [ "${DEFAULT_RELEASE_PUBKEY_2_HEX}" = "__BYFLX_RELEASE_""PUBKEY_2_HEX__" ]; then
  DEFAULT_RELEASE_PUBKEY_2_HEX=""
fi

REPO="${BYFLX_GITHUB_REPO:-${BYTETIDE_GITHUB_REPO:-$DEFAULT_REPO}}"
VERSION="${BYFLX_VERSION:-${BYTETIDE_VERSION:-latest}}"
MIRROR="${GITHUB_MIRROR:-}"
RELEASE_PUBKEY_HEX="${BYFLX_RELEASE_PUBKEY_HEX:-$DEFAULT_RELEASE_PUBKEY_HEX}"
RELEASE_PUBKEY_2_HEX="${BYFLX_RELEASE_PUBKEY_2_HEX:-$DEFAULT_RELEASE_PUBKEY_2_HEX}"
SERVER_URL="${SERVER_URL:-wss://edge.byflx.com/ws/agent}"
FLUX_KEY="${BYFLX_KEY:-${FLUX_KEY:-}}"
LISTEN_PORT="${LISTEN_PORT:-49152}"
ADVERTISE_PORT="${ADVERTISE_PORT:-}"
INSTALL_ROOT="/opt/byflx"
INSTALL_DIR="$INSTALL_ROOT/bin"
MANAGER_PATH="$INSTALL_ROOT/agent"
DOCKER_DIR="$INSTALL_ROOT/docker"
CONFIG_DIR="$INSTALL_ROOT/config"
LEGACY_CONFIG_DIR="/etc/byflx"
LEGACY_DATA_DIR="/var/lib/byflx"
DATA_DIR="${DATA_DIR:-}"
UNIT_PATH="/etc/systemd/system/byflx-agent.service"
BIN_PATH="${INSTALL_DIR}/byflx-agent"
SYMLINK_PATH="/usr/local/bin/byflx-agent"
SERVICE_NAME="byflx-agent"
SERVICE_USER="byflx"
ALLOW_REMOTE_UPGRADE="${ALLOW_REMOTE_UPGRADE:-true}"
DAILY_LIMIT_GB="${DAILY_LIMIT_GB:-3}"
MONTHLY_LIMIT_GB="${MONTHLY_LIMIT_GB:-60}"
PER_TASK_LIMIT_MB="${PER_TASK_LIMIT_MB:-50}"
MAX_BANDWIDTH_MBPS="${MAX_BANDWIDTH_MBPS:-20}"
MIN_INTERVAL_SEC="${MIN_INTERVAL_SEC:-10}"
MONTHLY_RESET_DAY="${MONTHLY_RESET_DAY:-1}"
PACE_MODE="${PACE_MODE:-burst}"
EXPLICIT_LOCAL_LIMITS="${EXPLICIT_LOCAL_LIMITS:-false}"
TLS_CERT_FILE="${TLS_CERT_FILE:-}"
TLS_KEY_FILE="${TLS_KEY_FILE:-}"
FIREWALL_MODE="ask" # ask | open | skip
ACTION="install"
DOCKER_MODE=false
DOCKER_IMAGE="${BYFLX_AGENT_IMAGE:-}"

DEV_MODE="false"
SET_DEV=0
SET_SERVER=0
SET_KEY=0
SET_PORT=0
SET_ADV_PORT=0
SET_DAILY=0
SET_MONTHLY=0
SET_PER_TASK=0
SET_MAX_BW=0
SET_MIN_INT=0
SET_RESET_DAY=0
SET_PACE=0
SET_TLS_CERT=0
SET_TLS_KEY=0
SET_NO_REMOTE_UP=0
SET_FIREWALL=0
SET_EXPLICIT_LIMITS=0
CONFIG_FLAGS_PASSED=0

log()  { printf "\033[1;36m[ByFlx]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[ByFlx WARN]\033[0m %s\n" "$*" >&2; }
err()  { printf "\033[1;31m[ByFlx ERROR]\033[0m %s\n" "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
ByFlx Agent Hardened Installer (byflx.com · Non-Root systemd)

Options:
  --server <wss://...>         Coordinator WSS URL (default: wss://edge.byflx.com/ws/agent)
  --dev                       Allow loopback ws:// for local development
  --key <32-char-key>          Account 32-char ByFlx access key (required for new install; register at https://byflx.com first)
  --port <port>                Inbound TLS data-plane port (default: 49152, 0 = NAT outbound-only)
  --advertise-port <port>      Public advertised port (use when behind port forwarding; defaults to --port)
  --daily-gb <n>               Local hard daily limit in GiB (default: 3, 0 = unlimited)
  --monthly-gb <n>             Local hard monthly limit in GiB (default: 60, 0 = unlimited)
  --max-bw-mbps <n>            Local hard bandwidth limit in Mbps (default: 20, 0 = unlimited)
  --per-task-mb <n>            Local hard per-task limit in MiB (default: 50)
  --min-interval <sec>         Minimum interval between tasks in seconds (default: 10)
  --reset-day <1-28>           Monthly quota billing reset day (default: 1)
  --pace-mode <even|burst>     Speed pacing mode (default: burst)
  --explicit-limits            Mark local limits as explicit install overrides (takes priority over FleetPolicy)
  --tls-cert <path>            Optional custom TLS certificate PEM (BYOC mode)
  --tls-key <path>             Optional custom TLS private key PEM (BYOC mode)
  --open-firewall              Automatically open TCP port in ufw/firewalld/iptables/nftables (works in pipe mode)
  --no-firewall                Skip firewall rule modification
  --repo <owner/repo>          GitHub repository hosting releases
  --version <vX.Y.Z|latest>    Release tag to install (default: latest)
  --mirror <https://...>       Optional HTTPS GitHub download mirror prefix
  --release-pubkey <64-hex>    Optional offline Ed25519 release signing public key hex for manifest.json.sig verification
  --data-dir <path>            Persistent data directory (new installs: /opt/byflx/data)
  --no-remote-upgrade          Disable remote upgrade_push commands from Coordinator (keeps /opt/byflx/bin root-owned read-only)
  --docker                     Install or refresh a Docker Compose deployment
  --docker-image <ref>         Override the default GHCR image (requires --docker)
  --upgrade                    Upgrade binary in-place without overwriting existing config/keys
  --uninstall                  Stop service and remove the program, keeping config and data
  --purge                      Uninstall and permanently delete ALL keys, config, and data
  -h, --help                   Show this help

After installation: cd /opt/byflx && ./agent help
EOF
}

OPT_VAL=""
OPT_SHIFT=0

parse_opt_val() {
  local flag_name="$1" has_eq="$2" eq_val="$3"
  shift 3
  if [ "$has_eq" = "true" ]; then
    OPT_VAL="$eq_val"
    OPT_SHIFT=1
  else
    [ "$#" -ge 2 ] || err "Missing value for argument: ${flag_name}"
    OPT_VAL="$2"
    OPT_SHIFT=2
  fi
}

reject_flag_val() {
  local flag_name="$1" has_eq="$2"
  if [ "$has_eq" = "true" ]; then
    err "Flag ${flag_name} does not accept a value."
  fi
}

while [ "$#" -gt 0 ]; do
  raw_arg="$1"
  opt_name="$raw_arg"
  has_eq="false"
  eq_val=""
  case "$raw_arg" in
    --*=*)
      has_eq="true"
      opt_name="${raw_arg%%=*}"
      eq_val="${raw_arg#*=}"
      ;;
  esac
  case "$opt_name" in
    --server)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      SERVER_URL="$OPT_VAL"; SET_SERVER=1; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --key|--token)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      FLUX_KEY="$OPT_VAL"; SET_KEY=1; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --port)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      LISTEN_PORT="$OPT_VAL"; SET_PORT=1; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --advertise-port)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      ADVERTISE_PORT="$OPT_VAL"; SET_ADV_PORT=1; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --repo)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      REPO="$OPT_VAL"; shift "$OPT_SHIFT" ;;
    --version)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      VERSION="$OPT_VAL"; shift "$OPT_SHIFT" ;;
    --mirror)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      MIRROR="$OPT_VAL"; shift "$OPT_SHIFT" ;;
    --release-pubkey)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      RELEASE_PUBKEY_HEX="$OPT_VAL"; shift "$OPT_SHIFT" ;;
    --data-dir)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      DATA_DIR="$OPT_VAL"; shift "$OPT_SHIFT" ;;
    --daily-gb)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      DAILY_LIMIT_GB="$OPT_VAL"; SET_DAILY=1; EXPLICIT_LOCAL_LIMITS="true"; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --monthly-gb)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      MONTHLY_LIMIT_GB="$OPT_VAL"; SET_MONTHLY=1; EXPLICIT_LOCAL_LIMITS="true"; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --max-bw-mbps)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      MAX_BANDWIDTH_MBPS="$OPT_VAL"; SET_MAX_BW=1; EXPLICIT_LOCAL_LIMITS="true"; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --per-task-mb)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      PER_TASK_LIMIT_MB="$OPT_VAL"; SET_PER_TASK=1; EXPLICIT_LOCAL_LIMITS="true"; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --min-interval)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      MIN_INTERVAL_SEC="$OPT_VAL"; SET_MIN_INT=1; EXPLICIT_LOCAL_LIMITS="true"; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --reset-day)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      MONTHLY_RESET_DAY="$OPT_VAL"; SET_RESET_DAY=1; EXPLICIT_LOCAL_LIMITS="true"; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --pace-mode)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      PACE_MODE="$OPT_VAL"; SET_PACE=1; EXPLICIT_LOCAL_LIMITS="true"; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --explicit-limits)
      reject_flag_val "$opt_name" "$has_eq"
      EXPLICIT_LOCAL_LIMITS="true"; SET_EXPLICIT_LIMITS=1; CONFIG_FLAGS_PASSED=1; shift ;;
    --tls-cert)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      TLS_CERT_FILE="$OPT_VAL"; SET_TLS_CERT=1; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --tls-key)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      TLS_KEY_FILE="$OPT_VAL"; SET_TLS_KEY=1; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --open-firewall)
      reject_flag_val "$opt_name" "$has_eq"
      FIREWALL_MODE="open"; SET_FIREWALL=1; CONFIG_FLAGS_PASSED=1; shift ;;
    --no-firewall)
      reject_flag_val "$opt_name" "$has_eq"
      FIREWALL_MODE="skip"; SET_FIREWALL=1; shift ;;
    --dev)
      reject_flag_val "$opt_name" "$has_eq"
      DEV_MODE="true"; SET_DEV=1; CONFIG_FLAGS_PASSED=1; shift ;;
    --no-remote-upgrade)
      reject_flag_val "$opt_name" "$has_eq"
      ALLOW_REMOTE_UPGRADE="false"; SET_NO_REMOTE_UP=1; CONFIG_FLAGS_PASSED=1; shift ;;
    --docker)
      reject_flag_val "$opt_name" "$has_eq"
      DOCKER_MODE=true; shift ;;
    --docker-image)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      DOCKER_IMAGE="$OPT_VAL"; shift "$OPT_SHIFT" ;;
    --upgrade)
      reject_flag_val "$opt_name" "$has_eq"
      ACTION="upgrade"; shift ;;
    --uninstall)
      reject_flag_val "$opt_name" "$has_eq"
      ACTION="uninstall"; shift ;;
    --purge)
      reject_flag_val "$opt_name" "$has_eq"
      ACTION="purge"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) err "Unknown argument: $raw_arg (use --help)" ;;
  esac
done

# Eliminate stale host ADVERTISE_PORT env pollution and enforce NAT mode (port=0 -> advertise_port=0)
if [ "$LISTEN_PORT" = "0" ]; then
  if [ "$SET_ADV_PORT" -eq 1 ] && [ "$ADVERTISE_PORT" != "0" ]; then
    warn "--port 0 (NAT mode) overrides --advertise-port ${ADVERTISE_PORT} -> 0."
  fi
  ADVERTISE_PORT="0"
elif [ "$SET_PORT" -eq 1 ] && [ "$SET_ADV_PORT" -eq 0 ]; then
  ADVERTISE_PORT="$LISTEN_PORT"
elif [ -z "$ADVERTISE_PORT" ]; then
  ADVERTISE_PORT="$LISTEN_PORT"
fi

# Strict input validation to block agent.env / systemd unit injection and unsafe --purge targets (AGENT-08, AGENT-10)
reject_unsafe_chars() {
  local label="$1" val="$2"
  # Explicitly reject newline / CR first (grep operates line-by-line and misses literal newlines)
  case "$val" in
    *$'\n'*|*$'\r'*) err "Unsafe newline/CR rejected in ${label}." ;;
  esac
  # Reject control chars, whitespace, shell metacharacters, and path traversal
  if printf '%s' "$val" | LC_ALL=C grep -q $'[\001-\037\177[:space:]"`$;&|<>\\]'; then
    err "Unsafe characters rejected in ${label}."
  fi
  case "$val" in
    *".."*) err "Path traversal ('..') rejected in ${label}." ;;
  esac
}

validate_server_url() {
  local u="$1"
  reject_unsafe_chars "--server" "$u"
  local dev="${2:-$DEV_MODE}" port
  local secure='^wss://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:([0-9]{1,5}))?(/[^#]*)?$'
  local local_ws='^ws://(127\.0\.0\.1|localhost|\[::1\])(:([0-9]{1,5}))?(/[^#]*)?$'
  if [[ "$u" =~ $secure ]] || { [ "$dev" = "true" ] && [[ "$u" =~ $local_ws ]]; }; then
    port="${BASH_REMATCH[3]:-}"
    if [ -z "$port" ] || (( 10#$port >= 1 && 10#$port <= 65535 )); then
      return 0
    fi
  fi
  err "Invalid --server URL: use wss://, or explicitly set --dev for loopback ws://."
}

validate_mirror_url() {
  local m="$1"
  [ -z "$m" ] && return 0
  reject_unsafe_chars "--mirror" "$m"
  case "$m" in
    https://*) ;;
    *) err "Invalid --mirror URL: plain http:// is forbidden; must use https://." ;;
  esac
}

validate_repo() {
  reject_unsafe_chars "--repo" "$1"
  if ! printf '%s' "$1" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
    err "Invalid --repo: expected owner/repo format (got $1)."
  fi
}

validate_version() {
  reject_unsafe_chars "--version" "$1"
  if ! printf '%s' "$1" | grep -Eq '^(latest|v?[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9._-]+)?)$'; then
    err "Invalid --version tag: $1"
  fi
}

validate_number() {
  local label="$1" val="$2" pattern="$3"
  reject_unsafe_chars "$label" "$val"
  if ! printf '%s' "$val" | grep -Eq "$pattern"; then
    err "Invalid numeric value for ${label}: ${val}"
  fi
}

validate_pace_mode() {
  case "$1" in
    even|burst) ;;
    *) err "Invalid --pace-mode: expected 'even' or 'burst' (got $1)." ;;
  esac
}

validate_safe_dir() {
  local label="$1" p="$2"
  reject_unsafe_chars "$label" "$p"
  case "$p" in
    /*) ;;
    *) err "${label} must be an absolute path (got $p)." ;;
  esac
  # Normalize trailing slashes (except root "/")
  while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do
    p="${p%/}"
  done
  case "$p" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib32|/lib64|/libx32|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var|/var/lib|/var/log|/var/run)
      err "Refusing protected system directory for ${label}: ${p}"
      ;;
  esac
  printf '%s' "$p"
}

validate_optional_file_path() {
  local label="$1" p="$2"
  [ -z "$p" ] && return 0
  reject_unsafe_chars "$label" "$p"
  case "$p" in
    /*) ;;
    *) err "${label} must be an absolute path (got $p)." ;;
  esac
}

validate_release_pubkey() {
  local pk="$1"
  [ -z "$pk" ] && return 0
  reject_unsafe_chars "--release-pubkey" "$pk"
  if ! printf '%s' "$pk" | grep -Eq '^[0-9a-fA-F]{64}$'; then
    err "Invalid --release-pubkey: expected 64-character hex Ed25519 public key."
  fi
}

validate_repo "$REPO"
validate_version "$VERSION"
validate_mirror_url "$MIRROR"
validate_release_pubkey "$RELEASE_PUBKEY_HEX"
validate_release_pubkey "$RELEASE_PUBKEY_2_HEX"
validate_pace_mode "$PACE_MODE"
validate_number "--daily-gb" "$DAILY_LIMIT_GB" '^[0-9]+(\.[0-9]+)?$'
validate_number "--monthly-gb" "$MONTHLY_LIMIT_GB" '^[0-9]+(\.[0-9]+)?$'
validate_number "--per-task-mb" "$PER_TASK_LIMIT_MB" '^[0-9]+$'
[[ "$PER_TASK_LIMIT_MB" =~ [1-9] ]] || err "Invalid --per-task-mb: must be >= 1."
validate_number "--max-bw-mbps" "$MAX_BANDWIDTH_MBPS" '^[0-9]+$'
validate_number "--min-interval" "$MIN_INTERVAL_SEC" '^[0-9]+$'
validate_number "--reset-day" "$MONTHLY_RESET_DAY" '^[0-9]+$'
if [ "$MONTHLY_RESET_DAY" -lt 1 ] || [ "$MONTHLY_RESET_DAY" -gt 28 ]; then
  err "Invalid --reset-day: must be between 1 and 28 (got ${MONTHLY_RESET_DAY})."
fi
validate_optional_file_path "--tls-cert" "$TLS_CERT_FILE"
validate_optional_file_path "--tls-key" "$TLS_KEY_FILE"

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    err "Please run as root (e.g. run 'sudo bash install-agent.sh ...' or sign in as root)."
  fi
}

detect_platform() {
  local raw_os raw_arch
  raw_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  raw_arch="$(uname -m)"

  case "$raw_os" in
    linux) OS="linux" ;;
    darwin) OS="darwin" ;;
    *) err "Unsupported OS: $raw_os" ;;
  esac

  case "$raw_arch" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    armv7l|armv7) ARCH="armv7" ;;
    i386|i486|i586|i686) ARCH="386" ;;
    riscv64) ARCH="riscv64" ;;
    *) err "Unsupported architecture: $raw_arch. See the release platform table or use --docker on a supported Docker host." ;;
  esac
  if [ "$OS" = "darwin" ] && [[ "$ARCH" != "amd64" && "$ARCH" != "arm64" ]]; then
    err "Unsupported macOS architecture: $raw_arch."
  fi
}

ensure_service_user() {
  if [ "$OS" != "linux" ]; then
    return
  fi
  if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    local nologin="/usr/sbin/nologin"
    [ -x "$nologin" ] || nologin="/sbin/nologin"
    [ -x "$nologin" ] || nologin="/bin/false"
    if command -v useradd >/dev/null 2>&1; then
      useradd --system --no-create-home --shell "$nologin" "$SERVICE_USER"
    elif command -v adduser >/dev/null 2>&1; then
      adduser --system --no-create-home --group --shell "$nologin" "$SERVICE_USER"
    else
      err "Neither useradd nor adduser found to create non-root user ${SERVICE_USER}."
    fi
    log "Created dedicated non-root system user: ${SERVICE_USER}"
  fi
}

download_file() {
  local url="$1" dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --connect-timeout 15 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    err "Neither curl nor wget is installed. Install one with your system package manager."
  fi
}

verify_sha256() {
  local file="$1" expected="$2" actual=""
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    err "Neither sha256sum nor shasum found; refusing unverified binary."
  fi
  if [ "$actual" != "$expected" ]; then
    err "SHA-256 mismatch! expected=$expected actual=$actual"
  fi
  log "SHA-256 verified: ${actual:0:16}..."
}

# Offline Ed25519 manifest.json.sig verification via openssl pkeyutl with pure-stdlib python3 fallback (AGENT-10)
verify_manifest_ed25519_python3() {
  local manifest_file="$1" sig_bin="$2" pub_hex="$3"
  command -v python3 >/dev/null 2>&1 || return 2
  python3 - "$manifest_file" "$sig_bin" "$pub_hex" <<'PYEOF'
import hashlib, sys

manifest_path, sig_path, pub_hex = sys.argv[1], sys.argv[2], sys.argv[3]
P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)

def recover_x(y, sign):
    if y >= P:
        return None
    y2 = (y * y) % P
    u = (y2 - 1) % P
    v = (D * y2 + 1) % P
    x = pow((u * pow(v, P - 2, P)) % P, (P + 3) // 8, P)
    chk = (v * x * x) % P
    if chk != u:
        if chk != (-u) % P:
            return None
        x = (x * I) % P
        if (v * x * x) % P != u:
            return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = P - x
    return x

def decode_pt(b):
    if len(b) != 32:
        return None
    sign = (b[31] >> 7) & 1
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    x = recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % P)

def pt_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (2 * D * t1 * t2) % P
    d2 = (2 * z1 * z2) % P
    e = (b - a) % P
    f = (d2 - c) % P
    g = (d2 + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)

def pt_mul(pt, k):
    acc = (0, 1, 1, 0)
    cur = pt
    while k > 0:
        if k & 1:
            acc = pt_add(acc, cur)
        cur = pt_add(cur, cur)
        k >>= 1
    return acc

def pt_eq(p1, p2):
    return (p1[0] * p2[2] - p2[0] * p1[2]) % P == 0 and (p1[1] * p2[2] - p2[1] * p1[2]) % P == 0

by = (4 * pow(5, P - 2, P)) % P
bx = recover_x(by, 0)
B = (bx, by, 1, (bx * by) % P)

def verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return False
    A = decode_pt(pub)
    R = decode_pt(sig[:32])
    if A is None or R is None:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
    return pt_eq(pt_mul(B, S), pt_add(R, pt_mul(A, h)))

pub = bytes.fromhex(pub_hex)
with open(manifest_path, "rb") as f:
    raw_manifest = f.read()
with open(sig_path, "rb") as f:
    sig = f.read()

dom_msg = b"BYTETIDE_AGENT_MANIFEST_V1:" + raw_manifest
if verify(pub, dom_msg, sig) or verify(pub, raw_manifest, sig):
    sys.exit(0)
sys.exit(1)
PYEOF
}

verify_manifest_ed25519() {
  local manifest_file="$1" sig_file="$2" pub_hex="$3" tmp_dir="$4"
  local has_openssl="false" has_python3="false"
  command -v openssl >/dev/null 2>&1 && has_openssl="true"
  command -v python3 >/dev/null 2>&1 && has_python3="true"
  if [ "$has_openssl" = "false" ] && [ "$has_python3" = "false" ]; then
    err "Either openssl (1.1.1+) or python3 is required to verify offline Ed25519 manifest.json.sig."
  fi
  [ -s "$manifest_file" ] || err "manifest.json is missing or empty; refusing unverified installation."
  [ -s "$sig_file" ] || err "manifest.json.sig is missing or empty; refusing unverified installation."

  # Construct Ed25519 SubjectPublicKeyInfo DER: 302a300506032b6570032100 || <32-byte pubkey>
  local pub_der="${tmp_dir}/release_pub.der"
  local sig_bin="${tmp_dir}/manifest.sig.bin"
  local dom_msg="${tmp_dir}/manifest.domain.bin"

  hex_to_bin() {
    local hex_str="$1" out_file="$2"
    if command -v xxd >/dev/null 2>&1; then
      printf '%s' "$hex_str" | xxd -r -p > "$out_file"
    elif command -v python3 >/dev/null 2>&1; then
      python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "$hex_str" > "$out_file"
    else
      # Pure POSIX/bash fallback using printf hex escapes
      local i=0 len=${#hex_str}
      : > "$out_file"
      while [ "$i" -lt "$len" ]; do
        printf "\\x${hex_str:$i:2}" >> "$out_file"
        i=$((i + 2))
      done
    fi
  }

  local sig_size
  sig_size="$(wc -c < "$sig_file" | tr -d '[:space:]')"
  if [ "$sig_size" -eq 64 ]; then
    cp "$sig_file" "$sig_bin"
  else
    local sig_txt
    sig_txt="$(tr -d '[:space:]' < "$sig_file")"
    if printf '%s' "$sig_txt" | grep -Eq '^[0-9a-fA-F]{128}$'; then
      hex_to_bin "$sig_txt" "$sig_bin"
    elif [ "$has_openssl" = "true" ]; then
      printf '%s' "$sig_txt" | openssl base64 -d -A > "$sig_bin" 2>/dev/null || err "Invalid manifest.json.sig encoding."
    elif [ "$has_python3" = "true" ]; then
      python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.argv[1]))' "$sig_txt" > "$sig_bin" 2>/dev/null || err "Invalid manifest.json.sig encoding."
    else
      err "Invalid manifest.json.sig encoding."
    fi
  fi

  # Verify signature against primary pubkey, with optional rotation pubkey fallback
  local verify_keys=()
  [ -n "$pub_hex" ] && verify_keys+=("$pub_hex")
  if [ -n "${RELEASE_PUBKEY_2_HEX:-}" ] && [ "$RELEASE_PUBKEY_2_HEX" != "$pub_hex" ]; then
    verify_keys+=("$RELEASE_PUBKEY_2_HEX")
  fi

  # Verify domain-separated signature ("BYTETIDE_AGENT_MANIFEST_V1:" || rawManifest), with raw fallback
  printf '%s' "BYTETIDE_AGENT_MANIFEST_V1:" > "$dom_msg"
  cat "$manifest_file" >> "$dom_msg"

  local candidate_pk
  for candidate_pk in "${verify_keys[@]}"; do
    if [ "$has_openssl" = "true" ]; then
      hex_to_bin "302a300506032b6570032100${candidate_pk}" "$pub_der"
      if openssl pkeyutl -verify -pubin -keyform DER -inkey "$pub_der" -rawin -in "$dom_msg" -sigfile "$sig_bin" >/dev/null 2>&1; then
        log "Offline Ed25519 manifest.json.sig verified (pubkey=${candidate_pk:0:12}...)"
        return 0
      fi
      if openssl pkeyutl -verify -pubin -keyform DER -inkey "$pub_der" -rawin -in "$manifest_file" -sigfile "$sig_bin" >/dev/null 2>&1; then
        log "Offline Ed25519 manifest.json.sig verified (raw mode, pubkey=${candidate_pk:0:12}...)"
        return 0
      fi
    fi
    # Fallback for macOS LibreSSL or older OpenSSL (<1.1.1) lacking Ed25519 pkeyutl -rawin
    if [ "$has_python3" = "true" ]; then
      if verify_manifest_ed25519_python3 "$manifest_file" "$sig_bin" "$candidate_pk" >/dev/null 2>&1; then
        log "Offline Ed25519 manifest.json.sig verified via python3 (pubkey=${candidate_pk:0:12}...)"
        return 0
      fi
    fi
  done
  err "Offline Ed25519 signature verification FAILED for manifest.json.sig! Aborting installation."
}

extract_manifest_sha256() {
  local manifest_file="$1" asset="$2"
  # Match the filename and SHA-256 fields in the release manifest without awk interval regexes.
  awk -F '"' -v target="$asset" '
    $2 == "filename" { found = ($4 == target) }
    found && $2 == "sha256" {
      if (length($4) == 64 && $4 !~ /[^0-9a-fA-F]/) print tolower($4)
      exit
    }
  ' "$manifest_file"
}

validate_port() {
  local p="$1"
  if ! printf '%s' "$p" | grep -Eq '^[0-9]+$'; then
    err "Invalid port: $p"
  fi
  if [ "$p" -ne 0 ] && { [ "$p" -lt 1024 ] || [ "$p" -gt 65535 ]; }; then
    err "Port must be 0 (NAT mode) or between 1024 and 65535 (got $p)."
  fi
}

has_byflx_letters() {
  local lower
  lower="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$lower" in
    *b*) ;; *) return 1 ;;
  esac
  case "$lower" in
    *y*) ;; *) return 1 ;;
  esac
  case "$lower" in
    *f*) ;; *) return 1 ;;
  esac
  case "$lower" in
    *l*) ;; *) return 1 ;;
  esac
  case "$lower" in
    *x*) ;; *) return 1 ;;
  esac
  return 0
}

validate_install_access_key() {
  # Strip leading/trailing whitespace only (matching Go strings.TrimSpace without merging internal lines)
  FLUX_KEY="${FLUX_KEY#"${FLUX_KEY%%[![:space:]]*}"}"
  FLUX_KEY="${FLUX_KEY%"${FLUX_KEY##*[![:space:]]}"}"
  if [ -n "$FLUX_KEY" ]; then
    if [[ ! "$FLUX_KEY" =~ ^[A-Za-z0-9]{32}$ ]] || ! has_byflx_letters "$FLUX_KEY"; then
      err "Invalid --key / BYFLX_KEY: expected a 32-character alphanumeric ByFlx access key registered at https://byflx.com."
    fi
    return
  fi

  local existing_key_file="${DATA_DIR}/access.key"
  if [ -s "$existing_key_file" ]; then
    local existing_key
    existing_key="$(<"$existing_key_file")"
    existing_key="${existing_key#"${existing_key%%[![:space:]]*}"}"
    existing_key="${existing_key%"${existing_key##*[![:space:]]}"}"
    if [ -n "$existing_key" ]; then
      if [[ ! "$existing_key" =~ ^[A-Za-z0-9]{32}$ ]] || ! has_byflx_letters "$existing_key"; then
        err "Existing ${existing_key_file} is invalid. Please pass a valid 32-character --key registered at https://byflx.com."
      fi
      log "Reusing existing access key from ${existing_key_file}."
      return
    fi
  fi

  err "Missing required --key (or BYFLX_KEY). Keyless auto-registration is disabled. Please register at https://byflx.com first to obtain your 32-character access key, then re-run with --key \"<32_CHAR_BYFLX_KEY>\"."
}

configure_firewall() {
  local port="$1"
  if [ "$port" -eq 0 ] || [ "$OS" != "linux" ]; then
    return
  fi

  local fw_tool=""
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    fw_tool="ufw"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    fw_tool="firewalld"
  elif command -v iptables >/dev/null 2>&1 && { [ "$FIREWALL_MODE" = "open" ] || iptables -S INPUT 2>/dev/null | grep -Eq '^-P INPUT (DROP|REJECT)|^-A INPUT '; }; then
    fw_tool="iptables"
  elif command -v nft >/dev/null 2>&1; then
    fw_tool="nft"
  fi

  if [ -n "$fw_tool" ] && [ "$FIREWALL_MODE" != "skip" ]; then
    local do_open="false"
    if [ "$FIREWALL_MODE" = "open" ]; then
      do_open="true"
    elif [ -t 0 ]; then
      printf "\033[1;36m[ByFlx]\033[0m Detected firewall (%s). Open TCP port %s now? [y/N]: " "$fw_tool" "$port"
      read -r ans || true
      case "$ans" in
        y|Y|yes|YES) do_open="true" ;;
      esac
    else
      warn "Non-interactive pipe mode detected with firewall (${fw_tool}); pass --open-firewall to auto-open TCP ${port}."
    fi
    if [ "$do_open" = "true" ]; then
      case "$fw_tool" in
        ufw)
          if ufw allow "${port}/tcp" comment "ByFlx Agent" >/dev/null 2>&1; then
            log "Opened TCP ${port} in ufw"
          else
            warn "Failed to open TCP ${port} in ufw; please allow it manually."
          fi
          ;;
        firewalld)
          if firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1; then
            log "Opened TCP ${port} in firewalld"
          else
            warn "Failed to open TCP ${port} in firewalld; please allow it manually."
          fi
          ;;
        iptables)
          if iptables -C INPUT -p tcp --dport "${port}" -j ACCEPT >/dev/null 2>&1; then
            log "TCP ${port} already allowed in iptables"
          elif iptables -I INPUT -p tcp --dport "${port}" -j ACCEPT >/dev/null 2>&1; then
            log "Opened TCP ${port} in iptables"
          else
            warn "Failed to add iptables rule for TCP ${port}; please allow it manually."
          fi
          if command -v ip6tables >/dev/null 2>&1; then
            if ! ip6tables -C INPUT -p tcp --dport "${port}" -j ACCEPT >/dev/null 2>&1; then
              ip6tables -I INPUT -p tcp --dport "${port}" -j ACCEPT >/dev/null 2>&1 || true
            fi
          fi
          if command -v netfilter-persistent >/dev/null 2>&1; then
            netfilter-persistent save >/dev/null 2>&1 || true
          fi
          ;;
        nft)
          warn "nftables detected; please add TCP dport ${port} accept rule to your input chain if needed."
          ;;
      esac
    fi
  elif [ "$FIREWALL_MODE" = "open" ]; then
    log "No active ufw/firewalld/iptables/nftables detected; skipping local firewall rule."
  fi
  warn "请确认云厂商安全组 / 机房防火墙已放行 TCP ${port}（否则节点将以 NAT 模式运行）。"
}

wait_for_probe_result() {
  local status_file="${DATA_DIR}/status.json"
  local waited=0
  log "Waiting up to 15s for Coordinator reachability probe result..."
  while [ "$waited" -lt 15 ]; do
    if [ -f "$status_file" ] && grep -q '"online"[[:space:]]*:[[:space:]]*true' "$status_file" 2>/dev/null; then
      local reach probe_err adv_port
      reach="$(grep -o '"reachability"[[:space:]]*:[[:space:]]*"[^"]*"' "$status_file" | head -n1 | cut -d'"' -f4 || true)"
      probe_err="$(grep -o '"probe_error"[[:space:]]*:[[:space:]]*"[^"]*"' "$status_file" | head -n1 | cut -d'"' -f4 || true)"
      adv_port="$(grep -o '"advertise_port"[[:space:]]*:[[:space:]]*[0-9]*' "$status_file" | head -n1 | awk -F: '{print $2}' | tr -d ' ' || true)"
      [ -n "$adv_port" ] || adv_port="$ADVERTISE_PORT"
      if [ "$reach" = "public" ]; then
        log "✅ 公网节点：端口 ${adv_port} 哈希路径探测可达，可与全网所有节点配对"
      else
        warn "⚠️ NAT 节点：端口 ${adv_port} 暂不可从公网访问（原因：${probe_err:-连接超时/未放行}），请检查云安全组与系统防火墙；当前仅可与公网节点配对"
      fi
      return
    fi
    sleep 1
    waited=$((waited + 1))
  done
  warn "未在 15 秒内收到探测结果，请查看日志：journalctl -u ${SERVICE_NAME} -n 30 --no-pager"
}

resolve_install_layout() {
  [ ! -L "$INSTALL_ROOT" ] && [ ! -L "$INSTALL_DIR" ] && [ ! -L "$UNIT_PATH" ] || err "Refusing a symlinked Agent path."
  local owner mode platform
  platform="$(uname -s)"
  if [ -d "$INSTALL_ROOT" ]; then
    [ "$(cd -P -- "$INSTALL_ROOT" && pwd -P)" = "$INSTALL_ROOT" ] || err "Unexpected Agent installation path."
    if [ "$platform" = "Darwin" ]; then
      read -r owner mode < <(stat -f '%u %Lp' "$INSTALL_ROOT")
    else
      read -r owner mode < <(stat -c '%u %a' -- "$INSTALL_ROOT")
    fi
    [ "$owner" = "0" ] && (( (8#$mode & 022) == 0 )) || err "Agent installation directory must be root-owned and writable only by root."
  fi
  if [ -f "$LEGACY_CONFIG_DIR/agent.env" ] &&
     { [ ! -f "$CONFIG_DIR/agent.env" ] || grep -Fxq "EnvironmentFile=$LEGACY_CONFIG_DIR/agent.env" "$UNIT_PATH" 2>/dev/null; }; then
    CONFIG_DIR="$LEGACY_CONFIG_DIR"
  fi
  if [ -z "$DATA_DIR" ]; then
    DATA_DIR="$(sed -n 's/^DATA_DIR=//p' "$CONFIG_DIR/agent.env" 2>/dev/null | tail -n 1 || true)"
    DATA_DIR="${DATA_DIR#\"}"
    DATA_DIR="${DATA_DIR%\"}"
    if [ -z "$DATA_DIR" ] && { [ "$CONFIG_DIR" = "$LEGACY_CONFIG_DIR" ] || [ -e "$LEGACY_DATA_DIR/fluxnet.key" ]; }; then
      DATA_DIR="$LEGACY_DATA_DIR"
    fi
    DATA_DIR="${DATA_DIR:-$INSTALL_ROOT/data}"
  fi
  DATA_DIR="$(validate_safe_dir "--data-dir" "$DATA_DIR")"
  case "$DATA_DIR/" in
    "$INSTALL_ROOT/"|"$INSTALL_DIR/"*|"$MANAGER_PATH/"*|"$CONFIG_DIR/"*|"$LEGACY_CONFIG_DIR/"*)
      err "Agent data directory must be separate from the program and configuration directories." ;;
  esac
  case "$INSTALL_ROOT/" in
    "$DATA_DIR/"*) err "Agent data directory cannot contain the installation directory." ;;
  esac
  [ ! -L "$DATA_DIR" ] && [ ! -L "$CONFIG_DIR" ] && [ ! -L "$CONFIG_DIR/agent.env" ] || err "Refusing symlinked Agent configuration or data."
  local dir="$DATA_DIR"
  while [ ! -e "$dir" ] && [ ! -L "$dir" ]; do dir="${dir%/*}"; dir="${dir:-/}"; done
  local resolved
  resolved="$(cd -P -- "$dir" && pwd -P)" || err "Invalid Agent data path: $DATA_DIR"
  if [ "$platform" = "Darwin" ]; then
    case "$dir" in /var|/var/*|/tmp|/tmp/*) dir="/private$dir" ;; esac
  fi
  [ "$resolved" = "$dir" ] || err "Agent data path must resolve to itself: $DATA_DIR"
  [ ! -d "$MANAGER_PATH" ] && [ ! -L "$MANAGER_PATH" ] || err "The Agent command path must be a regular file: $MANAGER_PATH"
}

uninstall_agent() {
  local purge="$1" file
  if [ "$purge" = "true" ]; then
    case "$(basename "$DATA_DIR" | tr '[:upper:]' '[:lower:]')" in
      *byflx*|*fluxnet*|*bytetide*) ;;
      *) [ "$DATA_DIR" = "$INSTALL_ROOT/data" ] || err "Refusing --purge on non-ByFlx directory: $DATA_DIR" ;;
    esac
  fi
  if [ -f "$UNIT_PATH" ]; then
    command -v systemctl >/dev/null 2>&1 || err "systemctl is required to uninstall the installed Agent service."
    systemctl stop "$SERVICE_NAME"
    systemctl disable "$SERVICE_NAME"
    rm -f -- "$UNIT_PATH"
    systemctl daemon-reload
  fi
  if [ -L "$SYMLINK_PATH" ] && [ "$(readlink "$SYMLINK_PATH")" = "$BIN_PATH" ]; then
    rm -- "$SYMLINK_PATH"
  fi
  rm -f -- "$BIN_PATH"
  rmdir -- "$INSTALL_DIR" 2>/dev/null || true
  if [ "$purge" = "true" ]; then
    rm -f -- "$CONFIG_DIR/agent.env"
    for file in access.key coordinator.pin endpoint.key endpoint.meta.json fluxnet.key quota.json status.json tls.crt tls.key pending_receipts.json upgrade.pending .local_limits.sha256 .local_limits.pending; do
      rm -f -- "$DATA_DIR/$file"
    done
    rmdir -- "$CONFIG_DIR" 2>/dev/null || true
    for file in "$DATA_DIR"/.status-* "$DATA_DIR"/.pending-receipts-* "$DATA_DIR"/.access-key-* "$DATA_DIR"/.local-limits-hash-* "$DATA_DIR"/.quota-*.tmp "$DATA_DIR"/.byflx-id-*.tmp "$DATA_DIR"/.upgrade-pending-*.tmp; do
      if [ -f "$file" ] || [ -L "$file" ]; then rm -f -- "$file"; fi
    done
    rmdir -- "$DATA_DIR" 2>/dev/null || true
    rm -f -- "$MANAGER_PATH"
    rmdir -- "$INSTALL_ROOT" 2>/dev/null || true
    log "ByFlx Agent, configuration and node data removed."
  else
    log "ByFlx Agent program removed. Configuration and node data remain at $CONFIG_DIR and $DATA_DIR."
  fi
}

docker_agent_compose() {
  command -v docker >/dev/null 2>&1 || err "Docker with the Compose plugin is required."
  docker compose version >/dev/null 2>&1 || err "Install the Docker Compose plugin."
  docker compose --project-name byflx-agent -f "$DOCKER_DIR/compose.yaml" "$@"
}

install_docker_agent() (
  [ ! -e "$UNIT_PATH" ] && [ ! -e "$BIN_PATH" ] || err "Uninstall the native Agent before installing the Docker deployment."
  command -v docker >/dev/null 2>&1 || err "Install Docker and the Compose plugin first."
  docker compose version >/dev/null 2>&1 || err "Install the Docker Compose plugin."
  [ "$(docker info --format '{{.OSType}}')" = "linux" ] || err "The Agent image requires Linux containers."
  [ "$DEV_MODE" = false ] || err "Use a wss:// coordinator for Docker installation."
  validate_server_url "$SERVER_URL"
  validate_port "$LISTEN_PORT"
  validate_port "$ADVERTISE_PORT"
  if [ -z "$DOCKER_IMAGE" ]; then
    DOCKER_IMAGE="ghcr.io/$(printf '%s' "$REPO" | tr '[:upper:]' '[:lower:]'):$VERSION"
  fi
  [[ "$DOCKER_IMAGE" =~ ^[A-Za-z0-9][A-Za-z0-9./_:@-]{0,254}$ ]] || err "Invalid Docker image reference."
  [ ! -L "$DOCKER_DIR" ] || err "Refusing a symlinked Docker directory."
  mkdir -p -m 0755 "$INSTALL_ROOT"
  mkdir -p -m 0700 "$DOCKER_DIR"
  umask 077
  local name env_tmp compose_tmp
  env_tmp="$(mktemp "$DOCKER_DIR/.agent.env.XXXXXXXX")"
  compose_tmp="$(mktemp "$DOCKER_DIR/.compose.XXXXXXXX")"
  trap 'rm -f -- "${env_tmp:-}" "${compose_tmp:-}"' EXIT
  if [ -z "$FLUX_KEY" ] && [ -f "$DOCKER_DIR/agent.env" ]; then
    FLUX_KEY="$(sed -n 's/^BYFLX_KEY=//p' "$DOCKER_DIR/agent.env")"
  fi
  if [ -n "$FLUX_KEY" ] || [ ! -f "$DOCKER_DIR/agent.env" ]; then
    DATA_DIR="$DOCKER_DIR"
    validate_install_access_key
  fi
  {
    printf 'SERVER_URL=%s\n' "$SERVER_URL"
    if [ -n "$FLUX_KEY" ]; then printf 'BYFLX_KEY=%s\n' "$FLUX_KEY"; fi
    printf 'LISTEN_PORT=%s\nADVERTISE_PORT=%s\n' "$LISTEN_PORT" "$ADVERTISE_PORT"
    for name in DAILY_LIMIT_GB MONTHLY_LIMIT_GB PER_TASK_LIMIT_MB MAX_BANDWIDTH_MBPS MIN_INTERVAL_SEC MONTHLY_RESET_DAY PACE_MODE EXPLICIT_LOCAL_LIMITS; do
      printf '%s=%s\n' "$name" "${!name}"
    done
  } > "$env_tmp"
  {
    cat <<EOF
services:
  byflx-agent:
    image: '$DOCKER_IMAGE'
    restart: unless-stopped
    env_file: ./agent.env
    environment:
      ALLOW_REMOTE_UPGRADE: 'false'
    volumes:
      - agent-data:/data
    read_only: true
    cap_drop: [ALL]
    security_opt: ['no-new-privileges:true']
    mem_limit: 192m
    pids_limit: 128
EOF
    if [ "$LISTEN_PORT" -ne 0 ]; then printf '    ports: ["%s:%s/tcp"]\n' "$ADVERTISE_PORT" "$LISTEN_PORT"; fi
    printf 'volumes:\n  agent-data:\n'
  } > "$compose_tmp"
  docker pull "$DOCKER_IMAGE"
  mv -f -- "$env_tmp" "$DOCKER_DIR/agent.env"
  mv -f -- "$compose_tmp" "$DOCKER_DIR/compose.yaml"
  install_manager
  docker_agent_compose up -d
  log "Docker Agent installed. Manage it with $MANAGER_PATH status."
)

install_manager() (
  local manager_tmp
  manager_tmp="$(mktemp "$INSTALL_ROOT/.agent.XXXXXXXX")"
  trap 'rm -f -- "$manager_tmp"' EXIT
  {
    printf '#!/usr/bin/env bash\nset -euo pipefail\n'
    local name
    for name in INSTALL_ROOT INSTALL_DIR MANAGER_PATH BIN_PATH SYMLINK_PATH SERVICE_NAME UNIT_PATH CONFIG_DIR LEGACY_CONFIG_DIR LEGACY_DATA_DIR SERVICE_USER DOCKER_DIR; do
      printf '%s=%q\n' "$name" "${!name}"
    done
    # Read DATA_DIR from the installed service configuration on uninstall.
    printf 'DATA_DIR=\n'
    declare -f docker_agent_compose log err reject_unsafe_chars validate_safe_dir require_root resolve_install_layout uninstall_agent
    cat <<'MANAGER_EOF'

usage() {
  cat <<'USAGE_EOF'
Usage: ./agent <command>
  start | run      Start the Agent, or run in foreground without systemd
  restart          Restart the Agent
  stop             Stop the Agent
  status           Show service status
  logs [--follow]  Show recent service logs, optionally follow them
  version          Show the installed Agent version
  show-key         Print the saved account access key
  upgrade          Pull and apply the configured image (Docker installs)
  uninstall | delete
                   Remove the service and binary, keeping config and node data
  purge            Remove the Agent, its config and node data
  help             Show this help
USAGE_EOF
}

as_root() {
  if [ "$(id -u)" -eq 0 ]; then
    exec "$@"
  fi
  command -v sudo >/dev/null 2>&1 || err "Run as root or install sudo."
  exec sudo -- "$@"
}

command_name="${1:-help}"
if [ "$command_name" != "logs" ] && [ "$#" -gt 1 ]; then
  err "Unexpected arguments. Run ./agent help."
fi
if [ -f "$DOCKER_DIR/compose.yaml" ] || { [ -d "$DOCKER_DIR" ] && [ ! -x "$BIN_PATH" ]; }; then
  if [ "$command_name" != "help" ] && [ "$command_name" != "-h" ] && [ "$command_name" != "--help" ] && [ ! -r "$DOCKER_DIR/agent.env" ]; then
    as_root "$MANAGER_PATH" "$@"
  fi
  case "$command_name" in
    help|-h|--help) usage; exit 0 ;;
    start|run) docker_agent_compose up -d ;;
    restart|stop) docker_agent_compose "$command_name" ;;
    upgrade) docker_agent_compose pull && docker_agent_compose up -d ;;
    status) docker_agent_compose ps -a ;;
    logs)
      if [ "$#" -eq 2 ] && [ "$2" = "--follow" ]; then
        docker_agent_compose logs --tail 50 --follow
      elif [ "$#" -eq 1 ]; then
        docker_agent_compose logs --tail 50
      else err "Usage: ./agent logs [--follow]."; fi ;;
    version) docker_agent_compose run --rm --no-deps byflx-agent -version ;;
    show-key) docker_agent_compose exec -T byflx-agent /byflx-agent -show-key ;;
    delete|uninstall) docker_agent_compose down ;;
    purge)
      [ "$(id -u)" -eq 0 ] || as_root "$MANAGER_PATH" purge
      [ ! -L "$DOCKER_DIR" ] && [ "$(cd -P -- "$DOCKER_DIR" && pwd -P)" = "$DOCKER_DIR" ] || err "Unexpected Docker directory."
      docker_agent_compose down --volumes
      rm -f -- "$DOCKER_DIR/agent.env" "$DOCKER_DIR/compose.yaml" "$MANAGER_PATH"
      rmdir -- "$DOCKER_DIR" "$INSTALL_ROOT" 2>/dev/null || true ;;
    *) err "Unknown command: $command_name. Run ./agent help." ;;
  esac
  exit 0
fi

run_foreground() {
  [ "$(id -u)" -eq 0 ] || as_root "$MANAGER_PATH" run
  resolve_install_layout
  [ -f "$CONFIG_DIR/agent.env" ] || err "Agent configuration is missing."
  local line name value
  local -a agent_env=()
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|'#'*) continue ;;
      *=*) name="${line%%=*}"; value="${line#*=}" ;;
      *) err "Invalid Agent environment file." ;;
    esac
    [[ "$name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || err "Invalid Agent environment variable."
    # Use the installer's KEY=value format as data. Never execute config contents.
    agent_env+=("$name=$value")
  done < "$CONFIG_DIR/agent.env"
  if command -v runuser >/dev/null 2>&1; then
    exec runuser -u "$SERVICE_USER" -- env -i PATH=/usr/bin:/bin "${agent_env[@]}" "$BIN_PATH"
  fi
  command -v sudo >/dev/null 2>&1 || err "Foreground mode requires runuser or sudo."
  exec sudo -u "$SERVICE_USER" -- env -i PATH=/usr/bin:/bin "${agent_env[@]}" "$BIN_PATH"
}

case "$command_name" in
  help|-h|--help) usage ;;
  version)
    [ -x "$BIN_PATH" ] || err "Agent binary not found at $BIN_PATH."
    exec "$BIN_PATH" -version
    ;;
  show-key)
    [ "$(id -u)" -eq 0 ] || as_root "$MANAGER_PATH" show-key
    resolve_install_layout
    [ -x "$BIN_PATH" ] || err "Agent binary not found at $BIN_PATH."
    exec "$BIN_PATH" -show-key -data-dir "$DATA_DIR"
    ;;
  start|run|stop|restart|status)
    if [ ! -f "$UNIT_PATH" ] || [ ! -d /run/systemd/system ]; then
      case "$command_name" in
        start|run) run_foreground ;;
        *) err "Foreground mode uses Ctrl+C to stop. Use ./agent run to launch it again." ;;
      esac
    fi
    command -v systemctl >/dev/null 2>&1 || err "This command requires systemd."
    if [ "$command_name" = "run" ]; then command_name=start; fi
    if [ "$command_name" = "status" ]; then
      exec systemctl --no-pager status "$SERVICE_NAME.service"
    fi
    as_root systemctl "$command_name" "$SERVICE_NAME.service"
    ;;
  logs)
    command -v journalctl >/dev/null 2>&1 || err "This command requires journalctl."
    case "$#" in
      1) as_root journalctl --no-pager -u "$SERVICE_NAME.service" -n 50 ;;
      2) [ "$2" = "--follow" ] || err "Usage: ./agent logs [--follow]."
         as_root journalctl --no-pager -u "$SERVICE_NAME.service" -n 50 -f ;;
      *) err "Usage: ./agent logs [--follow]." ;;
    esac
    ;;
  uninstall|delete|purge)
    if [ "$(id -u)" -ne 0 ]; then as_root "$MANAGER_PATH" "$command_name"; fi
    resolve_install_layout
    if [ "$command_name" = "purge" ]; then
      uninstall_agent true
    else
      uninstall_agent false
    fi
    ;;
  *) err "Unknown command: $command_name. Run ./agent help." ;;
esac
MANAGER_EOF
  } > "$manager_tmp"
  chmod 0755 "$manager_tmp"
  mv -f -- "$manager_tmp" "$MANAGER_PATH"
  log "Manage the Agent: cd $INSTALL_ROOT && ./agent help"
)

run_unprivileged_version_check() {
  local bin="$1" check_user="$SERVICE_USER"
  [ "$OS" = "linux" ] || check_user="$SERVICE_USER"
  local check_uid
  check_uid="$(id -u "$check_user")" || return 1
  [ "$check_uid" -ne 0 ] || return 1
  if command -v runuser >/dev/null 2>&1; then
    runuser -u "$check_user" -- env -i PATH=/usr/bin:/bin "$bin" -version
  elif command -v sudo >/dev/null 2>&1; then
    sudo -u "$check_user" -- env -i PATH=/usr/bin:/bin "$bin" -version
  elif [ "$OS" = "linux" ] && command -v su >/dev/null 2>&1; then
    su -s /bin/sh "$check_user" -c "exec env -i PATH=/usr/bin:/bin '$bin' -version"
  else
    return 1
  fi
}

install_binary() (
  ensure_service_user

  # The parent is root-owned, so the service user cannot replace the bin
  # directory itself. All root-created files stay outside the writable bin.
  local install_parent="${INSTALL_DIR%/*}"
  [ ! -L "$install_parent" ] && [ ! -L "$INSTALL_DIR" ] || err "Refusing symlinked installation directories."
  mkdir -p -m 0755 "$install_parent"
  if [ "$OS" = "linux" ]; then
    local parent_uid parent_mode
    read -r parent_uid parent_mode < <(stat -c '%u %a' -- "$install_parent")
    [ "$parent_uid" = "0" ] && (( (8#$parent_mode & 022) == 0 )) || err "Installation parent must be root-owned and writable only by root."
  fi
  mkdir -p "$INSTALL_DIR"
  local base_url
  if [ "$VERSION" = "latest" ]; then
    base_url="https://github.com/${REPO}/releases/latest/download"
  else
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  if [ -n "$MIRROR" ]; then
    base_url="${MIRROR%/}/${base_url}"
  fi

  local asset="byflx-agent-${OS}-${ARCH}.tar.gz"
  INSTALL_TMP_DIR="$(mktemp -d "$install_parent/.agent-install.XXXXXXXX")"
  trap 'if [ -n "${INSTALL_TMP_DIR:-}" ]; then rm -rf "$INSTALL_TMP_DIR"; fi' EXIT
  local tmp_dir="$INSTALL_TMP_DIR"
  chmod 0711 "$tmp_dir"
  umask 077
  if [ "$OS" = "linux" ] && [ "$(stat -c %d -- "$tmp_dir")" != "$(stat -c %d -- "$INSTALL_DIR")" ]; then
    err "Install staging and destination must be on the same filesystem."
  fi

  log "Downloading ${asset} from GitHub (${REPO} @ ${VERSION})..."
  download_file "${base_url}/${asset}" "${tmp_dir}/${asset}"
  local expected_hash=""
  if [ -n "$RELEASE_PUBKEY_HEX" ] || [ -n "$RELEASE_PUBKEY_2_HEX" ]; then
    download_file "${base_url}/manifest.json" "${tmp_dir}/manifest.json" || err "Could not download the signed release manifest."
    download_file "${base_url}/manifest.json.sig" "${tmp_dir}/manifest.json.sig" || err "Could not download the release manifest signature."
    verify_manifest_ed25519 "${tmp_dir}/manifest.json" "${tmp_dir}/manifest.json.sig" "$RELEASE_PUBKEY_HEX" "$tmp_dir"
    expected_hash="$(extract_manifest_sha256 "${tmp_dir}/manifest.json" "$asset")"
    [ -n "$expected_hash" ] || err "Signed manifest does not contain a valid SHA-256 for ${asset}."
  else
    download_file "${base_url}/SHA256SUMS" "${tmp_dir}/SHA256SUMS" || err "Could not download the release checksum list."
    expected_hash="$(awk -v asset="$asset" '
      ($2 == asset || $2 == "*" asset) && length($1) == 64 && $1 !~ /[^0-9a-fA-F]/ {
        print tolower($1)
        exit
      }
    ' "${tmp_dir}/SHA256SUMS")"
    [ -n "$expected_hash" ] || err "No valid checksum for ${asset} in SHA256SUMS."
    # Cross-check the manifest when the release also publishes a signature.
    if download_file "${base_url}/manifest.json" "${tmp_dir}/manifest.json" 2>/dev/null &&
       download_file "${base_url}/manifest.json.sig" "${tmp_dir}/manifest.json.sig" 2>/dev/null; then
      local manifest_hash
      manifest_hash="$(extract_manifest_sha256 "${tmp_dir}/manifest.json" "$asset")"
      if [ -n "$manifest_hash" ] && [ "$manifest_hash" != "$expected_hash" ]; then
        err "SHA-256 mismatch between SHA256SUMS and manifest.json!"
      fi
    fi
  fi
  verify_sha256 "${tmp_dir}/${asset}" "$expected_hash"

  local member staged="${tmp_dir}/agent" version_output
  # Stream a single verified archive member into a root-created regular file.
  member="$(tar -tzf "${tmp_dir}/${asset}" | LC_ALL=C awk '/^(\.\/)?([^/]+\/)?(byflx-agent|bytetide-agent)$/ {print}')"
  [[ -n "$member" && "$member" != *$'\n'* ]] || err "Expected exactly one Agent binary in the archive."
  tar -xOzf "${tmp_dir}/${asset}" -- "$member" > "$staged"
  chmod 0755 "$staged"
  version_output="$(run_unprivileged_version_check "$staged" 2>&1)" || err "Downloaded binary failed unprivileged -version self-check."

  if [ "$OS" = "linux" ]; then
    mv -fT -- "$staged" "$BIN_PATH"
    chmod 0755 "$INSTALL_DIR"
    if [ "$ALLOW_REMOTE_UPGRADE" = "true" ]; then
      chown "$SERVICE_USER:$(id -gn "$SERVICE_USER")" "$INSTALL_DIR"
    else
      chown root:root "$INSTALL_DIR"
    fi
  else
    [ ! -d "$BIN_PATH" ] || err "Agent binary path is a directory: $BIN_PATH"
    mv -f -- "$staged" "$BIN_PATH"
  fi
  ln -sf "$BIN_PATH" "$SYMLINK_PATH"
  rm -rf -- "$tmp_dir"
  INSTALL_TMP_DIR=""
  log "Installed binary -> ${BIN_PATH} (symlink ${SYMLINK_PATH}) ($version_output)"
)

is_managed_env_key() {
  case "$1" in
    SERVER_URL|DEV_MODE|BYFLX_KEY|FLUX_KEY|LISTEN_PORT|ADVERTISE_PORT|DATA_DIR|INSTALL_MODE|GITHUB_REPO|ALLOW_REMOTE_UPGRADE|DAILY_LIMIT_GB|MONTHLY_LIMIT_GB|PER_TASK_LIMIT_MB|MAX_BANDWIDTH_MBPS|MIN_INTERVAL_SEC|MONTHLY_RESET_DAY|PACE_MODE|EXPLICIT_LOCAL_LIMITS|TLS_CERT_FILE|TLS_KEY_FILE)
      return 0 ;;
    *)
      return 1 ;;
  esac
}

extract_custom_env_lines() {
  local env_file="$1"
  [ -f "$env_file" ] || return 0
  local line key
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ""|\#*) continue ;;
      *=*)
        key="${line%%=*}"
        if ! is_managed_env_key "$key"; then
          printf '%s\n' "$line"
        fi
        ;;
    esac
  done < "$env_file"
}

upsert_env_key() {
  local env_file="$1" key="$2" val="$3"
  local tmp_file="${env_file}.tmp.$$"
  local found=0 line cur_key
  (
    umask 077
    : > "$tmp_file"
    if [ -f "$env_file" ]; then
      while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
          *=*)
            cur_key="${line%%=*}"
            if [ "$cur_key" = "$key" ]; then
              printf '%s=%s\n' "$key" "$val" >> "$tmp_file"
              found=1
              continue
            fi
            ;;
        esac
        printf '%s\n' "$line" >> "$tmp_file"
      done < "$env_file"
    fi
    if [ "$found" -eq 0 ]; then
      printf '%s=%s\n' "$key" "$val" >> "$tmp_file"
    fi
  )
  mv -f "$tmp_file" "$env_file"
}

fix_agent_env_perms() {
  local env_file="${CONFIG_DIR}/agent.env"
  if [ "$OS" = "linux" ] && id -u "$SERVICE_USER" >/dev/null 2>&1; then
    chown "root:$(id -gn "$SERVICE_USER")" "$CONFIG_DIR" "$env_file"
    chmod 0640 "$env_file"
  else
    chmod 0600 "$env_file"
  fi
}

merge_upgrade_agent_env() {
  local env_file="${CONFIG_DIR}/agent.env"
  if [ ! -f "$env_file" ]; then
    warn "No existing ${env_file} found; --upgrade only updated the binary. Re-run without --upgrade to write full configuration."
    return 0
  fi
  log "Merging passed configuration flags into existing ${env_file} during --upgrade..."
  if [ "$SET_SERVER" -eq 1 ]; then
    validate_server_url "$SERVER_URL"
    upsert_env_key "$env_file" "SERVER_URL" "$SERVER_URL"
  fi
  if [ "$SET_DEV" -eq 1 ] || [ "$SET_SERVER" -eq 1 ]; then
    upsert_env_key "$env_file" "DEV_MODE" "$DEV_MODE"
  fi
  if [ "$SET_KEY" -eq 1 ]; then
    validate_install_access_key
    upsert_env_key "$env_file" "BYFLX_KEY" "$FLUX_KEY"
    upsert_env_key "$env_file" "FLUX_KEY" "$FLUX_KEY"
  fi
  if [ "$SET_PORT" -eq 1 ]; then
    validate_port "$LISTEN_PORT"
    upsert_env_key "$env_file" "LISTEN_PORT" "$LISTEN_PORT"
    if [ "$LISTEN_PORT" = "0" ] || [ "$SET_ADV_PORT" -eq 0 ]; then
      upsert_env_key "$env_file" "ADVERTISE_PORT" "$ADVERTISE_PORT"
    fi
  fi
  if [ "$SET_ADV_PORT" -eq 1 ]; then
    validate_port "$ADVERTISE_PORT"
    upsert_env_key "$env_file" "ADVERTISE_PORT" "$ADVERTISE_PORT"
  fi
  [ "$SET_DAILY" -eq 1 ] && upsert_env_key "$env_file" "DAILY_LIMIT_GB" "$DAILY_LIMIT_GB"
  [ "$SET_MONTHLY" -eq 1 ] && upsert_env_key "$env_file" "MONTHLY_LIMIT_GB" "$MONTHLY_LIMIT_GB"
  [ "$SET_PER_TASK" -eq 1 ] && upsert_env_key "$env_file" "PER_TASK_LIMIT_MB" "$PER_TASK_LIMIT_MB"
  [ "$SET_MAX_BW" -eq 1 ] && upsert_env_key "$env_file" "MAX_BANDWIDTH_MBPS" "$MAX_BANDWIDTH_MBPS"
  [ "$SET_MIN_INT" -eq 1 ] && upsert_env_key "$env_file" "MIN_INTERVAL_SEC" "$MIN_INTERVAL_SEC"
  [ "$SET_RESET_DAY" -eq 1 ] && upsert_env_key "$env_file" "MONTHLY_RESET_DAY" "$MONTHLY_RESET_DAY"
  [ "$SET_PACE" -eq 1 ] && upsert_env_key "$env_file" "PACE_MODE" "$PACE_MODE"
  if [ "$EXPLICIT_LOCAL_LIMITS" = "true" ]; then
    upsert_env_key "$env_file" "EXPLICIT_LOCAL_LIMITS" "true"
  fi
  [ "$SET_TLS_CERT" -eq 1 ] && upsert_env_key "$env_file" "TLS_CERT_FILE" "$TLS_CERT_FILE"
  [ "$SET_TLS_KEY" -eq 1 ] && upsert_env_key "$env_file" "TLS_KEY_FILE" "$TLS_KEY_FILE"
  [ "$SET_NO_REMOTE_UP" -eq 1 ] && upsert_env_key "$env_file" "ALLOW_REMOTE_UPGRADE" "$ALLOW_REMOTE_UPGRADE"
  fix_agent_env_perms
  if [ "$FIREWALL_MODE" = "open" ] && [ "$SET_PORT" -eq 1 ]; then
    configure_firewall "$LISTEN_PORT"
  fi
}

write_systemd_service() {
  mkdir -p "$DATA_DIR" "$CONFIG_DIR"
  chmod 0700 "$DATA_DIR"
  chmod 0750 "$CONFIG_DIR"

  local env_file="${CONFIG_DIR}/agent.env"
  local custom_env=""
  if [ -f "$env_file" ]; then
    log "Existing ${env_file} detected (reinstall); updating managed settings and preserving custom variables."
    custom_env="$(extract_custom_env_lines "$env_file" || true)"
  fi

  local tmp_env="${env_file}.tmp.$$"
  (
    umask 077
    {
      printf 'SERVER_URL=%s\n' "$SERVER_URL"
      printf 'DEV_MODE=%s\n' "$DEV_MODE"
      if [ -n "$FLUX_KEY" ]; then
        printf 'BYFLX_KEY=%s\n' "$FLUX_KEY"
        printf 'FLUX_KEY=%s\n' "$FLUX_KEY"
      fi
      printf 'LISTEN_PORT=%s\n' "$LISTEN_PORT"
      printf 'ADVERTISE_PORT=%s\n' "$ADVERTISE_PORT"
      printf 'DATA_DIR=%s\n' "$DATA_DIR"
      printf 'INSTALL_MODE=script\n'
      printf 'GITHUB_REPO=%s\n' "$REPO"
      printf 'ALLOW_REMOTE_UPGRADE=%s\n' "$ALLOW_REMOTE_UPGRADE"
      printf 'DAILY_LIMIT_GB=%s\n' "$DAILY_LIMIT_GB"
      printf 'MONTHLY_LIMIT_GB=%s\n' "$MONTHLY_LIMIT_GB"
      printf 'PER_TASK_LIMIT_MB=%s\n' "$PER_TASK_LIMIT_MB"
      printf 'MAX_BANDWIDTH_MBPS=%s\n' "$MAX_BANDWIDTH_MBPS"
      printf 'MIN_INTERVAL_SEC=%s\n' "$MIN_INTERVAL_SEC"
      printf 'MONTHLY_RESET_DAY=%s\n' "$MONTHLY_RESET_DAY"
      printf 'PACE_MODE=%s\n' "$PACE_MODE"
      printf 'EXPLICIT_LOCAL_LIMITS=%s\n' "$EXPLICIT_LOCAL_LIMITS"
      printf 'TLS_CERT_FILE=%s\n' "$TLS_CERT_FILE"
      printf 'TLS_KEY_FILE=%s\n' "$TLS_KEY_FILE"
      if [ -n "$custom_env" ]; then
        printf '%s\n' "$custom_env"
      fi
    } > "$tmp_env"
  )
  mv -f "$tmp_env" "$env_file"

  fix_agent_env_perms
  if id -u "$SERVICE_USER" >/dev/null 2>&1; then
    chown -R "$SERVICE_USER:$(id -gn "$SERVICE_USER")" "$DATA_DIR"
  fi

  local rw_paths="${DATA_DIR}"
  if [ "$ALLOW_REMOTE_UPGRADE" = "true" ]; then
    rw_paths="${DATA_DIR} ${INSTALL_DIR}"
  fi
  local protect_home_line="ProtectHome=true"
  case "$DATA_DIR" in
    /home/*|/root/*)
      protect_home_line="ProtectHome=false"
      ;;
  esac

  if [ "$OS" = "linux" ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    cat > "$UNIT_PATH" <<EOF
[Unit]
Description=ByFlx Global Traffic Exchange Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=$(id -gn "$SERVICE_USER")
Environment="GOMEMLIMIT=140MiB"
EnvironmentFile=${CONFIG_DIR}/agent.env
ExecStart=${BIN_PATH}
Restart=always
RestartSec=3
LimitNOFILE=65536
MemoryMax=192M
TasksMax=128
UMask=0077

# Hardened systemd sandboxing (§6.4 / §8.2)
NoNewPrivileges=true
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
${protect_home_line}
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
ReadWritePaths=${rw_paths}

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1
    rm -f "${DATA_DIR}/status.json"
    systemctl restart "$SERVICE_NAME"
    sleep 1
    if systemctl is-active --quiet "$SERVICE_NAME"; then
      log "Service ${SERVICE_NAME} is running as non-root user '${SERVICE_USER}'!"
      log "View logs: journalctl -u ${SERVICE_NAME} -f"
      wait_for_probe_result
    else
      warn "Service failed to start immediately; inspect: journalctl -u ${SERVICE_NAME} -n 30 --no-pager"
    fi
  else
    log "Run in the foreground: cd $INSTALL_ROOT && ./agent run"
  fi
}

require_root
resolve_install_layout
if [ "$DOCKER_MODE" = true ]; then
  [ "$ACTION" = install ] || err "Use $MANAGER_PATH uninstall or purge for a Docker deployment."
  (install_docker_agent)
  exit 0
fi
[ ! -f "$DOCKER_DIR/compose.yaml" ] || err "Use --docker to update this installation, or $MANAGER_PATH purge to remove it."

case "$ACTION" in
  uninstall)
    uninstall_agent "false"
    ;;
  purge)
    uninstall_agent "true"
    ;;
  upgrade)
    detect_platform
    if [ "$OS" = "darwin" ]; then SERVICE_USER=nobody; fi
    if [ "$SET_SERVER" -eq 1 ]; then
      validate_server_url "$SERVER_URL"
    elif [ -f "${CONFIG_DIR}/agent.env" ]; then
      current_server="$(sed -n 's/^SERVER_URL=//p' "${CONFIG_DIR}/agent.env" | tail -n 1)"
      current_dev="$(sed -n 's/^DEV_MODE=//p' "${CONFIG_DIR}/agent.env" | tail -n 1)"
      current_server="${current_server#\"}"; current_server="${current_server%\"}"
      current_dev="${current_dev#\"}"; current_dev="${current_dev%\"}"
      if [ "$SET_DEV" -eq 1 ]; then
        current_dev="$DEV_MODE"
      fi
      case "$current_server" in
        ws://*) validate_server_url "$current_server" "$current_dev" ;;
      esac
    fi
    if [ "$SET_NO_REMOTE_UP" -eq 0 ] && [ -f "${CONFIG_DIR}/agent.env" ]; then
      installed_remote="$(sed -n 's/^ALLOW_REMOTE_UPGRADE=//p' "${CONFIG_DIR}/agent.env" | tail -n 1)"
      if [ "$installed_remote" = "false" ] || [ "$installed_remote" = '"false"' ]; then
        ALLOW_REMOTE_UPGRADE="false"
      fi
    fi
    install_binary
    install_manager
    if [ "$CONFIG_FLAGS_PASSED" -eq 1 ]; then
      merge_upgrade_agent_env
    fi
    if [ -f "$UNIT_PATH" ] && command -v systemctl >/dev/null 2>&1; then
      systemctl restart "$SERVICE_NAME"
      log "Restarted ${SERVICE_NAME} with new binary."
    fi
    ;;
  install)
    detect_platform
    if [ "$OS" = "darwin" ]; then SERVICE_USER=nobody; fi
    [ -n "$SERVER_URL" ] || err "Missing --server <wss://your-domain/ws/agent> (or SERVER_URL env var)."
    validate_server_url "$SERVER_URL"
    validate_install_access_key
    validate_port "$LISTEN_PORT"
    validate_port "$ADVERTISE_PORT"
    install_binary
    install_manager
    configure_firewall "$LISTEN_PORT"
    write_systemd_service
    ;;
esac
