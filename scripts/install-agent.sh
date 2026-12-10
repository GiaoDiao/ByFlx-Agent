#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# ByFlx Agent — Hardened GitHub Releases Installer & Upgrader (byflx.com · v1.8+)
# Runs as dedicated non-root user with strict systemd sandboxing.
#
# Mainnet Usage:
#   curl -fsSL https://github.com/GiaoDiao/ByFlx-Agent/releases/latest/download/install-agent.sh | \
#     sudo bash -s -- --server "wss://edge.byflx.com/ws/agent" --key "<32_CHAR_BYFLX_KEY>"
# Local Dev Usage:
#   sudo bash install-agent.sh --server "ws://127.0.0.1:18080/ws/agent" --key "<32_CHAR_BYFLX_KEY>"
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
DATA_DIR="${DATA_DIR:-/var/lib/byflx}"
CONFIG_DIR="/etc/byflx"
INSTALL_DIR="/opt/byflx/bin"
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
PACE_MODE="${PACE_MODE:-burst}"
TLS_CERT_FILE="${TLS_CERT_FILE:-}"
TLS_KEY_FILE="${TLS_KEY_FILE:-}"
FIREWALL_MODE="ask" # ask | open | skip
ACTION="install"

log()  { printf "\033[1;36m[ByFlx]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[ByFlx WARN]\033[0m %s\n" "$*" >&2; }
err()  { printf "\033[1;31m[ByFlx ERROR]\033[0m %s\n" "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
ByFlx Agent Hardened Installer (byflx.com · Non-Root systemd)

Options:
  --server <wss://...>         Coordinator WSS URL (default: wss://edge.byflx.com/ws/agent; use ws://127.0.0.1:18080/ws/agent for local dev)
  --key <32-char-key>          Account 32-char ByFlx access key (required for new install; register at https://byflx.com first)
  --port <port>                Inbound TLS data-plane port (default: 49152, 0 = NAT outbound-only)
  --advertise-port <port>      Public advertised port (use when behind port forwarding; defaults to --port)
  --daily-gb <n>               Local hard daily limit in GiB (default: 3, 0 = unlimited)
  --monthly-gb <n>             Local hard monthly limit in GiB (default: 60, 0 = unlimited)
  --max-bw-mbps <n>            Local hard bandwidth limit in Mbps (default: 20, 0 = unlimited)
  --per-task-mb <n>            Local hard per-task limit in MiB (default: 50)
  --min-interval <sec>         Minimum interval between tasks in seconds (default: 10)
  --pace-mode <even|burst>     Speed pacing mode (default: burst)
  --tls-cert <path>            Optional custom TLS certificate PEM (BYOC mode)
  --tls-key <path>             Optional custom TLS private key PEM (BYOC mode)
  --open-firewall              Automatically open TCP port in ufw/firewalld/nftables
  --no-firewall                Skip firewall rule modification
  --repo <owner/repo>          GitHub repository hosting releases
  --version <vX.Y.Z|latest>    Release tag to install (default: latest)
  --mirror <https://...>       Optional HTTPS GitHub download mirror prefix
  --release-pubkey <64-hex>    Optional offline Ed25519 release signing public key hex for manifest.json.sig verification
  --data-dir <path>            Persistent data directory (default: /var/lib/byflx)
  --no-remote-upgrade          Disable remote upgrade_push commands from Coordinator (keeps /opt/byflx/bin root-owned read-only)
  --upgrade                    Upgrade binary in-place without overwriting existing config/keys
  --uninstall                  Stop service and remove binary/unit (keeps keys in /var/lib/byflx)
  --purge                      Uninstall and permanently delete ALL keys, config, and data
  -h, --help                   Show this help
EOF
}

require_arg() {
  [ "$#" -ge 2 ] || err "Missing value for argument: $1"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --server) require_arg "$@"; SERVER_URL="$2"; shift 2 ;;
    --key|--token) require_arg "$@"; FLUX_KEY="$2"; shift 2 ;;
    --port) require_arg "$@"; LISTEN_PORT="$2"; shift 2 ;;
    --advertise-port) require_arg "$@"; ADVERTISE_PORT="$2"; shift 2 ;;
    --repo) require_arg "$@"; REPO="$2"; shift 2 ;;
    --version) require_arg "$@"; VERSION="$2"; shift 2 ;;
    --mirror) require_arg "$@"; MIRROR="$2"; shift 2 ;;
    --release-pubkey) require_arg "$@"; RELEASE_PUBKEY_HEX="$2"; shift 2 ;;
    --data-dir) require_arg "$@"; DATA_DIR="$2"; shift 2 ;;
    --daily-gb) require_arg "$@"; DAILY_LIMIT_GB="$2"; shift 2 ;;
    --monthly-gb) require_arg "$@"; MONTHLY_LIMIT_GB="$2"; shift 2 ;;
    --max-bw-mbps) require_arg "$@"; MAX_BANDWIDTH_MBPS="$2"; shift 2 ;;
    --per-task-mb) require_arg "$@"; PER_TASK_LIMIT_MB="$2"; shift 2 ;;
    --min-interval) require_arg "$@"; MIN_INTERVAL_SEC="$2"; shift 2 ;;
    --pace-mode) require_arg "$@"; PACE_MODE="$2"; shift 2 ;;
    --tls-cert) require_arg "$@"; TLS_CERT_FILE="$2"; shift 2 ;;
    --tls-key) require_arg "$@"; TLS_KEY_FILE="$2"; shift 2 ;;
    --open-firewall) FIREWALL_MODE="open"; shift ;;
    --no-firewall) FIREWALL_MODE="skip"; shift ;;
    --no-remote-upgrade) ALLOW_REMOTE_UPGRADE="false"; shift ;;
    --upgrade) ACTION="upgrade"; shift ;;
    --uninstall) ACTION="uninstall"; shift ;;
    --purge) ACTION="purge"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) err "Unknown argument: $1 (use --help)" ;;
  esac
done

if [ -z "$ADVERTISE_PORT" ]; then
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
  case "$u" in
    wss://*) ;;
    ws://127.0.0.1:*|ws://localhost:*|ws://127.0.0.1/*|ws://localhost/*) ;;
    *) err "Invalid --server URL: must use wss:// (or loopback ws://127.0.0.1 / ws://localhost for local dev)." ;;
  esac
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

DATA_DIR="$(validate_safe_dir "--data-dir" "$DATA_DIR")"
validate_repo "$REPO"
validate_version "$VERSION"
validate_mirror_url "$MIRROR"
validate_release_pubkey "$RELEASE_PUBKEY_HEX"
validate_release_pubkey "$RELEASE_PUBKEY_2_HEX"
validate_pace_mode "$PACE_MODE"
validate_number "--daily-gb" "$DAILY_LIMIT_GB" '^[0-9]+(\.[0-9]+)?$'
validate_number "--monthly-gb" "$MONTHLY_LIMIT_GB" '^[0-9]+(\.[0-9]+)?$'
validate_number "--per-task-mb" "$PER_TASK_LIMIT_MB" '^[0-9]+$'
validate_number "--max-bw-mbps" "$MAX_BANDWIDTH_MBPS" '^[0-9]+$'
validate_number "--min-interval" "$MIN_INTERVAL_SEC" '^[0-9]+$'
validate_optional_file_path "--tls-cert" "$TLS_CERT_FILE"
validate_optional_file_path "--tls-key" "$TLS_KEY_FILE"

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    err "Please run as root (e.g. pipe into 'sudo bash -s -- ...')."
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
    *) err "Unsupported architecture: $raw_arch" ;;
  esac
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
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    err "Neither curl nor wget is installed."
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
  # Locate the sha256 field near the asset filename inside the verified manifest.json
  awk -v target="$asset" '
    index($0, "\"" target "\"") > 0 { found=1 }
    found && /"sha256"/ {
      if (match($0, /[0-9a-fA-F]{64}/)) {
        print tolower(substr($0, RSTART, RLENGTH))
        exit 0
      }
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
    fi
    if [ "$do_open" = "true" ]; then
      case "$fw_tool" in
        ufw)
          ufw allow "${port}/tcp" comment "ByFlx Agent" >/dev/null && log "Opened TCP ${port} in ufw"
          ;;
        firewalld)
          firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null && firewall-cmd --reload >/dev/null && log "Opened TCP ${port} in firewalld"
          ;;
        nft)
          warn "nftables detected; please add TCP dport ${port} accept rule to your input chain if needed."
          ;;
      esac
    fi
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

uninstall_agent() {
  local purge="$1"
  require_root
  if [ "$purge" = "true" ]; then
    DATA_DIR="$(validate_safe_dir "--data-dir" "$DATA_DIR")"
    case "$(basename "$DATA_DIR" | tr '[:upper:]' '[:lower:]')" in
      *byflx*|*fluxnet*|*bytetide*) ;;
      *) err "Refusing --purge on non-ByFlx directory: ${DATA_DIR}" ;;
    esac
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "$SERVICE_NAME" 2>/dev/null || true
    systemctl disable "$SERVICE_NAME" 2>/dev/null || true
    rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
    systemctl daemon-reload 2>/dev/null || true
  fi
  rm -f "$BIN_PATH" "$SYMLINK_PATH"
  if [ "$purge" = "true" ]; then
    rm -rf -- "$CONFIG_DIR" "$DATA_DIR" "/opt/byflx"
    log "ByFlx Agent purged completely (config, keys, and data deleted)."
  else
    log "ByFlx Agent removed. Persistent keys in ${DATA_DIR} were kept (use --purge to delete all data)."
  fi
  exit 0
}

run_unprivileged_version_check() {
  local bin="$1"
  if [ "$OS" = "linux" ] && id -u "$SERVICE_USER" >/dev/null 2>&1; then
    if command -v runuser >/dev/null 2>&1; then
      runuser -u "$SERVICE_USER" -- "$bin" -version >/dev/null 2>&1
      return $?
    elif command -v su >/dev/null 2>&1; then
      su -s /bin/sh "$SERVICE_USER" -c "\"$bin\" -version" >/dev/null 2>&1
      return $?
    fi
  fi
  "$bin" -version >/dev/null 2>&1
}

install_binary() {
  detect_platform
  ensure_service_user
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
  INSTALL_TMP_DIR="$(mktemp -d)"
  trap 'if [ -n "${INSTALL_TMP_DIR:-}" ]; then rm -rf "$INSTALL_TMP_DIR"; fi' EXIT
  local tmp_dir="$INSTALL_TMP_DIR"
  chmod 0755 "$tmp_dir"

  log "Downloading ${asset} from GitHub (${REPO} @ ${VERSION})..."
  download_file "${base_url}/${asset}" "${tmp_dir}/${asset}"
  download_file "${base_url}/SHA256SUMS" "${tmp_dir}/SHA256SUMS"
  # Fetch manifest.json & offline Ed25519 signature for release integrity verification
  download_file "${base_url}/manifest.json" "${tmp_dir}/manifest.json" 2>/dev/null || true
  download_file "${base_url}/manifest.json.sig" "${tmp_dir}/manifest.json.sig" 2>/dev/null || true

  local expected_hash=""
  if [ -n "$RELEASE_PUBKEY_HEX" ] || [ -n "$RELEASE_PUBKEY_2_HEX" ]; then
    verify_manifest_ed25519 "${tmp_dir}/manifest.json" "${tmp_dir}/manifest.json.sig" "$RELEASE_PUBKEY_HEX" "$tmp_dir"
    expected_hash="$(extract_manifest_sha256 "${tmp_dir}/manifest.json" "$asset" || true)"
    [ -n "$expected_hash" ] || err "Signed manifest.json does not contain a SHA-256 entry for ${asset}."
  else
    expected_hash="$(grep -E "[[:space:]]\*?${asset}\$" "${tmp_dir}/SHA256SUMS" | awk '{print $1}' | head -n 1 || true)"
    if [ -z "$expected_hash" ]; then
      err "Checksum entry for ${asset} not found in SHA256SUMS."
    fi
    if [ -s "${tmp_dir}/manifest.json" ] && [ -s "${tmp_dir}/manifest.json.sig" ]; then
      local manifest_hash
      manifest_hash="$(extract_manifest_sha256 "${tmp_dir}/manifest.json" "$asset" || true)"
      if [ -n "$manifest_hash" ] && [ "$manifest_hash" != "$expected_hash" ]; then
        err "SHA-256 mismatch between SHA256SUMS and manifest.json!"
      fi
    fi
  fi
  verify_sha256 "${tmp_dir}/${asset}" "$expected_hash"

  tar -xzf "${tmp_dir}/${asset}" -C "$tmp_dir"
  local extracted="${tmp_dir}/byflx-agent"
  if [ ! -f "$extracted" ]; then
    extracted="$(find "$tmp_dir" -maxdepth 2 -type f \( -name 'byflx-agent*' -o -name 'bytetide-agent*' \) | head -n 1 || true)"
  fi
  [ -n "$extracted" ] && [ -f "$extracted" ] || err "Extracted binary not found in archive."

  chmod 0755 "$extracted"
  run_unprivileged_version_check "$extracted" || err "Downloaded binary failed unprivileged -version self-check."

  local tmp_dest="${BIN_PATH}.new.$$"
  cp "$extracted" "$tmp_dest"
  chmod 0755 "$tmp_dest"
  mv -f "$tmp_dest" "$BIN_PATH"
  ln -sf "$BIN_PATH" "$SYMLINK_PATH"
  if [ "$OS" = "linux" ] && id -u "$SERVICE_USER" >/dev/null 2>&1; then
    if [ "$ALLOW_REMOTE_UPGRADE" = "true" ]; then
      chown -R "${SERVICE_USER}:${SERVICE_USER}" "$INSTALL_DIR"
    else
      chown -R "root:root" "$INSTALL_DIR"
      chmod 0755 "$INSTALL_DIR" "$BIN_PATH"
    fi
  fi
  rm -rf "$tmp_dir"
  INSTALL_TMP_DIR=""
  log "Installed binary -> ${BIN_PATH} (symlink ${SYMLINK_PATH}) ($("${BIN_PATH}" -version 2>&1 || true))"
}

write_systemd_service() {
  mkdir -p "$DATA_DIR" "$CONFIG_DIR"
  chmod 0700 "$DATA_DIR"
  chmod 0750 "$CONFIG_DIR"

  cat > "${CONFIG_DIR}/agent.env" <<EOF
SERVER_URL=${SERVER_URL}
BYFLX_KEY=${FLUX_KEY}
FLUX_KEY=${FLUX_KEY}
LISTEN_PORT=${LISTEN_PORT}
ADVERTISE_PORT=${ADVERTISE_PORT}
DATA_DIR=${DATA_DIR}
INSTALL_MODE=script
GITHUB_REPO=${REPO}
ALLOW_REMOTE_UPGRADE=${ALLOW_REMOTE_UPGRADE}
DAILY_LIMIT_GB=${DAILY_LIMIT_GB}
MONTHLY_LIMIT_GB=${MONTHLY_LIMIT_GB}
PER_TASK_LIMIT_MB=${PER_TASK_LIMIT_MB}
MAX_BANDWIDTH_MBPS=${MAX_BANDWIDTH_MBPS}
MIN_INTERVAL_SEC=${MIN_INTERVAL_SEC}
PACE_MODE=${PACE_MODE}
TLS_CERT_FILE=${TLS_CERT_FILE}
TLS_KEY_FILE=${TLS_KEY_FILE}
EOF

  if [ "$OS" = "linux" ] && id -u "$SERVICE_USER" >/dev/null 2>&1; then
    chown "root:${SERVICE_USER}" "$CONFIG_DIR" "${CONFIG_DIR}/agent.env"
    chmod 0640 "${CONFIG_DIR}/agent.env"
    chown -R "${SERVICE_USER}:${SERVICE_USER}" "$DATA_DIR"
  else
    chmod 0600 "${CONFIG_DIR}/agent.env"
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

  if command -v systemctl >/dev/null 2>&1; then
    cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=ByFlx Global Traffic Exchange Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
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
    warn "systemd not detected. Run manually with: set -a && . ${CONFIG_DIR}/agent.env && set +a && ${BIN_PATH}"
  fi
}

case "$ACTION" in
  uninstall)
    uninstall_agent "false"
    ;;
  purge)
    uninstall_agent "true"
    ;;
  upgrade)
    require_root
    install_binary
    if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files | grep -q "^${SERVICE_NAME}\.service"; then
      systemctl restart "$SERVICE_NAME"
      log "Restarted ${SERVICE_NAME} with new binary."
    fi
    ;;
  install)
    require_root
    [ -n "$SERVER_URL" ] || err "Missing --server <wss://your-domain/ws/agent> (or SERVER_URL env var)."
    validate_server_url "$SERVER_URL"
    validate_install_access_key
    validate_port "$LISTEN_PORT"
    validate_port "$ADVERTISE_PORT"
    install_binary
    configure_firewall "$LISTEN_PORT"
    write_systemd_service
    ;;
esac
