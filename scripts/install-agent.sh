#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ] || [ "${BYFLX_BOOTSTRAP_SH:-}" = 1 ]; then
  if ! command -v bash >/dev/null 2>&1; then
    if [ -f /etc/alpine-release ] && command -v apk >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
      apk add --no-cache bash ca-certificates openssl || exit 1
    else
      echo 'Bash is required to install ByFlx.' >&2
      exit 1
    fi
  fi
  unset BYFLX_BOOTSTRAP_SH
  exec bash "$0" "$@"
fi
set -euo pipefail

# ==============================================================================
# ByFlx Agent installer: systemd, OpenRC, launchd or Docker Compose.
#
# Copy a fresh installation command from the user console.
TICKET=""
RELEASE_BASE=""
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
TLS_CERT_FILE="${TLS_CERT_FILE:-}"
TLS_KEY_FILE="${TLS_KEY_FILE:-}"
ACTION="install"
DOCKER_MODE=false
COMPOSE=()
DOCKER_IMAGE="${BYFLX_AGENT_IMAGE:-}"

DEV_MODE="false"
SET_DEV=0
SET_SERVER=0
SET_TLS_CERT=0
SET_TLS_KEY=0
log()  { printf "\033[1;36m[ByFlx]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[ByFlx WARN]\033[0m %s\n" "$*" >&2; }
err()  { printf "\033[1;31m[ByFlx ERROR]\033[0m %s\n" "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
ByFlx Agent: copy a fresh installation command from the console.
Auto-detects systemd, OpenRC, launchd or Docker Compose.
Run again to replace the program, service configuration and ticket in place.
The node identity, quota and pending receipts stay in the existing data directory.
Manage bandwidth, quotas and task limits in the console.

Options:
  --server <wss://...>         Coordinator WSS URL (default: wss://edge.byflx.com/ws/agent)
  --dev                       Allow loopback ws:// for local development
  --ticket <ticket>            7-character installation code from the console
  --release-base <https-url>   Base URL for the selected build
  --tls-cert <path>            Optional custom TLS certificate PEM (BYOC mode)
  --tls-key <path>             Optional custom TLS private key PEM (BYOC mode)
  --repo <owner/repo>          GitHub repository hosting releases
  --version <vX.Y.Z|latest>    Release tag to install (default: latest)
  --mirror <https://...>       Optional HTTPS GitHub download mirror prefix
  --release-pubkey <64-hex>    Optional offline Ed25519 release signing public key hex for manifest.json.sig verification
  --data-dir <path>            Persistent data directory (new installs: /opt/byflx/data)
  --no-remote-upgrade          Disable remote upgrade_push commands from Coordinator (keeps /opt/byflx/bin root-owned read-only)
  --docker                     Install or refresh a Docker Compose deployment
  --docker-image <ref>         Image to use if Docker is selected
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
    --ticket|--release-base)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      if [ "$opt_name" = --ticket ]; then TICKET="$OPT_VAL"; else RELEASE_BASE="$OPT_VAL"; fi
      shift "$OPT_SHIFT" ;;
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
    --tls-cert)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      TLS_CERT_FILE="$OPT_VAL"; SET_TLS_CERT=1; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --tls-key)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      TLS_KEY_FILE="$OPT_VAL"; SET_TLS_KEY=1; CONFIG_FLAGS_PASSED=1; shift "$OPT_SHIFT" ;;
    --dev)
      reject_flag_val "$opt_name" "$has_eq"
      DEV_MODE="true"; SET_DEV=1; CONFIG_FLAGS_PASSED=1; shift ;;
    --no-remote-upgrade)
      reject_flag_val "$opt_name" "$has_eq"
      ALLOW_REMOTE_UPGRADE="false"; CONFIG_FLAGS_PASSED=1; shift ;;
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

# Single-node pairing code or an existing full-length installer.
valid_ticket() {
  [[ "$1" =~ ^([A-Za-z0-9]{7}|BF([A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]|[0-9a-f]{64}))$ ]]
}

validate_repo "$REPO"
validate_version "$VERSION"
validate_mirror_url "$MIRROR"
validate_release_pubkey "$RELEASE_PUBKEY_HEX"
validate_release_pubkey "$RELEASE_PUBKEY_2_HEX"
if [ "$DEV_MODE" != true ] || [[ ! "$RELEASE_BASE" =~ ^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?/ ]]; then
  validate_mirror_url "$RELEASE_BASE"
fi
if [ -n "$TICKET" ] && ! valid_ticket "$TICKET"; then
  err "Invalid ticket. Copy the installation command from the console."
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
  if [ "$ARCH" = arm64 ] && [ "$(getconf LONG_BIT 2>/dev/null || true)" = 32 ]; then ARCH=armv7; fi
  if [ "$ARCH" = amd64 ] && [ "$(getconf LONG_BIT 2>/dev/null || true)" = 32 ]; then ARCH=386; fi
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
    elif [ -f /etc/alpine-release ]; then
      adduser -S -D -H -s "$nologin" "$SERVICE_USER"
    elif command -v adduser >/dev/null 2>&1; then
      adduser --system --no-create-home --group --shell "$nologin" "$SERVICE_USER"
    else
      err "Neither useradd nor adduser found to create non-root user ${SERVICE_USER}."
    fi
    log "Created dedicated non-root system user: ${SERVICE_USER}"
  fi
}

ensure_native_tools() {
  local packages=() tool
  for tool in tar gzip; do
    if ! command -v "$tool" >/dev/null 2>&1; then packages+=("$tool"); fi
  done
  # LibreSSL and OpenSSL 1.x lack pkeyutl -rawin for Ed25519.
  if [ -n "$RELEASE_PUBKEY_HEX$RELEASE_PUBKEY_2_HEX" ] &&
     ! openssl version 2>/dev/null | grep -Eq '^OpenSSL ([3-9]|[1-9][0-9]+)\.' &&
     ! python3 -c 'import hashlib' >/dev/null 2>&1; then
    packages+=(python3)
  fi
  [ "${#packages[@]}" -gt 0 ] || return 0
  [ "$OS" = linux ] || err "Install ${packages[*]} and retry."
  log "Installing missing dependencies: ${packages[*]}"
  if command -v apk >/dev/null 2>&1; then
    apk add --no-cache "${packages[@]}"
  elif command -v apt-get >/dev/null 2>&1; then
    apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y "${packages[@]}"
  elif command -v yum >/dev/null 2>&1; then
    yum install -y "${packages[@]}"
  else
    err "Install ${packages[*]} and retry."
  fi
}

download_file() {
  local url="$1" dest="$2"
  if [ "$DEV_MODE" = true ] && [[ "$url" =~ ^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?/ ]]; then
    curl -fsS --retry 2 --max-time 45 -o "$dest" "$url"
    return
  fi
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 60 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -T 60 -O "$dest" "$url"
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

write_ticket() (
  [ -n "$TICKET" ] || return 0
  local temp
  temp="$(mktemp "$DATA_DIR/.ticket.XXXXXXXX")"
  trap 'rm -f -- "$temp"' EXIT
  printf '%s' "$TICKET" > "$temp"
  chmod 0600 "$temp"
  chown "$SERVICE_USER" "$temp"
  mv -f "$temp" "$DATA_DIR/install.ticket"
)

wait_for_probe_result() {
  local status_file="${DATA_DIR}/status.json"
  local waited=0
  log "Waiting for Agent authentication..."
  while [ "$waited" -lt 30 ]; do
    if [ -f "$status_file" ] && grep -q '"state"[[:space:]]*:[[:space:]]*"rejected"' "$status_file"; then
      err "Agent access rejected. Check account access and copy a new installation command from the console."
    fi
    if [ -f "$status_file" ] && grep -q '"online"[[:space:]]*:[[:space:]]*true' "$status_file"; then
      if grep -q '"reachability"[[:space:]]*:[[:space:]]*"public"' "$status_file"; then
        log "Connected. Waiting for tasks."
      else
        log "Connected (outbound only). Waiting for a reachable peer."
      fi
      return
    fi
    sleep 1
    waited=$((waited + 1))
  done
  warn "Installed; connection not confirmed. Check the console or Agent logs."
  return 2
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
  if [ -f /Library/LaunchDaemons/com.byflx.agent.plist ]; then
    launchctl bootout system/com.byflx.agent 2>/dev/null || true
    rm -f /Library/LaunchDaemons/com.byflx.agent.plist
  elif [ -f /etc/init.d/byflx-agent ]; then
    rc-service byflx-agent stop
    rc-update del byflx-agent default
    rm -f /etc/init.d/byflx-agent
  fi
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
    for file in install.ticket docker-install.id access.key coordinator.pin endpoint.key endpoint.meta.json fluxnet.key quota.json status.json tls.crt tls.key pending_receipts.json upgrade.pending .local_limits.sha256 .local_limits.pending; do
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

detect_compose() {
  command -v docker >/dev/null 2>&1 || err "Docker is not installed. Use a host with systemd, OpenRC, launchd or Docker Compose."
  if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
  elif command -v docker-compose >/dev/null 2>&1 && docker-compose version >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
  else
    err "Install Docker Compose on this host."
  fi
}

docker_agent_compose() {
  if [ -z "${COMPOSE[0]:-}" ]; then detect_compose; fi
  "${COMPOSE[@]}" --project-name byflx-agent -f "$DOCKER_DIR/compose.yaml" "$@"
}

has_systemd() {
  [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1
}

has_openrc() {
  command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1 && [ -x /sbin/openrc-run ]
}

select_install_mode() {
  # Never replace an existing identity with a fresh Docker volume on a retry.
  if [ -f "$DOCKER_DIR/compose.yaml" ]; then
    DOCKER_MODE=true
  elif [ -e "$UNIT_PATH" ] || [ -e "$BIN_PATH" ] || [ -f "$CONFIG_DIR/agent.env" ] || [ -e "$DATA_DIR/fluxnet.key" ]; then
    [ "$DOCKER_MODE" = false ] || err "Native installation found. Keep its original mode to preserve the node identity."
  elif [ "$DOCKER_MODE" = false ] && [ "$(uname -s)" = Linux ] && [ "$DEV_MODE" = false ]; then
    if { [ -f /etc/synoinfo.conf ] || [ -f /etc/config/uLinux.conf ]; } && command -v docker >/dev/null 2>&1; then
      DOCKER_MODE=true
    elif ! has_systemd && ! has_openrc; then
      DOCKER_MODE=true
    fi
  fi
}

install_docker_agent() (
  [ ! -e "$UNIT_PATH" ] && [ ! -e "$BIN_PATH" ] || err "Uninstall the native Agent before installing the Docker deployment."
  detect_compose
  [ "$(docker info --format '{{.OSType}}')" = "linux" ] || err "The Agent image requires Linux containers."
  [ "$DEV_MODE" = false ] || err "Use a wss:// coordinator for Docker installation."
  validate_server_url "$SERVER_URL"
  if [ -z "$DOCKER_IMAGE" ]; then
    DOCKER_IMAGE="ghcr.io/$(printf '%s' "$REPO" | tr '[:upper:]' '[:lower:]'):$VERSION"
  fi
  [[ "$DOCKER_IMAGE" =~ ^[A-Za-z0-9][A-Za-z0-9./_:@-]{0,254}$ ]] || err "Invalid Docker image reference."
  [ ! -L "$DOCKER_DIR" ] || err "Refusing a symlinked Docker directory."
  mkdir -p -m 0755 "$INSTALL_ROOT"
  mkdir -p -m 0700 "$DOCKER_DIR"
  umask 077
  log "Using Docker Compose ($DOCKER_IMAGE)."
  local env_tmp compose_tmp
  env_tmp="$(mktemp "$DOCKER_DIR/.agent.env.XXXXXXXX")"
  compose_tmp="$(mktemp "$DOCKER_DIR/.compose.XXXXXXXX")"
  trap 'rm -f -- "${env_tmp:-}" "${compose_tmp:-}"' EXIT
  [ -n "$TICKET" ] || err "Copy a Docker installation command from the console."
  {
    printf 'SERVER_URL=%s\n' "$SERVER_URL"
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
    printf 'volumes:\n  agent-data:\n'
  } > "$compose_tmp"
  docker pull "$DOCKER_IMAGE"
  mv -f -- "$env_tmp" "$DOCKER_DIR/agent.env"
  mv -f -- "$compose_tmp" "$DOCKER_DIR/compose.yaml"
  install_manager
  local running
  running="$(docker_agent_compose ps -q byflx-agent)"
  if [ -n "$running" ] && [ "$(docker inspect --format '{{.State.Running}}' "$running")" != true ]; then running=''; fi
  if [ -n "$running" ]; then docker_agent_compose stop byflx-agent; fi
  if ! printf '%s' "$TICKET" | docker_agent_compose run --rm --no-deps -T byflx-agent -prepare-ticket; then
    if [ -n "$running" ]; then docker_agent_compose start byflx-agent; fi
    err "Could not prepare the Docker installation ticket. Check the volume and retry."
  fi
  docker_agent_compose up -d --force-recreate
  for _ in {1..15}; do
    if check="$(docker_agent_compose exec -T byflx-agent /byflx-agent -healthcheck 2>&1)"; then
      log "Connected. Manage the Docker Agent with $MANAGER_PATH status."
      exit 0
    fi
    if [[ "$check" == *"access rejected"* ]]; then err "$check"; fi
    sleep 2
  done
  warn "Container installed; connection not confirmed. Check $MANAGER_PATH logs."
  exit 2
)

install_manager() (
  local manager_tmp
  manager_tmp="$(mktemp "$INSTALL_ROOT/.agent.XXXXXXXX")"
  trap 'rm -f -- "$manager_tmp"' EXIT
  {
    printf '#!/usr/bin/env bash\nset -euo pipefail\nCOMPOSE=()\n'
    local name
    for name in INSTALL_ROOT INSTALL_DIR MANAGER_PATH BIN_PATH SYMLINK_PATH SERVICE_NAME UNIT_PATH CONFIG_DIR LEGACY_CONFIG_DIR LEGACY_DATA_DIR SERVICE_USER DOCKER_DIR REPO; do
      printf '%s=%q\n' "$name" "${!name}"
    done
    # Read DATA_DIR from the installed service configuration on uninstall.
    printf 'DATA_DIR=\n'
    declare -f detect_compose docker_agent_compose log err reject_unsafe_chars validate_safe_dir require_root resolve_install_layout uninstall_agent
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
  upgrade          Download and apply the latest signed Agent release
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
REPO="${REPO:-GiaoDiao/ByFlx-Agent}"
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
  start|run|stop|restart|status)
    if [ -f /etc/init.d/byflx-agent ]; then
      [ "$command_name" != run ] || command_name=start
      as_root rc-service byflx-agent "$command_name"
    elif [ -f /Library/LaunchDaemons/com.byflx.agent.plist ]; then
      case "$command_name" in
        status) exec launchctl print system/com.byflx.agent ;;
        stop) as_root launchctl bootout system/com.byflx.agent ;;
        restart) as_root launchctl kickstart -k system/com.byflx.agent ;;
        *) as_root launchctl bootstrap system /Library/LaunchDaemons/com.byflx.agent.plist ;;
      esac
    fi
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
  upgrade)
    resolve_install_layout
    [ -x "$BIN_PATH" ] || err "Agent binary not found at $BIN_PATH."
    restart_manager=""
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE_NAME.service"; then
      restart_manager="systemd"
    elif [ -f /Library/LaunchDaemons/com.byflx.agent.plist ] && command -v launchctl >/dev/null 2>&1; then
      restart_manager="launchd"
    elif [ -f /etc/init.d/byflx-agent ] && command -v rc-service >/dev/null 2>&1; then
      restart_manager="openrc"
    fi
    if [ "$(id -u)" -eq 0 ]; then
      "$BIN_PATH" -upgrade -data-dir "$DATA_DIR" -github-repo "$REPO"
    else
      sudo -- "$BIN_PATH" -upgrade -data-dir "$DATA_DIR" -github-repo "$REPO"
    fi
    case "$restart_manager" in
      systemd)
        if [ "$(id -u)" -eq 0 ]; then systemctl restart "$SERVICE_NAME.service"; else sudo -- systemctl restart "$SERVICE_NAME.service"; fi ;;
      launchd)
        if [ "$(id -u)" -eq 0 ]; then launchctl kickstart -k system/com.byflx.agent; else sudo -- launchctl kickstart -k system/com.byflx.agent; fi ;;
      openrc)
        if [ "$(id -u)" -eq 0 ]; then rc-service byflx-agent restart; else sudo -- rc-service byflx-agent restart; fi ;;
    esac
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

agent_archive_members() {
  # BusyBox awk requires escaping the regex delimiter even inside a character class.
  LC_ALL=C awk '/^(\.\/)?([^\/]+\/)?(byflx-agent|bytetide-agent)$/ {print}'
}

install_binary() (
  ensure_native_tools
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
  if [ -n "$RELEASE_BASE" ]; then
    base_url="${RELEASE_BASE%/}"
  elif [ "$VERSION" = "latest" ]; then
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
  member="$(tar -tzf "${tmp_dir}/${asset}" | agent_archive_members)"
  [[ -n "$member" && "$member" != *$'\n'* ]] || err "Expected exactly one Agent binary in the archive."
  tar -xOzf "${tmp_dir}/${asset}" -- "$member" > "$staged"
  chmod 0755 "$staged"
  version_output="$(run_unprivileged_version_check "$staged" 2>&1)" || err "Downloaded binary failed unprivileged -version self-check."

  if [ "$OS" = "linux" ]; then
    [ ! -d "$BIN_PATH" ] || err "Invalid installation target."
    mv -f -- "$staged" "$BIN_PATH"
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
  mkdir -p /usr/local/bin
  ln -sf "$BIN_PATH" "$SYMLINK_PATH"
  rm -rf -- "$tmp_dir"
  INSTALL_TMP_DIR=""
  log "Installed binary -> ${BIN_PATH} (symlink ${SYMLINK_PATH}) ($version_output)"
)

fix_agent_env_perms() {
  local env_file="${CONFIG_DIR}/agent.env"
  if [ "$OS" = "linux" ] && id -u "$SERVICE_USER" >/dev/null 2>&1; then
    chown "root:$(id -gn "$SERVICE_USER")" "$CONFIG_DIR" "$env_file"
    chmod 0640 "$env_file"
  else
    chmod 0600 "$env_file"
  fi
}

# Read only known, validated settings. Never source an installed env file as root.
keep_native_settings() {
  local env_file="$CONFIG_DIR/agent.env" installed_remote
  [ -f "$env_file" ] || return 0
  installed_remote="$(sed -n 's/^ALLOW_REMOTE_UPGRADE=//p' "$env_file" | tail -n 1)"
  if [ "$installed_remote" = false ] || [ "$installed_remote" = '"false"' ]; then
    ALLOW_REMOTE_UPGRADE=false
  fi
  [ "$ACTION" = install ] || return 0
  if [ "$SET_TLS_CERT" = 0 ] && [ -z "$TLS_CERT_FILE" ]; then
    TLS_CERT_FILE="$(sed -n 's/^TLS_CERT_FILE=//p' "$env_file" | tail -n 1)"
    validate_optional_file_path --tls-cert "$TLS_CERT_FILE"
  fi
  if [ "$SET_TLS_KEY" = 0 ] && [ -z "$TLS_KEY_FILE" ]; then
    TLS_KEY_FILE="$(sed -n 's/^TLS_KEY_FILE=//p' "$env_file" | tail -n 1)"
    validate_optional_file_path --tls-key "$TLS_KEY_FILE"
  fi
}

# Stop only after the new binary is verified. The old process removes its
# ticket on authentication and may otherwise consume the replacement ticket.
stop_native_for_reinstall() {
  if [ "$OS" = darwin ]; then
    if launchctl print system/com.byflx.agent >/dev/null 2>&1; then
      launchctl bootout system/com.byflx.agent
      resume=(launchctl bootstrap system /Library/LaunchDaemons/com.byflx.agent.plist)
    fi
  elif has_systemd; then
    if [ -f "$UNIT_PATH" ]; then
      if systemctl is-active --quiet "$SERVICE_NAME"; then resume=(systemctl start "$SERVICE_NAME"); fi
      systemctl stop "$SERVICE_NAME"
    fi
  elif has_openrc && [ -x /etc/init.d/byflx-agent ] && rc-service byflx-agent status >/dev/null 2>&1; then
    rc-service byflx-agent stop
    resume=(rc-service byflx-agent start)
  fi
}

write_systemd_service() (
  mkdir -p "$DATA_DIR" "$CONFIG_DIR"
  chmod 0700 "$DATA_DIR"
  chmod 0750 "$CONFIG_DIR"

  local env_file="${CONFIG_DIR}/agent.env"
  local tmp_env
  local -a resume=()
  tmp_env="$(mktemp "$CONFIG_DIR/.agent.env.XXXXXXXX")"
  trap 'rm -f -- "$tmp_env"; if [ "${resume[0]:-}" ]; then "${resume[@]}" || warn "Could not restart the previous service."; fi' EXIT
  (
    umask 077
    {
      printf 'SERVER_URL=%s\n' "$SERVER_URL"
      printf 'DEV_MODE=%s\n' "$DEV_MODE"
      printf 'DATA_DIR=%s\n' "$DATA_DIR"
      printf 'INSTALL_MODE=script\n'
      printf 'GITHUB_REPO=%s\n' "$REPO"
      printf 'ALLOW_REMOTE_UPGRADE=%s\n' "$ALLOW_REMOTE_UPGRADE"
      printf 'TLS_CERT_FILE=%s\n' "$TLS_CERT_FILE"
      printf 'TLS_KEY_FILE=%s\n' "$TLS_KEY_FILE"
    } > "$tmp_env"
  )
  stop_native_for_reinstall
  mv -f "$tmp_env" "$env_file"

  fix_agent_env_perms
  write_ticket
  rm -f -- "$DATA_DIR/status.json"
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

  if [ "$OS" = "linux" ] && has_systemd; then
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
    systemctl restart "$SERVICE_NAME"
    resume=()
    sleep 1
    if systemctl is-active --quiet "$SERVICE_NAME"; then
      log "Service ${SERVICE_NAME} is running as non-root user '${SERVICE_USER}'!"
      log "View logs: journalctl -u ${SERVICE_NAME} -f"
      wait_for_probe_result
    else
      err "Service failed to start; inspect: journalctl -u ${SERVICE_NAME} -n 30 --no-pager"
    fi
  elif [ "$OS" = darwin ]; then
    local plist=/Library/LaunchDaemons/com.byflx.agent.plist
    /usr/bin/plutil -create xml1 "$plist"
    /usr/bin/plutil -insert Label -string com.byflx.agent "$plist"
    /usr/bin/plutil -insert UserName -string "$SERVICE_USER" "$plist"
    /usr/bin/plutil -insert ProgramArguments -array "$plist"
    /usr/bin/plutil -insert ProgramArguments.0 -string "$BIN_PATH" "$plist"
    /usr/bin/plutil -insert EnvironmentVariables -dictionary "$plist"
    while IFS='=' read -r name value; do
      /usr/bin/plutil -insert "EnvironmentVariables.$name" -string "$value" "$plist"
    done < "$env_file"
    /usr/bin/plutil -insert RunAtLoad -bool YES "$plist"
    /usr/bin/plutil -insert KeepAlive -bool YES "$plist"
    chmod 0644 "$plist"
    launchctl bootstrap system "$plist"
    resume=()
    wait_for_probe_result
  elif has_openrc; then
    cat > /etc/init.d/byflx-agent <<EOF
#!/sbin/openrc-run
command="$BIN_PATH"
command_user="$SERVICE_USER"
supervisor="supervise-daemon"
respawn_delay=5
depend() { need net; }
while IFS='=' read -r key value; do export "\$key=\$value"; done < "$env_file"
EOF
    chmod 0755 /etc/init.d/byflx-agent
    [ -L /etc/runlevels/default/byflx-agent ] || rc-update add byflx-agent default
    rc-service byflx-agent start
    resume=()
    wait_for_probe_result
  else
    err "No supported service manager detected."
  fi
)

require_root
resolve_install_layout
if [ "$ACTION" = install ]; then
  select_install_mode
  mkdir -p -m 0755 "$INSTALL_ROOT"
  mkdir "$INSTALL_ROOT/.install-lock" 2>/dev/null || err "Agent installation already running."
  trap 'rmdir "$INSTALL_ROOT/.install-lock" 2>/dev/null || true' EXIT
fi
if [ "$DOCKER_MODE" = true ]; then
  [ "$ACTION" = install ] || err "Use $MANAGER_PATH uninstall or purge for a Docker deployment."
  (install_docker_agent)
  exit 0
fi
[ ! -f "$DOCKER_DIR/compose.yaml" ] || err "Use --docker to update this installation, or $MANAGER_PATH purge to remove it."

if [ "$ACTION" = install ] || [ "$ACTION" = upgrade ]; then keep_native_settings; fi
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
    install_binary
    install_manager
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
    [ -n "$TICKET" ] || [ -f "$DATA_DIR/fluxnet.key" ] || err "Copy an installation command from the console."
    if [ "$OS" = linux ] && ! has_systemd && ! has_openrc; then
      err "Native installation requires systemd or OpenRC. Existing data has not been changed."
    fi
    if [ -e "$DATA_DIR/fluxnet.key" ] || [ -L "$DATA_DIR/fluxnet.key" ]; then
      [ -f "$DATA_DIR/fluxnet.key" ] && [ -s "$DATA_DIR/fluxnet.key" ] && [ ! -L "$DATA_DIR/fluxnet.key" ] || err "Restore the existing node identity before reinstalling."
      log "Reinstalling in place; keeping the node identity and usage data in $DATA_DIR."
    else
      for file in quota.json pending_receipts.json endpoint.key endpoint.meta.json; do
        if [ -e "$DATA_DIR/$file" ] || [ -L "$DATA_DIR/$file" ]; then err "Missing node identity. Restore fluxnet.key before reinstalling."; fi
      done
    fi
    log "Using native Agent ($OS/$ARCH)."
    install_binary
    install_manager
    write_systemd_service
    ;;
esac
