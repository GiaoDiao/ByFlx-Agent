#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ] || [ "${BYFLX_BOOTSTRAP_SH:-}" = 1 ]; then
  if ! command -v bash >/dev/null 2>&1; then
    if [ -f /etc/alpine-release ] && command -v apk >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
      apk add --no-cache bash ca-certificates openssl || exit 1
    else
      echo '安装 ByFlx 需要 Bash。' >&2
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
PORT_SPEC=""
NON_INTERACTIVE=false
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
ALLOW_REMOTE_UPGRADE=false
REMOTE_UPGRADE_CHOICE=ask
TLS_CERT_FILE="${TLS_CERT_FILE:-}"
TLS_KEY_FILE="${TLS_KEY_FILE:-}"
ACTION="install"
FRESH_INSTALL=false
DOCKER_MODE=false
COMPOSE=()
DOCKER_IMAGE="${BYFLX_AGENT_IMAGE:-}"

DEV_MODE="false"
SET_DEV=0
SET_SERVER=0
SET_TLS_CERT=0
SET_TLS_KEY=0
log()  { printf "\033[1;36m[ByFlx]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[ByFlx 提示]\033[0m %s\n" "$*" >&2; }
err()  { printf "\033[1;31m[ByFlx 错误]\033[0m %s\n" "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
ByFlx Agent · 请从控制台复制新的安装命令。原生覆盖安装会删除旧身份、配置、配额和流量记录。
  --ticket <票据>             区分大小写的 7 位安装码
  --port <端口>               公网端口[:本机端口]；0 仅出站；auto 使用平台默认
  --non-interactive           禁止交互，网络不明确时请同时指定 --port
  --server <wss://...>        主站地址
  --dev                       仅限本机开发
  --release-base <https>      指定下载目录
  --tls-cert / --tls-key      自定义 TLS 证书和私钥文件
  --repo <owner/repo>         GitHub 仓库
  --version <版本>            指定版本，默认 latest
  --mirror <https>            GitHub 下载镜像
  --release-pubkey <64-hex>   发布签名验证公钥
  --data-dir <绝对路径>       持久化数据目录
  --allow-remote-upgrade      明确允许主站下发自动升级任务（原生安装）
  --no-remote-upgrade         拒绝自动升级（默认），仍可在本机升级
  --docker / --docker-image   使用 Docker Compose / 指定镜像
  --upgrade                   仅升级程序，保留配置和节点数据
  --uninstall                 卸载程序，保留数据
  --purge                     完全删除程序、配置和数据
  -h, --help                  显示帮助
安装后：cd /opt/byflx && ./agent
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
    [ "$#" -ge 2 ] || err "缺少参数值： ${flag_name}"
    OPT_VAL="$2"
    OPT_SHIFT=2
  fi
}

reject_flag_val() {
  local flag_name="$1" has_eq="$2"
  if [ "$has_eq" = "true" ]; then
    err "参数 ${flag_name} 不接受附加值。"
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
    --port)
      parse_opt_val "$opt_name" "$has_eq" "$eq_val" "$@"
      [ -n "$OPT_VAL" ] || err "--port 需要一个值。"
      PORT_SPEC="$OPT_VAL"; shift "$OPT_SHIFT" ;;
    --non-interactive)
      reject_flag_val "$opt_name" "$has_eq"
      NON_INTERACTIVE=true; shift ;;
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
    --allow-remote-upgrade|--no-remote-upgrade)
      reject_flag_val "$opt_name" "$has_eq"
      [ "$REMOTE_UPGRADE_CHOICE" = ask ] || err "请只指定一个自动升级选项。"
      REMOTE_UPGRADE_CHOICE=false
      if [ "$opt_name" = --allow-remote-upgrade ]; then REMOTE_UPGRADE_CHOICE=true; fi
      shift ;;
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
    *) err "未知参数，请使用 --help。" ;;
  esac
done

if [ "$REMOTE_UPGRADE_CHOICE" != ask ] && [ "$ACTION" != install ]; then
  err "自动升级授权仅在安装时设置；升级保留本机配置。"
fi
# Strict input validation to block agent.env / systemd unit injection and unsafe --purge targets (AGENT-08, AGENT-10)
reject_unsafe_chars() {
  local label="$1" val="$2"
  # Explicitly reject newline / CR first (grep operates line-by-line and misses literal newlines)
  case "$val" in
    *$'\n'*|*$'\r'*) err "${label} 不允许换行。" ;;
  esac
  # Reject control chars, whitespace, shell metacharacters, and path traversal
  if printf '%s' "$val" | LC_ALL=C grep -q $'[\001-\037\177[:space:]"`$;&|<>\\]'; then
    err "${label} 包含不安全字符。"
  fi
  case "$val" in
    *".."*) err "${label} 不允许包含上级路径。" ;;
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
  err "主站地址应使用 wss://，本机开发可指定 --dev。"
}

validate_mirror_url() {
  local m="$1"
  [ -z "$m" ] && return 0
  reject_unsafe_chars "--mirror" "$m"
  case "$m" in
    https://*) ;;
    *) err "下载镜像必须使用 HTTPS。" ;;
  esac
}

validate_repo() {
  reject_unsafe_chars "--repo" "$1"
  if ! printf '%s' "$1" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
    err "仓库格式应为 owner/repo。"
  fi
}

validate_version() {
  reject_unsafe_chars "--version" "$1"
  if ! printf '%s' "$1" | grep -Eq '^(latest|v?[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9._-]+)?)$'; then
    err "无效版本： $1"
  fi
}

validate_safe_dir() {
  local label="$1" p="$2"
  reject_unsafe_chars "$label" "$p"
  case "$p" in
    /*) ;;
    *) err "${label} 必须是绝对路径。" ;;
  esac
  # Normalize trailing slashes (except root "/")
  while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do
    p="${p%/}"
  done
  case "$p" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib32|/lib64|/libx32|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var|/var/lib|/var/log|/var/run)
      err "不允许使用受保护目录： ${label}: ${p}"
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
    *) err "${label} 必须是绝对路径。" ;;
  esac
}

validate_release_pubkey() {
  local pk="$1"
  [ -z "$pk" ] && return 0
  reject_unsafe_chars "--release-pubkey" "$pk"
  if ! printf '%s' "$pk" | grep -Eq '^[0-9a-fA-F]{64}$'; then
    err "发布公钥应为 64 位十六进制 Ed25519 公钥。"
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
  err "票据无效，请从控制台重新复制安装命令。"
fi
validate_optional_file_path "--tls-cert" "$TLS_CERT_FILE"
validate_optional_file_path "--tls-key" "$TLS_KEY_FILE"

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    err "请使用 root 权限执行安装命令。"
  fi
}

detect_platform() {
  local raw_os raw_arch
  raw_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  raw_arch="$(uname -m)"

  case "$raw_os" in
    linux) OS="linux" ;;
    darwin) OS="darwin" ;;
    *) err "暂不支持的系统： $raw_os" ;;
  esac

  case "$raw_arch" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    armv7l|armv7) ARCH="armv7" ;;
    i386|i486|i586|i686) ARCH="386" ;;
    riscv64) ARCH="riscv64" ;;
    *) err "暂不支持的架构：$raw_arch。" ;;
  esac
  if [ "$ARCH" = arm64 ] && [ "$(getconf LONG_BIT 2>/dev/null || true)" = 32 ]; then ARCH=armv7; fi
  if [ "$ARCH" = amd64 ] && [ "$(getconf LONG_BIT 2>/dev/null || true)" = 32 ]; then ARCH=386; fi
  if [ "$OS" = "darwin" ] && [[ "$ARCH" != "amd64" && "$ARCH" != "arm64" ]]; then
    err "不支持的 macOS 架构： $raw_arch."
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
      err "缺少 useradd 或 adduser，无法创建服务用户。"
    fi
    log "已创建独立服务用户： ${SERVICE_USER}"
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
  [ "$OS" = linux ] || err "请安装 ${packages[*]} 后重试。"
  log "正在安装缺少的依赖： ${packages[*]}"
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
    err "请安装 ${packages[*]} 后重试。"
  fi
}

download_file() {
  local url="$1" dest="$2"
  if [ "$DEV_MODE" = true ] && [[ "$url" =~ ^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?/ ]]; then
    curl -fsS --retry 2 --max-time 45 -o "$dest" "$url"
    return
  fi
  if command -v curl >/dev/null 2>&1; then
    # Prefer IPv4 for release downloads. Some IPv6-only/NAT hosts expose a
    # private IPv4 CLAT/NAT path that is more reliable than their IPv6 route.
    # The choice is scoped to this request; never change host DNS, routes or
    # interfaces. Fall back to the default address family for IPv6-only hosts.
    log "优先使用 IPv4 下载（仅本次请求，不修改宿主机网络）…"
    if curl -4 -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 60 -o "$dest" "$url"; then
      return 0
    fi
    rm -f -- "$dest"
    log "IPv4 下载失败，尝试默认网络出口（可能是 IPv6）…"
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 60 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -T 60 -O "$dest" "$url"
  else
    err "请先安装 curl 或 wget。"
  fi
}

verify_sha256() {
  local file="$1" expected="$2" actual=""
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    err "找不到 SHA-256 校验工具，已停止安装。"
  fi
  if [ "$actual" != "$expected" ]; then
    err "SHA-256 校验失败，已停止安装。"
  fi
  log "SHA-256 校验通过： ${actual:0:16}..."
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
    err "验证签名需要 OpenSSL 1.1.1+ 或 Python 3。"
  fi
  [ -s "$manifest_file" ] || err "manifest.json 缺失或为空，已停止安装。"
  [ -s "$sig_file" ] || err "manifest.json.sig 缺失或为空，已停止安装。"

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
      printf '%s' "$sig_txt" | openssl base64 -d -A > "$sig_bin" 2>/dev/null || err "签名文件编码无效。"
    elif [ "$has_python3" = "true" ]; then
      python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.argv[1]))' "$sig_txt" > "$sig_bin" 2>/dev/null || err "签名文件编码无效。"
    else
      err "签名文件编码无效。"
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
        log "Ed25519 签名验证通过 (pubkey=${candidate_pk:0:12}...)"
        return 0
      fi
      if openssl pkeyutl -verify -pubin -keyform DER -inkey "$pub_der" -rawin -in "$manifest_file" -sigfile "$sig_bin" >/dev/null 2>&1; then
        log "Ed25519 签名验证通过 (raw mode, pubkey=${candidate_pk:0:12}...)"
        return 0
      fi
    fi
    # Fallback for macOS LibreSSL or older OpenSSL (<1.1.1) lacking Ed25519 pkeyutl -rawin
    if [ "$has_python3" = "true" ]; then
      if verify_manifest_ed25519_python3 "$manifest_file" "$sig_bin" "$candidate_pk" >/dev/null 2>&1; then
        log "Ed25519 签名验证通过 via python3 (pubkey=${candidate_pk:0:12}...)"
        return 0
      fi
    fi
  done
  err "Ed25519 签名验证失败，已停止安装。"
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

show_network_status() {
  local status_file="$1" lp ap
  lp="$(sed -n 's/.*"listen_port":[[:space:]]*\([0-9]*\).*/\1/p' "$status_file")"
  ap="$(sed -n 's/.*"advertise_port":[[:space:]]*\([0-9]*\).*/\1/p' "$status_file")"
  log "公网端口：${ap:-未知}  本机端口：${lp:-未知}"
  if grep -q '"port_managed": true' "$status_file"; then log "端口由控制台托管，修改请前往控制台。"; fi
  if ! grep -q '"online":[[:space:]]*true' "$status_file"; then
    warn "主站未连接。"
  elif grep -q '"reachability":[[:space:]]*"public"' "$status_file"; then
    log "主站已连接，公网入站验证通过。"
  elif grep -q '"port_error": "PORT_NOT_ALLOWED"' "$status_file"; then
    warn "主站已连接，平台不允许此端口，请修改端口。"
  elif [ "$lp" = 0 ]; then
    log "主站已连接，当前仅出站，未监听 TCP 端口。"
    if [ -f "$DATA_DIR/network.json" ] && grep -Eq '"listen_port":[1-9]' "$DATA_DIR/network.json"; then
      warn "预设端口监听失败，请检查是否被其他程序占用。"
    fi
  else
    warn "主站已连接，入站验证未通过，当前仅出站。请检查 TCP 映射、防火墙和安全组。"
    log "可执行 cd /opt/byflx && ./agent port 修改端口。"
  fi
}

wait_for_probe_result() {
  local status_file="${DATA_DIR}/status.json"
  local waited=0
  log "正在连接主站并验证入站能力…"
  while [ "$waited" -lt 30 ]; do
    if [ -f "$status_file" ] && grep -q '"state"[[:space:]]*:[[:space:]]*"rejected"' "$status_file"; then
      err "主站拒绝接入。请检查账号状态、票据是否过期或已使用，再复制新命令。"
    fi
    if [ -f "$status_file" ] && grep -q '"online"[[:space:]]*:[[:space:]]*true' "$status_file"; then
      show_network_status "$status_file"
      if [ -t 0 ] && [ "${NON_INTERACTIVE:-false}" = false ] &&
         grep -q '"prefer_family":6' "$DATA_DIR/network.json" &&
         ! grep -Eq '"reachability": "public"|"port_managed": true' "$status_file"; then
        local retry=""
        read -r -p "IPv6 入站未通过，是否改用 IPv4 NAT 映射端口？[y/N] " retry || true
        if [[ "$retry" = [yY] ]]; then "$MANAGER_PATH" port; fi
      fi
      return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done
  warn "服务已安装，尚未确认连接。请查看控制台或 Agent 日志。"
  return 2
}

resolve_install_layout() {
  [ ! -L "$INSTALL_ROOT" ] && [ ! -L "$INSTALL_DIR" ] && [ ! -L "$UNIT_PATH" ] || err "安装路径不能是符号链接。"
  local owner mode platform
  platform="$(uname -s)"
  if [ -d "$INSTALL_ROOT" ]; then
    [ "$(cd -P -- "$INSTALL_ROOT" && pwd -P)" = "$INSTALL_ROOT" ] || err "安装路径异常。"
    if [ "$platform" = "Darwin" ]; then
      read -r owner mode < <(stat -f '%u %Lp' "$INSTALL_ROOT")
    else
      read -r owner mode < <(stat -c '%u %a' -- "$INSTALL_ROOT")
    fi
    [ "$owner" = "0" ] && (( (8#$mode & 022) == 0 )) || err "安装目录必须由 root 拥有且仅 root 可写。"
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
      err "数据目录必须与程序和配置目录分开。" ;;
  esac
  case "$INSTALL_ROOT/" in
    "$DATA_DIR/"*) err "数据目录不能包含安装目录。" ;;
  esac
  [ ! -L "$DATA_DIR" ] && [ ! -L "$CONFIG_DIR" ] && [ ! -L "$CONFIG_DIR/agent.env" ] || err "数据和配置不能使用符号链接。"
  local dir="$DATA_DIR"
  while [ ! -e "$dir" ] && [ ! -L "$dir" ]; do dir="${dir%/*}"; dir="${dir:-/}"; done
  local resolved
  resolved="$(cd -P -- "$dir" && pwd -P)" || err "数据目录无效： $DATA_DIR"
  if [ "$platform" = "Darwin" ]; then
    case "$dir" in /var|/var/*|/tmp|/tmp/*) dir="/private$dir" ;; esac
  fi
  [ "$resolved" = "$dir" ] || err "数据目录不能重定向： $DATA_DIR"
  [ ! -d "$MANAGER_PATH" ] && [ ! -L "$MANAGER_PATH" ] || err "管理命令必须是普通文件： $MANAGER_PATH"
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
      *) [ "$DATA_DIR" = "$INSTALL_ROOT/data" ] || err "拒绝删除非 ByFlx 目录： $DATA_DIR" ;;
    esac
  fi
  if [ -f "$UNIT_PATH" ]; then
    command -v systemctl >/dev/null 2>&1 || err "卸载服务需要 systemctl。"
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
    for file in network.json install.ticket docker-install.id access.key coordinator.pin endpoint.key endpoint.meta.json fluxnet.key quota.json status.json tls.crt tls.key pending_receipts.json upgrade.pending .local_limits.sha256 .local_limits.pending; do
      rm -f -- "$DATA_DIR/$file"
    done
    rmdir -- "$CONFIG_DIR" 2>/dev/null || true
    for file in "$DATA_DIR"/.network-* "$DATA_DIR"/.network.* "$DATA_DIR"/.status-* "$DATA_DIR"/.pending-receipts-* "$DATA_DIR"/.access-key-* "$DATA_DIR"/.local-limits-hash-* "$DATA_DIR"/.quota-*.tmp "$DATA_DIR"/.byflx-id-*.tmp "$DATA_DIR"/.upgrade-pending-*.tmp; do
      if [ -f "$file" ] || [ -L "$file" ]; then rm -f -- "$file"; fi
    done
    rmdir -- "$DATA_DIR" 2>/dev/null || true
    rm -f -- "$MANAGER_PATH"
    rmdir -- "$INSTALL_ROOT" 2>/dev/null || true
    log "已删除程序、配置和节点数据。"
  else
    log "已卸载程序，配置和数据保留在 $CONFIG_DIR 和 $DATA_DIR。"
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
    [ "$DOCKER_MODE" = false ] || err "检测到原生安装，请沿用原生安装模式；Docker 与原生安装不能混用。"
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

# Use the verified, staged binary as the service user. stdout is only
# the proposed configuration; prompts and diagnostics go to the terminal.
network_wizard() {
  local binary="$1" mode="$2" ssh_port="${SSH_CONNECTION:-}"
  ssh_port="${ssh_port##* }"
  local -a args=(-network-setup "$mode" -server "$SERVER_URL" -data-dir "$DATA_DIR" "-port=${PORT_SPEC:-}")
  if [ "${DEV_MODE:-false}" = true ]; then args+=(-dev); fi
  if [[ "$ssh_port" =~ ^[0-9]{1,5}$ ]]; then args+=(-ssh-port "$ssh_port"); fi
  if [ -t 0 ] && [ "${NON_INTERACTIVE:-false}" = false ]; then args+=(-interactive); fi
  if command -v runuser >/dev/null 2>&1; then
    runuser -u "$SERVICE_USER" -- env -i PATH=/usr/bin:/bin "$binary" "${args[@]}"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -u "$SERVICE_USER" -- env -i PATH=/usr/bin:/bin "$binary" "${args[@]}"
  else
    # BusyBox su otherwise consumes the Agent flags as its own options.
    su -s /bin/sh -c 'exec env -i PATH=/usr/bin:/bin "$@"' -- "$SERVICE_USER" sh "$binary" "${args[@]}"
  fi
}

apply_network() (
  local src="$1" tmp
  [ -s "$src" ] && [ ! -d "$DATA_DIR/network.json" ] || err "端口配置无效，未应用。"
  tmp="$(mktemp "$DATA_DIR/.network.XXXXXXXX")"
  trap 'rm -f -- "$tmp"' EXIT
  cat "$src" > "$tmp"
  chmod 0600 "$tmp"
  chown "$SERVICE_USER" "$tmp"
  mv -f -- "$tmp" "$DATA_DIR/network.json"
)

# Only an explicit local yes grants consent. Never inherit the invoking shell's
# ALLOW_REMOTE_UPGRADE (older installers defaulted it to true).
choose_remote_upgrade() {
  local answer
  ALLOW_REMOTE_UPGRADE=false
  # Never make a system executable writable by the shared macOS nobody account.
  if [ "$OS" = darwin ] && [ "$SERVICE_USER" = nobody ]; then
    if [ "$REMOTE_UPGRADE_CHOICE" = true ]; then err "macOS 共享服务账户不能授权自动升级，请使用本机手动升级。"; fi
    log "macOS 共享服务账户仅支持本机手动升级：byflx-agent upgrade"
    return 0
  fi
  case "$REMOTE_UPGRADE_CHOICE" in
    true) ALLOW_REMOTE_UPGRADE=true ;;
    ask)
      if [ -t 0 ] && [ "$NON_INTERACTIVE" = false ]; then
        while IFS= read -r -p "是否允许主站下发自动升级任务？允许后可在用户控制台升级，服务可能重启。[y/N] " answer; do
          case "$answer" in
            y|Y|[yY][eE][sS]|是) ALLOW_REMOTE_UPGRADE=true; break ;;
            ''|n|N|[nN][oO]|否) break ;;
            *) warn "请输入 y 或 n，直接回车默认不允许。" ;;
          esac
        done
      fi ;;
  esac
  if [ "$ALLOW_REMOTE_UPGRADE" = true ]; then
    log "已允许主站下发自动升级任务。"
  else
    log "已关闭自动升级。手动升级命令：byflx-agent upgrade"
  fi
}

# Back up only replaceable files, never overwrite identity, quota or receipts.
native_transaction() (
  local transaction service_file file i
  local -a files
  transaction="$(mktemp -d "$INSTALL_ROOT/.previous.XXXXXXXX")"
  service_file="$UNIT_PATH"
  if [ "$OS" = darwin ]; then service_file=/Library/LaunchDaemons/com.byflx.agent.plist
  elif ! has_systemd; then service_file=/etc/init.d/byflx-agent; fi
  files=("$BIN_PATH" "$MANAGER_PATH" "$CONFIG_DIR/agent.env" "$service_file" "$DATA_DIR/network.json" "$DATA_DIR/install.ticket")
  finish_transaction() {
    local rc=$?
    trap - EXIT
    set +e
    if [ "$rc" -ne 0 ] && [ -e "$transaction/changed" ] && [ -f "$transaction/0" ] && [ ! -e "$transaction/started" ]; then
      warn "安装未完成，正在恢复之前的版本。"
      for i in "${!files[@]}"; do
        file="${files[$i]}"
        if [ -f "$transaction/$i" ]; then
          mv -f -- "$transaction/$i" "$file" || warn "请检查恢复文件：$file"
        elif [ -e "$transaction/stopped" ]; then
          rm -f -- "$file"
        fi
      done
      if [ -e "$transaction/data-reset" ]; then
        rm -rf -- "$DATA_DIR"
        if [ -e "$transaction/old-data" ]; then
          mv -f -- "$transaction/old-data" "$DATA_DIR" || warn "请检查恢复数据目录：$DATA_DIR"
        fi
      fi
      if [ -e "$transaction/running" ]; then
        if [ "$OS" = darwin ]; then launchctl bootstrap system "$service_file"
        elif has_systemd; then systemctl daemon-reload && systemctl restart "$SERVICE_NAME"
        else rc-service "$SERVICE_NAME" restart; fi || warn "原服务未能自动恢复，请检查日志。"
      fi
    fi
    rm -f -- "$transaction"/{0,1,2,3,4,5,network,upgrade-consent,changed,started,running,stopped,data-reset}
    rm -rf -- "$transaction/old-data"
    rmdir "$transaction"
    exit "$rc"
  }
  trap finish_transaction EXIT
  install_binary
  # install_binary runs in a subshell. Use the same decision for service
  # permissions and the installed environment, without prompting twice.
  ALLOW_REMOTE_UPGRADE=false
  if [ -f "$transaction/upgrade-consent" ]; then ALLOW_REMOTE_UPGRADE=true; fi
  install_manager
  write_systemd_service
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
    declare -f network_wizard apply_network show_network_status warn detect_compose docker_agent_compose log err reject_unsafe_chars validate_safe_dir require_root resolve_install_layout uninstall_agent
    cat <<'MANAGER_EOF'

usage() {
  cat <<'USAGE_EOF'
用法：./agent <命令>
  start | run       启动
  restart | stop    重启 / 停止
  status            服务状态
  logs [--follow]   最近日志 / 持续查看
  version | upgrade 版本 / 升级
  port | network    修改端口 / 检测网络（原生安装）
  uninstall | delete 卸载并保留数据
  purge             删除程序及全部数据
  help              显示帮助
USAGE_EOF
}

as_root() {
  if [ "$(id -u)" -eq 0 ]; then
    exec "$@"
  fi
  command -v sudo >/dev/null 2>&1 || err "请使用 root 或安装 sudo。"
  exec sudo -- "$@"
}

command_name="${1:-help}"
REPO="${REPO:-GiaoDiao/ByFlx-Agent}"
if [ "$command_name" != "logs" ] && [ "$#" -gt 1 ]; then
  err "参数无效，请执行 ./agent help。"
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
      else err "用法：./agent logs [--follow]."; fi ;;
    version) docker_agent_compose run --rm --no-deps byflx-agent -version ;;
    delete|uninstall) docker_agent_compose down ;;
    purge)
      [ "$(id -u)" -eq 0 ] || as_root "$MANAGER_PATH" purge
      [ ! -L "$DOCKER_DIR" ] && [ "$(cd -P -- "$DOCKER_DIR" && pwd -P)" = "$DOCKER_DIR" ] || err "Unexpected Docker directory."
      docker_agent_compose down --volumes
      rm -f -- "$DOCKER_DIR/agent.env" "$DOCKER_DIR/compose.yaml" "$MANAGER_PATH"
      rmdir -- "$DOCKER_DIR" "$INSTALL_ROOT" 2>/dev/null || true ;;
    *) err "未知命令，请执行 ./agent help。" ;;
  esac
  exit 0
fi


# Native menu only. Keep batch invocations and Docker commands non-interactive.
if [ "$#" = 0 ] && [ -t 0 ]; then
  printf '\n  ByFlx Agent · 管理面板\n\n'
  if [ "$(id -u)" = 0 ]; then
    resolve_install_layout
    if [ -f "$DATA_DIR/status.json" ]; then
      log "最近一次上报："
      show_network_status "$DATA_DIR/status.json"
    fi
  fi
  printf '  1. 运行状态       2. 启动服务       3. 停止服务\n'
  printf '  4. 重启服务       5. 查看日志       6. 修改端口\n'
  printf '  7. 网络检测       8. 更新程序       9. 卸载并保留数据\n  0. 退出\n'
  read -r -p "请选择操作：" choice
  case "$choice" in
    1) command_name=status ;; 2) command_name=start ;; 3) command_name=stop ;;
    4) command_name=restart ;; 5) command_name=logs ;; 6) command_name=port ;;
    7) command_name=network ;; 8) command_name=upgrade ;;
    9) read -r -p "确认卸载？[y/N] " confirm
       [[ "$confirm" = y || "$confirm" = Y ]] || exit 0
       command_name=uninstall ;;
    0|'') exit 0 ;; *) err "无效选项。" ;;
  esac
  set -- "$command_name"
fi

if [ "$command_name" = port ] || [ "$command_name" = network ]; then
  [ "$(id -u)" = 0 ] || as_root "$MANAGER_PATH" "$command_name"
  resolve_install_layout
  SERVER_URL="$(sed -n 's/^SERVER_URL=//p' "$CONFIG_DIR/agent.env" | tail -1)"
  DEV_MODE="$(sed -n 's/^DEV_MODE=//p' "$CONFIG_DIR/agent.env" | tail -1)"
  if [ "$command_name" = network ]; then
    network_wizard "$BIN_PATH" check
    if [ -f "$DATA_DIR/status.json" ]; then
      log "最近一次主站验证结果（不是实时服务状态）："
      show_network_status "$DATA_DIR/status.json"
    fi
    exit 0
  fi
  log "修改成功后会重启服务。已由控制台托管的端口，请在控制台修改。"
  proposed="$(mktemp "$INSTALL_ROOT/.network.XXXXXXXX")"
  trap 'rm -f -- "$proposed"' EXIT
  network_wizard "$BIN_PATH" edit > "$proposed"
  apply_network "$proposed"
  "$MANAGER_PATH" restart
  log "端口设置已保存，可执行 ./agent network 查看最近验证结果。"
  exit 0
fi

run_foreground() {
  [ "$(id -u)" -eq 0 ] || as_root "$MANAGER_PATH" run
  resolve_install_layout
  [ -f "$CONFIG_DIR/agent.env" ] || err "找不到 Agent 配置。"
  local line name value
  local -a agent_env=()
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|'#'*) continue ;;
      *=*) name="${line%%=*}"; value="${line#*=}" ;;
      *) err "环境配置文件无效。" ;;
    esac
    [[ "$name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || err "环境变量无效。"
    # Use the installer's KEY=value format as data. Never execute config contents.
    agent_env+=("$name=$value")
  done < "$CONFIG_DIR/agent.env"
  if command -v runuser >/dev/null 2>&1; then
    exec runuser -u "$SERVICE_USER" -- env -i PATH=/usr/bin:/bin "${agent_env[@]}" "$BIN_PATH"
  fi
  command -v sudo >/dev/null 2>&1 || err "前台运行需要 runuser 或 sudo。"
  exec sudo -u "$SERVICE_USER" -- env -i PATH=/usr/bin:/bin "${agent_env[@]}" "$BIN_PATH"
}

case "$command_name" in
  help|-h|--help) usage ;;
  version)
    [ -x "$BIN_PATH" ] || err "找不到 Agent 程序：$BIN_PATH。"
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
        *) err "前台运行使用 Ctrl+C 停止，使用 ./agent run 重新启动。" ;;
      esac
    fi
    command -v systemctl >/dev/null 2>&1 || err "此命令需要 systemd。"
    if [ "$command_name" = "run" ]; then command_name=start; fi
    if [ "$command_name" = "status" ]; then
      exec systemctl --no-pager status "$SERVICE_NAME.service"
    fi
    as_root systemctl "$command_name" "$SERVICE_NAME.service"
    ;;
  upgrade)
    [ "$(id -u)" = 0 ] || as_root "$MANAGER_PATH" upgrade
    resolve_install_layout
    [ -x "$BIN_PATH" ] || err "找不到 Agent 程序：$BIN_PATH。"
    restart_manager=""
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE_NAME.service"; then
      restart_manager="systemd"
    elif [ -f /Library/LaunchDaemons/com.byflx.agent.plist ] && command -v launchctl >/dev/null 2>&1; then
      restart_manager="launchd"
    elif [ -f /etc/init.d/byflx-agent ] && command -v rc-service >/dev/null 2>&1; then
      restart_manager="openrc"
    fi
    # Only the supervisor needs root when the Agent owns the install directory.
    # Never launch a service-writable executable with elevated privileges.
    upgrade_args=("$BIN_PATH" -upgrade -data-dir "$DATA_DIR" -github-repo "$REPO")
    if [ -O "$INSTALL_DIR" ] && [ -O "$BIN_PATH" ] && [ ! -L "$BIN_PATH" ]; then
      "${upgrade_args[@]}"
    elif command -v runuser >/dev/null 2>&1; then
      runuser -u "$SERVICE_USER" -- "${upgrade_args[@]}"
    elif command -v sudo >/dev/null 2>&1; then
      sudo -u "$SERVICE_USER" -- "${upgrade_args[@]}"
    else
      su -s /bin/sh -c 'exec "$@"' -- "$SERVICE_USER" sh "${upgrade_args[@]}"
    fi
    case "$restart_manager" in
      systemd) systemctl restart "$SERVICE_NAME.service" ;;
      launchd) launchctl kickstart -k system/com.byflx.agent ;;
      openrc) rc-service byflx-agent restart ;;
    esac
    ;;
  logs)
    command -v journalctl >/dev/null 2>&1 || err "此命令需要 journalctl。"
    case "$#" in
      1) as_root journalctl --no-pager -u "$SERVICE_NAME.service" -n 50 ;;
      2) [ "$2" = "--follow" ] || err "用法：./agent logs [--follow]."
         as_root journalctl --no-pager -u "$SERVICE_NAME.service" -n 50 -f ;;
      *) err "用法：./agent logs [--follow]." ;;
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
  *) err "未知命令，请执行 ./agent help。" ;;
esac
MANAGER_EOF
  } > "$manager_tmp"
  chmod 0755 "$manager_tmp"
  mv -f -- "$manager_tmp" "$MANAGER_PATH"
  log "管理命令：cd $INSTALL_ROOT && ./agent"
  if [ "$DOCKER_MODE" = false ]; then log "本机手动升级：byflx-agent upgrade"; fi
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
  [ ! -L "$install_parent" ] && [ ! -L "$INSTALL_DIR" ] || err "安装目录不能是符号链接。"
  mkdir -p -m 0755 "$install_parent"
  if [ "$OS" = "linux" ]; then
    local parent_uid parent_mode
    read -r parent_uid parent_mode < <(stat -c '%u %a' -- "$install_parent")
    [ "$parent_uid" = "0" ] && (( (8#$parent_mode & 022) == 0 )) || err "安装父目录必须由 root 拥有且仅 root 可写。"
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
    err "安装暂存和目标目录必须位于同一文件系统。"
  fi

  log "正在下载 ${asset}（${REPO} @ ${VERSION}）…"
  download_file "${base_url}/${asset}" "${tmp_dir}/${asset}" || err "安装包下载失败，请检查网络或更换下载源。"
  local expected_hash=""
  if [ -n "$RELEASE_PUBKEY_HEX" ] || [ -n "$RELEASE_PUBKEY_2_HEX" ]; then
    download_file "${base_url}/manifest.json" "${tmp_dir}/manifest.json" || err "下载签名清单失败，请检查网络和发布版本。"
    download_file "${base_url}/manifest.json.sig" "${tmp_dir}/manifest.json.sig" || err "下载签名失败，请检查网络后重试。"
    verify_manifest_ed25519 "${tmp_dir}/manifest.json" "${tmp_dir}/manifest.json.sig" "$RELEASE_PUBKEY_HEX" "$tmp_dir"
    expected_hash="$(extract_manifest_sha256 "${tmp_dir}/manifest.json" "$asset")"
    [ -n "$expected_hash" ] || err "签名清单缺少 ${asset} 的有效校验值。"
  else
    download_file "${base_url}/SHA256SUMS" "${tmp_dir}/SHA256SUMS" || err "下载校验清单失败。"
    expected_hash="$(awk -v asset="$asset" '
      ($2 == asset || $2 == "*" asset) && length($1) == 64 && $1 !~ /[^0-9a-fA-F]/ {
        print tolower($1)
        exit
      }
    ' "${tmp_dir}/SHA256SUMS")"
    [ -n "$expected_hash" ] || err "校验清单中找不到 ${asset}。"
    # Cross-check the manifest when the release also publishes a signature.
    if download_file "${base_url}/manifest.json" "${tmp_dir}/manifest.json" 2>/dev/null &&
       download_file "${base_url}/manifest.json.sig" "${tmp_dir}/manifest.json.sig" 2>/dev/null; then
      local manifest_hash
      manifest_hash="$(extract_manifest_sha256 "${tmp_dir}/manifest.json" "$asset")"
      if [ -n "$manifest_hash" ] && [ "$manifest_hash" != "$expected_hash" ]; then
        err "两个清单的 SHA-256 不一致。"
      fi
    fi
  fi
  verify_sha256 "${tmp_dir}/${asset}" "$expected_hash"

  local member staged="${tmp_dir}/agent" version_output
  # Stream a single verified archive member into a root-created regular file.
  member="$(tar -tzf "${tmp_dir}/${asset}" | agent_archive_members)"
  [[ -n "$member" && "$member" != *$'\n'* ]] || err "安装包中应有且仅有一个 Agent 程序。"
  tar -xOzf "${tmp_dir}/${asset}" -- "$member" > "$staged"
  chmod 0755 "$staged"
  version_output="$(run_unprivileged_version_check "$staged" 2>&1)" || err "程序自检失败，未替换现有程序。"

  if [ "$ACTION" = install ]; then
    network_wizard "$staged" install > "$transaction/network"
    [ -s "$transaction/network" ] || err "下载的 Agent 不支持网络配置，未替换现有程序。"
    choose_remote_upgrade
    if [ "$ALLOW_REMOTE_UPGRADE" = true ]; then touch "$transaction/upgrade-consent"; fi
    for i in 0 1 2 3; do
      file="${files[$i]}"
      [ ! -L "$file" ] || err "不支持符号链接：$file"
      if [ -f "$file" ]; then cp -p -- "$file" "$transaction/$i"; fi
    done
    touch "$transaction/changed"
  fi

  if [ "$OS" = "linux" ]; then
    [ ! -d "$BIN_PATH" ] || err "安装目标无效。"
    mv -f -- "$staged" "$BIN_PATH"
    chmod 0755 "$INSTALL_DIR"
    if [ "$ALLOW_REMOTE_UPGRADE" = "true" ]; then
      chown "$SERVICE_USER:$(id -gn "$SERVICE_USER")" "$INSTALL_DIR"
    else
      chown root:root "$INSTALL_DIR"
    fi
  else
    [ ! -d "$BIN_PATH" ] || err "程序路径不能是目录： $BIN_PATH"
    mv -f -- "$staged" "$BIN_PATH"
  fi
  mkdir -p /usr/local/bin
  ln -sf "$BIN_PATH" "$SYMLINK_PATH"
  rm -rf -- "$tmp_dir"
  INSTALL_TMP_DIR=""
  log "程序已安装：${BIN_PATH}（$version_output）"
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
  # A normal install is a fresh install. Only --upgrade may reuse the
  # previous local policy and certificate paths.
  [ "$ACTION" = upgrade ] || return 0
  installed_remote="$(sed -n 's/^ALLOW_REMOTE_UPGRADE=//p' "$env_file" | tail -n 1)"
  ALLOW_REMOTE_UPGRADE=false
  if [ "$installed_remote" = true ] && grep -Fxq 'BYFLX_REMOTE_UPGRADE_CONSENT=true' "$env_file"; then
    ALLOW_REMOTE_UPGRADE=true
  fi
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
  trap 'rm -f -- "$tmp_env"; if [ "${resume[0]:-}" ]; then "${resume[@]}" || warn "无法恢复原有服务。"; fi' EXIT
  (
    umask 077
    {
      printf 'SERVER_URL=%s\n' "$SERVER_URL"
      printf 'DEV_MODE=%s\n' "$DEV_MODE"
      printf 'DATA_DIR=%s\n' "$DATA_DIR"
      printf 'INSTALL_MODE=script\n'
      printf 'GITHUB_REPO=%s\n' "$REPO"
      printf 'ALLOW_REMOTE_UPGRADE=%s\n' "$ALLOW_REMOTE_UPGRADE"
      printf 'BYFLX_REMOTE_UPGRADE_CONSENT=%s\n' "$ALLOW_REMOTE_UPGRADE"
      printf 'TLS_CERT_FILE=%s\n' "$TLS_CERT_FILE"
      printf 'TLS_KEY_FILE=%s\n' "$TLS_KEY_FILE"
    } > "$tmp_env"
  )
  stop_native_for_reinstall
  if [ -n "${transaction:-}" ]; then
    if [ "${resume[0]:-}" ]; then touch "$transaction/running"; resume=(); fi
    if [ "$FRESH_INSTALL" = true ] && [ -d "$DATA_DIR" ]; then
      [ ! -L "$DATA_DIR" ] || err "数据目录不能是符号链接。"
      mv -f -- "$DATA_DIR" "$transaction/old-data"
      mkdir -p "$DATA_DIR"
      chmod 0700 "$DATA_DIR"
      touch "$transaction/data-reset"
    fi
    for i in 4 5; do
      file="${files[$i]}"
      [ ! -L "$file" ] || err "不支持符号链接：$file"
      if [ -f "$file" ]; then cp -p -- "$file" "$transaction/$i"; fi
    done
    touch "$transaction/stopped"
    apply_network "$transaction/network"
  fi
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
      log "服务已启动，运行用户：${SERVICE_USER}。"
      log "查看日志： journalctl -u ${SERVICE_NAME} -f"
      if [ -n "${transaction:-}" ]; then touch "$transaction/started"; fi
      wait_for_probe_result
    else
      err "服务启动失败，请检查： journalctl -u ${SERVICE_NAME} -n 30 --no-pager"
    fi
  elif [ "$OS" = darwin ]; then
    local plist=/Library/LaunchDaemons/com.byflx.agent.plist
    rm -f -- "$plist"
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
    if [ -n "${transaction:-}" ]; then touch "$transaction/started"; fi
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
    sleep 1
    rc-service byflx-agent status >/dev/null || err "OpenRC 服务未能启动。"
    resume=()
    if [ -n "${transaction:-}" ]; then touch "$transaction/started"; fi
    wait_for_probe_result
  else
    err "未找到受支持的服务管理器。"
  fi
)

require_root
resolve_install_layout
if [ "$ACTION" = install ]; then
  select_install_mode
  mkdir -p -m 0755 "$INSTALL_ROOT"
  mkdir "$INSTALL_ROOT/.install-lock" 2>/dev/null || err "已有安装程序正在运行。"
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
      log "已使用新版程序重启 ${SERVICE_NAME}。"
    fi
    ;;
  install)
    detect_platform
    if [ "$OS" = "darwin" ]; then SERVICE_USER=nobody; fi
    [ -n "$SERVER_URL" ] || err "请指定主站地址 --server。"
    validate_server_url "$SERVER_URL"
    [ -n "$TICKET" ] || err "全新覆盖安装需要新的 7 位安装票据，请从控制台复制完整安装命令。"
    if [ "$OS" = linux ] && ! has_systemd && ! has_openrc; then
      err "原生安装需要 systemd 或 OpenRC，未修改现有数据。"
    fi
    FRESH_INSTALL=true
    if [ -e "$DATA_DIR" ] || [ -e "$BIN_PATH" ] || [ -e "$UNIT_PATH" ] || [ -f "$CONFIG_DIR/agent.env" ]; then
      log "检测到已有安装；确认后将全新覆盖并删除旧节点身份、端口、配额和流量记录。"
    fi
    log "ByFlx Agent · 原生安装向导（$OS/$ARCH）"
    native_transaction
    ;;
esac
