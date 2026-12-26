#!/usr/bin/env bash
# Exercise the real native service writer without root, downloads or a live daemon.
set -euo pipefail
installer="$(dirname "$0")/install-agent.sh"
work="$(mktemp -d)"
cleanup() {
  rm -f -- "$work"/{functions.sh,init.sh,agent.service,running,resumed} "$work/config/agent.env" \
    "$work/custom-data"/{fluxnet.key,quota.json,pending_receipts.json,status.json,install.ticket,network.json} \
    "$work"/{old-bin,manager,proposed}
  rmdir "$work/config" "$work/custom-data" "$work"
}
trap cleanup EXIT
# Import function definitions only, redirecting OpenRC's absolute paths into the fixture.
sed -n -e '/^reject_unsafe_chars() {/,/^}/p' -e '/^validate_optional_file_path() {/,/^}/p' \
  -e '/^valid_ticket() {/,/^}/p' \
  -e '/^agent_archive_members() {/,/^}/p' \
  -e '/^network_wizard() {/,/^}/p' -e '/^apply_network() (/,/^)/p' \
  -e '/^choose_remote_upgrade() {/,/^}/p' -e '/^native_transaction() (/,/^)/p' \
  -e '/^write_ticket() (/,/^)/p' -e '/^fix_agent_env_perms() {/,/^}/p' \
  -e '/^keep_native_settings() {/,/^}/p' -e '/^stop_native_for_reinstall() {/,/^}/p' \
  -e '/^write_systemd_service() (/,/^)/p' "$installer" |
  sed -e 's|/etc/init.d/byflx-agent|"$work/init.sh"|g' \
    -e 's|/etc/runlevels/default/byflx-agent|"$work/enabled"|g' > "$work/functions.sh"
source "$work/functions.sh"

OS=linux ACTION=install SERVICE_USER=byflx SERVICE_NAME=byflx-agent DEV_MODE=false REPO=fixture/agent
INSTALL_DIR="$work/bin" BIN_PATH="$work/bin/byflx-agent" UNIT_PATH="$work/agent.service"
CONFIG_DIR="$work/config" DATA_DIR="$work/custom-data"
SET_TLS_CERT=0 SET_TLS_KEY=0
log() { :; }
warn() { echo "$*" >&2; }
err() { warn "$*"; exit 1; }
sleep() { :; }
chown() { :; }
id() { echo 1001; }
has_systemd() { [ "$manager" = systemd ]; }
has_openrc() { [ "$manager" = openrc ]; }
rc-update() { :; }
rc-service() { systemctl "$2"; }
systemctl() {
  case "$1" in
    is-active|status) [ -e "$work/running" ] ;;
    stop)
      # An old process completing authentication removes its own ticket.
      [ "$(cat "$DATA_DIR/install.ticket")" = "$previous" ] || err 'ticket changed before stop'
      rm -f "$DATA_DIR/install.ticket" "$work/running"
      echo '{"online":true}' > "$DATA_DIR/status.json" ;;
    restart|start)
      if [ "${fail_write:-}" ]; then touch "$work/resumed"; return 0; fi
      [ ! -e "$work/running" ] || err 'old process is still running'
      [ ! -e "$DATA_DIR/status.json" ] || err 'stale status not cleared'
      [ "$(cat "$DATA_DIR/install.ticket")" = "$TICKET" ] || err 'new ticket not installed'
      touch "$work/running" ;;
  esac
}
wait_for_probe_result() { [ -e "$work/running" ]; }

check_archive_members() {
  local matches
  matches="$(printf '%s\n' byflx-agent ./byflx-agent bin/bytetide-agent ./bin/byflx-agent \
    /byflx-agent bin/sub/byflx-agent byflx-agent.sig other-agent | agent_archive_members)"
  [[ "$matches" == $'byflx-agent\n./byflx-agent\nbin/bytetide-agent\n./bin/byflx-agent' ]] ||
    err 'incorrect Agent archive member matching'
}
check_archive_members
if command -v busybox >/dev/null 2>&1; then
  ( awk() { busybox awk "$@"; }; check_archive_members )
fi
echo 'PASS native archive member selection'

for invalid in '' 'ab1234' 'ab123456' 'ab1234;' "$(printf 'BF%030d' 1)" "$(printf 'BF%042dB' 1)" "$(printf 'BF%042d;' 1)"; do
  if valid_ticket "$invalid"; then err 'accepted invalid ticket'; fi
done

NON_INTERACTIVE=true
for choice in ask false true; do
  REMOTE_UPGRADE_CHOICE="$choice" ALLOW_REMOTE_UPGRADE=true
  choose_remote_upgrade
  if [ "$choice" = true ]; then [ "$ALLOW_REMOTE_UPGRADE" = true ]; else [ "$ALLOW_REMOTE_UPGRADE" = false ]; fi
done
# Exercise the actual read loop with a simulated terminal.
(
  source <(sed -n '/^choose_remote_upgrade() {/,/^}/p' "$installer" | sed 's/\[ -t 0 \]/true/')
  REMOTE_UPGRADE_CHOICE=ask NON_INTERACTIVE=false
  choose_remote_upgrade <<< ''
  [ "$ALLOW_REMOTE_UPGRADE" = false ]
  choose_remote_upgrade <<< 'n'
  [ "$ALLOW_REMOTE_UPGRADE" = false ]
  choose_remote_upgrade <<< $'invalid\nY'
  [ "$ALLOW_REMOTE_UPGRADE" = true ]
  choose_remote_upgrade </dev/null
  [ "$ALLOW_REMOTE_UPGRADE" = false ]
)
echo 'PASS upgrade consent: unattended, Enter, no, retry, yes, EOF'
for manager in systemd openrc; do
  mkdir -p "$DATA_DIR" "$CONFIG_DIR"
  echo identity > "$DATA_DIR/fluxnet.key"
  echo quota > "$DATA_DIR/quota.json"
  echo receipts > "$DATA_DIR/pending_receipts.json"
  echo 'ALLOW_REMOTE_UPGRADE=false' > "$CONFIG_DIR/agent.env"
  echo 'TLS_CERT_FILE=/certs/node.pem' >> "$CONFIG_DIR/agent.env"
  echo 'TLS_KEY_FILE=/certs/node.key' >> "$CONFIG_DIR/agent.env"
  ACTION=upgrade TLS_CERT_FILE='' TLS_KEY_FILE=''
  echo 'ALLOW_REMOTE_UPGRADE=true' >> "$CONFIG_DIR/agent.env"
  keep_native_settings
  [ "$ALLOW_REMOTE_UPGRADE" = false ] || err 'inherited legacy default'
  ACTION=install
  previous=''
  for n in 1 2 3 4; do
    TICKET="$(printf 'BF%064d' "$n")"
    if [ "$n" = 2 ]; then TICKET="$(printf 'BF-_%040dA' "$n")"; fi
    if [ "$n" = 3 ]; then TICKET='Pd4By7X'; fi
    if [ "$n" = 4 ]; then TICKET='5Q7dCV6'; fi
    valid_ticket "$TICKET" || err 'rejected valid ticket'
    SERVER_URL="wss://edge$n.example/ws/agent"
    TLS_CERT_FILE='' TLS_KEY_FILE='' REMOTE_UPGRADE_CHOICE=ask
    if [ "$n" = 2 ]; then REMOTE_UPGRADE_CHOICE=true; fi
    choose_remote_upgrade
    expected="$ALLOW_REMOTE_UPGRADE"
    keep_native_settings
    write_systemd_service
    previous="$TICKET"
    grep -Fxq "SERVER_URL=$SERVER_URL" "$CONFIG_DIR/agent.env"
    grep -Fxq "ALLOW_REMOTE_UPGRADE=$expected" "$CONFIG_DIR/agent.env"
    grep -Fxq "BYFLX_REMOTE_UPGRADE_CONSENT=$expected" "$CONFIG_DIR/agent.env"
    if [ "$manager" = systemd ]; then
      paths="$DATA_DIR"
      if [ "$expected" = true ]; then paths="$paths $INSTALL_DIR"; fi
      grep -Fxq "ReadWritePaths=$paths" "$UNIT_PATH"
    fi
    ( ACTION=upgrade; ALLOW_REMOTE_UPGRADE=false; keep_native_settings; [ "$ALLOW_REMOTE_UPGRADE" = "$expected" ] )
    grep -Fxq 'TLS_CERT_FILE=' "$CONFIG_DIR/agent.env"
    grep -Fxq 'TLS_KEY_FILE=' "$CONFIG_DIR/agent.env"
    [ "$(cat "$DATA_DIR/fluxnet.key")" = identity ]
    [ "$(cat "$DATA_DIR/quota.json")" = quota ]
    [ "$(cat "$DATA_DIR/pending_receipts.json")" = receipts ]
  done
  # A failure after stop should attempt to bring the service back, not report success.
  set +e
  ( set -e; fail_write=yes; write_ticket() { return 17; }; write_systemd_service )
  result=$?
  set -e
  [ "$result" = 17 ] && [ -e "$work/resumed" ] || err 'did not recover after failed write'
  rm -f "$work/running" "$work/resumed" "$DATA_DIR/install.ticket" "$DATA_DIR/status.json"
  echo "PASS $manager: fresh install config, replacement, restart after write failure"
done

# Never evaluate wizard input as shell. Ensure mapped ports travel as one
# argument even if stdin is redirected, and a failed restart restores both files.
INSTALL_ROOT="$work" MANAGER_PATH="$work/manager" BIN_PATH="$work/old-bin"
manager=systemd
PORT_SPEC=45871:30000 NON_INTERACTIVE=true SSH_CONNECTION='127.0.0.1 10000 127.0.0.1 2222'
runuser() {
  [[ " $* " == *" -network-setup install "* && " $* " == *" -port=45871:30000 -ssh-port 2222 "* ]] || return 1
  [[ " $* " != *" -interactive "* && " $* " != *"$TICKET"* ]] || return 1
  echo '{"listen_port":30000,"advertise_port":45871}'
}
network_wizard /verified-agent install > "$work/proposed"
apply_network "$work/proposed"
cmp "$work/proposed" "$DATA_DIR/network.json"
echo old > "$BIN_PATH"
install_binary() {
  cp "$BIN_PATH" "$transaction/0"
  touch "$transaction/changed"
  echo new > "$BIN_PATH"
}
install_manager() { :; }
write_systemd_service() {
  cp "$DATA_DIR/network.json" "$transaction/4"
  echo '{}' > "$DATA_DIR/network.json"
  return 19
}
set +e
( set -e; native_transaction )
result=$?
set -e
[ "$result" = 19 ] && [ "$(cat "$BIN_PATH")" = old ] || err "failed to roll back binary"
cmp "$work/proposed" "$DATA_DIR/network.json"
echo 'PASS network argument forwarding, persistence and rollback'
