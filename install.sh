#!/usr/bin/env bash
# install.sh — SysMonitor installer
# Works unmodified on Ubuntu/Debian PCs & servers and on Raspberry Pi boards —
# hardware is auto-detected at runtime, so there's nothing platform-specific
# to configure here.
#
# Usage:
#   sudo ./install.sh           # Install node agent only
#   sudo ./install.sh --hub     # Install node agent + hub
#   sudo ./install.sh --hub-only  # Install hub only
#   sudo ./install.sh --uninstall  # Remove everything
#
# CoreConduit Consulting Services — MIT License

set -euo pipefail

# Always operate relative to this script's own location, not the caller's cwd —
# needed so update.sh (which invokes install.sh via absolute path from an
# extracted tarball dir) and any other indirect invocation can find the files.
cd "$(dirname "$(readlink -f "$0")")"

# ── Constants ────────────────────────────────────────────────────────────────
INSTALL_DIR="/opt/sys-monitor"
NODE_SERVICE="sys-monitor"
HUB_SERVICE="sys-monitor-hub"
NODE_PORT=8585
HUB_PORT=8686

# Pre-unification fork (see MIGRATION.md) — same ports as the unified build,
# so a leftover install here will block sys-monitor from binding on install.
LEGACY_DIR="/opt/rpi-monitor"
LEGACY_SERVICES=("rpi-monitor" "rpi-monitor-hub")
PYTHON="${PYTHON:-python3}"

# ── Colors ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GRN='\033[0;32m'
YLW='\033[1;33m'
BLU='\033[0;34m'
NC='\033[0m'

info()  { echo -e "${BLU}[INFO]${NC}  $*"; }
ok()    { echo -e "${GRN}[ OK ]${NC}  $*"; }
warn()  { echo -e "${YLW}[WARN]${NC}  $*"; }
die()   { echo -e "${RED}[FAIL]${NC}  $*" >&2; exit 1; }

# ── Helpers ─────────────────────────────────────────────────────────────────
# Install pip deps, with or without --break-system-packages (PEP 668)
_pip_install() {
  local req_file="$1"
  local break_flag=""
  if pip3 install --help 2>&1 | grep -q -- '--break-system-packages'; then
    break_flag="--break-system-packages"
  fi
  pip3 install --quiet $break_flag --ignore-installed -r "$req_file"
}

# Advertise the node over mDNS (graceful no-op without avahi-daemon).
_advertise_mdns() {
  local port="$1" ver
  [[ -d /etc/avahi/services ]] || { info "mDNS: avahi not installed — skipping advertisement"; return 0; }
  ver="$(grep -oP '^VERSION\s*=\s*"\K[^"]+' sys_monitor.py 2>/dev/null | head -1)"
  sed -e "s/@PORT@/${port}/" -e "s/@VERSION@/${ver:-unknown}/" \
    contrib/avahi/sys-monitor.service > /etc/avahi/services/sys-monitor.service \
    && ok "mDNS: advertising _sysmonitor._tcp on port ${port}" \
    || warn "mDNS: could not write /etc/avahi/services/sys-monitor.service"
}

# Open a firewall port via ufw or firewalld (graceful no-op if neither present)
_open_port() {
  local port="$1"
  local proto="${2:-tcp}"

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    if ufw status 2>/dev/null | grep -q "${port}/${proto}"; then
      info "Firewall: port ${port}/${proto} already open (ufw)"
    else
      ufw allow "${port}/${proto}" >/dev/null 2>&1 \
        && ok "Firewall: opened port ${port}/${proto} (ufw)" \
        || warn "Firewall: failed to open ${port}/${proto} — check ufw manually"
    fi
  elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld &>/dev/null; then
    firewall-cmd --add-port="${port}/${proto}" --permanent >/dev/null 2>&1 \
      && firewall-cmd --reload >/dev/null 2>&1 \
      && ok "Firewall: opened port ${port}/${proto} (firewalld)" \
      || warn "Firewall: failed to open ${port}/${proto} — check firewalld manually"
  fi
}

# Remove a firewall port rule (ufw or firewalld)
_close_port() {
  local port="$1"
  local proto="${2:-tcp}"

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    ufw delete allow "${port}/${proto}" >/dev/null 2>&1 || true
  elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld &>/dev/null; then
    firewall-cmd --remove-port="${port}/${proto}" --permanent >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

# ── Argument parsing ─────────────────────────────────────────────────────────
INSTALL_NODE=true
INSTALL_HUB=false
DO_UNINSTALL=false
CHECK_ONLY=false

for arg in "$@"; do
  case "$arg" in
    --hub)        INSTALL_HUB=true ;;
    --hub-only)   INSTALL_NODE=false; INSTALL_HUB=true ;;
    --uninstall)  DO_UNINSTALL=true ;;
    --check)      CHECK_ONLY=true ;;
    --help|-h)
      sed -n '2,10p' "$0" | sed 's/^# //'
      exit 0
      ;;
    *) die "Unknown argument: $arg. Use --help for usage." ;;
  esac
done

# ── Preflight ────────────────────────────────────────────────────────────────
preflight() {
  [[ $EUID -eq 0 ]] || die "Run as root: sudo $0 $*"

  command -v "$PYTHON" >/dev/null 2>&1 || {
    info "python3 not found, installing..."
    apt-get update -qq && apt-get install -y -qq python3 || die "Failed to install python3"
  }

  if ! command -v pip3 >/dev/null 2>&1; then
    info "pip3 not found, installing python3-pip..."
    apt-get update -qq && apt-get install -y -qq python3-pip || die "Failed to install python3-pip"
  fi

  command -v systemctl >/dev/null 2>&1 || die "systemctl not found — systemd required"

  # Optional: drive health needs smartctl. Offline installs carry on without it.
  if ! command -v smartctl >/dev/null 2>&1; then
    info "smartctl not found, installing smartmontools (optional)..."
    apt-get install -y -qq smartmontools || info "Skipped: drive health will show as unavailable"
  fi

  PYVER=$("$PYTHON" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
  PYMAJ=$(echo "$PYVER" | cut -d. -f1)
  PYMIN=$(echo "$PYVER" | cut -d. -f2)
  if [[ "$PYMAJ" -lt 3 || ("$PYMAJ" -eq 3 && "$PYMIN" -lt 11) ]]; then
    die "Python 3.11+ required, found $PYVER"
  fi

  ok "Preflight passed (Python $PYVER)"
}

# ── Uninstall ────────────────────────────────────────────────────────────────
do_uninstall() {
  info "Uninstalling SysMonitor..."

  for svc in "$NODE_SERVICE" "$HUB_SERVICE"; do
    if systemctl is-active "$svc" &>/dev/null; then
      systemctl stop "$svc"
      ok "Stopped $svc"
    fi
    if systemctl is-enabled "$svc" &>/dev/null 2>&1; then
      systemctl disable "$svc"
      ok "Disabled $svc"
    fi
    if [[ -f "/etc/systemd/system/${svc}.service" ]]; then
      rm "/etc/systemd/system/${svc}.service"
      ok "Removed /etc/systemd/system/${svc}.service"
    fi
  done

  systemctl daemon-reload

  if [[ -f /etc/avahi/services/sys-monitor.service ]]; then
    rm /etc/avahi/services/sys-monitor.service
    ok "Removed mDNS advertisement"
  fi

  _close_port "$NODE_PORT"
  _close_port "$HUB_PORT"

  if [[ -d "$INSTALL_DIR" ]]; then
    rm -rf "$INSTALL_DIR"
    ok "Removed $INSTALL_DIR"
  fi

  # Hub registry holds node bearer tokens: don't leave it behind.
  if [[ -d "$HUB_STATE" ]]; then
    rm -rf "$HUB_STATE"
    ok "Removed $HUB_STATE"
  fi
  if id "$HUB_USER" >/dev/null 2>&1; then
    if userdel "$HUB_USER" 2>/dev/null; then
      ok "Removed service user $HUB_USER"
    else
      warn "Could not remove service user $HUB_USER"
    fi
  fi

  ok "SysMonitor uninstalled."
}

# ── Remove pre-unification rpi-monitor fork ──────────────────────────────────
# rpi-monitor was a separate fork of this project (see MIGRATION.md) that
# shares the same ports as sys-monitor. A leftover install left running would
# block the new service from binding, so clean it up before installing.
remove_legacy_install() {
  local found_service=false

  for svc in "${LEGACY_SERVICES[@]}"; do
    if systemctl is-active "$svc" &>/dev/null; then
      systemctl stop "$svc"
      ok "Stopped legacy service: $svc"
      found_service=true
    fi
    if systemctl is-enabled "$svc" &>/dev/null 2>&1; then
      systemctl disable "$svc"
      ok "Disabled legacy service: $svc"
      found_service=true
    fi
    if [[ -f "/etc/systemd/system/${svc}.service" ]]; then
      rm "/etc/systemd/system/${svc}.service"
      ok "Removed /etc/systemd/system/${svc}.service"
      found_service=true
    fi
  done

  $found_service && systemctl daemon-reload

  if [[ -f "$LEGACY_DIR/services.json" && ! -f "$INSTALL_DIR/services.json" ]]; then
    mkdir -p "$INSTALL_DIR"
    cp "$LEGACY_DIR/services.json" "$INSTALL_DIR/services.json"
    info "Preserved monitored-service list from $LEGACY_DIR/services.json"
  fi

  if [[ -d "$LEGACY_DIR" ]]; then
    rm -rf "$LEGACY_DIR"
    ok "Removed legacy install: $LEGACY_DIR"
  fi
}

# ── Install node agent ────────────────────────────────────────────────────────
install_node() {
  info "Installing SysMonitor node agent → $INSTALL_DIR"

  mkdir -p "$INSTALL_DIR/templates"
  mkdir -p "$INSTALL_DIR/static/fonts"
  cp sys_monitor.py "$INSTALL_DIR/"
  # hiddenscope_scanner.py is optional (security monitoring degrades to
  # "unavailable" without it) but should always be installed alongside
  # sys_monitor.py when present in the source tree.
  [[ -f hiddenscope_scanner.py ]] && cp hiddenscope_scanner.py "$INSTALL_DIR/"
  # ip_block.py + threat_detect.py are imported together by sys_monitor.py;
  # without them the threat detector and IP blocker silently disable.
  for mod in ip_block.py threat_detect.py; do
    [[ -f "$mod" ]] && cp "$mod" "$INSTALL_DIR/"
  done
  cp templates/index.html "$INSTALL_DIR/templates/"
  # Copy static files (fonts for offline capability)
  if [[ -d static ]]; then
    cp -r static/* "$INSTALL_DIR/static/" 2>/dev/null || true
  fi
  cp requirements.txt "$INSTALL_DIR/"
  # Only seed the default service list — never overwrite a config already in
  # place (a live customized list, or one preserved from a legacy install).
  [[ -f "$INSTALL_DIR/services.json" ]] || cp services.json "$INSTALL_DIR/" 2>/dev/null || true
  [[ -f .env.example ]] && cp .env.example "$INSTALL_DIR/"

  _pip_install "$INSTALL_DIR/requirements.txt"
  ok "Dependencies installed"

  _open_port "$NODE_PORT"
  _advertise_mdns "$NODE_PORT"
  cp sys-monitor.service /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable "$NODE_SERVICE"
  # restart, not start — an already-active unit ignores `start` (no-op), which
  # would leave the old code running after files are overwritten on upgrade
  systemctl restart "$NODE_SERVICE"

  # Wait for service to come up
  local retries=10
  while [[ $retries -gt 0 ]]; do
    if curl -sf "http://localhost:${NODE_PORT}/api/ping" >/dev/null 2>&1; then
      ok "Node agent running at http://localhost:${NODE_PORT}"
      return 0
    fi
    retries=$((retries - 1))
    sleep 1
  done
  ok "Service started but health check didn't respond on :${NODE_PORT} — check: journalctl -u $NODE_SERVICE"
}

# ── Hub service user + registry migration ─────────────────────────────────────
# The hub runs unprivileged. Older installs kept the registry (node bearer
# tokens included) world-readable next to the code; move it into the state dir.
HUB_USER="sys-monitor-hub"
HUB_STATE="/var/lib/sys-monitor-hub"

_setup_hub_user() {
  if ! id "$HUB_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent \
      --shell /usr/sbin/nologin "$HUB_USER" \
      || die "Could not create service user $HUB_USER"
    ok "Created service user $HUB_USER"
  fi
  install -d -o "$HUB_USER" -g "$HUB_USER" -m 0700 "$HUB_STATE"
  local old="$INSTALL_DIR/hub/hub_nodes.json"
  if [[ -f "$old" && ! -e "$HUB_STATE/hub_nodes.json" ]]; then
    # Copy first, delete the world-readable original only if the copy succeeded.
    if install -o "$HUB_USER" -g "$HUB_USER" -m 0600 "$old" "$HUB_STATE/hub_nodes.json"; then
      rm -f "$old"
      ok "Moved node registry to $HUB_STATE (0600)"
    else
      warn "Could not copy $old to $HUB_STATE; the hub will start with an empty registry"
    fi
  fi
}

# ── Install hub ───────────────────────────────────────────────────────────────
install_hub() {
  info "Installing SysMonitor Hub → $INSTALL_DIR/hub"

  mkdir -p "$INSTALL_DIR/hub/templates"
  mkdir -p "$INSTALL_DIR/hub/static/fonts"
  cp hub/sys_monitor_hub.py "$INSTALL_DIR/hub/"
  cp hub/templates/hub.html "$INSTALL_DIR/hub/templates/"
  # Copy static files (fonts for offline capability)
  if [[ -d static ]]; then
    cp -r static/* "$INSTALL_DIR/hub/static/" 2>/dev/null || true
  fi
  cp hub/requirements.txt "$INSTALL_DIR/hub/"
  [[ -f hub/HUB_README.md ]] && cp hub/HUB_README.md "$INSTALL_DIR/hub/"

  _pip_install "hub/requirements.txt"
  ok "Hub dependencies installed"

  _setup_hub_user
  _open_port "$HUB_PORT"
  cp hub/sys-monitor-hub.service /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable "$HUB_SERVICE"
  # restart, not start — see note in install_node()
  systemctl restart "$HUB_SERVICE"

  local retries=10
  while [[ $retries -gt 0 ]]; do
    if curl -sf "http://localhost:${HUB_PORT}/api/ping" >/dev/null 2>&1; then
      ok "Hub running at http://localhost:${HUB_PORT}"
      return 0
    fi
    retries=$((retries - 1))
    sleep 1
  done
  warn "Service started but health check didn't respond on :${HUB_PORT} — check: journalctl -u $HUB_SERVICE"
}

# ── Main ─────────────────────────────────────────────────────────────────────
main() {
  echo ""
  echo "  Sys|Monitor  Installer"
  echo "  CoreConduit Consulting Services"
  echo ""

  if $DO_UNINSTALL; then
    [[ $EUID -eq 0 ]] || die "Run as root: sudo $0 --uninstall"
    do_uninstall
    exit 0
  fi

  preflight

  if $CHECK_ONLY; then
    ok "Preflight check passed — system is ready for installation."
    exit 0
  fi

  remove_legacy_install

  $INSTALL_NODE && install_node
  $INSTALL_HUB  && install_hub

  echo ""
  ok "Installation complete."
  $INSTALL_NODE && echo "    Node agent  → http://$(hostname -I | awk '{print $1}'):${NODE_PORT}"
  $INSTALL_HUB  && echo "    Hub         → http://$(hostname -I | awk '{print $1}'):${HUB_PORT}"
  echo ""
}

main "$@"
