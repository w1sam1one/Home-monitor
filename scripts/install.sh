#!/usr/bin/env bash
# Install Home Monitor as a systemd service.
# Usage: sudo ./scripts/install.sh [interface]
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR=/opt/home-monitor
ETC_DIR=/etc/home-monitor
UNIT=/etc/systemd/system/home-monitor.service
SVC_USER=home-monitor

die() { echo "Error: $*" >&2; exit 1; }

detect_iface() {
    # First physical, wired (non-wireless) network interface.
    local path name
    for path in /sys/class/net/*; do
        name="$(basename "$path")"
        [ "$name" = "lo" ] && continue
        [ -e "$path/device" ] || continue
        [ -d "$path/wireless" ] && continue
        echo "$name"
        return 0
    done
    return 1
}

[ "$(id -u)" -eq 0 ] || die "run as root: sudo ./scripts/install.sh [interface]"
command -v systemctl >/dev/null || die "systemd is required"
command -v python3 >/dev/null || die "python3 is required (sudo apt install python3)"
command -v ip >/dev/null || die "the 'ip' command is required (sudo apt install iproute2)"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
    || die "Python 3.9 or later is required"
[ -f "$REPO_DIR/src/home_monitor.py" ] || die "src/home_monitor.py not found in $REPO_DIR"
[ -f "$REPO_DIR/dashboard/index.html" ] || die "dashboard/index.html not found in $REPO_DIR"

IFACE="${1:-}"
if [ -z "$IFACE" ]; then
    IFACE="$(detect_iface)" || die "could not detect a wired interface; run: sudo ./scripts/install.sh <interface>"
    echo "No interface given, using detected wired interface: $IFACE"
fi
[ -e "/sys/class/net/$IFACE" ] || die "interface '$IFACE' does not exist (see: ip -br link)"

if ! id "$SVC_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
fi

install -d -m 0755 "$APP_DIR/src" "$APP_DIR/dashboard"
install -m 0755 "$REPO_DIR/src/home_monitor.py" "$APP_DIR/src/home_monitor.py"
install -m 0644 "$REPO_DIR/dashboard/index.html" "$APP_DIR/dashboard/index.html"

# The service saves thresholds to config.json, so it owns this directory.
install -d -m 0750 -o "$SVC_USER" -g "$SVC_USER" "$ETC_DIR"

if [ -f "$ETC_DIR/config.json" ]; then
    echo "Keeping existing $ETC_DIR/config.json (capture interface not changed)."
else
    python3 - "$REPO_DIR/config/config.example.json" "$ETC_DIR/config.json" "$IFACE" <<'PY'
import json, sys
src, dst, iface = sys.argv[1:4]
with open(src, encoding="utf-8") as fh:
    cfg = json.load(fh)
cfg["capture_interface"] = iface
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
PY
    chown "$SVC_USER:$SVC_USER" "$ETC_DIR/config.json"
    chmod 0640 "$ETC_DIR/config.json"
fi

NEW_PASSWORD=""
if [ ! -f "$ETC_DIR/home-monitor.env" ]; then
    NEW_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
    ( umask 077
      printf 'HM_DASHBOARD_USER=admin\nHM_DASHBOARD_PASSWORD=%s\n' "$NEW_PASSWORD" > "$ETC_DIR/home-monitor.env" )
    chown root:root "$ETC_DIR/home-monitor.env"
    chmod 0600 "$ETC_DIR/home-monitor.env"
fi

python3 "$APP_DIR/src/home_monitor.py" --config "$ETC_DIR/config.json" --check-config >/dev/null \
    || die "configuration check failed for $ETC_DIR/config.json"

if [ -f "$UNIT" ] && ! cmp -s "$UNIT" "$REPO_DIR/systemd/home-monitor.service"; then
    cp -p "$UNIT" "$UNIT.bak"
    echo "Existing service file saved as $UNIT.bak"
fi
install -m 0644 "$REPO_DIR/systemd/home-monitor.service" "$UNIT"
systemctl daemon-reload
systemctl enable home-monitor >/dev/null
systemctl restart home-monitor

if [ "$(cat "/sys/class/net/$IFACE/operstate" 2>/dev/null)" = "down" ]; then
    echo "Warning: interface $IFACE is down. Bring it up to capture: sudo ip link set $IFACE up"
fi

PORT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("dashboard_port", 8080))' "$ETC_DIR/config.json")"
echo
echo "Home Monitor is installed and running."
echo "  Capture interface: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["capture_interface"])' "$ETC_DIR/config.json")"
echo "  Dashboard:         http://<this-host-ip>:$PORT"
if [ -n "$NEW_PASSWORD" ]; then
    echo "  Username:          admin"
    echo "  Password:          $NEW_PASSWORD"
    echo "Save the password now. It is shown only once (stored in $ETC_DIR/home-monitor.env)."
else
    echo "  Login:             unchanged, see $ETC_DIR/home-monitor.env"
fi
echo "Status: sudo systemctl status home-monitor"
