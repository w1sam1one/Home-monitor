#!/usr/bin/env bash
# Update an installed Home Monitor from this checkout (run after `git pull`).
# Configuration and credentials in /etc/home-monitor are left untouched.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR=/opt/home-monitor
ETC_DIR=/etc/home-monitor
UNIT=/etc/systemd/system/home-monitor.service

die() { echo "Error: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root: sudo ./scripts/update.sh"
[ -d "$APP_DIR" ] && [ -f "$ETC_DIR/config.json" ] \
    || die "Home Monitor is not installed. Run: sudo ./scripts/install.sh [interface]"

python3 -m py_compile "$REPO_DIR/src/home_monitor.py" || die "new code does not compile; nothing was changed"
python3 "$REPO_DIR/src/home_monitor.py" --config "$ETC_DIR/config.json" --check-config >/dev/null \
    || die "existing config is not valid for the new version; nothing was changed"

install -d -m 0755 "$APP_DIR/src" "$APP_DIR/dashboard"
install -m 0755 "$REPO_DIR/src/home_monitor.py" "$APP_DIR/src/home_monitor.py"
install -m 0644 "$REPO_DIR/dashboard/index.html" "$APP_DIR/dashboard/index.html"
install -m 0644 "$REPO_DIR/systemd/home-monitor.service" "$UNIT"

systemctl daemon-reload
systemctl restart home-monitor
sleep 2
if systemctl is-active --quiet home-monitor; then
    echo "Home Monitor updated and running."
else
    die "service did not start; check: journalctl -u home-monitor -n 50"
fi
