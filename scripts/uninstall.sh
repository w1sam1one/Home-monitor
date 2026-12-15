#!/usr/bin/env bash
# Remove Home Monitor. Keeps /etc/home-monitor unless --purge is given.
# Usage: sudo ./scripts/uninstall.sh [--purge]
set -euo pipefail

APP_DIR=/opt/home-monitor
ETC_DIR=/etc/home-monitor
UNIT=/etc/systemd/system/home-monitor.service
SVC_USER=home-monitor

[ "$(id -u)" -eq 0 ] || { echo "Error: run as root: sudo ./scripts/uninstall.sh [--purge]" >&2; exit 1; }

PURGE=0
case "${1:-}" in
    "") ;;
    --purge) PURGE=1 ;;
    *) echo "Usage: sudo ./scripts/uninstall.sh [--purge]" >&2; exit 1 ;;
esac

systemctl disable --now home-monitor >/dev/null 2>&1 || true
rm -f "$UNIT"
systemctl daemon-reload
rm -rf "$APP_DIR"

if [ "$PURGE" -eq 1 ]; then
    rm -rf "$ETC_DIR"
    if id "$SVC_USER" >/dev/null 2>&1; then
        userdel "$SVC_USER" >/dev/null 2>&1 || true
    fi
    echo "Home Monitor removed, including configuration and credentials."
else
    echo "Home Monitor removed. Configuration kept in $ETC_DIR (use --purge to delete it)."
fi
