#!/usr/bin/env bash
# Install the CyberGuard agent as a systemd service.
#   sudo bash install/install-linux.sh --server https://your-cyberguard --token cge_...
# Runs as the unprivileged user "cyberguard-agent" (added to the adm and
# systemd-journal groups, when present, so it can read authentication logs).
set -euo pipefail

SERVER="" TOKEN="${CYBERGUARD_ENROLL_TOKEN:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
[ -n "$SERVER" ] || die "--server is required"
[ -n "$TOKEN" ] || die "--token is required (or set CYBERGUARD_ENROLL_TOKEN)"
command -v systemctl >/dev/null || die "systemd is required"
PYTHON="$(command -v python3 || true)"
[ -n "$PYTHON" ] || die "python3 is required (3.9 or newer)"
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "python3 3.9 or newer is required"

HERE="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$HERE/cyberguard_agent/__main__.py" ] || die "run this from the agent folder of the CyberGuard repository"
INSTALL=/opt/cyberguard-agent STATE=/var/lib/cyberguard-agent USER_NAME=cyberguard-agent

id "$USER_NAME" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "$STATE" \
  --shell /usr/sbin/nologin "$USER_NAME"
for g in adm systemd-journal; do
  getent group "$g" >/dev/null && usermod -a -G "$g" "$USER_NAME"
done

install -d -m 755 "$INSTALL"
rm -rf "$INSTALL/cyberguard_agent"
cp -r "$HERE/cyberguard_agent" "$INSTALL/"
find "$INSTALL" -name '__pycache__' -prune -exec rm -rf {} +
chown -R root:root "$INSTALL"; chmod -R go-w "$INSTALL"
install -d -m 700 -o "$USER_NAME" -g "$USER_NAME" "$STATE"

echo "Enrolling with $SERVER ..."
cd "$INSTALL"
runuser -u "$USER_NAME" -- env CYBERGUARD_ENROLL_TOKEN="$TOKEN" "$PYTHON" -m cyberguard_agent \
  --state-dir "$STATE" enroll --server "$SERVER" ${CYBERGUARD_FORCE:+--force}

sed "s|@PYTHON@|$PYTHON|" "$HERE/install/cyberguard-agent.service" > /etc/systemd/system/cyberguard-agent.service
chmod 644 /etc/systemd/system/cyberguard-agent.service
systemctl daemon-reload
systemctl enable --now cyberguard-agent
sleep 3
systemctl --no-pager --lines=5 status cyberguard-agent || true
echo "Installed. Logs: journalctl -u cyberguard-agent -f"
