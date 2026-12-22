#!/usr/bin/env bash
# Remove the CyberGuard agent. Also revoke the device in CyberGuard (Endpoints).
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
systemctl disable --now cyberguard-agent 2>/dev/null || true
rm -f /etc/systemd/system/cyberguard-agent.service
systemctl daemon-reload
rm -rf /opt/cyberguard-agent /var/lib/cyberguard-agent
id cyberguard-agent >/dev/null 2>&1 && userdel cyberguard-agent || true
echo "Agent removed. Revoke the device under Endpoints in CyberGuard if you have not already."
