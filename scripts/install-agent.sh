#!/bin/bash
# install-agent.sh — install (or cleanly reinstall) the Wazuh agent on Debian-based
# hosts: Debian, Ubuntu, Proxmox VE, Proxmox Backup Server.
#
# usage:  sudo ./install-agent.sh <agent-name> [manager-ip]
#
#   <agent-name>  unique name for this host on the manager (letters, numbers, - _ .)
#   [manager-ip]  optional; falls back to $WAZUH_MANAGER, then DEFAULT_MANAGER below
#
# examples:
#   sudo ./install-agent.sh pve-node1                     # uses DEFAULT_MANAGER
#   sudo ./install-agent.sh offsite-pbs 100.64.0.10       # e.g. manager over Tailscale
#   WAZUH_MANAGER=10.0.0.5 sudo -E ./install-agent.sh web01
#
# WARNING: this PURGES any existing wazuh-agent first (including its config and
# enrollment key). Only run it on a host you are setting up from scratch.

set -euo pipefail

# ---- edit these for your environment --------------------------------------
VERSION="4.14.10-1"                 # must be <= your manager's version
DEFAULT_MANAGER="<WAZUH_MANAGER_IP>"  # your manager's LAN IP, or leave as-is and pass it
# ---------------------------------------------------------------------------

usage() { echo "usage: $0 <agent-name> [manager-ip]"; exit 1; }

NAME="${1:-}"
[[ -n "$NAME" ]] || usage
MANAGER="${2:-${WAZUH_MANAGER:-$DEFAULT_MANAGER}}"

[[ $EUID -eq 0 ]] || { echo "error: run as root"; exit 1; }

if [[ "$MANAGER" == "<WAZUH_MANAGER_IP>" || -z "$MANAGER" ]]; then
  echo "error: no manager IP. Pass it as the 2nd argument, set WAZUH_MANAGER,"
  echo "       or edit DEFAULT_MANAGER at the top of this script."
  exit 1
fi

if [[ ! "$NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "error: agent name may only contain letters, numbers, '-', '_' and '.'"
  exit 1
fi

case "$(dpkg --print-architecture)" in
  amd64) ARCH="amd64" ;;
  arm64) ARCH="arm64" ;;
  *) echo "error: unsupported architecture $(dpkg --print-architecture)"; exit 1 ;;
esac

PKG_URL="https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_${VERSION}_${ARCH}.deb"
TMP_DEB="/tmp/wazuh-agent.deb"

echo "[*] agent name : $NAME"
echo "[*] manager    : $MANAGER"
echo "[*] version    : $VERSION ($ARCH)"

# Fail early if the manager isn't reachable on the enrollment / event ports.
for port in 1515 1514; do
  if ! timeout 5 bash -c ">/dev/tcp/$MANAGER/$port" 2>/dev/null; then
    echo "[!] warning: can't reach $MANAGER:$port — check firewall / VPN ACLs."
  fi
done

echo "[*] downloading agent package"
wget -q -O "$TMP_DEB" "$PKG_URL"

echo "[*] removing any previous/half-installed agent"
systemctl stop wazuh-agent 2>/dev/null || true
dpkg --purge wazuh-agent 2>/dev/null || true
rm -rf /var/ossec

echo "[*] installing (apt resolves dependencies like lsb-release)"
WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$NAME" apt-get install -y "$TMP_DEB"

# Stop routine 'apt upgrade' from moving the agent past the manager's version.
apt-mark hold wazuh-agent >/dev/null

systemctl daemon-reload
systemctl enable --now wazuh-agent
rm -f "$TMP_DEB"

echo "--- config check ---"
grep -m1 '<address>' /var/ossec/etc/ossec.conf || true
grep -m1 '<agent_name>' /var/ossec/etc/ossec.conf || true

echo "--- enrollment log (wait a few seconds if empty) ---"
sleep 5
grep -iE 'agentd' /var/ossec/logs/ossec.log | tail -n 5 || true
echo "[+] done. Look for 'Valid key received' and 'Connected to the server'."
