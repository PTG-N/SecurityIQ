#!/bin/bash
# Intune macOS Platform Script (Devices > Scripts and remediations > Platform
# scripts). Runs as root at check-in — satisfies install-agent.sh's sudo
# requirement without a separate elevation step.
#
# IMPORTANT: fleet distribution needs the notarized binary — see
# AGENT-DEPLOYMENT.md's warning that ad-hoc signing (the build script's
# default) gets every Mac to quarantine the download. Build with
# APPLE_SIGNING_IDENTITY set before this script is ever assigned to a group.
#
# Intune platform scripts don't accept parameters — the token below IS this
# script, visible to anyone with Intune script-read permission. Same shared-
# secret caveat as the other two platforms; not worse, not better.

set -euo pipefail

MARKER="/usr/local/var/securityiq/.intune-installed"
if [ -f "$MARKER" ]; then
  echo "SecurityIQ agent + Wazuh agent already installed."
  exit 0
fi

SERVER="https://securityiq.corp.example"
TOKEN="__ENROLMENT_TOKEN__"        # replaced at upload time, not committed as-is
WAZUH_MANAGER="wazuh-manager.internal"
WAZUH_GROUP="pilot"
WAZUH_PASSWORD="__WAZUH_REGISTRATION_PASSWORD__"   # replaced at upload time — a SEPARATE secret from TOKEN above
BINARY_URL="https://cdn.corp.example/securityiq/securityiq-agent-darwin-arm64"
INSTALLER_URL="https://cdn.corp.example/securityiq/install-agent.sh"
WAZUH_PKG_URL="https://cdn.corp.example/securityiq/wazuh-agent.pkg"

TMP="$(mktemp -d)"
curl -fsSL "$BINARY_URL" -o "$TMP/securityiq-agent-darwin-arm64"
curl -fsSL "$INSTALLER_URL" -o "$TMP/install-agent.sh"
chmod +x "$TMP/install-agent.sh"

"$TMP/install-agent.sh" --server "$SERVER" --token "$TOKEN" --binary "$TMP/securityiq-agent-darwin-arm64"

# ── Wazuh agent — the macOS pkg reads its config from /tmp/wazuh_envs rather
# than MSI properties (that's the Windows mechanism); same install-and-enrol-
# in-one-step behaviour otherwise.
echo "WAZUH_MANAGER='${WAZUH_MANAGER}' WAZUH_AGENT_GROUP='${WAZUH_GROUP}' WAZUH_REGISTRATION_PASSWORD='${WAZUH_PASSWORD}'" > /tmp/wazuh_envs
curl -fsSL "$WAZUH_PKG_URL" -o "$TMP/wazuh-agent.pkg"
installer -pkg "$TMP/wazuh-agent.pkg" -target /
rm -f /tmp/wazuh_envs
/Library/Ossec/bin/wazuh-control start

mkdir -p "$(dirname "$MARKER")"
touch "$MARKER"
rm -rf "$TMP"
