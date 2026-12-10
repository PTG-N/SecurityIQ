#!/bin/bash
# Intune macOS Platform Script (Devices > Scripts and remediations > Platform
# scripts). Runs as root at check-in.
#
# Downloads the signed, notarised securityiq-agent.pkg from your internal
# distribution point, checks its SHA-256 and its Developer ID Installer team,
# installs it, then enrols with securityiq-enrol. Intune platform scripts take
# no parameters, so the values below are filled in at upload time (never
# committed). The token stays in this script's variables and reaches the agent
# only in the environment of securityiq-enrol.
#
# Enrolment tokens are SINGLE USE: one script assignment enrols one Mac until
# multi-use fleet tokens exist (docs/agent/proposals/release-fleet-enrolment-tokens.md).

set -euo pipefail

SERVER="https://securityiq.corp.example"
TOKEN="__ENROLMENT_TOKEN__"                 # replaced at upload time
PKG_URL="https://cdn.corp.example/securityiq/securityiq-agent.pkg"
PKG_SHA256="__PKG_SHA256__"                 # from SHA256SUMS of the release
APPLE_TEAM_ID="__APPLE_TEAM_ID__"           # Developer ID team that signs the pkg
CA_PEM_B64="__CA_PEM_BASE64__"              # control plane CA, base64 PEM (SR-05)

# Migration period only: leave WAZUH_PKG_URL empty once the SecurityIQ agent
# has replaced Wazuh on the assigned group.
WAZUH_PKG_URL=""
WAZUH_MANAGER="wazuh-manager.internal"
WAZUH_GROUP="pilot"
WAZUH_PASSWORD="__WAZUH_REGISTRATION_PASSWORD__"   # a SEPARATE secret from TOKEN

if [ -s "/Library/Application Support/SecurityIQ/controlplane.json" ] && \
   launchctl print system/com.securityiq.agent >/dev/null 2>&1 && \
   { [ -z "$WAZUH_PKG_URL" ] || [ -x /Library/Ossec/bin/wazuh-control ]; }; then
  echo "SecurityIQ agent already installed and enrolled."
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL "$PKG_URL" -o "$TMP/securityiq-agent.pkg"
echo "$PKG_SHA256  $TMP/securityiq-agent.pkg" | shasum -a 256 -c -
pkgutil --check-signature "$TMP/securityiq-agent.pkg" | grep -q "($APPLE_TEAM_ID)" || {
  echo "ERROR: package is not signed by team $APPLE_TEAM_ID" >&2; exit 1; }
# The CA pin is required (SR-05): staged as ca.pem NEXT TO the .pkg, where
# its preinstall looks (it refuses to install without one). Root-only temp dir.
( umask 077; printf '%s' "$CA_PEM_B64" | base64 -D > "$TMP/ca.pem" )
grep -q -- "-----BEGIN CERTIFICATE-----" "$TMP/ca.pem" || {
  echo "ERROR: CA_PEM_B64 does not decode to a PEM certificate" >&2; exit 1; }
installer -pkg "$TMP/securityiq-agent.pkg" -target /

if [ -s "/Library/Application Support/SecurityIQ/controlplane.json" ]; then
  /Library/SecurityIQ/libexec/securityiq-enrol --server "$SERVER" --ca "$TMP/ca.pem"
else
  SECURITYIQ_ENROLMENT_SECRET="$TOKEN" /Library/SecurityIQ/libexec/securityiq-enrol --server "$SERVER" --ca "$TMP/ca.pem"
fi
TOKEN=""

if [ -n "$WAZUH_PKG_URL" ] && [ ! -x /Library/Ossec/bin/wazuh-control ]; then
  # The Wazuh pkg reads /tmp/wazuh_envs during its own install.
  # Fixed path chosen by Wazuh: remove whatever is there, then create it
  # exclusively (noclobber = O_EXCL), never writing through a user's link.
  rm -f /tmp/wazuh_envs
  ( umask 077; set -C; echo "WAZUH_MANAGER='${WAZUH_MANAGER}' WAZUH_AGENT_GROUP='${WAZUH_GROUP}' WAZUH_REGISTRATION_PASSWORD='${WAZUH_PASSWORD}'" > /tmp/wazuh_envs )
  curl -fsSL "$WAZUH_PKG_URL" -o "$TMP/wazuh-agent.pkg"
  installer -pkg "$TMP/wazuh-agent.pkg" -target /
  rm -f /tmp/wazuh_envs
  /Library/Ossec/bin/wazuh-control start
fi
