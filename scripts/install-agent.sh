#!/usr/bin/env bash
#
# SecurityIQ agent installer — macOS and Linux.
#
# Installs the binary, enrols the device, and registers a service that runs it
# continuously. Everything it does on the device is read-only; the agent never
# modifies security configuration.
#
#   sudo ./install-agent.sh --server https://securityiq.corp.example --token <ENROLMENT_TOKEN>
#
set -euo pipefail

SERVER=""
TOKEN=""
BINARY=""
NO_SERVICE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --server)     SERVER="$2"; shift 2 ;;
    --token)      TOKEN="$2"; shift 2 ;;
    --binary)     BINARY="$2"; shift 2 ;;
    --no-service) NO_SERVICE=1; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

[ -z "$SERVER" ] && { echo "error: --server is required (e.g. https://securityiq.corp.example)" >&2; exit 2; }
[ -z "$TOKEN" ]  && { echo "error: --token is required" >&2; exit 2; }
[ "$(id -u)" -ne 0 ] && { echo "error: run with sudo — the service and state directory need root" >&2; exit 2; }

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  arm64|aarch64) ARCH=arm64 ;;
  *) echo "error: unsupported architecture $ARCH" >&2; exit 2 ;;
esac

case "$OS" in
  Darwin) PLATFORM=darwin; INSTALL_DIR=/usr/local/bin; STATE_DIR=/usr/local/var/securityiq ;;
  Linux)  PLATFORM=linux;  INSTALL_DIR=/usr/local/bin; STATE_DIR=/var/lib/securityiq ;;
  *) echo "error: unsupported OS $OS" >&2; exit 2 ;;
esac

[ -z "$BINARY" ] && BINARY="$(dirname "$0")/../dist/agent/securityiq-agent-${PLATFORM}-${ARCH}"
[ ! -f "$BINARY" ] && { echo "error: binary not found at $BINARY" >&2; exit 2; }

echo "SecurityIQ agent installer"
echo "  platform    ${PLATFORM}/${ARCH}"
echo "  server      ${SERVER}"
echo "  install to  ${INSTALL_DIR}/securityiq-agent"
echo ""

# ── Install binary. Root-owned and not user-writable, so a local user cannot
#    swap the binary the service executes. ─────────────────────────────────────
install -m 0755 -o root "$BINARY" "${INSTALL_DIR}/securityiq-agent"
mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"
mkdir -p /etc/securityiq
chmod 0755 /etc/securityiq

# Rule bundle: ship the baseline, then let the server refresh it.
RULES_SRC="$(dirname "$0")/../agent/securityiq-agent/rules/baseline.json"
[ -f "$RULES_SRC" ] && install -m 0644 "$RULES_SRC" /etc/securityiq/rules.json

cat > /etc/securityiq/config.json <<CFG
{
  "server_url": "${SERVER}",
  "state_dir": "${STATE_DIR}",
  "rule_bundle_path": "/etc/securityiq/rules.json",
  "max_spool_bytes": 524288000,
  "max_batch_events": 200,
  "insecure_skip_verify": false
}
CFG
chmod 0644 /etc/securityiq/config.json

# ── Enrol. The token is passed in the environment for this one call and is
#    never written to disk. ────────────────────────────────────────────────────
echo "enrolling device..."
SECURITYIQ_ENROLMENT_SECRET="$TOKEN" \
  "${INSTALL_DIR}/securityiq-agent" enrol --config /etc/securityiq/config.json

if [ "$NO_SERVICE" -eq 1 ]; then
  echo ""
  echo "done (service not installed — run manually with:)"
  echo "  securityiq-agent run --config /etc/securityiq/config.json"
  exit 0
fi

# ── Service registration ────────────────────────────────────────────────────
if [ "$PLATFORM" = "darwin" ]; then
  PLIST=/Library/LaunchDaemons/dev.securityiq.agent.plist
  cat > "$PLIST" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.securityiq.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>${INSTALL_DIR}/securityiq-agent</string>
    <string>run</string>
    <string>--config</string>
    <string>/etc/securityiq/config.json</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/log/securityiq-agent.log</string>
  <key>StandardErrorPath</key><string>/var/log/securityiq-agent.log</string>
  <!-- Low priority: the agent must never make the laptop feel slow. -->
  <key>ProcessType</key><string>Background</string>
  <key>Nice</key><integer>10</integer>
</dict>
</plist>
PLIST_EOF
  chmod 0644 "$PLIST"
  launchctl unload "$PLIST" 2>/dev/null || true
  launchctl load -w "$PLIST"
  echo "launchd service installed: dev.securityiq.agent"
else
  cat > /etc/systemd/system/securityiq-agent.service <<UNIT_EOF
[Unit]
Description=SecurityIQ endpoint posture agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/securityiq-agent run --config /etc/securityiq/config.json
Restart=always
RestartSec=30
Nice=10

# The agent only reads. These confinements make that structural rather than
# a promise: it cannot write outside its own state directory.
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=${STATE_DIR} /var/log
PrivateTmp=true
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNIT_EOF
  systemctl daemon-reload
  systemctl enable --now securityiq-agent
  echo "systemd service installed: securityiq-agent"
fi

echo ""
echo "installed. check this device's score with:"
echo "  securityiq-agent status --config /etc/securityiq/config.json"
