#!/usr/bin/env bash
#
# SecurityIQ agent installer — Linux and macOS, from a package or a repo checkout.
#
#   # Linux, from a release package (preferred):
#   sudo SECURITYIQ_ENROLMENT_SECRET_FILE=/root/siq.token \
#        ./scripts/install-agent.sh --server https://securityiq.corp.example \
#        --package securityiq-agent_1.2.3_amd64.deb
#
#   # From a checkout, raw binary in dist/agent/ (development, pilots):
#   read -rs SECURITYIQ_ENROLMENT_SECRET && export SECURITYIQ_ENROLMENT_SECRET
#   sudo --preserve-env=SECURITYIQ_ENROLMENT_SECRET ./scripts/install-agent.sh --server https://...
#
# The raw-binary path lays files out exactly as the .deb/.rpm/.pkg do
# (packaging/) and runs the same hooks, so a device installed either way is
# managed the same way afterwards.
#
# The one-time token comes from SECURITYIQ_ENROLMENT_SECRET or
# SECURITYIQ_ENROLMENT_SECRET_FILE (or --token-file) and is only ever passed
# on in the environment. There is deliberately no --token option: a token on
# a command line is visible to every process listing, including the agent's.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER="" PACKAGE="" BINARY="" CA="" NO_START=0 ALLOW_HTTP=0 ALLOW_ROOTS=0

while [ $# -gt 0 ]; do
  case "$1" in
    --server)     SERVER="$2"; shift 2 ;;
    --package)    PACKAGE="$2"; shift 2 ;;
    --binary)     BINARY="$2"; shift 2 ;;
    --ca)         CA="$2"; shift 2 ;;
    --token-file) export SECURITYIQ_ENROLMENT_SECRET_FILE="$2"; shift 2 ;;
    --no-service|--no-start) NO_START=1; shift ;;
    --allow-insecure-http) ALLOW_HTTP=1; shift ;;
    --allow-system-roots) ALLOW_ROOTS=1; shift ;;
    --token) echo "error: --token was removed (command lines are visible to other processes); use --token-file or SECURITYIQ_ENROLMENT_SECRET" >&2; exit 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

[ -n "$SERVER" ] || { echo "error: --server is required (https://securityiq.corp.example)" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "error: run as root (sudo)" >&2; exit 2; }

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  arm64|aarch64) ARCH=arm64 ;;
  *) echo "error: unsupported architecture $ARCH" >&2; exit 2 ;;
esac

enrol_args=(--server "$SERVER")
[ -n "$CA" ] && enrol_args+=(--ca "$CA")
[ "$ALLOW_HTTP" -eq 1 ] && enrol_args+=(--allow-insecure-http)
[ "$ALLOW_ROOTS" -eq 1 ] && enrol_args+=(--allow-system-roots)
[ "$NO_START" -eq 1 ] && enrol_args+=(--no-start)

case "$(uname -s)" in
  Linux)
    export SECURITYIQ_SERVER="$SERVER"
    [ -n "$CA" ] && export SECURITYIQ_CA_FILE="$CA"
    [ "$ALLOW_HTTP" -eq 1 ] && export SECURITYIQ_ALLOW_INSECURE_HTTP=1
    [ "$ALLOW_ROOTS" -eq 1 ] && export SECURITYIQ_ALLOW_SYSTEM_ROOTS=1
    if [ -n "$PACKAGE" ]; then
      # The package's postinst (package-hooks) enrols from the environment.
      case "$PACKAGE" in
        *.deb) if command -v apt-get >/dev/null 2>&1; then apt-get install -y "$(realpath "$PACKAGE")"; else dpkg -i "$PACKAGE"; fi ;;
        *.rpm) if command -v dnf >/dev/null 2>&1; then dnf install -y "$(realpath "$PACKAGE")"; else rpm -Uvh "$PACKAGE"; fi ;;
        *) echo "error: --package must be a .deb or .rpm" >&2; exit 2 ;;
      esac
      exit 0
    fi
    [ -n "$BINARY" ] || BINARY="$ROOT/dist/agent/securityiq-agent-linux-${ARCH}"
    [ -f "$BINARY" ] || { echo "error: binary not found at $BINARY (run scripts/build-agent.sh)" >&2; exit 2; }
    P="$ROOT/packaging"
    install -D -m 0755 "$BINARY" /usr/bin/securityiq-agent
    install -D -m 0755 "$P/common/securityiq-enrol" /usr/libexec/securityiq-agent/securityiq-enrol
    install -D -m 0755 "$P/common/apply-update"     /usr/libexec/securityiq-agent/apply-update
    install -D -m 0755 "$P/common/secure-dir"       /usr/libexec/securityiq-agent/secure-dir
    install -D -m 0755 "$P/linux/package-hooks"     /usr/libexec/securityiq-agent/package-hooks
    for unit in securityiq-agent.service securityiq-agent-update.service securityiq-agent-update.path securityiq-agent-update.timer; do
      install -D -m 0644 "$P/linux/systemd/$unit" "/usr/lib/systemd/system/$unit"
    done
    install -D -m 0644 "$P/linux/agent.env.example"          /usr/share/securityiq-agent/agent.env.example
    install -D -m 0644 "$P/linux/systemd/patch-override.conf" /usr/share/securityiq-agent/systemd/patch-override.conf
    install -D -m 0644 "$ROOT/agent/securityiq-agent/rules/baseline.json" /usr/share/securityiq-agent/rules/baseline.json
    /usr/libexec/securityiq-agent/package-hooks configure
    ;;
  Darwin)
    if [ -n "$PACKAGE" ]; then
      installer -pkg "$PACKAGE" -target /
    else
      [ -n "$BINARY" ] || BINARY="$ROOT/dist/agent/securityiq-agent-darwin-${ARCH}"
      [ -f "$BINARY" ] || { echo "error: binary not found at $BINARY (run scripts/build-agent.sh)" >&2; exit 2; }
      P="$ROOT/packaging"
      launchctl bootout system/com.securityiq.agent 2>/dev/null || true
      install -d -m 0755 /Library/SecurityIQ/bin /Library/SecurityIQ/libexec /Library/SecurityIQ/share/rules
      install -m 0755 "$BINARY" /Library/SecurityIQ/bin/securityiq-agent
      # Apple Silicon refuses unsigned arm64 code; ad-hoc sign a dev build.
      codesign --verify /Library/SecurityIQ/bin/securityiq-agent 2>/dev/null || codesign --force --sign - /Library/SecurityIQ/bin/securityiq-agent
      install -m 0755 "$P/common/securityiq-enrol" "$P/common/apply-update" "$P/common/secure-dir" /Library/SecurityIQ/libexec/
      install -m 0644 "$ROOT/agent/securityiq-agent/rules/baseline.json" /Library/SecurityIQ/share/rules/baseline.json
      install -m 0644 "$P/macos/com.securityiq.agent.plist" "$P/macos/com.securityiq.agent.updater.plist" /Library/LaunchDaemons/
      "$P/macos/scripts/postinstall"
    fi
    /Library/SecurityIQ/libexec/securityiq-enrol "${enrol_args[@]}"
    ;;
  *) echo "error: unsupported OS $(uname -s)" >&2; exit 2 ;;
esac
