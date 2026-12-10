#!/bin/bash
# Build the SecurityIQ agent .pkg for Jamf, on a Mac. Thin wrapper around
# packaging/macos/build-pkg.sh, which the agent-release workflow also uses;
# prefer the signed, notarised .pkg from that workflow's artefacts.
#
# The package installs the agent and its LaunchDaemons but does NOT enrol: a
# pkg's postinstall only receives the installer's own arguments ($1 package
# path, $2 install location, $3 target volume), never Jamf's Script
# Parameters. enrol-agent.sh (a Jamf Script payload, priority After) enrols.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"   # repo root
VERSION="${VERSION:-0.1.0}"
args=(--version "$VERSION" --out "$ROOT/dist/packages")
[ -f "$ROOT/dist/agent/securityiq-agent-darwin-arm64" ] && args+=(--binary-arm64 "$ROOT/dist/agent/securityiq-agent-darwin-arm64")
[ -f "$ROOT/dist/agent/securityiq-agent-darwin-amd64" ] && args+=(--binary-amd64 "$ROOT/dist/agent/securityiq-agent-darwin-amd64")

"$ROOT/packaging/macos/build-pkg.sh" "${args[@]}"

echo "Upload dist/packages/securityiq-agent-$VERSION.pkg in Jamf Pro under Settings > Computer Management > Packages."
echo "Then add stage-ca.sh (priority Before, Parameter 4 = base64 of ca.pem) and enrol-agent.sh"
echo "(priority After) as Script payloads in the same Policy: the .pkg refuses to install without the CA."
