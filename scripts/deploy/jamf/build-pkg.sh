#!/bin/bash
# Run once, on a Mac, to build the .pkg Jamf distributes via its own
# distribution point.
#
# THIS PACKAGE DOES NOT ENROL THE DEVICE. A pkg's postinstall script only
# receives the installer's own positional args ($1 package path, $2 target
# location, $3 target volume) — NOT Jamf's Script Parameters. Threading the
# enrolment token through here would silently read the wrong value. The
# package's only job is staging the binary and installer to disk; enrol-
# agent.sh (a separate Jamf Script payload, which DOES receive parameters
# as $4/$5) does the actual install-agent.sh call, run right after this
# package in the same Policy.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"   # repo root
STAGE="$(mktemp -d)"
PAYLOAD="$STAGE/payload/usr/local/securityiq"

mkdir -p "$PAYLOAD"
cp "$ROOT/dist/agent/securityiq-agent-darwin-arm64" "$PAYLOAD/securityiq-agent"
cp "$ROOT/scripts/install-agent.sh" "$PAYLOAD/install-agent.sh"
chmod 755 "$PAYLOAD/securityiq-agent" "$PAYLOAD/install-agent.sh"

pkgbuild --root "$STAGE/payload" \
         --identifier com.securityiq.agent.files \
         --version 0.1.0 \
         --install-location /usr/local/securityiq \
         SecurityIQAgentFiles.pkg

echo "Built SecurityIQAgentFiles.pkg — upload in Jamf Pro under Settings > Computer Management > Packages"
echo "Then add enrol-agent.sh as a separate Script, run AFTER this package in the same Policy."
