#!/bin/bash
# Jamf Pro Script — upload under Settings > Computer Management > Scripts.
# Leave this one's priority at the default ("After" the Packages payload) —
# it needs the files SecurityIQAgentFiles.pkg staged, and it needs Wazuh's
# own package (also in the Packages payload) to have already run its
# postinstall against the env file write-wazuh-envs.sh wrote BEFORE packages
# (see that script — the before/after split is not optional, it's ordering
# Wazuh's installer depends on).
#
# Jamf maps its own "Parameter 4/5/6..." labels (set on the Policy's Scripts
# payload) onto $4/$5/$6 here — that's Jamf's real mechanism for passing
# per-policy values into a script, unlike a pkg postinstall.
#
#   Parameter 4 label: "SecurityIQ server URL"
#   Parameter 5 label: "Enrolment token"   <- still ONE shared value for the
#                                              whole policy scope, same
#                                              caveat as GPO and Intune.

SERVER="${4:-https://securityiq.corp.example}"
TOKEN="$5"

if [ -z "$TOKEN" ]; then
  echo "ERROR: Parameter 5 (enrolment token) was not set on this Policy." >&2
  exit 1
fi

MARKER="/usr/local/var/securityiq/.jamf-installed"
if [ -f "$MARKER" ]; then
  echo "SecurityIQ agent + Wazuh agent already installed."
  exit 0
fi

/usr/local/securityiq/install-agent.sh \
  --server "$SERVER" \
  --token "$TOKEN" \
  --binary /usr/local/securityiq/securityiq-agent

# Wazuh's package already ran its own postinstall during the Packages payload,
# using the env file write-wazuh-envs.sh wrote before it. The vendor package
# does not start the service itself — AGENT-DEPLOYMENT.md lists this as a
# required separate step for the same reason on every platform.
/Library/Ossec/bin/wazuh-control start

# The password lived in this file only for the duration of the Wazuh
# package's own install step — remove it now rather than leaving it on disk.
rm -f /tmp/wazuh_envs

mkdir -p "$(dirname "$MARKER")"
touch "$MARKER"
