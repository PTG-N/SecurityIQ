#!/bin/bash
# Jamf Pro Script — upload under Settings > Computer Management > Scripts and
# add it to the Policy with priority "After" (it needs securityiq-agent.pkg
# from the Packages payload installed first).
#
#   Parameter 4 label: "SecurityIQ server URL"
#   Parameter 5 label: "Enrolment token"
#   Parameter 6 label: "CA PEM path" (the control plane's CA, staged by a
#                      package or Files and Processes; required to enrol, SR-05)
#
# Enrolment tokens are SINGLE USE (agent-control burns them on success), so a
# token set on a Policy enrols one Mac. Until multi-use fleet tokens exist
# (docs/agent/proposals/release-fleet-enrolment-tokens.md), scope a Policy to
# one computer, or let a Jamf extension attribute/API workflow supply a
# per-device token.
#
# Jamf passes parameters as arguments, so the token is in this script's
# argument list while it runs. It is passed on to securityiq-enrol only in the
# environment. The agent is not running yet on an unenrolled Mac, and once
# enrolment succeeds the token is burned.
#
# Optional, migration period only: if the Wazuh package is also in this Policy
# (with write-wazuh-envs.sh at priority Before), the Wazuh service is started
# and its env file removed here.

SERVER="${4:-https://securityiq.corp.example}"
TOKEN="${5:-}"
CA_FILE="${6:-}"
ENROL=/Library/SecurityIQ/libexec/securityiq-enrol

if [ ! -x "$ENROL" ]; then
  echo "ERROR: $ENROL not found; is securityiq-agent.pkg in this Policy's Packages payload?" >&2
  exit 1
fi

if [ -s "/Library/Application Support/SecurityIQ/controlplane.json" ]; then
  echo "SecurityIQ agent already enrolled; making sure it runs."
  "$ENROL" --server "$SERVER" || exit 1
else
  if [ -z "$TOKEN" ]; then
    echo "ERROR: Parameter 5 (enrolment token) was not set on this Policy." >&2
    exit 1
  fi
  if [ -n "$CA_FILE" ]; then
    SECURITYIQ_ENROLMENT_SECRET="$TOKEN" "$ENROL" --server "$SERVER" --ca "$CA_FILE" || exit 1
  else
    SECURITYIQ_ENROLMENT_SECRET="$TOKEN" "$ENROL" --server "$SERVER" || exit 1
  fi
  TOKEN=""
fi

if [ -x /Library/Ossec/bin/wazuh-control ]; then
  /Library/Ossec/bin/wazuh-control start
  # The password lived in this file only for the Wazuh package's install step.
  rm -f /tmp/wazuh_envs
fi
