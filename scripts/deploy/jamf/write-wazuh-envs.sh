#!/bin/bash
# Jamf Pro Script — upload under Settings > Computer Management > Scripts.
# On the Policy's Scripts payload, set this one's PRIORITY TO "Before" the
# Packages payload. This is not optional ordering: the Wazuh macOS package's
# own postinstall reads /tmp/wazuh_envs at INSTALL time, so that file has to
# exist before the Packages payload runs wazuh-agent.pkg — a script that ran
# after would be too late, silently, with no error to point at.
#
#   Parameter 6 label: "Wazuh manager address"
#   Parameter 7 label: "Wazuh agent group"
#   Parameter 8 label: "Wazuh registration password"  <- a SEPARATE secret
#                                                          from Parameter 5
#                                                          (SecurityIQ's token)

WAZUH_MANAGER="${6:?ERROR: Parameter 6 (Wazuh manager address) was not set on this Policy.}"
WAZUH_GROUP="${7:-pilot}"
WAZUH_PASSWORD="${8:?ERROR: Parameter 8 (Wazuh registration password) was not set on this Policy.}"

# The path is fixed by Wazuh, so it is predictable: never write through
# whatever a user may have put there (macOS /tmp does not protect root from
# following a user's symlink). Remove it, then create it exclusively
# (noclobber = O_EXCL) and 0600 from the start.
rm -f /tmp/wazuh_envs
( umask 077; set -C
  echo "WAZUH_MANAGER='${WAZUH_MANAGER}' WAZUH_AGENT_GROUP='${WAZUH_GROUP}' WAZUH_REGISTRATION_PASSWORD='${WAZUH_PASSWORD}'" > /tmp/wazuh_envs ) ||
  { echo "ERROR: /tmp/wazuh_envs was re-created by someone else; refusing to write the password" >&2; exit 1; }
