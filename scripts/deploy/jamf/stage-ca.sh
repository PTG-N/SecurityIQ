#!/bin/bash
# Jamf Pro Script — stages the control plane's CA certificate before the
# SecurityIQ agent package installs. Add it to the Policy with priority
# **Before**: the agent .pkg refuses to install without a CA pin (review
# SR-05), because the agent never trusts the system roots.
#
#   Parameter 4 label: "Control plane CA (base64 of ca.pem)"
#                      e.g. the output of `base64 -i ca.pem` (one line).
#
# Writes /Library/SecurityIQ/etc/ca.pem (root:wheel 0644) with root:wheel
# 0755 parents, the same owner and mode the package's postinstall then
# checks. Not a secret: the certificate is public.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin

CA_B64="${4:-}"
ETC=/Library/SecurityIQ/etc
[ -n "$CA_B64" ] || { echo "ERROR: Parameter 4 (base64 of ca.pem) is not set on this Policy." >&2; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
printf '%s' "$CA_B64" | base64 -D > "$TMP/ca.pem"
grep -q -- "-----BEGIN CERTIFICATE-----" "$TMP/ca.pem" || {
  echo "ERROR: Parameter 4 does not decode to a PEM certificate." >&2; exit 1; }

for d in /Library/SecurityIQ "$ETC"; do
  if [ -L "$d" ] || { [ -e "$d" ] && [ ! -d "$d" ]; }; then
    echo "ERROR: $d is not a directory; refusing to write through it." >&2; exit 1
  fi
  install -d -o root -g wheel -m 0755 "$d"
done
install -o root -g wheel -m 0644 "$TMP/ca.pem" "$ETC/ca.pem"
echo "Staged $ETC/ca.pem"
