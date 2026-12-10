#!/usr/bin/env bash
# Armoured detached GPG signatures (FILE.asc) for release files such as
# SHA256SUMS, with the team key from LINUX_GPG_PRIVATE_KEY /
# LINUX_GPG_PASSPHRASE (see gpg-lib.sh). Each signature is checked with gpgv
# against the exported public key before the script succeeds.
#
#   scripts/sign/sign-detached.sh FILE...
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/sign/gpg-lib.sh
. "$HERE/gpg-lib.sh"

[ $# -gt 0 ] || { echo "usage: $0 FILE..." >&2; exit 2; }
for f in "$@"; do [ -f "$f" ] || siq_die "not a file: $f"; done

siq_gpg_begin
siq_gpg_export_public "$SIQ_GNUPGHOME" pub
for f in "$@"; do
  siq_gpg_detach "$f"
  siq_gpgv "$SIQ_GNUPGHOME/pub.gpg" "$f.asc" "$f" || siq_die "signature of $f does not verify"
  echo "signed $f.asc ($SIQ_GPG_FPR)"
done
