#!/usr/bin/env bash
# Sign .rpm packages in place with `rpmsign --addsign` (rpm --addsign), using
# the team GPG key from LINUX_GPG_PRIVATE_KEY / LINUX_GPG_PASSPHRASE (see
# gpg-lib.sh).
#
#   scripts/sign/sign-rpms.sh FILE.rpm...
#
# rpm reads its GPG settings from macros. They go into a temporary HOME's
# ~/.rpmmacros (never the caller's): the temporary GNUPGHOME, the key's
# fingerprint, SHA-256, and loopback pinentry with the passphrase file.
# Every package is then checked with rpmkeys against a throwaway rpm
# database that holds only the exported public key: "digests signatures OK"
# and no NOKEY. Needs rpmsign (rpm-sign) and rpmkeys: the Fedora container
# in CI.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/sign/gpg-lib.sh
. "$HERE/gpg-lib.sh"

[ $# -gt 0 ] || { echo "usage: $0 FILE.rpm..." >&2; exit 2; }
command -v rpmsign >/dev/null 2>&1 || siq_die "rpmsign not found (dnf install rpm-sign)"
command -v rpmkeys >/dev/null 2>&1 || siq_die "rpmkeys not found"
for f in "$@"; do [ -f "$f" ] || siq_die "not a file: $f"; done

siq_gpg_begin
H="$SIQ_GNUPGHOME/home"
DB="$SIQ_GNUPGHOME/rpmdb"
mkdir -p "$H" "$DB"
cat > "$H/.rpmmacros" <<MACROS
%_gpg_path $SIQ_GNUPGHOME
%_gpg_name $SIQ_GPG_FPR
%_openpgp_sign_id $SIQ_GPG_FPR
%_gpg_digest_algo sha256
%_gpg_sign_cmd_extra_args --batch --no-tty --pinentry-mode loopback --passphrase-file $SIQ_GPG_PASSFILE
MACROS

for f in "$@"; do
  HOME="$H" GNUPGHOME="$SIQ_GNUPGHOME" rpmsign --addsign "$f" >/dev/null
done

siq_gpg_export_public "$SIQ_GNUPGHOME" pub
rpmkeys --dbpath "$DB" --initdb 2>/dev/null || true
rpmkeys --dbpath "$DB" --import "$SIQ_GNUPGHOME/pub.asc"
for f in "$@"; do
  out="$(rpmkeys --dbpath "$DB" --checksig -v "$f" 2>&1)" || { echo "$out" >&2; siq_die "$f does not verify"; }
  if printf '%s\n' "$out" | grep -Eq 'NOKEY|NOTTRUSTED|BAD|NOTFOUND'; then echo "$out" >&2; siq_die "$f: signature not OK"; fi
  printf '%s\n' "$out" | grep -Eiq 'Signature.*(OK|ok)' || { echo "$out" >&2; siq_die "$f carries no OpenPGP signature"; }
  echo "signed $f ($SIQ_GPG_FPR)"
done
