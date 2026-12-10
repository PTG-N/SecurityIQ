#!/usr/bin/env bash
# Build a minimal, signed yum/dnf repository from SIGNED .rpm files.
#
#   scripts/sign/make-yum-repo.sh --out DIR FILE.rpm...
#
# Layout written to DIR (serve DIR over HTTPS as it is):
#
#   <basearch>/securityiq-agent-X.Y.Z-1.<basearch>.rpm   (x86_64, aarch64)
#   <basearch>/repodata/repomd.xml (+ the files it lists)
#   <basearch>/repodata/repomd.xml.asc                   detached, armoured
#   RPM-GPG-KEY-securityiq                               public key
#   securityiq.repo.example                              dnf client config
#
# Clients set gpgcheck=1 (package signatures, from scripts/sign/sign-rpms.sh)
# AND repo_gpgcheck=1 (repomd.xml.asc). An rpm that does not verify against
# the team key is refused: run sign-rpms.sh first.
# Needs createrepo_c and rpmkeys (CI: the Fedora container).
# Key: LINUX_GPG_PRIVATE_KEY / LINUX_GPG_PASSPHRASE (scripts/sign/gpg-lib.sh).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/sign/gpg-lib.sh
. "$HERE/gpg-lib.sh"

OUT=""
RPMS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) RPMS+=("$1"); shift ;;
  esac
done
[ -n "$OUT" ] && [ ${#RPMS[@]} -gt 0 ] || { echo "usage: $0 --out DIR FILE.rpm..." >&2; exit 2; }
command -v createrepo_c >/dev/null 2>&1 || siq_die "createrepo_c not found (dnf install createrepo_c)"
command -v rpmkeys >/dev/null 2>&1 || siq_die "rpmkeys not found"
command -v rpm >/dev/null 2>&1 || siq_die "rpm not found"
for r in "${RPMS[@]}"; do [ -f "$r" ] || siq_die "not a file: $r"; done

siq_gpg_begin
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
siq_gpg_export_public "$OUT" RPM-GPG-KEY-securityiq
rm -f "$OUT/RPM-GPG-KEY-securityiq.gpg"
mv "$OUT/RPM-GPG-KEY-securityiq.asc" "$OUT/RPM-GPG-KEY-securityiq"

DB="$SIQ_GNUPGHOME/rpmdb"
mkdir -p "$DB"
rpmkeys --dbpath "$DB" --initdb 2>/dev/null || true
rpmkeys --dbpath "$DB" --import "$OUT/RPM-GPG-KEY-securityiq"

ARCHES=()
for r in "${RPMS[@]}"; do
  out="$(rpmkeys --dbpath "$DB" --checksig -v "$r" 2>&1)" || { echo "$out" >&2; siq_die "$r: not signed by the team key (run sign-rpms.sh)"; }
  if printf '%s\n' "$out" | grep -Eq 'NOKEY|NOTTRUSTED|BAD|NOTFOUND' || ! printf '%s\n' "$out" | grep -Eiq 'Signature.*OK'; then
    echo "$out" >&2; siq_die "$r: not signed by the team key (run sign-rpms.sh)"
  fi
  a="$(rpm -qp --qf '%{ARCH}' "$r" 2>/dev/null)"
  [[ "$a" =~ ^[a-z0-9_]+$ ]] || siq_die "$r: bad arch '$a'"
  mkdir -p "$OUT/$a"
  cp -f "$r" "$OUT/$a/"
  case " ${ARCHES[*]} " in *" $a "*) ;; *) ARCHES+=("$a") ;; esac
done

for a in "${ARCHES[@]}"; do
  rm -rf "${OUT:?}/$a/repodata"
  createrepo_c --quiet --checksum sha256 "$OUT/$a" >/dev/null
  siq_gpg_detach "$OUT/$a/repodata/repomd.xml"
done

# Verify with the exported key only.
gpg --batch --dearmor < "$OUT/RPM-GPG-KEY-securityiq" > "$SIQ_GNUPGHOME/pub.gpg"
for a in "${ARCHES[@]}"; do
  siq_gpgv "$SIQ_GNUPGHOME/pub.gpg" "$OUT/$a/repodata/repomd.xml.asc" "$OUT/$a/repodata/repomd.xml" ||
    siq_die "$a/repodata/repomd.xml.asc does not verify"
done

cat > "$OUT/securityiq.repo.example" <<REPO
# /etc/yum.repos.d/securityiq.repo
# Key: /etc/pki/rpm-gpg/RPM-GPG-KEY-securityiq (fingerprint $SIQ_GPG_FPR)
[securityiq]
name=SecurityIQ endpoint agent
baseurl=https://REPO-HOST/securityiq/el/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-securityiq
REPO
echo "yum repository in $OUT (${ARCHES[*]}), signed by $SIQ_GPG_FPR"
