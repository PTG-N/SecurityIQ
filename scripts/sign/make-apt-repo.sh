#!/usr/bin/env bash
# Build a minimal, signed apt repository from .deb files.
#
#   scripts/sign/make-apt-repo.sh --out DIR [--suite stable] [--component main] \
#       [--origin SecurityIQ] FILE.deb...
#
# The .deb files themselves are NOT signed: dpkg-sig is deprecated and
# apt/dpkg never check per-package signatures. Integrity comes from the
# repository instead, which is what apt verifies: InRelease / Release.gpg
# (team key) -> SHA-256 of Packages -> SHA-256 of each .deb.
#
# Layout written to DIR (serve DIR over HTTPS as it is):
#
#   pool/main/securityiq-agent_X.Y.Z_<arch>.deb
#   dists/<suite>/main/binary-<arch>/Packages, Packages.gz
#   dists/<suite>/Release, InRelease (clear-signed), Release.gpg (detached)
#   securityiq-archive-keyring.gpg  binary key for /etc/apt/keyrings (signed-by=)
#   securityiq-archive-keyring.asc  the same key, armoured
#   securityiq.sources.example      deb822 source for clients
#
# Indexes come from apt-ftparchive (apt-utils, present on ubuntu runners).
# Without it, dpkg-scanpackages (dpkg-dev) writes Packages and this script
# writes Release itself with the same fields and hashes.
# Key: LINUX_GPG_PRIVATE_KEY / LINUX_GPG_PASSPHRASE (scripts/sign/gpg-lib.sh).
# The finished repository is verified with gpgv before the script succeeds.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/sign/gpg-lib.sh
. "$HERE/gpg-lib.sh"

OUT="" SUITE=stable COMPONENT=main ORIGIN=SecurityIQ
DEBS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --suite) SUITE="$2"; shift 2 ;;
    --component) COMPONENT="$2"; shift 2 ;;
    --origin) ORIGIN="$2"; shift 2 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) DEBS+=("$1"); shift ;;
  esac
done
[ -n "$OUT" ] && [ ${#DEBS[@]} -gt 0 ] || { echo "usage: $0 --out DIR [--suite S] [--component C] FILE.deb..." >&2; exit 2; }
for v in "$SUITE" "$COMPONENT" "$ORIGIN"; do
  [[ "$v" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || siq_die "bad suite/component/origin: $v"
done
command -v dpkg-deb >/dev/null 2>&1 || siq_die "dpkg-deb not found"
for d in "${DEBS[@]}"; do [ -f "$d" ] || siq_die "not a file: $d"; done

siq_gpg_begin

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
POOL="pool/$COMPONENT"
mkdir -p "$OUT/$POOL"
ARCHES=()
for d in "${DEBS[@]}"; do
  a="$(dpkg-deb -f "$d" Architecture)"
  [[ "$a" =~ ^[a-z0-9]+$ ]] || siq_die "$d: bad Architecture '$a'"
  cp -f "$d" "$OUT/$POOL/"
  case " ${ARCHES[*]} " in *" $a "*) ;; *) ARCHES+=("$a") ;; esac
done
mapfile -t ARCHES < <(printf '%s\n' "${ARCHES[@]}" | sort)

DIST="dists/$SUITE"
rm -rf "${OUT:?}/$DIST"
for a in "${ARCHES[@]}"; do
  bd="$OUT/$DIST/$COMPONENT/binary-$a"
  mkdir -p "$bd"
  if command -v apt-ftparchive >/dev/null 2>&1; then
    (cd "$OUT" && apt-ftparchive --arch "$a" packages "$POOL") > "$bd/Packages"
  else
    command -v dpkg-scanpackages >/dev/null 2>&1 || siq_die "neither apt-ftparchive nor dpkg-scanpackages found"
    (cd "$OUT" && dpkg-scanpackages --multiversion --arch "$a" "$POOL" /dev/null 2>/dev/null) > "$bd/Packages"
  fi
  [ -s "$bd/Packages" ] || siq_die "empty Packages index for $a"
  gzip -n -9 -c "$bd/Packages" > "$bd/Packages.gz"
done

DATE="$(LC_ALL=C date -u -d "@${SOURCE_DATE_EPOCH:-$(date +%s)}" '+%a, %d %b %Y %H:%M:%S UTC')"
REL="$OUT/$DIST/Release"
if command -v apt-ftparchive >/dev/null 2>&1; then
  (cd "$OUT/$DIST" && apt-ftparchive \
      -o "APT::FTPArchive::Release::Origin=$ORIGIN" \
      -o "APT::FTPArchive::Release::Label=$ORIGIN" \
      -o "APT::FTPArchive::Release::Suite=$SUITE" \
      -o "APT::FTPArchive::Release::Codename=$SUITE" \
      -o "APT::FTPArchive::Release::Architectures=${ARCHES[*]}" \
      -o "APT::FTPArchive::Release::Components=$COMPONENT" \
      -o "APT::FTPArchive::Release::Description=SecurityIQ endpoint agent" \
      release .) > "$REL.tmp"
  mv "$REL.tmp" "$REL"
else
  {
    printf 'Origin: %s\nLabel: %s\nSuite: %s\nCodename: %s\nDate: %s\n' "$ORIGIN" "$ORIGIN" "$SUITE" "$SUITE" "$DATE"
    printf 'Architectures: %s\nComponents: %s\nDescription: SecurityIQ endpoint agent\n' "${ARCHES[*]}" "$COMPONENT"
    for algo in MD5Sum:md5sum SHA256:sha256sum SHA512:sha512sum; do
      printf '%s:\n' "${algo%%:*}"
      (cd "$OUT/$DIST" && find . -type f -path "./$COMPONENT/*" -printf '%P\n' | LC_ALL=C sort |
        while read -r f; do
          printf ' %s %16d %s\n' "$("${algo#*:}" "$f" | cut -d' ' -f1)" "$(stat -c %s "$f")" "$f"
        done)
    done
  } > "$REL"
fi

siq_gpg --clearsign --output "$OUT/$DIST/InRelease" "$REL"
siq_gpg --armor --detach-sign --output "$OUT/$DIST/Release.gpg" "$REL"
siq_gpg_export_public "$OUT" securityiq-archive-keyring

cat > "$OUT/securityiq.sources.example" <<SRC
# /etc/apt/sources.list.d/securityiq.sources
# Key: /etc/apt/keyrings/securityiq-archive-keyring.gpg (fingerprint $SIQ_GPG_FPR)
Types: deb
URIs: https://REPO-HOST/securityiq/apt
Suites: $SUITE
Components: $COMPONENT
Architectures: ${ARCHES[*]}
Signed-By: /etc/apt/keyrings/securityiq-archive-keyring.gpg
SRC

# Verify what a client will verify.
KR="$OUT/securityiq-archive-keyring.gpg"
siq_gpgv "$KR" "$OUT/$DIST/InRelease" || siq_die "InRelease does not verify"
siq_gpgv "$KR" "$OUT/$DIST/Release.gpg" "$REL" || siq_die "Release.gpg does not verify"
for a in "${ARCHES[@]}"; do
  for f in Packages Packages.gz; do
    p="$COMPONENT/binary-$a/$f"
    want="$(awk -v p="$p" '/^SHA256:/{s=1;next} /^[^ ]/{s=0} s && $3==p {print $1}' "$REL")"
    [ -n "$want" ] && [ "$want" = "$(sha256sum "$OUT/$DIST/$p" | cut -d' ' -f1)" ] || siq_die "Release has no matching SHA256 for $p"
  done
done
echo "apt repository in $OUT (suite $SUITE, ${ARCHES[*]}), signed by $SIQ_GPG_FPR"
