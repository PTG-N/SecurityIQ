#!/usr/bin/env bash
# Tests for the Linux signing scripts in scripts/sign/. Each run generates a
# THROWAWAY GPG key in a temporary directory, uses it, and deletes it: no key
# is read from or written to the repository or ~/.gnupg.
#
#   scripts/test-signing.sh
#
# Sections run only where their tools exist and say "skip" otherwise:
#   1. key handling (gpg): missing key, missing or wrong passphrase, wrong
#      fingerprint pin, two keys, base64 input; temporary GNUPGHOME removed
#   2. detached signatures (gpg, gpgv): sign, verify, tamper
#   3. apt repository (dpkg-deb, apt-ftparchive or dpkg-scanpackages): build,
#      gpgv InRelease / Release.gpg, hashes; as root with apt-get, a real
#      `apt-get update` against it with signed-by= in an isolated apt root,
#      then a wrong key and a tampered index must fail
#   4. rpm signing and yum repository (rpmbuild, rpmsign, rpmkeys,
#      createrepo_c): sign, rpmkeys OK, unsigned rpm refused by the repo
#      builder, repomd.xml.asc verifies
# CI runs it on ubuntu (1-3) and in the Fedora container (1, 2, 4).
# Whole file: `test && pass || fail` is exact here, pass() only prints and cannot fail.
# shellcheck disable=SC2015
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
S="$ROOT/scripts/sign"
FAILS=0
pass() { printf '  ok    %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
skip() { printf '  skip  %s\n' "$*"; }
ok_if() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else fail "$what"; fi; }
no_if() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$what"; else pass "$what"; fi; }
have() { command -v "$1" >/dev/null 2>&1; }

if ! have gpg || ! have gpgv; then echo "gpg/gpgv not installed: nothing to test"; exit 1; fi

WORK="$(mktemp -d)"
KEYHOME="$WORK/keygen"
cleanup() {
  gpgconf --homedir "$KEYHOME" --kill all >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
export TMPDIR="$WORK/tmp"   # the scripts' temporary GNUPGHOMEs go here
mkdir -p "$TMPDIR" "$KEYHOME"
chmod 0700 "$KEYHOME"
unset RUNNER_TEMP LINUX_GPG_FINGERPRINT

# ── throwaway keys (never leave $WORK) ───────────────────────────────────────
PASS="throwaway-$RANDOM-$RANDOM"
genkey() { # genkey UID -> armoured secret key on stdout
  gpg --homedir "$KEYHOME" --batch --quiet --pinentry-mode loopback --passphrase "$PASS" \
      --quick-gen-key "$1" rsa3072 sign 1d >/dev/null 2>&1
  local fpr
  fpr="$(gpg --homedir "$KEYHOME" --batch --with-colons --list-secret-keys "$1" 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
  gpg --homedir "$KEYHOME" --batch --pinentry-mode loopback --passphrase "$PASS" --armor --export-secret-keys "$fpr"
}
KEY="$(genkey 'SecurityIQ test signing key <test@securityiq.invalid>')"
KEY2="$(genkey 'SecurityIQ other test key <other@securityiq.invalid>')"
FPR="$(gpg --homedir "$KEYHOME" --batch --with-colons --list-secret-keys test@securityiq.invalid 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
[ -n "$KEY" ] && [ -n "$FPR" ] || { echo "cannot generate a throwaway key"; exit 1; }
export LINUX_GPG_PRIVATE_KEY="$KEY" LINUX_GPG_PASSPHRASE="$PASS"

leftover_homes() { find "$TMPDIR" -maxdepth 1 -name 'siq-gnupg.*' | grep -q .; }

# ── 1. key handling ──────────────────────────────────────────────────────────
echo "1. key handling"
F="$WORK/file.txt"; echo "hello" > "$F"
no_if "refuses without LINUX_GPG_PRIVATE_KEY"  env -u LINUX_GPG_PRIVATE_KEY "$S/sign-detached.sh" "$F"
no_if "refuses without LINUX_GPG_PASSPHRASE"   env -u LINUX_GPG_PASSPHRASE "$S/sign-detached.sh" "$F"
no_if "refuses a wrong passphrase"             env LINUX_GPG_PASSPHRASE=wrong "$S/sign-detached.sh" "$F"
no_if "refuses a fingerprint that does not match the pin" \
      env LINUX_GPG_FINGERPRINT=0000000000000000000000000000000000000000 "$S/sign-detached.sh" "$F"
no_if "refuses a secret holding two keys"      env LINUX_GPG_PRIVATE_KEY="$(printf '%s\n%s\n' "$KEY" "$KEY2")" "$S/sign-detached.sh" "$F"
no_if "refuses garbage key input"              env LINUX_GPG_PRIVATE_KEY='not a key' "$S/sign-detached.sh" "$F"
ok_if "accepts the matching fingerprint pin (lower case, spaces)" \
      env LINUX_GPG_FINGERPRINT="$(echo "$FPR" | tr 'A-F' 'a-f' | sed 's/..../& /g')" "$S/sign-detached.sh" "$F"
ok_if "accepts base64 of the armoured key"     env LINUX_GPG_PRIVATE_KEY="$(printf '%s\n' "$KEY" | base64 -w0)" "$S/sign-detached.sh" "$F"
no_if "temporary GNUPGHOMEs are all removed"   leftover_homes
no_if "nothing imported into the default GNUPGHOME" env -u GNUPGHOME gpg --batch --list-keys "$FPR"

# ── 2. detached signatures ───────────────────────────────────────────────────
echo "2. detached signatures"
gpg --homedir "$KEYHOME" --batch --export "$FPR" > "$WORK/pub.gpg"
gpg --homedir "$KEYHOME" --batch --export test@securityiq.invalid other@securityiq.invalid > /dev/null
gpg --homedir "$KEYHOME" --batch --export other@securityiq.invalid > "$WORK/other.gpg"
printf 'abc  securityiq-agent\n' > "$WORK/SHA256SUMS"
ok_if "sign-detached.sh SHA256SUMS"            "$S/sign-detached.sh" "$WORK/SHA256SUMS"
ok_if "SHA256SUMS.asc verifies with the public key" gpgv --keyring "$WORK/pub.gpg" "$WORK/SHA256SUMS.asc" "$WORK/SHA256SUMS"
no_if "SHA256SUMS.asc does not verify with another key" gpgv --keyring "$WORK/other.gpg" "$WORK/SHA256SUMS.asc" "$WORK/SHA256SUMS"
grep -q 'BEGIN PGP SIGNATURE' "$WORK/SHA256SUMS.asc" && pass "signature is armoured" || fail "signature is not armoured"
echo "tampered" >> "$WORK/SHA256SUMS"
no_if "tampered SHA256SUMS fails"              gpgv --keyring "$WORK/pub.gpg" "$WORK/SHA256SUMS.asc" "$WORK/SHA256SUMS"
gpg --batch --list-packets "$WORK/SHA256SUMS.asc" 2>/dev/null | grep -q 'digest algo 8' && pass "signature digest is SHA-256" || fail "signature digest is not SHA-256"

# A stand-in binary: the packaging is under test, not the agent.
FAKEBIN="$WORK/securityiq-agent"; install -m 0755 /bin/true "$FAKEBIN"

# ── 3. apt repository ────────────────────────────────────────────────────────
echo "3. apt repository"
if have dpkg-deb && { have apt-ftparchive || have dpkg-scanpackages; }; then
  have apt-ftparchive && echo "  (indexes from apt-ftparchive)" || echo "  (apt-ftparchive missing: indexes from dpkg-scanpackages)"
  for a in amd64 arm64; do
    bash "$ROOT/packaging/linux/build-packages.sh" --deb --version 1.2.3 --arch "$a" --binary "$FAKEBIN" --out "$WORK/debs" >/dev/null
  done
  R="$WORK/apt"
  ok_if "make-apt-repo.sh builds the repository" "$S/make-apt-repo.sh" --out "$R" "$WORK"/debs/*.deb
  D="$R/dists/stable"
  for f in pool/main/securityiq-agent_1.2.3_amd64.deb pool/main/securityiq-agent_1.2.3_arm64.deb \
           dists/stable/main/binary-amd64/Packages dists/stable/main/binary-arm64/Packages.gz \
           dists/stable/Release dists/stable/InRelease dists/stable/Release.gpg \
           securityiq-archive-keyring.gpg securityiq-archive-keyring.asc securityiq.sources.example; do
    [ -s "$R/$f" ] && pass "layout: $f" || fail "layout: $f missing"
  done
  ok_if "InRelease verifies with the exported keyring" gpgv --keyring "$R/securityiq-archive-keyring.gpg" "$D/InRelease"
  ok_if "Release.gpg verifies"                   gpgv --keyring "$R/securityiq-archive-keyring.gpg" "$D/Release.gpg" "$D/Release"
  no_if "InRelease does not verify with another key" gpgv --keyring "$WORK/other.gpg" "$D/InRelease"
  cmp -s "$R/securityiq-archive-keyring.gpg" "$WORK/pub.gpg" && pass "published keyring is exactly the public key" || fail "published keyring differs from the public key"
  grep -rlq 'PRIVATE KEY' "$R" && fail "private key material in the repository" || pass "no private key material in the repository"
  grep -q '^Architectures: amd64 arm64$' "$D/Release" && pass "Release lists amd64 arm64" || fail "Release Architectures: $(grep Architectures "$D/Release")"
  grep -q '^Filename: pool/main/securityiq-agent_1.2.3_amd64.deb$' "$D/main/binary-amd64/Packages" && pass "Packages points into the pool" || fail "Packages Filename wrong"
  grep -q 'arm64' "$D/main/binary-amd64/Packages" && fail "amd64 index lists the arm64 package" || pass "amd64 index lists only amd64"
  want="$(awk '$1=="SHA256:"{print $2}' "$D/main/binary-amd64/Packages")"
  [ "$want" = "$(sha256sum "$R/pool/main/securityiq-agent_1.2.3_amd64.deb" | cut -d' ' -f1)" ] && pass "Packages SHA256 matches the .deb" || fail "Packages SHA256 does not match the .deb"

  if have apt-get && [ "$(id -u)" -eq 0 ]; then
    A="$WORK/aptroot"
    aptrun() { # aptrun KEYRING ARGS...
      local kr="$1"; shift
      mkdir -p "$A/state/lists/partial" "$A/cache/archives/partial" "$A/etc/preferences.d" "$A/etc/apt.conf.d"
      : > "$A/status"
      printf 'deb [arch=amd64 signed-by=%s] file:%s stable main\n' "$kr" "$R" > "$A/sources.list"
      apt-get -q -o Dir::Etc::SourceList="$A/sources.list" -o Dir::Etc::SourceParts=/dev/null \
        -o Dir::Etc::Preferences="$A/etc/preferences" -o Dir::Etc::PreferencesParts="$A/etc/preferences.d" \
        -o Dir::State="$A/state" -o Dir::State::status="$A/status" -o Dir::Cache="$A/cache" \
        -o APT::Architecture=amd64 -o APT::Sandbox::User=root -o Debug::NoLocking=1 \
        -o Acquire::Languages=none "$@"
    }
    if out="$(aptrun "$R/securityiq-archive-keyring.gpg" update 2>&1)" && ! printf '%s' "$out" | grep -Eq '^(W|E):'; then pass "apt-get update accepts the signed repository"; else fail "apt-get update: $out"; fi
    (cd "$WORK" && aptrun "$R/securityiq-archive-keyring.gpg" download securityiq-agent >/dev/null 2>&1) &&
      [ -f "$WORK/securityiq-agent_1.2.3_amd64.deb" ] && pass "apt-get download fetches the package" || fail "apt-get download failed"
    rm -rf "$A"
    out="$(aptrun "$WORK/other.gpg" update 2>&1)"
    printf '%s' "$out" | grep -Eq 'NO_PUBKEY|not signed|is not signed|EXPKEYSIG|BADSIG' && pass "apt-get update rejects the repository with another key" || fail "apt-get update with another key: $out"
    rm -rf "$A"
    cp "$D/main/binary-amd64/Packages" "$WORK/Packages.keep"
    echo "X-Tampered: yes" >> "$D/main/binary-amd64/Packages"
    gzip -n -9 -c "$D/main/binary-amd64/Packages" > "$D/main/binary-amd64/Packages.gz"
    out="$(aptrun "$R/securityiq-archive-keyring.gpg" update 2>&1)"
    printf '%s' "$out" | grep -Eqi 'hash sum mismatch|File has unexpected size|Hashes of expected file' && pass "apt-get update rejects a tampered Packages index" || fail "tampered Packages accepted: $out"
    rm -rf "$A"
  else
    skip "real apt-get update (needs root and apt-get)"
  fi
else
  skip "apt repository (needs dpkg-deb and apt-ftparchive or dpkg-scanpackages)"
fi

# ── 4. rpm signing and yum repository ────────────────────────────────────────
echo "4. rpm signing and yum repository"
if have rpmbuild && have rpmsign && have rpmkeys; then
  bash "$ROOT/packaging/linux/build-packages.sh" --rpm --version 1.2.3 --arch amd64 --binary "$FAKEBIN" --out "$WORK/rpms" >/dev/null
  RPM=""
  for r in "$WORK"/rpms/*.rpm; do [ -f "$r" ] && { RPM="$r"; break; }; done
  cp "$RPM" "$WORK/unsigned.rpm"
  ok_if "sign-rpms.sh signs and verifies"      "$S/sign-rpms.sh" "$RPM"
  DB="$WORK/rpmdb"; mkdir -p "$DB"; rpmkeys --dbpath "$DB" --initdb >/dev/null 2>&1
  gpg --homedir "$KEYHOME" --batch --armor --export "$FPR" > "$WORK/pub.asc"
  rpmkeys --dbpath "$DB" --import "$WORK/pub.asc"
  rpmkeys --dbpath "$DB" --checksig -v "$RPM" 2>&1 | grep -Eiq 'Signature.*OK' && pass "rpmkeys: signature OK with the public key" || fail "rpmkeys does not see a good signature"
  rpmkeys --dbpath "$DB" --checksig -v "$RPM" 2>&1 | grep -Eiq 'SHA256' && pass "rpm signature uses SHA-256" || fail "rpm signature digest is not SHA-256"
  if have createrepo_c && have rpm; then
    no_if "make-yum-repo.sh refuses an unsigned rpm" "$S/make-yum-repo.sh" --out "$WORK/yum-bad" "$WORK/unsigned.rpm"
    Y="$WORK/yum"
    ok_if "make-yum-repo.sh builds the repository" "$S/make-yum-repo.sh" --out "$Y" "$RPM"
    for f in x86_64/repodata/repomd.xml x86_64/repodata/repomd.xml.asc RPM-GPG-KEY-securityiq securityiq.repo.example; do
      [ -s "$Y/$f" ] && pass "layout: $f" || fail "layout: $f missing"
    done
    ok_if "repomd.xml.asc verifies"            gpgv --keyring "$WORK/pub.gpg" "$Y/x86_64/repodata/repomd.xml.asc" "$Y/x86_64/repodata/repomd.xml"
    grep -rlq 'PRIVATE KEY' "$Y" && fail "private key material in the repository" || pass "no private key material in the repository"
  else
    skip "yum repository (needs createrepo_c and rpm)"
  fi
else
  skip "rpm signing (needs rpmbuild, rpmsign and rpmkeys)"
fi

no_if "no temporary GNUPGHOME left behind" leftover_homes
echo
if [ "$FAILS" -eq 0 ]; then echo "signing tests passed"; else echo "$FAILS signing test(s) FAILED"; exit 1; fi
