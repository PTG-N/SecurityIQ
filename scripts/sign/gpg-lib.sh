#!/usr/bin/env bash
# shellcheck shell=bash
# Shared GPG helpers for the Linux signing scripts in scripts/sign/.
# Source it; do not run it.
#
# The signing key comes from the environment, never from a file in the
# repository (CLAUDE.md rule 9):
#
#   LINUX_GPG_PRIVATE_KEY   ASCII-armoured secret key (gpg --armor
#                           --export-secret-keys FPR), or base64 of it
#   LINUX_GPG_PASSPHRASE    its passphrase (required: an unprotected key is
#                           refused, rule 4 "fail closed")
#   LINUX_GPG_FINGERPRINT   optional pin: the full 40-hex fingerprint the
#                           imported key must have
#
# siq_gpg_begin imports the key into a NEW, temporary GNUPGHOME (mode 0700,
# under $RUNNER_TEMP or $TMPDIR) and registers an EXIT trap that kills the
# agent and deletes that directory, so the key never lands in ~/.gnupg and
# never outlives the script. It sets:
#
#   SIQ_GNUPGHOME    the temporary home
#   SIQ_GPG_FPR      fingerprint of the signing key
#   SIQ_GPG_PASSFILE the passphrase, mode 0600, inside SIQ_GNUPGHOME
#
# Every signature uses SHA-256 (RHEL 9 and apt reject SHA-1).

siq_die() { echo "${0##*/}: $*" >&2; exit 1; }

siq_gpg_end() {
  if [ -n "${SIQ_GNUPGHOME:-}" ] && [ -d "$SIQ_GNUPGHOME" ]; then
    gpgconf --homedir "$SIQ_GNUPGHOME" --kill all >/dev/null 2>&1 || true
    rm -rf "$SIQ_GNUPGHOME"
  fi
  SIQ_GNUPGHOME="" SIQ_GPG_FPR="" SIQ_GPG_PASSFILE=""
}

siq_gpg_begin() {
  command -v gpg >/dev/null 2>&1 || siq_die "gpg not found"
  [ -n "${LINUX_GPG_PRIVATE_KEY:-}" ] || siq_die "LINUX_GPG_PRIVATE_KEY is not set: refusing to sign"
  [ -n "${LINUX_GPG_PASSPHRASE:-}" ] || siq_die "LINUX_GPG_PASSPHRASE is not set: refusing an unprotected key"

  local base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
  SIQ_GNUPGHOME="$(mktemp -d "$base/siq-gnupg.XXXXXX")"
  chmod 0700 "$SIQ_GNUPGHOME"
  trap siq_gpg_end EXIT
  trap 'siq_gpg_end; exit 130' INT TERM
  export GNUPGHOME="$SIQ_GNUPGHOME"
  printf 'allow-loopback-pinentry\n' > "$SIQ_GNUPGHOME/gpg-agent.conf"
  printf 'personal-digest-preferences SHA256\ncert-digest-algo SHA256\n' > "$SIQ_GNUPGHOME/gpg.conf"

  SIQ_GPG_PASSFILE="$SIQ_GNUPGHOME/passphrase"
  (umask 077; printf '%s' "$LINUX_GPG_PASSPHRASE" > "$SIQ_GPG_PASSFILE")

  local keyfile="$SIQ_GNUPGHOME/import.key"
  (
    umask 077
    case "$LINUX_GPG_PRIVATE_KEY" in
      *"-----BEGIN PGP PRIVATE KEY BLOCK-----"*) printf '%s\n' "$LINUX_GPG_PRIVATE_KEY" > "$keyfile" ;;
      *) printf '%s' "$LINUX_GPG_PRIVATE_KEY" | base64 -d > "$keyfile" 2>/dev/null ;;
    esac
  ) || siq_die "LINUX_GPG_PRIVATE_KEY is neither an armoured key nor base64 of one"
  if ! gpg --batch --no-tty --quiet --pinentry-mode loopback --passphrase-file "$SIQ_GPG_PASSFILE" \
         --import "$keyfile" >/dev/null 2>&1; then
    rm -f "$keyfile"
    siq_die "cannot import LINUX_GPG_PRIVATE_KEY"
  fi
  rm -f "$keyfile"

  # Exactly one secret key with a usable signing capability.
  local fprs
  fprs="$(gpg --batch --with-colons --list-secret-keys 2>/dev/null |
          awk -F: '$1=="sec"{want=($12 ~ /[sS]/)} $1=="fpr" && want {print $10; want=0}')"
  [ -n "$fprs" ] || siq_die "the imported key has no signing capability"
  [ "$(printf '%s\n' "$fprs" | wc -l)" -eq 1 ] || siq_die "LINUX_GPG_PRIVATE_KEY holds more than one secret key; export exactly one"
  SIQ_GPG_FPR="$fprs"
  if [ -n "${LINUX_GPG_FINGERPRINT:-}" ]; then
    local pin
    pin="$(printf '%s' "$LINUX_GPG_FINGERPRINT" | tr -d ' ' | tr '[:lower:]' '[:upper:]')"
    [ "$pin" = "$SIQ_GPG_FPR" ] || siq_die "key fingerprint $SIQ_GPG_FPR does not match LINUX_GPG_FINGERPRINT $pin"
  else
    echo "${0##*/}: notice: LINUX_GPG_FINGERPRINT not set; signing with $SIQ_GPG_FPR" >&2
  fi

  # Prove the passphrase now, not halfway through a repository build.
  printf 'siq' | siq_gpg --detach-sign --output /dev/null 2>/dev/null ||
    siq_die "LINUX_GPG_PASSPHRASE does not unlock the key"
}

# siq_gpg ARGS...: gpg with the temporary home, the signing key and SHA-256.
siq_gpg() {
  gpg --homedir "$SIQ_GNUPGHOME" --batch --no-tty --yes --quiet \
      --pinentry-mode loopback --passphrase-file "$SIQ_GPG_PASSFILE" \
      --local-user "$SIQ_GPG_FPR" --digest-algo SHA256 "$@"
}

# siq_gpg_detach FILE: FILE.asc, an armoured detached signature.
siq_gpg_detach() {
  siq_gpg --armor --detach-sign --output "$1.asc" "$1"
}

# siq_gpg_export_public DIR BASENAME: DIR/BASENAME.asc (armoured) and
# DIR/BASENAME.gpg (binary keyring, for apt signed-by= and gpgv).
siq_gpg_export_public() {
  gpg --homedir "$SIQ_GNUPGHOME" --batch --armor --export "$SIQ_GPG_FPR" > "$1/$2.asc"
  gpg --homedir "$SIQ_GNUPGHOME" --batch --export "$SIQ_GPG_FPR" > "$1/$2.gpg"
  chmod 0644 "$1/$2.asc" "$1/$2.gpg"
}

# siq_gpgv KEYRING SIG [DATA]: verify with gpgv against exactly KEYRING.
siq_gpgv() {
  local kr="$1"; shift
  gpgv --keyring "$kr" "$@" >/dev/null 2>&1
}
