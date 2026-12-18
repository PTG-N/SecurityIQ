#!/bin/sh
# install.sh — installer shipped inside securityiq-agent_<version>_linux_<arch>.tar.gz
# for Linux hosts that take neither a .deb nor an .rpm. It lays out exactly the
# files the packages install and runs the same hooks
# (/usr/libexec/securityiq-agent/package-hooks), so the host is managed the
# same way afterwards.
#
#   tar -xzf securityiq-agent_1.2.3_linux_amd64.tar.gz
#   cd securityiq-agent_1.2.3_linux_amd64
#   sudo ./install.sh                       # install or upgrade
#   sudo ./install.sh --uninstall           # stop, remove files; keep config and state
#   sudo ./install.sh --uninstall --purge   # also delete /etc/securityiq and /var/lib/securityiq
#
# Enrolment: place /etc/securityiq/enrol.env (root, 0600) with
# SECURITYIQ_SERVER and SECURITYIQ_ENROLMENT_SECRET before running, or export
# SECURITYIQ_SERVER / SECURITYIQ_ENROLMENT_SECRET for this command (see
# packaging/README.md). There is no token option: a token on a command line
# is visible to every process listing.
#
# CA pin (required, review SR-05): ca.pem staged next to this install.sh or
# next to the .tar.gz, SECURITYIQ_CA_FILE, or /etc/securityiq/ca.pem from
# before. Without one the install stops with an error: the agent refuses to
# start without its control plane's CA.
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

HERE="$(cd "$(dirname "$0")" && pwd)"
MODE=install
PURGE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --uninstall) MODE=uninstall; shift ;;
    --purge)     PURGE=1; shift ;;
    -h|--help)   sed -n '2,23p' "$0"; exit 0 ;;
    *) echo "install.sh: unknown option: $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "install.sh: run as root" >&2; exit 2; }
[ "$(uname -s)" = Linux ] || { echo "install.sh: Linux only" >&2; exit 2; }

if [ "$MODE" = uninstall ]; then
  if [ -x /usr/libexec/securityiq-agent/package-hooks ]; then
    /usr/libexec/securityiq-agent/package-hooks remove
  fi
  # Remove exactly the files this tarball ships.
  (cd "$HERE/root" && find . -type f -print) | while IFS= read -r f; do
    rm -f "/${f#./}"
  done
  rmdir /usr/libexec/securityiq-agent /usr/share/securityiq-agent/systemd \
        /usr/share/securityiq-agent/rules /usr/share/securityiq-agent \
        /usr/share/doc/securityiq-agent 2>/dev/null || true
  if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
  if [ "$PURGE" -eq 1 ]; then
    rm -rf /etc/securityiq /var/lib/securityiq
    echo "securityiq-agent removed, configuration and state deleted"
  else
    echo "securityiq-agent removed; /etc/securityiq and /var/lib/securityiq kept (use --purge to delete)"
  fi
  exit 0
fi

[ "$PURGE" -eq 0 ] || { echo "install.sh: --purge only goes with --uninstall" >&2; exit 2; }
[ -x "$HERE/root/usr/bin/securityiq-agent" ] || { echo "install.sh: $HERE/root is incomplete" >&2; exit 1; }

# Refuse an architecture mismatch before anything is copied.
if ! "$HERE/root/usr/bin/securityiq-agent" version >/dev/null 2>&1; then
  echo "install.sh: the bundled agent does not run on this machine (wrong architecture?)" >&2
  exit 1
fi

# A ca.pem staged next to install.sh, or next to the tarball it came from.
if [ -z "${SECURITYIQ_CA_FILE:-}" ]; then
  for dir in "$HERE" "$(dirname "$HERE")"; do
    if [ -f "$dir/ca.pem" ]; then
      SECURITYIQ_CA_FILE="$dir/ca.pem"
      export SECURITYIQ_CA_FILE
      echo "install.sh: using the CA pin $SECURITYIQ_CA_FILE"
      break
    fi
  done
fi
# Fail before anything is copied (package-hooks checks again).
if [ -z "${SECURITYIQ_CA_FILE:-}" ] && [ ! -s /etc/securityiq/ca.pem ] &&
   ! grep -qs '^SECURITYIQ_CA_FILE=.' /etc/securityiq/enrol.env; then
  echo "install.sh: ERROR: no CA pin. Stage the control plane's CA as ca.pem next to install.sh" >&2
  echo "install.sh: (or set SECURITYIQ_CA_FILE); the agent refuses to start without it (SR-05)." >&2
  exit 1
fi

# An upgrade over an installed agent: clear the immutable attribute that
# `securityiq-agent harden` set on the units (lane agentctl).
if [ -x /usr/libexec/securityiq-agent/package-hooks ]; then
  /usr/libexec/securityiq-agent/package-hooks pre-upgrade 2>/dev/null ||
    { [ -x /usr/bin/securityiq-agent ] && /usr/bin/securityiq-agent harden --undo >/dev/null 2>&1; } || true
fi

# Copy the tree with explicit modes and root ownership: never trust the
# extracting user's umask or uid.
(cd "$HERE/root" && find . -type f -print) | while IFS= read -r f; do
  rel="${f#./}"
  mode=0644
  case "$rel" in
    usr/bin/*|usr/libexec/*) mode=0755 ;;
  esac
  install -D -o root -g root -m "$mode" "$HERE/root/$rel" "/$rel"
done

# Same hook as the .deb postinst and .rpm %post: config, state dir (0700),
# systemd units, enrolment (if a token is available), start. On an upgrade
# of an enrolled host it restarts the service; state is never touched.
exec /usr/libexec/securityiq-agent/package-hooks configure
