#!/usr/bin/env bash
# Build the Linux packages of the SecurityIQ agent from a prebuilt binary.
#
#   packaging/linux/build-packages.sh --version 1.2.3 --arch amd64 \
#       --binary dist/agent/securityiq-agent-linux-amd64 --out dist/packages [--tar] [--deb] [--rpm]
#
# With none of --tar, --deb, --rpm, builds the .tar.gz (always possible), the
# .deb when dpkg-deb exists, and the .rpm when rpmbuild exists. CI builds the
# .rpm in a Fedora container (.github/workflows/agent-release.yml).
# Output never goes into the repository tree unless --out says so; *.deb and
# *.rpm are git-ignored by packaging/.gitignore.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

VERSION="" ARCH="" BINARY="" OUT="" WANT_TAR=0 WANT_DEB=0 WANT_RPM=0
while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --arch)    ARCH="$2"; shift 2 ;;
    --binary)  BINARY="$2"; shift 2 ;;
    --out)     OUT="$2"; shift 2 ;;
    --tar)     WANT_TAR=1; shift ;;
    --deb)     WANT_DEB=1; shift ;;
    --rpm)     WANT_RPM=1; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ -n "$VERSION" ] && [ -n "$ARCH" ] && [ -n "$BINARY" ] && [ -n "$OUT" ] || {
  echo "usage: $0 --version X.Y.Z --arch amd64|arm64 --binary PATH --out DIR [--tar] [--deb] [--rpm]" >&2; exit 2; }
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.~+][0-9A-Za-z.]+)?$ ]] || { echo "bad version: $VERSION" >&2; exit 2; }
case "$ARCH" in
  amd64) RPM_ARCH=x86_64 ;;
  arm64) RPM_ARCH=aarch64 ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 2 ;;
esac
[ -f "$BINARY" ] || { echo "binary not found: $BINARY" >&2; exit 2; }
if [ "$WANT_TAR" -eq 0 ] && [ "$WANT_DEB" -eq 0 ] && [ "$WANT_RPM" -eq 0 ]; then
  WANT_TAR=1
  if command -v dpkg-deb >/dev/null 2>&1; then WANT_DEB=1; fi
  if command -v rpmbuild >/dev/null 2>&1; then WANT_RPM=1; fi
fi

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ── Stage the file tree once; both formats package exactly this. ───────────
R="$WORK/root"
install -D -m 0755 "$BINARY"                                  "$R/usr/bin/securityiq-agent"
install -D -m 0755 "$ROOT/packaging/common/securityiq-enrol"  "$R/usr/libexec/securityiq-agent/securityiq-enrol"
install -D -m 0755 "$ROOT/packaging/common/apply-update"      "$R/usr/libexec/securityiq-agent/apply-update"
install -D -m 0755 "$ROOT/packaging/common/secure-dir"        "$R/usr/libexec/securityiq-agent/secure-dir"
install -D -m 0755 "$HERE/package-hooks"                      "$R/usr/libexec/securityiq-agent/package-hooks"
for unit in securityiq-agent.service securityiq-agent-watchdog.service securityiq-agent-update.service securityiq-agent-update.path securityiq-agent-update.timer; do
  install -D -m 0644 "$HERE/systemd/$unit" "$R/usr/lib/systemd/system/$unit"
done
install -D -m 0644 "$HERE/agent.env.example"                  "$R/usr/share/securityiq-agent/agent.env.example"
install -D -m 0644 "$HERE/systemd/patch-override.conf"        "$R/usr/share/securityiq-agent/systemd/patch-override.conf"
install -D -m 0644 "$ROOT/agent/securityiq-agent/rules/baseline.json" "$R/usr/share/securityiq-agent/rules/baseline.json"
install -D -m 0644 "$ROOT/packaging/README.md"                "$R/usr/share/doc/securityiq-agent/README.md"

# ── .tar.gz: the same tree plus install.sh, for hosts without dpkg/rpm ─────
if [ "$WANT_TAR" -eq 1 ]; then
  name="securityiq-agent_${VERSION}_linux_${ARCH}"
  T="$WORK/tar/$name"
  install -d -m 0755 "$T"
  cp -a "$R" "$T/root"
  install -m 0755 "$HERE/tarball-install.sh" "$T/install.sh"
  install -m 0644 "$ROOT/packaging/README.md" "$T/README.md"
  (cd "$T/root" && find . -type f ! -name SHA256SUMS -printf '%P\0' | sort -z | xargs -0 sha256sum) > "$T/SHA256SUMS"
  chmod 0644 "$T/SHA256SUMS"
  tgz="$OUT/$name.tar.gz"
  # Reproducible: fixed owner, order and mtime (SOURCE_DATE_EPOCH if set).
  tar --sort=name --owner=0 --group=0 --numeric-owner \
      --mtime="@${SOURCE_DATE_EPOCH:-0}" -C "$WORK/tar" -cf - "$name" | gzip -n -9 > "$tgz"
  echo "built $tgz"
fi

# ── .deb with dpkg-deb only ─────────────────────────────────────────────────
if [ "$WANT_DEB" -eq 1 ]; then
  command -v dpkg-deb >/dev/null 2>&1 || { echo "dpkg-deb not found" >&2; exit 1; }
  D="$WORK/deb"
  cp -a "$R" "$D"
  install -d -m 0755 "$D/DEBIAN"
  size_kb="$(du -sk --exclude=DEBIAN "$D" | cut -f1)"
  sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$ARCH/" -e "s/@SIZE@/$size_kb/" \
      "$HERE/deb/control.in" > "$D/DEBIAN/control"
  for s in postinst prerm postrm; do
    install -m 0755 "$HERE/deb/$s" "$D/DEBIAN/$s"
  done
  (cd "$D" && find . -type f ! -path './DEBIAN/*' -printf '%P\0' | sort -z | xargs -0 md5sum) > "$D/DEBIAN/md5sums"
  deb="$OUT/securityiq-agent_${VERSION}_${ARCH}.deb"
  dpkg-deb --root-owner-group -Zxz --build "$D" "$deb" >/dev/null
  echo "built $deb"
fi

# ── .rpm with rpmbuild (Fedora/RHEL, or the CI container) ──────────────────
if [ "$WANT_RPM" -eq 1 ]; then
  command -v rpmbuild >/dev/null 2>&1 || { echo "rpmbuild not found (CI builds the rpm in a Fedora container)" >&2; exit 1; }
  rpmbuild -bb "$HERE/rpm/securityiq-agent.spec" \
    --define "_topdir $WORK/rpmbuild" \
    --define "agent_version ${VERSION//-/.}" \
    --define "stageroot $R" \
    --target "$RPM_ARCH" >/dev/null
  find "$WORK/rpmbuild/RPMS" -name '*.rpm' -print | while IFS= read -r rpm; do
    cp "$rpm" "$OUT/"
    echo "built $OUT/${rpm##*/}"
  done
fi
