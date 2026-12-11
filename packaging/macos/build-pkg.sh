#!/usr/bin/env bash
# Build the macOS installer package (runs on macOS: pkgbuild, productbuild,
# lipo and codesign are Apple tools).
#
#   packaging/macos/build-pkg.sh --version 1.2.3 \
#       --binary-arm64 dist/agent/securityiq-agent-darwin-arm64 \
#       --binary-amd64 dist/agent/securityiq-agent-darwin-amd64 --out dist/packages
#
# With both binaries it ships one universal binary. Signing and notarisation
# run only when their environment variables are set (CI secrets):
#   APPLE_SIGNING_IDENTITY     "Developer ID Application: ... (TEAMID)"  -> codesign the binary
#   APPLE_INSTALLER_IDENTITY   "Developer ID Installer: ... (TEAMID)"    -> sign the .pkg
#   APPLE_NOTARY_KEY_PATH, APPLE_NOTARY_KEY_ID, APPLE_NOTARY_ISSUER       -> notarytool + stapler
# Without them the binary is ad-hoc signed (Apple Silicon refuses unsigned
# arm64 code) and the .pkg is unsigned: fine for a lab Mac, not for a fleet.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

VERSION="" BIN_ARM64="" BIN_AMD64="" OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version)      VERSION="$2"; shift 2 ;;
    --binary-arm64) BIN_ARM64="$2"; shift 2 ;;
    --binary-amd64) BIN_AMD64="$2"; shift 2 ;;
    --out)          OUT="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$VERSION" ] || [ -z "$OUT" ] || { [ -z "$BIN_ARM64" ] && [ -z "$BIN_AMD64" ]; }; then
  echo "usage: $0 --version X.Y.Z --binary-arm64 PATH [--binary-amd64 PATH] --out DIR" >&2; exit 2
fi
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "bad version: $VERSION" >&2; exit 2; }
for t in pkgbuild productbuild codesign; do
  command -v "$t" >/dev/null 2>&1 || { echo "$t not found: build the .pkg on macOS" >&2; exit 1; }
done

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
P="$WORK/payload"

install -d "$P/Library/SecurityIQ/bin" "$P/Library/SecurityIQ/libexec" \
           "$P/Library/SecurityIQ/share/rules" "$P/Library/LaunchDaemons"
BIN="$P/Library/SecurityIQ/bin/securityiq-agent"
if [ -n "$BIN_ARM64" ] && [ -n "$BIN_AMD64" ]; then
  lipo -create -output "$BIN" "$BIN_ARM64" "$BIN_AMD64"
else
  install -m 0755 "${BIN_ARM64:-$BIN_AMD64}" "$BIN"
fi
chmod 0755 "$BIN"
install -m 0755 "$ROOT/packaging/common/securityiq-enrol" "$P/Library/SecurityIQ/libexec/securityiq-enrol"
install -m 0755 "$ROOT/packaging/common/apply-update"     "$P/Library/SecurityIQ/libexec/apply-update"
install -m 0755 "$ROOT/packaging/common/secure-dir"       "$P/Library/SecurityIQ/libexec/secure-dir"
install -m 0644 "$ROOT/agent/securityiq-agent/rules/baseline.json" "$P/Library/SecurityIQ/share/rules/baseline.json"
install -m 0644 "$HERE/com.securityiq.agent.plist"         "$P/Library/LaunchDaemons/com.securityiq.agent.plist"
install -m 0644 "$HERE/com.securityiq.agent.updater.plist" "$P/Library/LaunchDaemons/com.securityiq.agent.updater.plist"
plutil -lint "$P/Library/LaunchDaemons/"*.plist

# ── Code signature: hardened runtime + timestamp for notarisation ──────────
if [ -n "${APPLE_SIGNING_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp --identifier com.securityiq.agent \
           --sign "$APPLE_SIGNING_IDENTITY" "$BIN"
else
  echo "APPLE_SIGNING_IDENTITY not set: ad-hoc signing (not for fleet distribution)"
  codesign --force --identifier com.securityiq.agent --sign - "$BIN"
fi
codesign --verify --strict --verbose=2 "$BIN"

COMPONENT="$WORK/securityiq-agent-component.pkg"
pkgbuild --root "$P" --scripts "$HERE/scripts" \
         --identifier com.securityiq.agent --version "$VERSION" \
         --install-location / --ownership recommended "$COMPONENT"

PKG="$OUT/securityiq-agent-$VERSION.pkg"
if [ -n "${APPLE_INSTALLER_IDENTITY:-}" ]; then
  productbuild --package "$COMPONENT" --sign "$APPLE_INSTALLER_IDENTITY" --timestamp "$PKG"
else
  echo "APPLE_INSTALLER_IDENTITY not set: unsigned .pkg (Gatekeeper blocks it outside MDM)"
  productbuild --package "$COMPONENT" "$PKG"
fi

# ── Notarisation (needs a signed binary and a signed .pkg) ──────────────────
if [ -n "${APPLE_NOTARY_KEY_PATH:-}" ] && [ -n "${APPLE_INSTALLER_IDENTITY:-}" ] && [ -n "${APPLE_SIGNING_IDENTITY:-}" ]; then
  xcrun notarytool submit "$PKG" --key "$APPLE_NOTARY_KEY_PATH" \
        --key-id "$APPLE_NOTARY_KEY_ID" --issuer "$APPLE_NOTARY_ISSUER" --wait
  xcrun stapler staple "$PKG"
fi
echo "built $PKG"
