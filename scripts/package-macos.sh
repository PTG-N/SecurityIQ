#!/usr/bin/env bash
# Build the macOS installer package of the SecurityIQ agent.
#
# RUNS ON A MAC ONLY. It needs Apple's tools: pkgbuild, productbuild, lipo,
# codesign, plutil (all in Xcode Command Line Tools), and for a fleet build
# productsign/notarytool/stapler via the signing identities below. On Linux it
# stops with a message; CI runs it on a macos-latest runner.
#
#   scripts/package-macos.sh --version 1.2.3                 # builds both darwin binaries with local Go
#   scripts/package-macos.sh --version 1.2.3 \
#       --binary-arm64 PATH --binary-amd64 PATH              # package prebuilt binaries
#   scripts/package-macos.sh --version 1.2.3 --out DIR       # default dist/packages (git-ignored)
#
# Output: securityiq-agent-<version>.pkg with one universal binary, installing
#   /Library/SecurityIQ/bin/securityiq-agent
#   /Library/SecurityIQ/libexec/{securityiq-enrol,apply-update,secure-dir}
#   /Library/SecurityIQ/share/rules/baseline.json
#   /Library/LaunchDaemons/com.securityiq.agent.plist          (RunAtLoad, KeepAlive)
#   /Library/LaunchDaemons/com.securityiq.agent.updater.plist
# with preinstall (stop the daemons) and postinstall (permissions, state dir
# /Library/Application Support/SecurityIQ 0700, load the daemons, enrol from
# /Library/SecurityIQ/etc/enrol.env if the MDM placed it).
#
# Signing and notarisation (fleet builds) — read from the environment, which
# CI fills from repository secrets. NO SECRET IS EVER WRITTEN IN THIS FILE:
#   APPLE_SIGNING_IDENTITY    "Developer ID Application: <org> (TEAMID)"  codesign the binary (hardened runtime)
#   APPLE_INSTALLER_IDENTITY  "Developer ID Installer: <org> (TEAMID)"    sign the .pkg (productbuild --sign,
#                                                                         equivalent to productsign)
#   APPLE_NOTARY_KEY_PATH, APPLE_NOTARY_KEY_ID, APPLE_NOTARY_ISSUER        App Store Connect API key for
#                                                                         `xcrun notarytool submit --wait`,
#                                                                         then `xcrun stapler staple`
# The identities must already be in the login (or a temporary) keychain.
# Without them the binary is ad-hoc signed and the .pkg unsigned and not
# notarised: Gatekeeper blocks it outside an MDM, so it is for lab Macs only.
# An already-built unsigned .pkg can be signed later with
#   productsign --sign "Developer ID Installer: <org> (TEAMID)" in.pkg out.pkg
# followed by notarytool + stapler.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="" BIN_ARM64="" BIN_AMD64="" OUT="$ROOT/dist/packages"
while [ $# -gt 0 ]; do
  case "$1" in
    --version)      VERSION="$2"; shift 2 ;;
    --binary-arm64) BIN_ARM64="$2"; shift 2 ;;
    --binary-amd64) BIN_AMD64="$2"; shift 2 ;;
    --out)          OUT="$2"; shift 2 ;;
    -h|--help)      sed -n '2,40p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "usage: $0 --version X.Y.Z [--binary-arm64 PATH] [--binary-amd64 PATH] [--out DIR]" >&2; exit 2; }
if [ "$(uname -s)" != Darwin ]; then
  echo "package-macos.sh runs on macOS only (pkgbuild/productbuild/codesign are Apple tools)." >&2
  echo "On Linux, build the darwin binaries with scripts/build-agent.sh and package them on a Mac or in CI." >&2
  exit 1
fi

BIN_DIR="$(mktemp -d)"
trap 'rm -rf "$BIN_DIR"' EXIT
if [ -z "$BIN_ARM64" ] && [ -z "$BIN_AMD64" ]; then
  command -v go >/dev/null 2>&1 || { echo "go not found; pass --binary-arm64/--binary-amd64" >&2; exit 1; }
  for arch in arm64 amd64; do
    echo "building darwin/$arch $VERSION"
    (cd "$ROOT/agent/securityiq-agent" &&
      GOOS=darwin GOARCH="$arch" CGO_ENABLED=0 go build -trimpath \
        -ldflags "-s -w -X github.com/securityiq/agent/internal/collect.AgentVersion=$VERSION" \
        -o "$BIN_DIR/securityiq-agent-darwin-$arch" ./cmd/agent)
  done
  BIN_ARM64="$BIN_DIR/securityiq-agent-darwin-arm64"
  BIN_AMD64="$BIN_DIR/securityiq-agent-darwin-amd64"
fi

args=(--version "$VERSION" --out "$OUT")
[ -n "$BIN_ARM64" ] && args+=(--binary-arm64 "$BIN_ARM64")
[ -n "$BIN_AMD64" ] && args+=(--binary-amd64 "$BIN_AMD64")
"$ROOT/packaging/macos/build-pkg.sh" "${args[@]}"
