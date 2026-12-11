#!/usr/bin/env bash
# Build SecurityIQ agent binaries for every supported platform.
#
# Uses Docker so no local Go toolchain is required. Set USE_LOCAL_GO=1 to build
# with an installed Go instead.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/agent/securityiq-agent"
OUT="$ROOT/dist/agent"
# Release convention: VERSION is also the artefact version the control plane
# announces for self-update (apply-update checks `securityiq-agent version`).
VERSION="${VERSION:-0.1.0}"

mkdir -p "$OUT"

# POSIX-sh compatible build loop, so it runs unchanged inside alpine.
# The script is literal on purpose: the container's sh expands it.
# shellcheck disable=SC2016
BUILD_SCRIPT='
set -e
LDFLAGS="-s -w -X github.com/securityiq/agent/internal/collect.AgentVersion=__VERSION__"
for t in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
  goos="${t%/*}"; goarch="${t#*/}"
  name="securityiq-agent-${goos}-${goarch}"
  [ "$goos" = "windows" ] && name="${name}.exe"
  echo "  building ${goos}/${goarch}"
  GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 \
    go build -trimpath -ldflags "$LDFLAGS" -o "__OUT__/${name}" ./cmd/agent
done
'
BUILD_SCRIPT="${BUILD_SCRIPT//__VERSION__/$VERSION}"

if [ "${USE_LOCAL_GO:-0}" = "1" ]; then
  echo "building with local Go toolchain"
  cd "$SRC"
  eval "${BUILD_SCRIPT//__OUT__/$OUT}"
else
  echo "building with Docker (golang:1.24-alpine; go.mod needs Go 1.24)"
  docker run --rm -v "$SRC":/src -v "$OUT":/out -w /src golang:1.24-alpine \
    sh -c "${BUILD_SCRIPT//__OUT__//out}"
fi

# ── macOS code signing ──────────────────────────────────────────────────────
# Apple Silicon REFUSES to execute an unsigned arm64 binary — the process is
# SIGKILLed at exec with no useful error. Go's linker adds an ad-hoc signature
# automatically, but `-s -w` strips it back to an invalid state, so it must be
# re-applied here.
#
# Ad-hoc signing is enough for internal testing. FLEET DISTRIBUTION REQUIRES a
# Developer ID certificate plus notarization, or every Mac will quarantine the
# binary on download.
if [ "$(uname -s)" = "Darwin" ] && command -v codesign >/dev/null 2>&1; then
  echo ""
  for f in "$OUT"/securityiq-agent-darwin-*; do
    [ -f "$f" ] || continue
    if [ -n "${APPLE_SIGNING_IDENTITY:-}" ]; then
      echo "  signing $(basename "$f") with $APPLE_SIGNING_IDENTITY"
      codesign --force --options runtime --timestamp         --sign "$APPLE_SIGNING_IDENTITY" "$f"
    else
      echo "  ad-hoc signing $(basename "$f") (set APPLE_SIGNING_IDENTITY for a real cert)"
      codesign --force --sign - "$f"
    fi
  done
fi

echo ""
echo "binaries in dist/agent:"
for f in "$OUT"/*; do
  [ -f "$f" ] && printf '  %-44s %s\n' "${f##*/}" "$(du -h "$f" | cut -f1)"
done

# Checksums let a target machine verify it received the binary you built.
cd "$OUT"
if command -v shasum >/dev/null 2>&1; then
  shasum -a 256 securityiq-agent-* > SHA256SUMS
else
  sha256sum securityiq-agent-* > SHA256SUMS
fi
echo ""
echo "checksums written to dist/agent/SHA256SUMS"
