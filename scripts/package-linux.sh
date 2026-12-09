#!/usr/bin/env bash
# Build the Linux release packages of the SecurityIQ agent with standard
# tools only: a .tar.gz always, a .deb when dpkg-deb exists, an .rpm when
# rpmbuild exists (CI builds the .rpm in a Fedora container).
#
#   scripts/package-linux.sh --version 1.2.3                    # amd64 and arm64, built with local Go
#   scripts/package-linux.sh --version 1.2.3 --arch amd64 \
#       --binary dist/agent/securityiq-agent-linux-amd64        # package a prebuilt binary
#
# Options:
#   --version X.Y.Z   required; stamped into the binary (AgentVersion) and the
#                     package version. Self-update needs the two to match.
#   --arch A          amd64 or arm64; repeatable; default both
#   --binary PATH     prebuilt binary (only with a single --arch)
#   --out DIR         output directory (default dist/packages, git-ignored)
#
# The file layout, hooks and modes are defined once in
# packaging/linux/build-packages.sh; this script only builds the binaries and
# calls it. Nothing built here is ever committed (CLAUDE.md rule 9).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="" BINARY="" OUT="$ROOT/dist/packages"
ARCHES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --arch)    ARCHES+=("$2"); shift 2 ;;
    --binary)  BINARY="$2"; shift 2 ;;
    --out)     OUT="$2"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: $0 --version X.Y.Z [--arch amd64|arm64]... [--binary PATH] [--out DIR]" >&2; exit 2; }
[ ${#ARCHES[@]} -gt 0 ] || ARCHES=(amd64 arm64)
if [ -n "$BINARY" ] && [ ${#ARCHES[@]} -ne 1 ]; then
  echo "--binary needs exactly one --arch" >&2; exit 2
fi

BIN_DIR="$(mktemp -d)"
trap 'rm -rf "$BIN_DIR"' EXIT

for arch in "${ARCHES[@]}"; do
  case "$arch" in amd64|arm64) ;; *) echo "unsupported arch: $arch" >&2; exit 2 ;; esac
  bin="$BINARY"
  if [ -z "$bin" ]; then
    command -v go >/dev/null 2>&1 || { echo "go not found; pass --binary" >&2; exit 1; }
    bin="$BIN_DIR/securityiq-agent-linux-$arch"
    echo "building linux/$arch $VERSION"
    (cd "$ROOT/agent/securityiq-agent" &&
      GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath \
        -ldflags "-s -w -X github.com/securityiq/agent/internal/collect.AgentVersion=$VERSION" \
        -o "$bin" ./cmd/agent)
  fi
  "$ROOT/packaging/linux/build-packages.sh" --version "$VERSION" --arch "$arch" --binary "$bin" --out "$OUT"
done

echo
echo "packages in $OUT:"
ls -l "$OUT"
