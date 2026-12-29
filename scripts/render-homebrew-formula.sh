#!/usr/bin/env bash
# Renders packaging/homebrew/chainrisk.rb.tmpl using a release tag and checksums.txt.
# Usage:
#   scripts/render-homebrew-formula.sh <version> <checksums.txt> [output-path]
# Example:
#   scripts/render-homebrew-formula.sh v0.8.0 checksums.txt Formula/chainrisk.rb

set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  echo "usage: $0 <vX.Y.Z> <checksums.txt> [output-path]" >&2
  exit 2
fi

RAW_VERSION="$1"
CHECKSUMS="$2"
OUT_PATH="${3:-}"
VERSION="${RAW_VERSION#v}"

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "error: invalid version '${RAW_VERSION}' (expected vX.Y.Z or X.Y.Z)" >&2
  exit 2
fi
if [ ! -f "$CHECKSUMS" ]; then
  echo "error: checksums file not found: ${CHECKSUMS}" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMPL="${SCRIPT_DIR}/../packaging/homebrew/chainrisk.rb.tmpl"
if [ ! -f "$TMPL" ]; then
  echo "error: template not found: ${TMPL}" >&2
  exit 1
fi

lookup_sha() {
  local artifact="chainrisk_${VERSION}_${1}.tar.gz"
  local sha
  sha="$(awk -v name="$artifact" '$2 == name {print $1}' "$CHECKSUMS")"
  if [[ ! "$sha" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: missing or invalid SHA-256 for ${artifact} in ${CHECKSUMS}" >&2
    exit 1
  fi
  printf '%s' "$sha"
}

DARWIN_ARM64="$(lookup_sha "darwin_arm64")"
DARWIN_AMD64="$(lookup_sha "darwin_amd64")"
LINUX_ARM64="$(lookup_sha "linux_arm64")"
LINUX_AMD64="$(lookup_sha "linux_amd64")"

RENDERED="$(sed \
  -e "s/{{VERSION}}/${VERSION}/g" \
  -e "s/{{SHA256_DARWIN_ARM64}}/${DARWIN_ARM64}/g" \
  -e "s/{{SHA256_DARWIN_AMD64}}/${DARWIN_AMD64}/g" \
  -e "s/{{SHA256_LINUX_ARM64}}/${LINUX_ARM64}/g" \
  -e "s/{{SHA256_LINUX_AMD64}}/${LINUX_AMD64}/g" \
  "$TMPL")"

if [ -n "$OUT_PATH" ]; then
  mkdir -p "$(dirname "$OUT_PATH")"
  printf '%s\n' "$RENDERED" > "$OUT_PATH"
else
  printf '%s\n' "$RENDERED"
fi
