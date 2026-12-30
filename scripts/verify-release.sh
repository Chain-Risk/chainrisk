#!/usr/bin/env bash
# Verifies a ChainRisk GitHub release archive using keyless Cosign and SHA-256.
# Usage:
#   scripts/verify-release.sh [version|latest] [archive-path]
# Examples:
#   scripts/verify-release.sh v0.8.0
#   scripts/verify-release.sh latest ./chainrisk_0.8.0_linux_amd64.tar.gz

set -euo pipefail

REPO="${CHAINRISK_REPO:-Chain-Risk/chainrisk}"
VERSION="${1:-latest}"
ARCHIVE_PATH="${2:-}"

if ! command -v cosign >/dev/null 2>&1; then
  echo "error: cosign is required (https://docs.sigstore.dev/cosign/system_config/installation/)" >&2
  exit 1
fi

if [ "$VERSION" = "latest" ]; then
  if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
    echo "error: curl and jq are required to resolve 'latest'" >&2
    exit 1
  fi
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | jq -r '.tag_name')"
fi

if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "error: invalid version tag '${VERSION}' (expected vX.Y.Z)" >&2
  exit 2
fi

BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
IDENTITY="https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${VERSION}"
ISSUER="https://token.actions.githubusercontent.com"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading checksums and Cosign signature bundle for ${REPO}@${VERSION}..."
curl -fsSL -o "${TMPDIR}/checksums.txt" "${BASE_URL}/checksums.txt"
curl -fsSL -o "${TMPDIR}/checksums.txt.sig" "${BASE_URL}/checksums.txt.sig"
curl -fsSL -o "${TMPDIR}/checksums.txt.pem" "${BASE_URL}/checksums.txt.pem"

echo "Verifying keyless Cosign signature..."
cosign verify-blob \
  --certificate "${TMPDIR}/checksums.txt.pem" \
  --signature "${TMPDIR}/checksums.txt.sig" \
  --certificate-identity-regexp "^${IDENTITY}$" \
  --certificate-oidc-issuer "${ISSUER}" \
  "${TMPDIR}/checksums.txt"

if [ -n "$ARCHIVE_PATH" ]; then
  if [ ! -f "$ARCHIVE_PATH" ]; then
    echo "error: archive not found: ${ARCHIVE_PATH}" >&2
    exit 1
  fi
  BASENAME="$(basename "$ARCHIVE_PATH")"
  EXPECTED="$(awk -v name="$BASENAME" '$2 == name {print $1}' "${TMPDIR}/checksums.txt")"
  if [ -z "$EXPECTED" ]; then
    echo "error: '${BASENAME}' not found in checksums.txt for ${VERSION}" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "$ARCHIVE_PATH" | awk '{print $1}')"
  else
    ACTUAL="$(shasum -a 256 "$ARCHIVE_PATH" | awk '{print $1}')"
  fi
  if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "error: SHA-256 mismatch for ${BASENAME} (expected ${EXPECTED}, got ${ACTUAL})" >&2
    exit 1
  fi
  echo "OK: ${BASENAME} matches verified SHA-256 (${ACTUAL})."
else
  echo "OK: checksums.txt signature verified for ${REPO}@${VERSION}."
fi
