#!/usr/bin/env bash
# Optional live smoke test using locally installed syft and/or trivy against this repository.
# Usage: scripts/smoke-live.sh [chainrisk-binary]

set -euo pipefail

BIN="${1:-chainrisk}"
if ! command -v "$BIN" >/dev/null 2>&1; then
  echo "error: chainrisk binary '$BIN' not found" >&2
  exit 1
fi

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

RAN=0
if command -v syft >/dev/null 2>&1; then
  echo "Running live Syft SPDX 2.3 smoke test..."
  syft . -o spdx-json="${TMPDIR}/syft.spdx.json" >/dev/null
  "$BIN" inspect "${TMPDIR}/syft.spdx.json" --format=json >/dev/null
  "$BIN" metrics "${TMPDIR}/syft.spdx.json" --no-color >/dev/null
  echo "OK: Syft SPDX 2.3 smoke test passed."
  RAN=1
else
  echo "SKIP: syft not installed."
fi

if command -v trivy >/dev/null 2>&1; then
  echo "Running live Trivy CycloneDX smoke test..."
  trivy fs --format cyclonedx --output "${TMPDIR}/trivy.cdx.json" . >/dev/null
  "$BIN" inspect "${TMPDIR}/trivy.cdx.json" --format=json >/dev/null
  "$BIN" metrics "${TMPDIR}/trivy.cdx.json" --no-color >/dev/null
  echo "OK: Trivy CycloneDX smoke test passed."
  RAN=1
else
  echo "SKIP: trivy not installed."
fi

if [ "$RAN" -eq 0 ]; then
  echo "Neither syft nor trivy installed; nothing to run."
fi
