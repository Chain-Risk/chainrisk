#!/usr/bin/env bash
# Offline self-test suite for scripts/supervise-main.sh.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUPERVISE="${SCRIPT_DIR}/supervise-main.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

assert_contains() {
  local file="$1" needle="$2" label="$3"
  if ! grep -Fq -- "$needle" "$file"; then
    echo "FAIL: ${label} (expected '${needle}' in ${file})" >&2
    cat "$file" >&2
    exit 1
  fi
}

assert_eq() {
  local got="$1" want="$2" label="$3"
  if [ "$got" != "$want" ]; then
    echo "FAIL: ${label} (got '${got}', want '${want}')" >&2
    exit 1
  fi
}

# Fixture 1: Repo with EOL Go, deprecated code, workflow SHA drift, and os/exec violation.
FIX1="${TMP}/dirty-repo"
mkdir -p "${FIX1}/cmd/app" "${FIX1}/.github/workflows" "${FIX1}/mockbin"
cat > "${FIX1}/go.mod" <<'EOF'
module example.com/dirty

go 1.24.3
EOF
cat > "${FIX1}/Dockerfile" <<'EOF'
FROM golang:1.24-alpine AS build
EOF
cat > "${FIX1}/cmd/app/main.go" <<'EOF'
package main

import (
	"io/ioutil"
	"math/rand"
	"os/exec"
)

func main() {
	_, _ = ioutil.ReadAll(nil)
	rand.Seed(1)
	_ = exec.Command("true")
}
EOF
cat > "${FIX1}/.github/workflows/a.yml" <<'EOF'
steps:
  - uses: sigstore/cosign-installer@398d4b0eeef1380460a10c8013a76f728fb906ac # v3
  - uses: actions/checkout@main
EOF
cat > "${FIX1}/.github/workflows/b.yml" <<'EOF'
steps:
  - uses: sigstore/cosign-installer@3454372f43399081ed03b604cb2d021dabca52bb # v3.8.2
EOF
cat > "${FIX1}/CHANGELOG.md" <<'EOF'
# Changelog

## v1.0.0 (2026-12-30)
- Initial release.
EOF

# Mock Antigravity CLI (`agy`).
cat > "${FIX1}/mockbin/agy" <<'EOF'
#!/usr/bin/env bash
if [ "$1" != "-p" ]; then
  echo "expected -p flag" >&2
  exit 2
fi
echo "- Upgraded Go directive to 1.27 and replaced ioutil.ReadAll with io.ReadAll."
echo "- Unified sigstore/cosign-installer SHA pin across workflows."
EOF
chmod +x "${FIX1}/mockbin/agy"

# 1a. Run with --dry-run and no agy -> CHANGELOG untouched, status skipped-no-cli.
PATH="/usr/bin:/bin" AGY_BIN="nonexistent-agy-bin" \
  bash "$SUPERVISE" --repo-root="$FIX1" --report-dir="${FIX1}/rep1" \
  --date=2027-01-01 --offline --skip-tests --dry-run --soft-fail >/dev/null

if grep -q "Supervisor Bot" "${FIX1}/CHANGELOG.md"; then
  echo "FAIL: --dry-run must not edit CHANGELOG.md" >&2
  exit 1
fi
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["antigravity_status"])' "${FIX1}/rep1/supervisor-report.json")" "skipped-no-cli" "no-cli status"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tests_passed"])' "${FIX1}/rep1/supervisor-report.json")" "False" "os/exec invariant detected"
assert_contains "${FIX1}/rep1/supervisor-summary.md" "go.mod" "EOL go.mod detected"
assert_contains "${FIX1}/rep1/supervisor-summary.md" "Dockerfile" "EOL Dockerfile detected"
assert_contains "${FIX1}/rep1/supervisor-summary.md" "io/ioutil" "deprecated io/ioutil detected"
assert_contains "${FIX1}/rep1/supervisor-summary.md" "rand.Seed" "deprecated rand.Seed detected"
assert_contains "${FIX1}/rep1/supervisor-summary.md" "sigstore/cosign-installer" "workflow drift detected"
assert_contains "${FIX1}/rep1/supervisor-summary.md" "actions/checkout@main" "floating ref detected"
assert_contains "${FIX1}/rep1/supervisor-summary.md" "Ready-to-Paste Antigravity Prompt" "ready-to-paste prompt generated"

# 1b. Run with mock agy + no auth -> skipped-no-auth.
AGY_BIN="${FIX1}/mockbin/agy" env -u GEMINI_API_KEY -u ANTIGRAVITY_FORCE_AUTH HOME="${TMP}/emptyhome" \
  bash "$SUPERVISE" --repo-root="$FIX1" --report-dir="${FIX1}/rep2" \
  --date=2027-01-01 --offline --skip-tests --no-changelog --soft-fail >/dev/null
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["antigravity_status"])' "${FIX1}/rep2/supervisor-report.json")" "skipped-no-auth" "no-auth status"

# 1c. Run twice with mock agy + GEMINI_API_KEY -> called and CHANGELOG updated idempotently.
for _ in 1 2; do
  AGY_BIN="${FIX1}/mockbin/agy" GEMINI_API_KEY="test-key" \
    bash "$SUPERVISE" --repo-root="$FIX1" --report-dir="${FIX1}/rep3" \
    --date=2027-01-01 --offline --skip-tests --soft-fail >/dev/null
done
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["antigravity_status"])' "${FIX1}/rep3/supervisor-report.json")" "called" "mock agy called"
assert_eq "$(grep -c '^### Supervisor Bot (2027-01-01)$' "${FIX1}/CHANGELOG.md")" "1" "idempotent changelog heading"
assert_contains "${FIX1}/CHANGELOG.md" "Upgraded Go directive to 1.27" "antigravity summary added to changelog"

# Fixture 2: Clean repo -> 0 findings, CHANGELOG untouched.
FIX2="${TMP}/clean-repo"
mkdir -p "${FIX2}/cmd/app" "${FIX2}/.github/workflows"
cat > "${FIX2}/go.mod" <<'EOF'
module example.com/clean

go 1.27.5
EOF
cat > "${FIX2}/Dockerfile" <<'EOF'
FROM golang:1.27-alpine AS build
EOF
cat > "${FIX2}/cmd/app/main.go" <<'EOF'
package main

func main() {}
EOF
cat > "${FIX2}/.github/workflows/ci.yml" <<'EOF'
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
EOF
cat > "${FIX2}/CHANGELOG.md" <<'EOF'
# Changelog

## v1.0.0 (2026-12-30)
- Initial release.
EOF

AGY_BIN="${FIX1}/mockbin/agy" GEMINI_API_KEY="test-key" \
  bash "$SUPERVISE" --repo-root="$FIX2" --report-dir="${FIX2}/rep" \
  --date=2027-01-01 --offline --skip-tests >/dev/null

assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["finding_count"])' "${FIX2}/rep/supervisor-report.json")" "0" "clean repo 0 findings"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["antigravity_status"])' "${FIX2}/rep/supervisor-report.json")" "skipped-clean" "clean repo skips agy"
if grep -q "Supervisor Bot" "${FIX2}/CHANGELOG.md"; then
  echo "FAIL: clean repo must not edit CHANGELOG.md" >&2
  exit 1
fi

echo "OK: all supervise-main.sh self-tests passed."
