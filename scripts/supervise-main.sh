#!/usr/bin/env bash
# Antigravity Supervisor Bot for ChainRisk main branch health.
#
# Runs repo invariants, Go tests/vet/build, deprecation & version-drift scans,
# optionally invokes Antigravity CLI (`agy -p`) in headless mode to analyze
# findings (and optionally apply fixes when --apply-fixes is passed), writes
# structured JSON/Markdown reports, and updates CHANGELOG.md idempotently.
#
# Usage:
#   scripts/supervise-main.sh [options]
#
# Options:
#   --repo-root=<dir>         Repository root (default: git root or cwd)
#   --report-dir=<dir>        Output directory for reports (default: .supervisor-report)
#   --date=<YYYY-MM-DD>       Override report/changelog date (default: UTC today)
#   --go-min-supported=<M.N>  Fallback minimum supported Go minor (default: 1.26)
#   --offline                 Skip live Go release lookup (go.dev/dl/?mode=json)
#   --skip-tests              Skip go mod verify/gofmt/vet/test/build steps
#   --dry-run                 Report only; do not edit CHANGELOG.md or apply fixes
#   --no-changelog            Do not edit CHANGELOG.md
#   --no-antigravity          Skip calling Antigravity CLI (`agy`)
#   --apply-fixes             Allow Antigravity CLI to edit workspace, then re-verify tests
#   --soft-fail               Exit 0 even when tests/invariants fail (for PR-creating CI jobs)
#   -h, --help                Show this help text
#
# Environment variables:
#   AGY_BIN                   Antigravity CLI binary (default: agy)
#   ANTIGRAVITY_ENABLED       Set to "false" to disable Antigravity calls
#   ANTIGRAVITY_MODEL         Optional model passed to `agy --model`
#   ANTIGRAVITY_AUTH_MODE     "auto" (default), "api-key", or "cached"
#   GEMINI_API_KEY            API key used by headless `agy -p` when configured

set -euo pipefail

REPO_ROOT=""
REPORT_DIR=".supervisor-report"
RUN_DATE="$(date -u +%Y-%m-%d)"
GO_MIN_SUPPORTED="1.26"
OFFLINE=0
SKIP_TESTS=0
DRY_RUN=0
UPDATE_CHANGELOG=1
CALL_ANTIGRAVITY=1
APPLY_FIXES=0
SOFT_FAIL=0
AGY_BIN="${AGY_BIN:-agy}"

if [ "${ANTIGRAVITY_ENABLED:-true}" = "false" ]; then
  CALL_ANTIGRAVITY=0
fi

usage() {
  sed -n '2,32p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

for arg in "$@"; do
  case "$arg" in
    --repo-root=*) REPO_ROOT="${arg#*=}" ;;
    --report-dir=*) REPORT_DIR="${arg#*=}" ;;
    --date=*) RUN_DATE="${arg#*=}" ;;
    --go-min-supported=*) GO_MIN_SUPPORTED="${arg#*=}" ;;
    --offline) OFFLINE=1 ;;
    --skip-tests) SKIP_TESTS=1 ;;
    --dry-run) DRY_RUN=1; UPDATE_CHANGELOG=0; APPLY_FIXES=0 ;;
    --no-changelog) UPDATE_CHANGELOG=0 ;;
    --no-antigravity) CALL_ANTIGRAVITY=0 ;;
    --apply-fixes) APPLY_FIXES=1 ;;
    --soft-fail) SOFT_FAIL=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$REPO_ROOT" ]; then
  if git rev-parse --show-toplevel >/dev/null 2>&1; then
    REPO_ROOT="$(git rev-parse --show-toplevel)"
  else
    REPO_ROOT="$(pwd)"
  fi
fi

REPO_ROOT="$(cd "$REPO_ROOT" && pwd)"
if [[ "$REPORT_DIR" != /* ]]; then
  REPORT_DIR="${REPO_ROOT}/${REPORT_DIR}"
fi
mkdir -p "$REPORT_DIR"

if [[ ! "$RUN_DATE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
  echo "error: invalid --date '${RUN_DATE}' (expected YYYY-MM-DD)" >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required by supervise-main.sh" >&2
  exit 1
fi

WORK_LOG_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_LOG_DIR"' EXIT

TESTS_PASSED=1
TEST_FAILURES_FILE="${WORK_LOG_DIR}/test_failures.txt"
: > "$TEST_FAILURES_FILE"

run_check() {
  local name="$1"
  shift
  local logfile="${WORK_LOG_DIR}/check.log"
  if (cd "$REPO_ROOT" && "$@") >"$logfile" 2>&1; then
    echo "[PASS] ${name}"
    return 0
  else
    TESTS_PASSED=0
    echo "[FAIL] ${name}"
    {
      echo "### ${name}"
      tail -n 60 "$logfile"
      echo ""
    } >> "$TEST_FAILURES_FILE"
    return 1
  fi
}

echo "==> ChainRisk Supervisor Bot (${RUN_DATE})"
echo "    repo: ${REPO_ROOT}"

# 1. Hard repository invariants (matching CI smoke-e2e).
if [ -f "${REPO_ROOT}/go.sum" ] && [ -s "${REPO_ROOT}/go.sum" ]; then
  run_check "invariant: empty go.sum" false || true
else
  echo "[PASS] invariant: empty go.sum"
fi

if [ -d "${REPO_ROOT}/cmd" ] || [ -d "${REPO_ROOT}/internal" ]; then
  scan_dirs=()
  [ -d "${REPO_ROOT}/cmd" ] && scan_dirs+=("cmd")
  [ -d "${REPO_ROOT}/internal" ] && scan_dirs+=("internal")
  run_check "invariant: no os/exec in cmd/internal" bash -c "! grep -rn '\"os/exec\"' ${scan_dirs[*]}" || true
  run_check "invariant: no net/http in cmd/internal" bash -c "! grep -rn '\"net/http\"' ${scan_dirs[*]}" || true
fi

# 2. Go tests, vet, format, static build, and optional linters/vulncheck.
if [ "$SKIP_TESTS" -eq 0 ] && [ -f "${REPO_ROOT}/go.mod" ]; then
  run_check "go mod verify" go mod verify || true
  run_check "gofmt clean" bash -c 'files=$(gofmt -l .); [ -z "$files" ] || { echo "$files"; exit 1; }' || true
  run_check "go vet ./..." go vet ./... || true
  run_check "go test -race -cover ./..." go test -race -cover ./... || true
  run_check "CGO_ENABLED=0 go build ./..." env CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./... || true

  if command -v golangci-lint >/dev/null 2>&1; then
    run_check "golangci-lint run" golangci-lint run || true
  fi
  if command -v govulncheck >/dev/null 2>&1; then
    run_check "govulncheck ./..." govulncheck ./... || true
  fi
else
  echo "[SKIP] Go test suite (--skip-tests or no go.mod)"
fi

# 3. Deterministic deprecation & version-drift scan.
LATEST_GO_MINOR=""
SUPPORTED_GO_MIN="$GO_MIN_SUPPORTED"
GO_SOURCE="fallback"
if [ "$OFFLINE" -eq 0 ] && command -v curl >/dev/null 2>&1; then
  GO_JSON_FILE="${WORK_LOG_DIR}/go_releases.json"
  if curl -fsSL --max-time 8 "https://go.dev/dl/?mode=json" -o "$GO_JSON_FILE" 2>/dev/null; then
    PARSED_GO="$(python3 - "$GO_JSON_FILE" <<'PY'
import json, re, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
minors = []
for item in data:
    if not item.get("stable"):
        continue
    m = re.match(r"^go(\d+)\.(\d+)(?:\.\d+)?$", item.get("version", ""))
    if m:
        pair = (int(m.group(1)), int(m.group(2)))
        if pair not in minors:
            minors.append(pair)
minors.sort(reverse=True)
if len(minors) >= 2:
    print(f"{minors[0][0]}.{minors[0][1]} {minors[1][0]}.{minors[1][1]}")
elif len(minors) == 1:
    print(f"{minors[0][0]}.{minors[0][1]} {minors[0][0]}.{minors[0][1]}")
PY
    )" || true
    if [ -n "$PARSED_GO" ]; then
      LATEST_GO_MINOR="${PARSED_GO%% *}"
      SUPPORTED_GO_MIN="${PARSED_GO##* }"
      GO_SOURCE="go.dev"
    fi
  fi
fi

FINDINGS_JSON="${REPORT_DIR}/supervisor-findings.json"
python3 - "$REPO_ROOT" "$SUPPORTED_GO_MIN" "$LATEST_GO_MINOR" "$GO_SOURCE" "$FINDINGS_JSON" <<'PY'
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

repo = Path(sys.argv[1])
min_supported_str = sys.argv[2]
latest_str = sys.argv[3]
go_source = sys.argv[4]
out_path = Path(sys.argv[5])

def parse_minor(v: str):
    m = re.match(r"^(\d+)\.(\d+)", v.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)))

min_supported = parse_minor(min_supported_str)
findings = []

def add_finding(category, severity, file_rel, line_no, message, fix):
    findings.append({
        "category": category,
        "severity": severity,
        "file": file_rel,
        "line": line_no,
        "message": message,
        "fix": fix,
    })

# 3a. Check go.mod Go directive.
gomod = repo / "go.mod"
if gomod.is_file() and min_supported:
    for idx, raw in enumerate(gomod.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = re.match(r"^\s*go\s+(\d+\.\d+(?:\.\d+)?)\s*$", raw)
        if m:
            ver = m.group(1)
            pair = parse_minor(ver)
            if pair and pair < min_supported:
                target = latest_str or min_supported_str
                add_finding(
                    "eol-version",
                    "high",
                    "go.mod",
                    idx,
                    f"Go directive '{ver}' is below supported release line '{min_supported_str}' (source: {go_source}).",
                    f"Upgrade go.mod directive to supported Go {target}.x and update Dockerfile.",
                )

# 3b. Check Dockerfile golang base image.
dockerfile = repo / "Dockerfile"
if dockerfile.is_file() and min_supported:
    for idx, raw in enumerate(dockerfile.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = re.match(r"^\s*FROM\s+golang:(\d+\.\d+(?:\.\d+)?)", raw, re.IGNORECASE)
        if m:
            ver = m.group(1)
            pair = parse_minor(ver)
            if pair and pair < min_supported:
                target = latest_str or min_supported_str
                add_finding(
                    "eol-version",
                    "high",
                    "Dockerfile",
                    idx,
                    f"Base image 'golang:{ver}' is below supported release line '{min_supported_str}' (source: {go_source}).",
                    f"Update Dockerfile FROM line to golang:{target}-alpine.",
                )

# 3c. Check deprecated Go code patterns in .go files.
deprecated_patterns = [
    (re.compile(r'"io/ioutil"'), "io/ioutil is deprecated since Go 1.16", "Replace with os and io package equivalents."),
    (re.compile(r'\bioutil\.'), "ioutil.* call is deprecated since Go 1.16", "Replace with os.ReadFile / os.WriteFile / io.ReadAll / io.Discard."),
    (re.compile(r'\brand\.Seed\s*\('), "math/rand.Seed is deprecated since Go 1.20", "Remove rand.Seed call or use math/rand/v2."),
    (re.compile(r'\bos\.SEEK_(?:SET|CUR|END)\b'), "os.SEEK_* constants are deprecated", "Replace with io.SeekStart / io.SeekCurrent / io.SeekEnd."),
    (re.compile(r'\bfilepath\.HasPrefix\s*\('), "filepath.HasPrefix is deprecated", "Use strings.HasPrefix or filepath.Rel."),
    (re.compile(r'\b(?:strings|bytes)\.Title\s*\('), "strings.Title / bytes.Title is deprecated since Go 1.18", "Replace with proper case mapping or ASCII helper."),
    (re.compile(r'\bx509\.(?:Encrypt|Decrypt)PEMBlock\b'), "x509 PEM encryption helpers are deprecated", "Use modern authenticated encryption formats."),
    (re.compile(r'\bDeprecated:'), "Deprecated symbol marker found", "Review deprecation notice and schedule removal or migration."),
]

skip_dirs = {".git", ".supervisor-report", "testdata", "vendor"}
for root, dirs, files in os.walk(repo):
    dirs[:] = [d for d in dirs if d not in skip_dirs]
    for fn in sorted(files):
        if not fn.endswith(".go"):
            continue
        p = Path(root) / fn
        rel = p.relative_to(repo).as_posix()
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            # Skip single-line comments except explicit Deprecated: notices.
            is_comment = stripped.startswith("//")
            for pat, msg, fix in deprecated_patterns:
                if pat.pattern == r'\bDeprecated:':
                    if is_comment and pat.search(line):
                        add_finding("deprecated-code", "medium", rel, idx, msg, fix)
                elif not is_comment and pat.search(line):
                    add_finding("deprecated-code", "medium", rel, idx, msg, fix)

# 3d. Check GitHub Actions SHA/version drift and unpinned refs.
wf_dir = repo / ".github" / "workflows"
action_refs = defaultdict(list)
if wf_dir.is_dir():
    for wf in sorted(wf_dir.glob("*.y*ml")):
        rel = wf.relative_to(repo).as_posix()
        for idx, raw in enumerate(wf.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            m = re.match(r"^\s*(?:-\s*)?uses:\s*([^@\s]+)@([^\s#]+)(?:\s*#\s*(.*))?$", raw)
            if not m:
                continue
            action, ref, comment = m.group(1), m.group(2), (m.group(3) or "").strip()
            if action.startswith("./"):
                continue
            if ref in {"main", "master", "HEAD"} or not re.match(r"^[0-9a-f]{40}$", ref):
                add_finding(
                    "workflow-pin",
                    "medium",
                    rel,
                    idx,
                    f"Action '{action}@{ref}' is not pinned to a full 40-char commit SHA.",
                    f"Pin '{action}' to a verified commit SHA with a version comment.",
                )
            action_refs[action].append((rel, idx, ref, comment))

for action, uses in sorted(action_refs.items()):
    distinct_refs = sorted({u[2] for u in uses})
    if len(distinct_refs) > 1:
        locs = ", ".join(f"{u[0]}:{u[1]} ({u[2][:7]}{' ' + u[3] if u[3] else ''})" for u in uses)
        add_finding(
            "version-drift",
            "medium",
            uses[0][0],
            uses[0][1],
            f"Action '{action}' uses inconsistent pins across workflows: {locs}.",
            f"Standardize '{action}' on a single SHA-pinned version across all workflows.",
        )

out_path.write_text(json.dumps({
    "go_min_supported": min_supported_str,
    "go_latest_minor": latest_str,
    "go_source": go_source,
    "findings": findings,
}, indent=2) + "\n", encoding="utf-8")
PY

# 4. Optionally call Antigravity CLI (`agy -p`) in headless mode.
AGY_STATUS="disabled"
AGY_RESPONSE_FILE="${REPORT_DIR}/antigravity-response.md"
: > "$AGY_RESPONSE_FILE"
FIXES_APPLIED=0

FINDING_COUNT="$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["findings"]))' "$FINDINGS_JSON")"
NEEDS_AGY=0
if [ "$TESTS_PASSED" -eq 0 ] || [ "$FINDING_COUNT" -gt 0 ]; then
  NEEDS_AGY=1
fi

if [ "$CALL_ANTIGRAVITY" -eq 1 ] && [ "$NEEDS_AGY" -eq 1 ]; then
  if ! command -v "$AGY_BIN" >/dev/null 2>&1; then
    AGY_STATUS="skipped-no-cli"
    echo "[SKIP] Antigravity CLI '${AGY_BIN}' not found on PATH"
  else
    AUTH_MODE="${ANTIGRAVITY_AUTH_MODE:-auto}"
    HAS_AUTH=0
    case "$AUTH_MODE" in
      api-key) [ -n "${GEMINI_API_KEY:-}" ] && HAS_AUTH=1 ;;
      cached) HAS_AUTH=1 ;;
      auto)
        if [ -n "${GEMINI_API_KEY:-}" ] || [ "${ANTIGRAVITY_FORCE_AUTH:-0}" = "1" ] || [ -f "${HOME}/.antigravity/credentials.json" ] || [ -f "${HOME}/.config/antigravity/credentials.json" ]; then
          HAS_AUTH=1
        fi
        ;;
    esac
    if [ "$HAS_AUTH" -eq 0 ]; then
      AGY_STATUS="skipped-no-auth"
      echo "[SKIP] Antigravity credentials not configured (set GEMINI_API_KEY or ANTIGRAVITY_AUTH_MODE=cached)"
    else
      PROMPT_FILE="${WORK_LOG_DIR}/agy_prompt.txt"
      {
        echo "You are the ChainRisk CI Supervisor Bot inspecting repository '${REPO_ROOT}' on ${RUN_DATE}."
        echo "Hard invariants: zero external Go runtime deps (go.sum empty), no os/exec or net/http in cmd/ or internal/, DCO commits, minimal focused changes."
        echo ""
        echo "Tests passed: ${TESTS_PASSED}"
        if [ -s "$TEST_FAILURES_FILE" ]; then
          echo "=== TEST / INVARIANT FAILURES ==="
          cat "$TEST_FAILURES_FILE"
        fi
        echo "=== DEPRECATION & VERSION FINDINGS JSON ==="
        cat "$FINDINGS_JSON"
        echo ""
        if [ "$APPLY_FIXES" -eq 1 ] && [ "$DRY_RUN" -eq 0 ]; then
          echo "Apply only safe, minimal, verified fixes in the workspace (do not break go.sum or offline invariants)."
          echo "Then output concise Markdown bullet points summarizing each finding and fix applied (ready for CHANGELOG.md)."
        else
          echo "Do not edit files. Output concise Markdown bullet points summarizing root causes and recommended minimal fixes (ready for CHANGELOG.md)."
        fi
      } > "$PROMPT_FILE"

      PROMPT_TEXT="$(cat "$PROMPT_FILE")"
      AGY_ARGS=(-p "$PROMPT_TEXT" --output-format text)
      if [ -n "${ANTIGRAVITY_MODEL:-}" ]; then
        AGY_ARGS+=(--model "$ANTIGRAVITY_MODEL")
      fi

      echo "[INFO] Calling Antigravity CLI (${AGY_BIN} -p ...)"
      BEFORE_DIFF="$(cd "$REPO_ROOT" && git status --porcelain 2>/dev/null || true)"
      if (cd "$REPO_ROOT" && "$AGY_BIN" "${AGY_ARGS[@]}") >"$AGY_RESPONSE_FILE" 2>"${WORK_LOG_DIR}/agy_stderr.log"; then
        AGY_STATUS="called"
        if [ "$APPLY_FIXES" -eq 1 ] && [ "$DRY_RUN" -eq 0 ]; then
          AFTER_DIFF="$(cd "$REPO_ROOT" && git status --porcelain 2>/dev/null || true)"
          if [ "$AFTER_DIFF" != "$BEFORE_DIFF" ]; then
            if (cd "$REPO_ROOT" && go vet ./... && go test -race ./... && CGO_ENABLED=0 go build ./...) >"${WORK_LOG_DIR}/verify.log" 2>&1; then
              AGY_STATUS="called-with-fixes"
              FIXES_APPLIED=1
              echo "[PASS] Verified Antigravity fixes pass vet, test -race, and build"
            else
              AGY_STATUS="fixes-reverted-test-fail"
              echo "[WARN] Antigravity edits failed verification; reverting tracked changes"
              (cd "$REPO_ROOT" && git checkout -- . && git clean -fd) || true
            fi
          fi
        fi
      else
        AGY_STATUS="failed"
        echo "[WARN] Antigravity CLI exited non-zero; see stderr log"
        tail -n 20 "${WORK_LOG_DIR}/agy_stderr.log" >&2 || true
      fi
    fi
  fi
elif [ "$CALL_ANTIGRAVITY" -eq 1 ] && [ "$NEEDS_AGY" -eq 0 ]; then
  AGY_STATUS="skipped-clean"
fi

# 5. Build consolidated JSON report & Markdown summary.
REPORT_JSON="${REPORT_DIR}/supervisor-report.json"
SUMMARY_MD="${REPORT_DIR}/supervisor-summary.md"

python3 - "$RUN_DATE" "$TESTS_PASSED" "$AGY_STATUS" "$FIXES_APPLIED" "$FINDINGS_JSON" "$TEST_FAILURES_FILE" "$AGY_RESPONSE_FILE" "$REPORT_JSON" "$SUMMARY_MD" <<'PY'
import json
import sys
from pathlib import Path

run_date = sys.argv[1]
tests_passed = sys.argv[2] == "1"
agy_status = sys.argv[3]
fixes_applied = sys.argv[4] == "1"
findings_data = json.loads(Path(sys.argv[5]).read_text(encoding="utf-8"))
test_failures = Path(sys.argv[6]).read_text(encoding="utf-8").strip()
agy_response = Path(sys.argv[7]).read_text(encoding="utf-8").strip()
report_json = Path(sys.argv[8])
summary_md = Path(sys.argv[9])

findings = findings_data["findings"]
report = {
    "date": run_date,
    "tests_passed": tests_passed,
    "antigravity_status": agy_status,
    "fixes_applied": fixes_applied,
    "go_min_supported": findings_data["go_min_supported"],
    "go_latest_minor": findings_data["go_latest_minor"],
    "go_source": findings_data["go_source"],
    "finding_count": len(findings),
    "findings": findings,
    "test_failures": test_failures,
    "antigravity_summary": agy_response,
}
report_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

lines = [
    f"## ChainRisk Supervisor Bot Report ({run_date})",
    "",
    f"- **Tests & Invariants:** {'PASS' if tests_passed else 'FAIL'}",
    f"- **Findings Detected:** {len(findings)}",
    f"- **Go Supported Line:** `>= {findings_data['go_min_supported']}` (source: `{findings_data['go_source']}`)",
    f"- **Antigravity Status:** `{agy_status}`",
    f"- **Verified Fixes Applied:** {'yes' if fixes_applied else 'no'}",
    "",
]
if not tests_passed and test_failures:
    lines += ["### Failed Checks", "", test_failures, ""]
if findings:
    lines += ["### Deprecation & Version Findings", ""]
    for f in findings:
        lines.append(
            f"- **[{f['severity'].upper()}] `{f['category']}`** (`{f['file']}:{f['line']}`): "
            f"{f['message']} *Suggested fix:* {f['fix']}"
        )
    lines.append("")
if agy_response:
    lines += ["### Antigravity Analysis & Proposed Fixes", "", agy_response, ""]

if (not tests_passed) or findings:
    prompt_lines = [
        f"ChainRisk Supervisor Bot ({run_date}) found the following on `main` (tracking #30):",
        "",
    ]
    if not tests_passed:
        prompt_lines.append("- Some tests or hard invariants failed on `main`. Please diagnose and fix them first.")
    for f in findings:
        prompt_lines.append(f"- [{f['severity'].upper()}] `{f['file']}:{f['line']}` ({f['category']}): {f['message']} Suggested fix: {f['fix']}")
    prompt_lines += [
        "",
        "Please create a focused branch from `main`, implement the minimal verified fixes respecting zero external Go deps (`go.sum` empty), no `os/exec`/`net/http` in `cmd/` or `internal/`, update `CHANGELOG.md`, run tests, sign commits with `-s`, and open a PR to `main`.",
    ]
    lines += [
        "### Ready-to-Paste Antigravity Prompt",
        "",
        "```text",
        "\n".join(prompt_lines),
        "```",
        "",
    ]

summary_md.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
PY

# 6. Idempotently update CHANGELOG.md when there are findings, failures, or applied fixes.
CHANGELOG_PATH="${REPO_ROOT}/CHANGELOG.md"
if [ "$UPDATE_CHANGELOG" -eq 1 ] && [ -f "$CHANGELOG_PATH" ] && { [ "$NEEDS_AGY" -eq 1 ] || [ "$FIXES_APPLIED" -eq 1 ]; }; then
  python3 - "$CHANGELOG_PATH" "$REPORT_JSON" <<'PY'
import json
import re
import sys
from pathlib import Path

cl_path = Path(sys.argv[1])
report = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

run_date = report["date"]
block_heading = f"### Supervisor Bot ({run_date})"

bullets = [block_heading]
status_str = "PASS" if report["tests_passed"] else "FAIL"
bullets.append(
    f"- **Automated health check (`main`):** tests/invariants `{status_str}`, "
    f"`{report['finding_count']}` deprecation/version finding(s), Antigravity status `{report['antigravity_status']}`."
)
for f in report["findings"]:
    bullets.append(
        f"- **`{f['category']}` (`{f['file']}:{f['line']}`):** {f['message']} Fix: {f['fix']}"
    )
if report["antigravity_summary"]:
    for ln in report["antigravity_summary"].splitlines():
        s = ln.strip()
        if not s:
            continue
        if s.startswith("- ") or s.startswith("* "):
            bullets.append(s)
        else:
            bullets.append(f"- **Antigravity:** {s}")

new_block = "\n".join(bullets) + "\n"
content = cl_path.read_text(encoding="utf-8")

# Replace existing block for the same date (idempotent).
same_day_pat = re.compile(
    rf"^### Supervisor Bot \({re.escape(run_date)}\)\n(?:(?!^## |^### ).*\n?)*",
    re.MULTILINE,
)
if same_day_pat.search(content):
    updated = same_day_pat.sub(new_block, content, count=1)
elif "## [Unreleased]" in content:
    idx = content.index("## [Unreleased]") + len("## [Unreleased]")
    after = content[idx:]
    updated = content[:idx] + "\n\n" + new_block + after.lstrip("\n")
else:
    m = re.search(r"^## ", content, re.MULTILINE)
    if m:
        updated = content[:m.start()] + "## [Unreleased]\n\n" + new_block + "\n" + content[m.start():]
    else:
        updated = content.rstrip() + "\n\n## [Unreleased]\n\n" + new_block

cl_path.write_text(updated, encoding="utf-8")
print(f"[INFO] Updated {cl_path} ({block_heading})")
PY
fi

echo "==> Report written to ${REPORT_JSON}"
echo "==> Summary written to ${SUMMARY_MD}"
echo "    findings=${FINDING_COUNT} tests_passed=${TESTS_PASSED} antigravity=${AGY_STATUS} fixes_applied=${FIXES_APPLIED}"

if [ "$TESTS_PASSED" -eq 0 ] && [ "$SOFT_FAIL" -eq 0 ]; then
  exit 1
fi
exit 0
