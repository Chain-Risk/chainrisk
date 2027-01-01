#!/usr/bin/env bash
# Offline self-test suite for scripts/thriti-bot.sh.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
THRITI="${SCRIPT_DIR}/thriti-bot.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

assert_eq() {
  local got="$1" want="$2" label="$3"
  if [ "$got" != "$want" ]; then
    echo "FAIL: ${label} (got '${got}', want '${want}')" >&2
    exit 1
  fi
}

assert_contains() {
  local file="$1" needle="$2" label="$3"
  if ! grep -Fq -- "$needle" "$file"; then
    echo "FAIL: ${label} (expected '${needle}' in ${file})" >&2
    cat "$file" >&2
    exit 1
  fi
}

# Fixture tracking issue body.
ISSUE_MD="${TMP}/issue.md"
cat > "$ISSUE_MD" <<'EOF'
# Tracking v2

## v2 Roadmap — Daily PRs & Weekly Wednesday Releases

### Week 1 — Foundation (`v1.3.0` · **Wed 2027-01-06**)
- [ ] **Fri 2027-01-01** (`feat/v2-supervisor-bot`): Add Antigravity Supervisor Bot. *(in progress)*
- [ ] **Sat 2027-01-02** (`fix/policy-scope-override`): Track explicit `--scope` flag presence.
- [ ] **Wed 2027-01-06 — Release `v1.3.0`:** Tag and publish release.

## Notes
- [ ] Unrelated note checkbox
EOF

# 1. next-task returns first unchecked item.
bash "$THRITI" next-task --issue-body="$ISSUE_MD" --out="${TMP}/next1.json"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["next_task"]["branch"])' "${TMP}/next1.json")" "feat/v2-supervisor-bot" "next-task picks first unchecked"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["total"])' "${TMP}/next1.json")" "3" "next-task counts roadmap items only"

# 2. sync-checklist checks off feat/v2-supervisor-bot idempotently.
bash "$THRITI" sync-checklist --issue-body="$ISSUE_MD" --out-body="${TMP}/issue_after1.md" \
  --pr=31 --branch=feat/v2-supervisor-bot --sha=abcdef123456 --out-status="${TMP}/sync1.json"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["updated"])' "${TMP}/sync1.json")" "True" "sync updates item"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["completed"])' "${TMP}/sync1.json")" "1" "completed count incremented"
assert_contains "${TMP}/issue_after1.md" "- [x] **Fri 2027-01-01** (\`feat/v2-supervisor-bot\`): Add Antigravity Supervisor Bot. *(merged in #31 · \`abcdef1\`)*" "formatted checked item"
assert_contains "${TMP}/issue_after1.md" "- [ ] Unrelated note checkbox" "unrelated section untouched"

# Re-running sync-checklist must be idempotent.
bash "$THRITI" sync-checklist --issue-body="${TMP}/issue_after1.md" --out-body="${TMP}/issue_after1b.md" \
  --pr=31 --branch=feat/v2-supervisor-bot --sha=abcdef123456 --out-status="${TMP}/sync1b.json"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["updated"])' "${TMP}/sync1b.json")" "False" "sync is idempotent"

# 3. Completing second task signals Wednesday release is next!
bash "$THRITI" sync-checklist --issue-body="${TMP}/issue_after1.md" --out-body="${TMP}/issue_after2.md" \
  --pr=32 --branch=fix/policy-scope-override --out-status="${TMP}/sync2.json"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["next_is_release"])' "${TMP}/sync2.json")" "True" "detects next Wednesday release milestone"

# 4. Coordination marker update & extract without clobbering sibling bot.
bash "$THRITI" update-coord --role=supervisor \
  --json='{"last_run":"2027-01-01T04:00:00Z","tests_passed":true,"finding_count":3,"antigravity_status":"skipped-no-cli","open_pr":null,"blocking":false}' \
  --format=markdown --out="${TMP}/coord_comment.md"
bash "$THRITI" extract-coord --comment-body="${TMP}/coord_comment.md" --out="${TMP}/coord.json"
bash "$THRITI" update-coord --coord-file="${TMP}/coord.json" --role=thriti \
  --json='{"last_run":"2027-01-01T05:30:00Z","active_pr":32,"next_item":"fix/policy-scope-override","status":"pr-opened","owner":"@jijo-OO7"}' \
  --format=json --out="${TMP}/coord_merged.json"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["supervisor"]["finding_count"])' "${TMP}/coord_merged.json")" "3" "supervisor state preserved"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["thriti"]["active_pr"])' "${TMP}/coord_merged.json")" "32" "thriti state recorded"

# 5a. evaluate-merge: allow-merge when healthy, green CI, non-sensitive paths.
cat > "${TMP}/pr_green.json" <<'EOF'
{
  "number": 40,
  "isDraft": false,
  "mergeable": "MERGEABLE",
  "statusCheckRollup": [
    {"name": "Test, Vet and Build", "status": "COMPLETED", "conclusion": "SUCCESS"},
    {"name": "DCO", "status": "COMPLETED", "conclusion": "SUCCESS"}
  ]
}
EOF
echo "internal/cli/utils.go" > "${TMP}/files_safe.txt"
bash "$THRITI" evaluate-merge --pr-json="${TMP}/pr_green.json" --coord-file="${TMP}/coord_merged.json" \
  --changed-files="${TMP}/files_safe.txt" --owner=jijo-OO7 --out="${TMP}/eval_allow.json"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["decision"])' "${TMP}/eval_allow.json")" "allow-merge" "allow-merge when all gates pass"

# 5b. evaluate-merge: needs-permission + @jijo-OO7 when sensitive file touched.
echo ".github/workflows/ci.yml" > "${TMP}/files_sens.txt"
bash "$THRITI" evaluate-merge --pr-json="${TMP}/pr_green.json" --coord-file="${TMP}/coord_merged.json" \
  --changed-files="${TMP}/files_sens.txt" --owner=jijo-OO7 --out="${TMP}/eval_sens.json"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["decision"])' "${TMP}/eval_sens.json")" "needs-permission" "sensitive path gates merge"
assert_contains "${TMP}/eval_sens.json" "@jijo-OO7" "tags owner on sensitive path"

# 5c. evaluate-merge: needs-permission + @jijo-OO7 when Supervisor reports hold.
bash "$THRITI" update-coord --coord-file="${TMP}/coord_merged.json" --role=supervisor \
  --json='{"tests_passed":false,"blocking":true,"open_pr":39}' --format=json --out="${TMP}/coord_hold.json"
bash "$THRITI" evaluate-merge --pr-json="${TMP}/pr_green.json" --coord-file="${TMP}/coord_hold.json" \
  --changed-files="${TMP}/files_safe.txt" --owner=jijo-OO7 --out="${TMP}/eval_hold.json"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["decision"])' "${TMP}/eval_hold.json")" "needs-permission" "supervisor hold blocks merge"
assert_contains "${TMP}/eval_hold.json" "@jijo-OO7" "tags owner on supervisor hold"
assert_contains "${TMP}/eval_hold.json" "Supervisor Bot" "explains supervisor hold"

# 5d. evaluate-merge: needs-permission when required check failed.
cat > "${TMP}/pr_fail.json" <<'EOF'
{
  "number": 41,
  "isDraft": false,
  "mergeable": "MERGEABLE",
  "statusCheckRollup": [
    {"name": "Test, Vet and Build", "status": "COMPLETED", "conclusion": "FAILURE"}
  ]
}
EOF
bash "$THRITI" evaluate-merge --pr-json="${TMP}/pr_fail.json" --coord-file="${TMP}/coord_merged.json" \
  --changed-files="${TMP}/files_safe.txt" --owner=jijo-OO7 --out="${TMP}/eval_fail.json"
assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["decision"])' "${TMP}/eval_fail.json")" "needs-permission" "failed CI gates merge"
assert_contains "${TMP}/eval_fail.json" "Test, Vet and Build" "names failing required check"

# 6. render-briefing emits key-free human summary + ready-to-paste Antigravity prompt.
cat > "${TMP}/open_prs.json" <<'EOF'
[
  {"number": 31, "title": "feat(ci): add Supervisor Bot", "headRefName": "feat/v2-supervisor-bot", "baseRefName": "main", "isDraft": false}
]
EOF
bash "$THRITI" update-coord --role=supervisor \
  --json='{"tests_passed":true,"finding_count":1,"findings":[{"severity":"high","category":"eol-version","location":"go.mod:3","message":"Go directive 1.24.3 is EOL.","fix":"Upgrade to Go 1.27."}],"open_pr":null,"blocking":false}' \
  --format=json --out="${TMP}/coord_brief.json"
bash "$THRITI" render-briefing \
  --issue-body="${TMP}/issue_after1.md" \
  --coord-file="${TMP}/coord_brief.json" \
  --open-prs-json="${TMP}/open_prs.json" \
  --owner=jijo-OO7 \
  --date=2027-01-02 \
  --issue=30 \
  --out="${TMP}/briefing.md"
assert_contains "${TMP}/briefing.md" "No API keys required" "briefing states zero API keys"
assert_contains "${TMP}/briefing.md" "1/3" "briefing reports roadmap progress"
assert_contains "${TMP}/briefing.md" "in 4 days" "briefing computes Wednesday countdown"
assert_contains "${TMP}/briefing.md" "fix/policy-scope-override" "briefing includes next task branch"
assert_contains "${TMP}/briefing.md" "go.mod:3" "briefing surfaces Supervisor finding"
assert_contains "${TMP}/briefing.md" "Ready-to-Paste Prompt for Antigravity" "briefing includes Antigravity prompt"
if grep -q "GEMINI_API_KEY" "${TMP}/briefing.md"; then
  echo "FAIL: briefing must not nag about GEMINI_API_KEY" >&2
  exit 1
fi

echo "OK: all thriti-bot.sh self-tests passed."
