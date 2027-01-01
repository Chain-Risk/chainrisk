#!/usr/bin/env bash
# Thriti — ChainRisk v2 Roadmap Contributor Bot.
#
# Sole responsibility:
#   1. Coordinate with the Antigravity Supervisor Bot via a shared JSON marker
#      comment on the v2 tracking issue (default: #30).
#   2. Daily (when main is healthy and unblocked by Supervisor), open a pull
#      request on the next unchecked v2 roadmap branch using Antigravity CLI
#      (`agy -p`) when available, verify all checks/invariants, and merge to
#      main when safe — OR tag @<owner> for permission when blocked, gated by
#      sensitive files, or rejected by branch protection.
#   3. Automatically update the tracking issue checklist once any matching PR
#      is merged to main, and notify @<owner> when a Wednesday release is ready.
#
# Subcommands:
#   next-task       --issue-body=<file> [--out=<file>]
#   sync-checklist  --issue-body=<file> --out-body=<file> --pr=<N> --branch=<ref>
#                   [--title=<str>] [--sha=<sha>] [--out-status=<file>]
#   update-coord    --coord-file=<file> --role=<supervisor|thriti> --json=<str|@file>
#                   [--out=<file>]
#   extract-coord   --comment-body=<file> --out=<file>
#   evaluate-merge  --pr-json=<file> --coord-file=<file> --changed-files=<file>
#                   [--owner=jijo-OO7] [--out=<file>]
#   daily-run       [--repo=Chain-Risk/chainrisk] [--issue=30] [--owner=jijo-OO7]
#                   [--base=main] [--apply-merge] [--dry-run]
#
# Environment variables:
#   AGY_BIN               Antigravity CLI binary (default: agy)
#   ANTIGRAVITY_MODEL     Optional model passed to `agy --model`
#   ANTIGRAVITY_ENABLED   Set to "false" to skip invoking `agy`
#   BOT_OWNER             GitHub handle to tag for permissions (default: jijo-OO7)
#   THRITI_ISSUE          Tracking issue number (default: 30)
#   THRITI_REPO           GitHub owner/repo (default: Chain-Risk/chainrisk)
#   GEMINI_API_KEY        API key for headless `agy -p` when configured

set -euo pipefail

AGY_BIN="${AGY_BIN:-agy}"
DEFAULT_REPO="${THRITI_REPO:-Chain-Risk/chainrisk}"
DEFAULT_ISSUE="${THRITI_ISSUE:-30}"
DEFAULT_OWNER="${BOT_OWNER:-jijo-OO7}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required by thriti-bot.sh" >&2
  exit 1
fi

usage() {
  sed -n '2,28p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

if [ "$#" -eq 0 ]; then
  usage >&2
  exit 2
fi

SUBCMD="$1"
shift

case "$SUBCMD" in
  -h|--help|help)
    usage
    exit 0
    ;;

  next-task)
    ISSUE_BODY=""
    OUT_FILE=""
    for arg in "$@"; do
      case "$arg" in
        --issue-body=*) ISSUE_BODY="${arg#*=}" ;;
        --out=*) OUT_FILE="${arg#*=}" ;;
        *) echo "error: unknown option for next-task: $arg" >&2; exit 2 ;;
      esac
    done
    [ -f "$ISSUE_BODY" ] || { echo "error: --issue-body file not found: $ISSUE_BODY" >&2; exit 2; }
    python3 - "$ISSUE_BODY" "$OUT_FILE" <<'PY'
import json
import re
import sys
from pathlib import Path

body = Path(sys.argv[1]).read_text(encoding="utf-8")
out_path = sys.argv[2]

# Restrict parsing to the v2 Roadmap section if present.
roadmap = body
m_sec = re.search(r"^##\s+v2 Roadmap.*$", body, re.MULTILINE)
if m_sec:
    rest = body[m_sec.end():]
    m_next = re.search(r"^##\s+", rest, re.MULTILINE)
    roadmap = rest[:m_next.start()] if m_next else rest

task_re = re.compile(r"^- \[([ xX])\]\s+\*\*(.+?)\*\*(?:\s+\(`([^`]+)`\))?:?\s*(.*)$")
release_re = re.compile(r"release|pre-release|launch", re.IGNORECASE)
sensitive_re = re.compile(r"go\.mod|dockerfile|workflow|action\.yml|stability|v2\.0\.0|go toolchain|cosign", re.IGNORECASE)

total = 0
completed = 0
next_item = None

for idx, line in enumerate(roadmap.splitlines(), 1):
    m = task_re.match(line.strip())
    if not m:
        continue
    done = m.group(1).lower() == "x"
    when = m.group(2).strip()
    branch = (m.group(3) or "").strip()
    desc = m.group(4).strip()
    total += 1
    if done:
        completed += 1
        continue
    if next_item is None:
        is_rel = bool(release_re.search(when) and not branch)
        next_item = {
            "line": idx,
            "when": when,
            "branch": branch,
            "title": desc or when,
            "is_release": is_rel,
            "is_sensitive": bool(sensitive_re.search(f"{branch} {desc} {when}")),
            "raw": line.strip(),
        }

payload = {
    "total": total,
    "completed": completed,
    "remaining": total - completed,
    "next_task": next_item,
}
text = json.dumps(payload, indent=2) + "\n"
if out_path:
    Path(out_path).write_text(text, encoding="utf-8")
else:
    sys.stdout.write(text)
PY
    ;;

  sync-checklist)
    ISSUE_BODY=""
    OUT_BODY=""
    OUT_STATUS=""
    PR_NUM=""
    BRANCH=""
    TITLE=""
    MERGE_SHA=""
    for arg in "$@"; do
      case "$arg" in
        --issue-body=*) ISSUE_BODY="${arg#*=}" ;;
        --out-body=*) OUT_BODY="${arg#*=}" ;;
        --out-status=*) OUT_STATUS="${arg#*=}" ;;
        --pr=*) PR_NUM="${arg#*=}" ;;
        --branch=*) BRANCH="${arg#*=}" ;;
        --title=*) TITLE="${arg#*=}" ;;
        --sha=*) MERGE_SHA="${arg#*=}" ;;
        *) echo "error: unknown option for sync-checklist: $arg" >&2; exit 2 ;;
      esac
    done
    [ -f "$ISSUE_BODY" ] || { echo "error: --issue-body file not found: $ISSUE_BODY" >&2; exit 2; }
    [ -n "$OUT_BODY" ] || { echo "error: --out-body is required" >&2; exit 2; }
    [ -n "$PR_NUM" ] || { echo "error: --pr is required" >&2; exit 2; }
    [ -n "$BRANCH" ] || { echo "error: --branch is required" >&2; exit 2; }
    python3 - "$ISSUE_BODY" "$OUT_BODY" "$OUT_STATUS" "$PR_NUM" "$BRANCH" "$TITLE" "$MERGE_SHA" <<'PY'
import json
import re
import sys
from pathlib import Path

in_path, out_body, out_status, pr_num, branch, title, merge_sha = sys.argv[1:8]
body = Path(in_path).read_text(encoding="utf-8")
lines = body.splitlines(keepends=True)

# Match exact branch backtick token in unchecked task lines.
branch_token = f"`{branch}`"
# Also allow explicit issue/slug hints in PR title like "(#30)"? Stick to exact branch match first.
task_re = re.compile(r"^(\s*- \[)([ xX])(\]\s+)(.*)$")
release_re = re.compile(r"\*\*Wed\s+\d{4}-\d{2}-\d{2}\s+—\s+(?:Pre-release|Release|Release Candidate|v2\.0\.0)", re.IGNORECASE)

matched = []
updated_any = False
in_roadmap = False
total = 0
completed = 0
next_unchecked = None

# Pass 1: flip matching unchecked item(s).
new_lines = []
for idx, raw in enumerate(lines, 1):
    stripped = raw.strip()
    if re.match(r"^##\s+v2 Roadmap", stripped):
        in_roadmap = True
    elif in_roadmap and re.match(r"^##\s+", stripped):
        in_roadmap = False

    m = task_re.match(raw.rstrip("\r\n"))
    if m and in_roadmap:
        state = m.group(2)
        rest = m.group(4)
        # Replace "(in progress)" note if present on matched line.
        if branch_token in rest and state == " ":
            eol = "\n" if raw.endswith("\n") else ""
            cleaned = re.sub(r"\s*\*\(in progress\)\*", "", rest).rstrip()
            suffix = f" *(merged in #{pr_num})*"
            if merge_sha:
                suffix = f" *(merged in #{pr_num} · `{merge_sha[:7]}`)*"
            if f"#{pr_num}" not in cleaned:
                cleaned = f"{cleaned}{suffix}"
            new_line = f"{m.group(1)}x{m.group(3)}{cleaned}{eol}"
            new_lines.append(new_line)
            matched.append(idx)
            updated_any = True
            total += 1
            completed += 1
            continue
        elif branch_token in rest and state.lower() == "x":
            matched.append(idx)
            total += 1
            completed += 1
            new_lines.append(raw)
            continue

        total += 1
        if state.lower() == "x":
            completed += 1
        elif next_unchecked is None:
            next_unchecked = rest.strip()
    new_lines.append(raw)

Path(out_body).write_text("".join(new_lines), encoding="utf-8")

# Re-check whether the very next unchecked roadmap item is a Wednesday release milestone.
next_is_release = bool(next_unchecked and release_re.search(next_unchecked))
status = {
    "updated": updated_any,
    "pr": int(pr_num) if pr_num.isdigit() else pr_num,
    "branch": branch,
    "matched_lines": matched,
    "completed": completed,
    "total": total,
    "next_item": next_unchecked,
    "next_is_release": next_is_release,
}
text = json.dumps(status, indent=2) + "\n"
if out_status:
    Path(out_status).write_text(text, encoding="utf-8")
else:
    sys.stdout.write(text)
PY
    ;;

  extract-coord)
    COMMENT_BODY=""
    OUT_FILE=""
    for arg in "$@"; do
      case "$arg" in
        --comment-body=*) COMMENT_BODY="${arg#*=}" ;;
        --out=*) OUT_FILE="${arg#*=}" ;;
        *) echo "error: unknown option for extract-coord: $arg" >&2; exit 2 ;;
      esac
    done
    [ -f "$COMMENT_BODY" ] || { echo "error: --comment-body file not found: $COMMENT_BODY" >&2; exit 2; }
    python3 - "$COMMENT_BODY" "$OUT_FILE" <<'PY'
import json
import re
import sys
from pathlib import Path

raw = Path(sys.argv[1]).read_text(encoding="utf-8")
out_path = sys.argv[2]

default = {"schema": "chainrisk-bot-coord/v1", "supervisor": {}, "thriti": {}}
m = re.search(
    r"<!--\s*chainrisk-bot-coordination:start\s*-->.*?```json\s*(\{.*?\})\s*```.*?<!--\s*chainrisk-bot-coordination:end\s*-->",
    raw,
    re.DOTALL,
)
if m:
    try:
        parsed = json.loads(m.group(1))
        if isinstance(parsed, dict):
            parsed.setdefault("schema", "chainrisk-bot-coord/v1")
            parsed.setdefault("supervisor", {})
            parsed.setdefault("thriti", {})
            default = parsed
    except Exception:
        pass

text = json.dumps(default, indent=2) + "\n"
if out_path:
    Path(out_path).write_text(text, encoding="utf-8")
else:
    sys.stdout.write(text)
PY
    ;;

  update-coord)
    COORD_FILE=""
    ROLE=""
    PATCH_JSON=""
    OUT_FILE=""
    FORMAT="markdown"
    for arg in "$@"; do
      case "$arg" in
        --coord-file=*) COORD_FILE="${arg#*=}" ;;
        --role=*) ROLE="${arg#*=}" ;;
        --json=*) PATCH_JSON="${arg#*=}" ;;
        --out=*) OUT_FILE="${arg#*=}" ;;
        --format=*) FORMAT="${arg#*=}" ;;
        *) echo "error: unknown option for update-coord: $arg" >&2; exit 2 ;;
      esac
    done
    if [ "$ROLE" != "supervisor" ] && [ "$ROLE" != "thriti" ]; then
      echo "error: --role must be 'supervisor' or 'thriti'" >&2
      exit 2
    fi
    [ -n "$PATCH_JSON" ] || { echo "error: --json is required" >&2; exit 2; }
    python3 - "$COORD_FILE" "$ROLE" "$PATCH_JSON" "$OUT_FILE" "$FORMAT" <<'PY'
import json
import sys
from pathlib import Path

coord_file, role, patch_arg, out_file, fmt = sys.argv[1:6]
state = {"schema": "chainrisk-bot-coord/v1", "supervisor": {}, "thriti": {}}
if coord_file and Path(coord_file).is_file():
    try:
        loaded = json.loads(Path(coord_file).read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            state.update(loaded)
    except Exception:
        pass
state.setdefault("schema", "chainrisk-bot-coord/v1")
state.setdefault("supervisor", {})
state.setdefault("thriti", {})

if patch_arg.startswith("@"):
    patch = json.loads(Path(patch_arg[1:]).read_text(encoding="utf-8"))
else:
    patch = json.loads(patch_arg)
if not isinstance(patch, dict):
    raise SystemExit("patch JSON must be an object")

state[role] = {**state.get(role, {}), **patch}

if fmt == "json":
    rendered = json.dumps(state, indent=2) + "\n"
else:
    sup = state.get("supervisor", {})
    thr = state.get("thriti", {})
    sup_status = "PASS" if sup.get("tests_passed", True) else "FAIL"
    sup_block = "yes" if sup.get("blocking") else "no"
    sup_pr = f"#{sup['open_pr']}" if sup.get("open_pr") else "none"
    thr_pr = f"#{thr['active_pr']}" if thr.get("active_pr") else "none"
    owner = thr.get("owner") or sup.get("owner") or ""
    owner_line = ""
    if sup.get("blocking") or thr.get("needs_owner_attention"):
        handle = owner if owner.startswith("@") else (f"@{owner}" if owner else "")
        owner_line = f"\n> **Owner attention needed ({handle}):** {thr.get('reason') or sup.get('reason') or 'Permission required before merging to main.'}\n"

    rendered = (
        "<!-- chainrisk-bot-coordination:start -->\n"
        "### Bot Coordination Status (Supervisor ↔ Thriti)\n\n"
        "| Bot | Last Run | Status | Active PR | Notes |\n"
        "| :--- | :--- | :--- | :--- | :--- |\n"
        f"| **Supervisor Bot** | `{sup.get('last_run', 'never')}` | `{sup_status}` (blocking: `{sup_block}`, findings: `{sup.get('finding_count', 0)}`) | {sup_pr} | Antigravity: `{sup.get('antigravity_status', 'unknown')}` |\n"
        f"| **Thriti** | `{thr.get('last_run', 'never')}` | `{thr.get('status', 'idle')}` | {thr_pr} | Next: `{thr.get('next_item', 'n/a')}` |\n"
        f"{owner_line}\n"
        "```json\n"
        + json.dumps(state, indent=2)
        + "\n```\n"
        "<!-- chainrisk-bot-coordination:end -->\n"
    )

if out_file:
    Path(out_file).write_text(rendered, encoding="utf-8")
else:
    sys.stdout.write(rendered)
PY
    ;;

  evaluate-merge)
    PR_JSON=""
    COORD_FILE=""
    CHANGED_FILES=""
    OWNER="$DEFAULT_OWNER"
    OUT_FILE=""
    for arg in "$@"; do
      case "$arg" in
        --pr-json=*) PR_JSON="${arg#*=}" ;;
        --coord-file=*) COORD_FILE="${arg#*=}" ;;
        --changed-files=*) CHANGED_FILES="${arg#*=}" ;;
        --owner=*) OWNER="${arg#*=}" ;;
        --out=*) OUT_FILE="${arg#*=}" ;;
        *) echo "error: unknown option for evaluate-merge: $arg" >&2; exit 2 ;;
      esac
    done
    [ -f "$PR_JSON" ] || { echo "error: --pr-json file not found: $PR_JSON" >&2; exit 2; }
    python3 - "$PR_JSON" "$COORD_FILE" "$CHANGED_FILES" "$OWNER" "$OUT_FILE" <<'PY'
import fnmatch
import json
import sys
from pathlib import Path

pr_path, coord_path, changed_path, owner, out_path = sys.argv[1:6]
owner_handle = owner if owner.startswith("@") else f"@{owner}"

pr = json.loads(Path(pr_path).read_text(encoding="utf-8"))
coord = {}
if coord_path and Path(coord_path).is_file():
    try:
        coord = json.loads(Path(coord_path).read_text(encoding="utf-8"))
    except Exception:
        coord = {}
changed = []
if changed_path and Path(changed_path).is_file():
    changed = [ln.strip() for ln in Path(changed_path).read_text(encoding="utf-8").splitlines() if ln.strip()]

reasons = []

# 1. Supervisor coordination hold.
sup = coord.get("supervisor", {}) if isinstance(coord, dict) else {}
if sup.get("tests_passed") is False:
    reasons.append("Supervisor Bot reports failing tests/invariants on `main`.")
if sup.get("blocking") is True:
    pr_ref = f" (#{sup['open_pr']})" if sup.get("open_pr") else ""
    reasons.append(f"Supervisor Bot has a blocking hold active{pr_ref}.")
elif sup.get("open_pr"):
    reasons.append(f"Supervisor Bot PR #{sup['open_pr']} is open and awaiting review before roadmap auto-merge.")

# 2. PR mergeability & draft state.
if pr.get("isDraft") is True:
    reasons.append("PR is still marked as draft.")
mergeable = pr.get("mergeable")
if mergeable and mergeable != "MERGEABLE":
    reasons.append(f"PR mergeable status is `{mergeable}` (not `MERGEABLE`).")

# 3. CI status checks.
checks = pr.get("statusCheckRollup") or []
has_required = False
for chk in checks:
    name = chk.get("name") or chk.get("context") or "unknown"
    status = (chk.get("status") or "").upper()
    conclusion = (chk.get("conclusion") or chk.get("state") or "").upper()
    if name == "Test, Vet and Build":
        has_required = True
        if conclusion != "SUCCESS":
            reasons.append(f"Required check `{name}` is `{conclusion or status}` (expected `SUCCESS`).")
    elif conclusion in {"FAILURE", "ERROR", "CANCELLED", "TIMED_OUT", "ACTION_REQUIRED"}:
        reasons.append(f"Check `{name}` ended with `{conclusion}`.")
    elif status and status != "COMPLETED":
        reasons.append(f"Check `{name}` is still `{status}`.")

if checks and not has_required:
    reasons.append("Required check `Test, Vet and Build` has not reported yet.")
elif not checks:
    reasons.append("No CI checks have reported on this PR yet.")

# 4. Sensitive paths requiring explicit owner permission.
sensitive_globs = [
    "go.mod",
    "go.sum",
    "Dockerfile",
    ".goreleaser.yaml",
    ".github/workflows/*",
    "action.yml",
    "docs/STABILITY.md",
    "SECURITY.md",
    "THREAT_MODEL.md",
]
flagged_files = []
for f in changed:
    if any(fnmatch.fnmatch(f, g) for g in sensitive_globs):
        flagged_files.append(f)
if flagged_files:
    listed = ", ".join(f"`{f}`" for f in sorted(set(flagged_files)))
    reasons.append(f"Touches permission-gated file(s): {listed}.")

decision = "allow-merge" if not reasons else "needs-permission"
pr_num = pr.get("number", "")
comment = ""
if decision == "needs-permission":
    bullet_lines = "\n".join(f"- {r}" for r in reasons)
    comment = (
        f"<!-- thriti-permission-request -->\n"
        f"### Thriti Contributor Bot — Permission Needed ({owner_handle})\n\n"
        f"I paused automatic merge for PR #{pr_num} and coordinated with the Antigravity Supervisor Bot.\n\n"
        f"**Why permission / review is needed:**\n{bullet_lines}\n\n"
        f"Please review and approve/merge when ready, or reply once the blocker is cleared. "
        f"Once merged to `main`, I will automatically check off the matching item on the v2 roadmap checklist.\n"
    )

out = {
    "decision": decision,
    "pr": pr_num,
    "owner": owner_handle,
    "reasons": reasons,
    "flagged_files": sorted(set(flagged_files)),
    "comment_markdown": comment,
}
text = json.dumps(out, indent=2) + "\n"
if out_path:
    Path(out_path).write_text(text, encoding="utf-8")
else:
    sys.stdout.write(text)
PY
    ;;

  render-briefing)
    ISSUE_BODY=""
    COORD_FILE=""
    OPEN_PRS_JSON=""
    OWNER="$DEFAULT_OWNER"
    RUN_DATE="$(date -u +%Y-%m-%d)"
    ISSUE_NUM="$DEFAULT_ISSUE"
    OUT_FILE=""
    for arg in "$@"; do
      case "$arg" in
        --issue-body=*) ISSUE_BODY="${arg#*=}" ;;
        --coord-file=*) COORD_FILE="${arg#*=}" ;;
        --open-prs-json=*) OPEN_PRS_JSON="${arg#*=}" ;;
        --owner=*) OWNER="${arg#*=}" ;;
        --date=*) RUN_DATE="${arg#*=}" ;;
        --issue=*) ISSUE_NUM="${arg#*=}" ;;
        --out=*) OUT_FILE="${arg#*=}" ;;
        *) echo "error: unknown option for render-briefing: $arg" >&2; exit 2 ;;
      esac
    done
    [ -f "$ISSUE_BODY" ] || { echo "error: --issue-body file not found: $ISSUE_BODY" >&2; exit 2; }
    python3 - "$ISSUE_BODY" "$COORD_FILE" "$OPEN_PRS_JSON" "$OWNER" "$RUN_DATE" "$ISSUE_NUM" "$OUT_FILE" <<'PY'
import datetime
import json
import re
import sys
from pathlib import Path

issue_path, coord_path, prs_path, owner, run_date, issue_num, out_path = sys.argv[1:8]
owner_handle = owner if owner.startswith("@") else f"@{owner}"

body = Path(issue_path).read_text(encoding="utf-8")
coord = {}
if coord_path and Path(coord_path).is_file():
    try:
        coord = json.loads(Path(coord_path).read_text(encoding="utf-8"))
    except Exception:
        coord = {}
open_prs = []
if prs_path and Path(prs_path).is_file():
    try:
        open_prs = json.loads(Path(prs_path).read_text(encoding="utf-8"))
    except Exception:
        open_prs = []

# Parse roadmap progress & next items.
roadmap = body
m_sec = re.search(r"^##\s+v2 Roadmap.*$", body, re.MULTILINE)
if m_sec:
    rest = body[m_sec.end():]
    m_next = re.search(r"^##\s+", rest, re.MULTILINE)
    roadmap = rest[:m_next.start()] if m_next else rest

task_re = re.compile(r"^- \[([ xX])\]\s+\*\*(.+?)\*\*(?:\s+\(`([^`]+)`\))?:?\s*(.*)$")
release_re = re.compile(r"release|pre-release|launch", re.IGNORECASE)
date_re = re.compile(r"(\d{4}-\d{2}-\d{2})")

total = 0
completed = 0
upcoming = []
next_release = None
for line in roadmap.splitlines():
    m = task_re.match(line.strip())
    if not m:
        continue
    done = m.group(1).lower() == "x"
    when = m.group(2).strip()
    branch = (m.group(3) or "").strip()
    desc = m.group(4).strip()
    total += 1
    if done:
        completed += 1
        continue
    is_rel = bool(release_re.search(when) and not branch)
    item = {"when": when, "branch": branch, "title": desc or when, "is_release": is_rel}
    if is_rel and next_release is None:
        next_release = item
    if len(upcoming) < 3:
        upcoming.append(item)

rel_line = "None scheduled"
if next_release:
    md = date_re.search(next_release["when"])
    days_note = ""
    if md:
        try:
            rd = datetime.date.fromisoformat(md.group(1))
            td = datetime.date.fromisoformat(run_date)
            delta = (rd - td).days
            if delta == 0:
                days_note = " (**today!**)"
            elif delta > 0:
                days_note = f" (in {delta} day{'s' if delta != 1 else ''})"
            else:
                days_note = f" ({abs(delta)} day{'s' if abs(delta) != 1 else ''} overdue)"
        except Exception:
            pass
    rel_line = f"{next_release['when'].rstrip(':')}{days_note}"

sup = coord.get("supervisor", {}) if isinstance(coord, dict) else {}
sup_ok = sup.get("tests_passed", True) is not False
sup_findings = sup.get("findings") or []
sup_fc = sup.get("finding_count", len(sup_findings))
sup_open_pr = sup.get("open_pr")
sup_status_line = "All tests & invariants passing" if sup_ok else "FAILING tests or invariants on `main` — fix first"
if sup_fc:
    sup_status_line += f" ({sup_fc} finding{'s' if sup_fc != 1 else ''} flagged)"
if sup_open_pr:
    sup_status_line += f" · Supervisor PR #{sup_open_pr} open"

pct = int(round((completed / total) * 100)) if total else 0
lines = [
    "<!-- thriti-daily-briefing -->",
    f"## Daily Project Briefing ({run_date}) — {owner_handle}",
    "",
    "No API keys required! Review what needs to happen below, then paste the prompt straight into **Antigravity**.",
    "",
    "### At a Glance",
    f"- **Main branch health:** {sup_status_line}",
    f"- **v2 Roadmap progress:** **{completed}/{total}** complete ({pct}%)",
    f"- **Next Wednesday release:** {rel_line}",
    f"- **Open PRs awaiting review/merge:** {len(open_prs)}",
    "",
]

if open_prs:
    lines += ["### Open Pull Requests", ""]
    for pr in open_prs:
        num = pr.get("number")
        title = pr.get("title", "")
        head = pr.get("headRefName", "")
        base = pr.get("baseRefName", "main")
        draft = " *(draft)*" if pr.get("isDraft") else ""
        lines.append(f"- **#{num}**{draft}: {title} (`{head}` → `{base}`)")
    lines.append("")

if sup_findings or not sup_ok:
    lines += ["### Supervisor Bot Findings to Address", ""]
    if not sup_ok:
        lines.append("- **[HIGH]** `main` tests or hard invariants are currently failing — investigate before merging new features.")
    for f in sup_findings:
        sev = str(f.get("severity", "medium")).upper()
        loc = f.get("location", "")
        msg = f.get("message", "")
        fix = f.get("fix", "")
        lines.append(f"- **[{sev}]** `{loc}`: {msg}" + (f" *Fix:* {fix}" if fix else ""))
    lines.append("")

lines += ["### What Needs to Be Done Next", ""]
if upcoming:
    for i, item in enumerate(upcoming, 1):
        br = f" (`{item['branch']}`)" if item["branch"] else ""
        lines.append(f"{i}. **{item['when']}**{br}: {item['title']}")
else:
    lines.append("- All v2 roadmap checklist items are complete!")
lines.append("")

# Build a concise, copy-pasteable prompt for Antigravity chat.
prompt_parts = [f"Working on Chain-Risk/chainrisk (tracking #{issue_num}, date {run_date}):"]
if not sup_ok or sup_findings:
    prompt_parts.append("")
    prompt_parts.append("First check Supervisor Bot status:")
    if not sup_ok:
        prompt_parts.append("- Fix the failing tests/invariants on `main`.")
    for f in sup_findings[:5]:
        prompt_parts.append(f"- Address `{f.get('location', '')}`: {f.get('message', '')}")
if upcoming:
    nxt = upcoming[0]
    prompt_parts.append("")
    if nxt["is_release"]:
        prompt_parts.append(f"Prepare the weekly Wednesday release: {nxt['when']} {nxt['title']}. Verify CHANGELOG.md, CI green on main, and wait for my approval before tagging.")
    else:
        br = nxt["branch"] or "feat/next-v2-task"
        prompt_parts.append(f"Implement the next v2 roadmap task on a new branch `{br}` off `main`:")
        prompt_parts.append(f"- {nxt['title']}")
        prompt_parts.append("- Keep zero external Go deps (`go.sum` empty), zero `os/exec`/`net/http` in `cmd/` or `internal/`, update tests & CHANGELOG.md, commit with `-s`, and open a PR to `main`.")
if open_prs:
    pr_list = ", ".join(f"#{p.get('number')} ({p.get('headRefName', '')})" for p in open_prs[:5])
    prompt_parts.append("")
    prompt_parts.append(f"Also note currently open PRs: {pr_list} (branch off `main` unless stacking is needed).")

lines += [
    "### Ready-to-Paste Prompt for Antigravity",
    "",
    "```text",
    "\n".join(prompt_parts),
    "```",
    "",
]

rendered = "\n".join(lines)
if out_path:
    Path(out_path).write_text(rendered, encoding="utf-8")
else:
    sys.stdout.write(rendered)
PY
    ;;

  daily-run)
    REPO="$DEFAULT_REPO"
    ISSUE="$DEFAULT_ISSUE"
    OWNER="$DEFAULT_OWNER"
    BASE="main"
    MODE="briefing"
    APPLY_MERGE=0
    DRY_RUN=0
    for arg in "$@"; do
      case "$arg" in
        --repo=*) REPO="${arg#*=}" ;;
        --issue=*) ISSUE="${arg#*=}" ;;
        --owner=*) OWNER="${arg#*=}" ;;
        --base=*) BASE="${arg#*=}" ;;
        --mode=*) MODE="${arg#*=}" ;;
        --apply-merge) APPLY_MERGE=1 ;;
        --dry-run) DRY_RUN=1 ;;
        *) echo "error: unknown option for daily-run: $arg" >&2; exit 2 ;;
      esac
    done
    if [ "$MODE" != "briefing" ] && [ "$MODE" != "auto" ]; then
      echo "error: --mode must be 'briefing' or 'auto'" >&2
      exit 2
    fi

    SCRIPT_PATH="${BASH_SOURCE[0]}"
    WORK="$(mktemp -d)"
    trap 'rm -rf "$WORK"' EXIT
    NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    RUN_DATE="$(date -u +%Y-%m-%d)"
    OWNER_HANDLE="@${OWNER#@}"

    echo "==> Thriti Contributor Bot daily run (${NOW_UTC}, mode=${MODE})"
    echo "    repo=${REPO} issue=#${ISSUE} owner=${OWNER_HANDLE} apply_merge=${APPLY_MERGE} dry_run=${DRY_RUN}"

    # 1. Fetch tracking issue body & existing coordination comment.
    gh issue view "$ISSUE" -R "$REPO" --json body --jq '.body' > "${WORK}/issue_body.md"
    COORD_COMMENT_ID="$(gh api "repos/${REPO}/issues/${ISSUE}/comments" --paginate \
      --jq '.[] | select(.body | contains("<!-- chainrisk-bot-coordination:start -->")) | .id' | tail -n 1 || true)"
    if [ -n "$COORD_COMMENT_ID" ]; then
      gh api "repos/${REPO}/issues/comments/${COORD_COMMENT_ID}" --jq '.body' > "${WORK}/coord_comment.md"
    else
      : > "${WORK}/coord_comment.md"
    fi
    bash "$SCRIPT_PATH" extract-coord --comment-body="${WORK}/coord_comment.md" --out="${WORK}/coord.json"

    # 2. Check live Supervisor Bot PRs and update supervisor open_pr awareness.
    SUP_PR="$(gh pr list -R "$REPO" --state open --json number,headRefName \
      --jq '.[] | select(.headRefName | startswith("bot/supervisor-")) | .number' | head -n 1 || true)"
    if [ -n "$SUP_PR" ]; then
      bash "$SCRIPT_PATH" update-coord --coord-file="${WORK}/coord.json" --role=supervisor \
        --json="{\"open_pr\":${SUP_PR}}" --format=json --out="${WORK}/coord.json"
    else
      bash "$SCRIPT_PATH" update-coord --coord-file="${WORK}/coord.json" --role=supervisor \
        --json='{"open_pr":null}' --format=json --out="${WORK}/coord.json"
    fi

    # 3. Pick next unchecked roadmap item.
    bash "$SCRIPT_PATH" next-task --issue-body="${WORK}/issue_body.md" --out="${WORK}/next_task.json"
    NEXT_BRANCH="$(python3 -c 'import json,sys; t=json.load(open(sys.argv[1]))["next_task"]; print(t["branch"] if t else "")' "${WORK}/next_task.json")"
    NEXT_TITLE="$(python3 -c 'import json,sys; t=json.load(open(sys.argv[1]))["next_task"]; print(t["title"] if t else "")' "${WORK}/next_task.json")"
    IS_RELEASE="$(python3 -c 'import json,sys; t=json.load(open(sys.argv[1]))["next_task"]; print("1" if (t and t["is_release"]) else "0")' "${WORK}/next_task.json")"
    IS_SENSITIVE="$(python3 -c 'import json,sys; t=json.load(open(sys.argv[1]))["next_task"]; print("1" if (t and t["is_sensitive"]) else "0")' "${WORK}/next_task.json")"

    publish_coord() {
      local patch="$1"
      bash "$SCRIPT_PATH" update-coord --coord-file="${WORK}/coord.json" --role=thriti \
        --json="$patch" --format=markdown --out="${WORK}/coord_md.md"
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] Coordination update:"
        cat "${WORK}/coord_md.md"
        return 0
      fi
      if [ -n "$COORD_COMMENT_ID" ]; then
        gh api -X PATCH "repos/${REPO}/issues/comments/${COORD_COMMENT_ID}" -F "body=@${WORK}/coord_md.md" >/dev/null
      else
        COORD_COMMENT_ID="$(gh api -X POST "repos/${REPO}/issues/${ISSUE}/comments" -F "body=@${WORK}/coord_md.md" --jq '.id')"
      fi
    }

    publish_briefing() {
      gh pr list -R "$REPO" --state open --json number,title,headRefName,baseRefName,isDraft > "${WORK}/open_prs.json"
      bash "$SCRIPT_PATH" render-briefing \
        --issue-body="${WORK}/issue_body.md" \
        --coord-file="${WORK}/coord.json" \
        --open-prs-json="${WORK}/open_prs.json" \
        --owner="$OWNER" \
        --date="$RUN_DATE" \
        --issue="$ISSUE" \
        --out="${WORK}/briefing.md"
      if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        cat "${WORK}/briefing.md" >> "$GITHUB_STEP_SUMMARY"
      fi
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] Daily briefing:"
        cat "${WORK}/briefing.md"
        return 0
      fi
      local briefing_id
      briefing_id="$(gh api "repos/${REPO}/issues/${ISSUE}/comments" --paginate \
        --jq '.[] | select(.body | contains("<!-- thriti-daily-briefing -->")) | .id' | tail -n 1 || true)"
      if [ -n "$briefing_id" ]; then
        gh api -X PATCH "repos/${REPO}/issues/comments/${briefing_id}" -F "body=@${WORK}/briefing.md" >/dev/null
      else
        gh api -X POST "repos/${REPO}/issues/${ISSUE}/comments" -F "body=@${WORK}/briefing.md" >/dev/null
      fi
    }

    if [ -z "$NEXT_BRANCH" ] && [ "$IS_RELEASE" -eq 1 ]; then
      echo "[INFO] Release milestone ready: ${NEXT_TITLE}"
      publish_coord "{\"last_run\":\"${NOW_UTC}\",\"active_pr\":null,\"active_branch\":null,\"next_item\":\"${NEXT_TITLE}\",\"status\":\"awaiting-release-approval\",\"needs_owner_attention\":true,\"owner\":\"${OWNER_HANDLE}\",\"reason\":\"Wednesday release ready for owner tag/approval.\"}"
      publish_briefing
      exit 0
    fi

    if [ -z "$NEXT_BRANCH" ]; then
      echo "[INFO] No remaining roadmap branch tasks found."
      publish_coord "{\"last_run\":\"${NOW_UTC}\",\"active_pr\":null,\"active_branch\":null,\"next_item\":\"complete\",\"status\":\"idle\",\"needs_owner_attention\":false,\"owner\":\"${OWNER_HANDLE}\",\"reason\":\"\"}"
      publish_briefing
      exit 0
    fi

    # 4. Check if an open PR already exists for the next roadmap branch.
    EXISTING_PR="$(gh pr list -R "$REPO" --head "$NEXT_BRANCH" --state open --json number --jq '.[0].number // empty' || true)"

    if [ -n "$EXISTING_PR" ]; then
      echo "[INFO] Found existing open PR #${EXISTING_PR} for ${NEXT_BRANCH}"
      gh pr view "$EXISTING_PR" -R "$REPO" --json number,isDraft,mergeable,statusCheckRollup,files > "${WORK}/pr.json"
      python3 -c 'import json,sys; print("\n".join(f["path"] for f in json.load(open(sys.argv[1])).get("files",[])))' "${WORK}/pr.json" > "${WORK}/changed_files.txt"
      bash "$SCRIPT_PATH" evaluate-merge --pr-json="${WORK}/pr.json" --coord-file="${WORK}/coord.json" \
        --changed-files="${WORK}/changed_files.txt" --owner="$OWNER" --out="${WORK}/eval.json"

      DECISION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["decision"])' "${WORK}/eval.json")"
      REASON_SUMMARY="$(python3 -c 'import json,sys; print("; ".join(json.load(open(sys.argv[1]))["reasons"]))' "${WORK}/eval.json")"
      echo "[INFO] Merge evaluation for PR #${EXISTING_PR}: ${DECISION}"

      if [ "$DECISION" = "allow-merge" ] && [ "$APPLY_MERGE" -eq 1 ] && [ "$DRY_RUN" -eq 0 ]; then
        if gh pr merge "$EXISTING_PR" -R "$REPO" --squash --delete-branch; then
          echo "[PASS] Merged PR #${EXISTING_PR} to ${BASE}"
          publish_coord "{\"last_run\":\"${NOW_UTC}\",\"active_pr\":null,\"active_branch\":null,\"last_merged_pr\":${EXISTING_PR},\"next_item\":\"${NEXT_BRANCH}\",\"status\":\"merged\",\"needs_owner_attention\":false,\"owner\":\"${OWNER_HANDLE}\",\"reason\":\"\"}"
          publish_briefing
          exit 0
        else
          echo "[WARN] gh pr merge rejected; requesting owner permission"
          DECISION="needs-permission"
          REASON_SUMMARY="GitHub branch protection or token permissions denied automatic merge."
        fi
      fi

      if [ "$DECISION" = "needs-permission" ]; then
        COMMENT_MD="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["comment_markdown"] or "")' "${WORK}/eval.json")"
        if [ -z "$COMMENT_MD" ]; then
          COMMENT_MD="<!-- thriti-permission-request -->"$'\n'"### Thriti Contributor Bot — Permission Needed (${OWNER_HANDLE})"$'\n\n'"Automatic merge for PR #${EXISTING_PR} could not complete: ${REASON_SUMMARY}"$'\n'
        fi
        if [ "$DRY_RUN" -eq 0 ]; then
          LAST_REQ="$(gh api "repos/${REPO}/issues/${EXISTING_PR}/comments" --paginate \
            --jq '.[] | select(.body | contains("<!-- thriti-permission-request -->")) | .body' | tail -n 1 || true)"
          if [ "$LAST_REQ" != "$COMMENT_MD" ]; then
            gh pr comment "$EXISTING_PR" -R "$REPO" --body "$COMMENT_MD"
          fi
        fi
        publish_coord "{\"last_run\":\"${NOW_UTC}\",\"active_pr\":${EXISTING_PR},\"active_branch\":\"${NEXT_BRANCH}\",\"next_item\":\"${NEXT_BRANCH}\",\"status\":\"awaiting-human-permission\",\"needs_owner_attention\":true,\"owner\":\"${OWNER_HANDLE}\",\"reason\":$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$REASON_SUMMARY")}"
      else
        publish_coord "{\"last_run\":\"${NOW_UTC}\",\"active_pr\":${EXISTING_PR},\"active_branch\":\"${NEXT_BRANCH}\",\"next_item\":\"${NEXT_BRANCH}\",\"status\":\"ready-to-merge\",\"needs_owner_attention\":false,\"owner\":\"${OWNER_HANDLE}\",\"reason\":\"\"}"
      fi
      publish_briefing
      exit 0
    fi

    # 5. In default key-free briefing mode, publish a clear human summary + copy-paste Antigravity prompt.
    if [ "$MODE" = "briefing" ]; then
      SUP_BLOCKING="$(python3 -c 'import json,sys; s=json.load(open(sys.argv[1])).get("supervisor",{}); print("1" if (s.get("tests_passed") is False or s.get("blocking") is True or s.get("open_pr")) else "0")' "${WORK}/coord.json")"
      STATUS="briefing-ready"
      NEEDS_OWNER="false"
      REASON=""
      if [ "$SUP_BLOCKING" -eq 1 ]; then
        STATUS="held-by-supervisor"
        NEEDS_OWNER="true"
        REASON="Supervisor Bot flagged an issue or open PR (#${SUP_PR:-none}) on ${BASE}."
      fi
      publish_coord "{\"last_run\":\"${NOW_UTC}\",\"active_pr\":null,\"active_branch\":\"${NEXT_BRANCH}\",\"next_item\":\"${NEXT_BRANCH}\",\"status\":\"${STATUS}\",\"needs_owner_attention\":${NEEDS_OWNER},\"owner\":\"${OWNER_HANDLE}\",\"reason\":$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$REASON")}"
      publish_briefing
      exit 0
    fi

    # 6. Auto mode: check Supervisor hold before invoking local/authenticated Antigravity CLI.
    SUP_BLOCKING="$(python3 -c 'import json,sys; s=json.load(open(sys.argv[1])).get("supervisor",{}); print("1" if (s.get("tests_passed") is False or s.get("blocking") is True or s.get("open_pr")) else "0")' "${WORK}/coord.json")"
    if [ "$SUP_BLOCKING" -eq 1 ]; then
      HOLD_MSG="Supervisor Bot reports an active hold or open PR (#${SUP_PR:-none}) on \`${BASE}\`. Waiting for resolution before opening \`${NEXT_BRANCH}\`."
      echo "[HOLD] ${HOLD_MSG}"
      publish_coord "{\"last_run\":\"${NOW_UTC}\",\"active_pr\":null,\"active_branch\":\"${NEXT_BRANCH}\",\"next_item\":\"${NEXT_BRANCH}\",\"status\":\"held-by-supervisor\",\"needs_owner_attention\":true,\"owner\":\"${OWNER_HANDLE}\",\"reason\":$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$HOLD_MSG")}"
      publish_briefing
      exit 0
    fi

    # 7. Auto mode requires local/cached Antigravity CLI (no API key needed in CI briefing mode).
    if [ "${ANTIGRAVITY_ENABLED:-true}" = "false" ] || ! command -v "$AGY_BIN" >/dev/null 2>&1 || { [ -z "${GEMINI_API_KEY:-}" ] && [ "${ANTIGRAVITY_AUTH_MODE:-auto}" != "cached" ]; }; then
      HANDOFF_MSG="No local Antigravity CLI session available for auto mode. Switching to daily briefing for \`${NEXT_BRANCH}\` (${NEXT_TITLE})."
      echo "[SKIP] ${HANDOFF_MSG}"
      publish_coord "{\"last_run\":\"${NOW_UTC}\",\"active_pr\":null,\"active_branch\":\"${NEXT_BRANCH}\",\"next_item\":\"${NEXT_BRANCH}\",\"status\":\"briefing-ready\",\"needs_owner_attention\":false,\"owner\":\"${OWNER_HANDLE}\",\"reason\":\"\"}"
      publish_briefing
      exit 0
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would create branch '${NEXT_BRANCH}' from '${BASE}', invoke ${AGY_BIN} -p for: ${NEXT_TITLE}"
      exit 0
    fi

    # 7. Create dedicated branch, invoke Antigravity CLI, verify invariants & tests, commit & open PR.
    git fetch origin "$BASE"
    git checkout -B "$NEXT_BRANCH" "origin/${BASE}"

    PROMPT="You are Thriti, the ChainRisk v2 roadmap contributor bot.
Implement the next roadmap item on branch '${NEXT_BRANCH}' (tracking issue #${ISSUE}):
- Task: ${NEXT_TITLE}
- Sensitive item: ${IS_SENSITIVE}
Hard invariants:
- Zero external Go runtime deps (go.sum must stay empty).
- Zero os/exec or net/http imports in cmd/ or internal/.
- Keep changes small, focused, tested, and cross-platform (linux/darwin/windows).
Output a short Markdown PR summary after editing."

    AGY_ARGS=(-p "$PROMPT" --output-format text)
    [ -n "${ANTIGRAVITY_MODEL:-}" ] && AGY_ARGS+=(--model "$ANTIGRAVITY_MODEL")
    "$AGY_BIN" "${AGY_ARGS[@]}" > "${WORK}/pr_summary.md"

    if git diff --quiet && [ -z "$(git ls-files --others --exclude-standard)" ]; then
      echo "[INFO] No edits produced for ${NEXT_BRANCH}"
      publish_coord "{\"last_run\":\"${NOW_UTC}\",\"active_pr\":null,\"active_branch\":\"${NEXT_BRANCH}\",\"next_item\":\"${NEXT_BRANCH}\",\"status\":\"no-changes\",\"needs_owner_attention\":true,\"owner\":\"${OWNER_HANDLE}\",\"reason\":\"Antigravity produced no changes for ${NEXT_BRANCH}.\"}"
      exit 0
    fi

    # Verify hard invariants + Go test suite before pushing.
    test ! -s go.sum
    ! grep -rn '"os/exec"' cmd internal
    ! grep -rn '"net/http"' cmd internal
    go vet ./...
    go test -race ./...
    CGO_ENABLED=0 go build ./...

    git config user.name "thriti[bot]"
    git config user.email "thriti-bot@users.noreply.github.com"
    git add -A
    git commit -s -m "feat(v2): ${NEXT_TITLE:0:60}"
    git push --force-with-lease -u origin "$NEXT_BRANCH"

    PR_BODY="Automated daily v2 roadmap PR opened by **Thriti** for #${ISSUE} (\`${NEXT_BRANCH}\`)."$'\n\n'"$(cat "${WORK}/pr_summary.md")"$'\n\n'"Refs #${ISSUE}"$'\n'
    PR_URL="$(gh pr create -R "$REPO" --base "$BASE" --head "$NEXT_BRANCH" --title "feat(v2): ${NEXT_TITLE:0:64}" --body "$PR_BODY")"
    NEW_PR="$(echo "$PR_URL" | grep -oE '[0-9]+$' || true)"
    echo "[PASS] Opened PR #${NEW_PR}: ${PR_URL}"

    if [ "$IS_SENSITIVE" -eq 1 ]; then
      gh pr comment "$NEW_PR" -R "$REPO" --body "<!-- thriti-permission-request -->"$'\n'"### Thriti Contributor Bot — Permission Needed (${OWNER_HANDLE})"$'\n\n'"This roadmap item (\`${NEXT_BRANCH}\`) touches sensitive toolchain/workflow/API areas. Please review and approve before merging to \`${BASE}\`."
      publish_coord "{\"last_run\":\"${NOW_UTC}\",\"active_pr\":${NEW_PR},\"active_branch\":\"${NEXT_BRANCH}\",\"next_item\":\"${NEXT_BRANCH}\",\"status\":\"awaiting-human-permission\",\"needs_owner_attention\":true,\"owner\":\"${OWNER_HANDLE}\",\"reason\":\"Sensitive roadmap PR #${NEW_PR} awaiting owner approval.\"}"
    else
      publish_coord "{\"last_run\":\"${NOW_UTC}\",\"active_pr\":${NEW_PR},\"active_branch\":\"${NEXT_BRANCH}\",\"next_item\":\"${NEXT_BRANCH}\",\"status\":\"pr-opened\",\"needs_owner_attention\":false,\"owner\":\"${OWNER_HANDLE}\",\"reason\":\"\"}"
    fi
    ;;

  *)
    echo "error: unknown subcommand: $SUBCMD" >&2
    usage >&2
    exit 2
    ;;
esac
