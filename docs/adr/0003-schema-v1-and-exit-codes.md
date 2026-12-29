# ADR 0003: Versioned JSON Schema (`v1`) & Deterministic Exit Codes (`0–4`)

- **Status:** Accepted
- **Date:** 2026-12-29
- **Context:** Issue #3 (Phase 1 Architecture Consolidation)

## Decision
All JSON outputs include `"schemaVersion": "v1"` with raw (non-terminal-sanitized) values encoded directly via `encoding/json`. Terminal/Markdown/Mermaid/DOT/SARIF human text always passes through `internal/sanitize.Terminal`. All commands share one exit-code contract:

| Code | Meaning |
| :--- | :--- |
| `0` | Success (or `--help`) |
| `1` | Runtime, parse, XML, or analysis error (including unknown/ambiguous target) |
| `2` | Invalid CLI usage or flags |
| `3` | Policy threshold failed (`>= N` or `--fail-on-expired`) |
| `4` | Configured resource limit or timeout exceeded |

## Consequences
- Downstream automation and `ChainRisk-Lens` can rely on stable JSON shapes and unambiguous CI exit codes.
- Breaking schema changes require incrementing `format.SchemaVersion` (`v2`) with documented migration notes.
