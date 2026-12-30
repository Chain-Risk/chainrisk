# Stability & Compatibility Guarantees (`v1.0.0` GA)

As of **`v1.0.0` (Production GA)**, `chainrisk` enforces the following compatibility contract for all `v1.x` releases. Releases are published on a **weekly Wednesday schedule** (plus urgent security fixes as needed).

## 1. JSON Output Schema (`schemaVersion: "v1"`)
- Every JSON-producing command (`inspect`, `blast`, `chokepoints`, `diff`, `metrics`, `policy check`, `policy explain`) emits `"schemaVersion": "v1"` and `"command": "<name>"`.
- Existing top-level and nested JSON field names will **not** be removed or change types within `v1.x`. Additive optional fields may be introduced in minor releases.
- JSON output always contains raw strings untouched by `internal/sanitize.Terminal`.
- Enforced continuously by [`internal/cli/schema_freeze_test.go`](../internal/cli/schema_freeze_test.go).

## 2. SARIF v2.1.0
- `inspect`, `blast`, and `diff` emit SARIF v2.1.0 with stable `chainrisk/v1` SHA-256 `partialFingerprints` and sanitized `message.text`.
- Enforced by [`internal/format/sarif_schema_test.go`](../internal/format/sarif_schema_test.go).

## 3. CLI Exit Codes (`0–4`)
| Code | Meaning |
| :--- | :--- |
| `0` | Success (or `--help`) |
| `1` | Runtime, parse, XML, or analysis error (including unknown/ambiguous target) |
| `2` | Invalid CLI usage or flags |
| `3` | Policy threshold failed (`>= N` or `--fail-on-expired`) |
| `4` | Configured resource limit or timeout exceeded |

## 4. Security & Offline Invariants
- Zero external Go runtime dependencies (`go.sum` empty; enforced by `depguard`).
- Zero `os/exec` subprocess calls and zero `net/http` clients (enforced by CI `smoke-e2e` job).
- Symlink-refusing atomic writes (`internal/safeout`), `os.Root` confinement (`--root-dir`), and `O_NOFOLLOW` on Unix (`--no-follow`).

## 5. Deprecation Policy
- Breaking changes to CLI flags, exit codes, or `schemaVersion` require a major version bump (`v2.0.0` / `"schemaVersion": "v2"`) with documented migration notes.
