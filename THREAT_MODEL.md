# Threat Model

`chainrisk` processes potentially **untrusted SBOM files** (from third-party builds,
container images, or pull requests) inside developer terminals and CI runners.

## Non-Goals / Assumptions

- `chainrisk` does **not** authenticate SBOM provenance or verify signatures on input SBOMs.
- `chainrisk` does **not** perform network calls, execute subprocesses, or follow external URLs/refs.
- Output accuracy is bounded by the completeness of the input SBOM; missing/dangling edges are surfaced via diagnostics on `stderr`.

## Trust Boundaries & Mitigations

| Threat | Mitigation |
| :--- | :--- |
| Oversized files, devices (`/dev/zero`), FIFOs, or TOCTOU growth | `os.Open` + `f.Stat().Mode().IsRegular()` (skipped only for stdin `-`) + `io.LimitReader(r, max+1)`; default `64 MiB`, exits `4`. |
| Path traversal & symlink escapes in CI | `--root-dir` enforces Go 1.24 `os.Root` confinement; `--no-follow` uses `syscall.O_NOFOLLOW` on Unix (documented best-effort `Lstat` fallback on non-Unix). |
| Unsafe report overwrites | `internal/safeout` uses temp file + `Sync` + `Rename`, restricts mode to `0600`/`0644`, refuses overwriting symlinks/non-regular files, and honors `--root-dir`. |
| JSON bombs, key smuggling, invalid UTF-8 | `utf8.Valid`, streaming `encoding/json.Decoder`, object root only, no trailing tokens, depth `<= 64`, duplicate-key rejection at all levels, case-sensitive retained keys, identity string cap `4096`, metadata string cap `1 MiB`. |
| Graph DoS / spoofed blast radius | Keyed by `SPDXID`/`bom-ref` (duplicate IDs rejected, colliding names never merged); explicit `relationshipType` + `--scope`; edge deduplication; self-edge skip; head-cursor BFS with mark-on-enqueue; `MaxNodes`/`MaxEdges`/`--max-depth`/`--timeout` (exits `4`); iterative Tarjan SCC. |
| Terminal / CI log / Mermaid / DOT injection | `internal/sanitize.Terminal` strips 7-bit/8-bit CSI, OSC/DCS/SOS/PM/APC, ISO-2022 escapes, C0/C1 controls, `\r`/`\n`, zero-width, BOM, and bidi chars on all plain-text stdout/stderr, Markdown cells, DOT labels, and SARIF `message.text`. `internal/format.EscapeMermaid` escapes syntax/HTML/`%%{init:...}%%` inside synthetic node IDs. Raw values are passed untouched to `encoding/json`. |
| Untrusted vulnerability or policy files | `internal/vuln` enforces regular-file checks, UTF-8 validity, and `MaxFileBytes`; `internal/policy` enforces a `1 MiB` cap, `DisallowUnknownFields`, and waiver expiry dates. |
| Silent CI failures | Deterministic exit codes: `0` ok, `1` error/unknown-or-ambiguous target, `2` usage, `3` policy failed, `4` limit exceeded. |
| Supply chain | Zero external Go runtime deps (`depguard` enforced in `.golangci.yml`), SHA-pinned GitHub Actions, `CGO_ENABLED=0 -trimpath`, `scratch` Dockerfile, checksums, Syft SPDX SBOMs, keyless Cosign release signing (`verify-cosign: "true"` by default in `action.yml`), Dependabot, Scorecard. |
