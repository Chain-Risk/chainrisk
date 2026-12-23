# Changelog

All notable changes to `chainrisk` are documented here.

## Unreleased

### Added
- Strict bounded SPDX 2.3 JSON parser (`--root-dir`, `--no-follow`, `--max-file-size`, stdin `-`, duplicate-key rejection, depth/count/string caps, UTF-8 validation, PURL extraction).
- CycloneDX 1.5–1.7 JSON parser with unified `Document` IR and `--input-format auto|spdx|cyclonedx` (XML rejected with JSON-only hint).
- Scoped graph engine (`--scope runtime|dev|build|all`), `SPDXID`/`bom-ref` identity keying, `ResolveTarget` ambiguity/suggestion errors, iterative Tarjan cycle counting, bounded BFS (`--max-depth`, `--timeout`, `--max-nodes`, `--max-edges`), shortest paths, and `--fail-on-impact=<N>` (exit `3`).
- Output formats `--format text|json|sarif|mermaid`, `--show-paths`, `--quiet`, `--max-diagram-nodes`, and atomic symlink-safe `--output` (`internal/safeout`).
- `chokepoints`, `diff` (`--fail-on-new-high-impact=<N>`), `inspect` alias, and `version` subcommand with ldflags metadata.
- Terminal sanitizer (`internal/sanitize`) and `--no-color` / `NO_COLOR` support.
- Deterministic exit codes `0`–`4`, adversarial fixtures, 3 fuzz targets, `BenchmarkDiamondBlast`.
- `.golangci.yml` (v2), hardened CI, Scorecard, Dependabot, GoReleaser v2 with Syft SBOMs & keyless Cosign signing, reusable `action.yml`, `SECURITY.md`, `THREAT_MODEL.md`, `CONTRIBUTING.md`.

### Changed
- Anchored `/chainrisk` in `.gitignore`, normalized CRLF to LF in `README.md` and `testdata/sample.json`, renamed `internal/cli/utlis.go` to `internal/cli/utils.go`.
- Bumped `go.mod` from `go 1.22.2` to `go 1.24.3` (matching VM toolchain; upgrade to a newer supported Go release when available).

## v0.1.0
- Initial SPDX JSON parser, dependency graph, and blast-radius CLI.
