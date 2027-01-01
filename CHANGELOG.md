# Changelog

All notable changes to `chainrisk` are documented here.

## [Unreleased]

### Added
- **Antigravity Supervisor Bot** (`scripts/supervise-main.sh`, `scripts/test-supervise-main.sh`, `.github/workflows/supervisor.yml`): monitors `main` on push and daily at `04:00 UTC`, verifies hard invariants (`go.sum` empty, zero `os/exec`/`net/http` in `cmd/` & `internal/`), runs `go mod verify`, `gofmt`, `go vet`, `go test -race -cover`, and static build, detects deprecated Go patterns, EOL Go versions (`go.mod` / `Dockerfile`), and GitHub Action SHA/version drift, invokes Antigravity CLI (`agy -p`) when available & authenticated (`GEMINI_API_KEY` or cached creds), updates `CHANGELOG.md` idempotently, and opens a PR on `bot/supervisor-YYYY-MM-DD` (never pushing directly to `main`).
- **Thriti Contributor Bot** (`scripts/thriti-bot.sh`, `scripts/test-thriti-bot.sh`, `.github/workflows/thriti.yml`): coordinates with Supervisor via a shared JSON status marker on [#30](https://github.com/Chain-Risk/chainrisk/issues/30), runs daily (`05:30 UTC`) to open/manage v2 roadmap PRs, merges automatically only when Supervisor & CI gates pass on non-sensitive paths, tags `@jijo-OO7` whenever human permission is required (sensitive files, holds, failures, merge denial, or Wednesday release milestones), and automatically updates the [#30](https://github.com/Chain-Risk/chainrisk/issues/30) roadmap checklist on merge.
- **v2 tracking issue & roadmap** ([#30](https://github.com/Chain-Risk/chainrisk/issues/30)): captures full CLI v1.2.2 audit findings, branch-per-feature/issue policy, daily PR cadence, and weekly Wednesday release schedule through `v2.0.0` GA (Wed 2027-02-03).

### Changed
- Documented branching, daily PR / weekly Wednesday release cadence, and Supervisor Bot usage in `CONTRIBUTING.md`.

## v1.2.2 (2026-12-31)

### Fixed
- **GitHub Action flag scoping (`action.yml`):** only pass `--epss` and `--kev` to `blast` and `metrics` (the subcommands that register those flags), preventing exit code `2` when invoking `inspect`, `chokepoints`, `diff`, or `fleet`.

### Changed
- Updated pinned install, Docker, Homebrew, Cosign verification, and Action examples across `README.md`, `docs/USAGE.md`, `action.yml`, and `examples/github-workflow.yml` to `v1.2.2`, and noted `fleet` support in `docs/USAGE.md`.
- Backfilled `v1.2.1` changelog entry.

## v1.2.1 (2026-12-30)

### Changed
- Updated `action.yml` for GitHub Marketplace v1.2 (`fleet` command, `epss`, `kev`, and `fail-on-copyleft` inputs).
- Updated `README.md` to link the website (`chain-risk.github.io`), interactive `hackme.enc` game, and Capabilities Guide.

## v1.2.0 (2026-12-30)

### Added
- **SPDX & CycloneDX license IR + copyleft detection** (`internal/sbom/model.go`, `parser.go`, `cyclonedx.go`, `internal/graph/metrics.go`): parses `licenseConcluded`/`licenseDeclared` (SPDX 2.3) and `licenses[]` (`expression`, `license.id`, `license.name` in CycloneDX), flags `AGPL`/`GPL`/`LGPL`/`SSPL`/`CPL`/`CDDL`/`EPL`/`MPL`, renders a **LICENSE BREAKDOWN** chart in `chainrisk metrics` (text & Markdown), and adds `--fail-on-copyleft` / `failOnCopyleft`.
- **Offline EPSS & CISA KEV enrichment** (`internal/vuln/intel.go`, `internal/graph/score.go`, `--epss`, `--kev`): loads local FIRST EPSS CSV/JSON and CISA KEV JSON snapshots with zero network access to boost `blast --score` and `metrics` risk scores (capped at `1.4x`, always overridden to `0` by OpenVEX suppression).
- **Fleet / multi-SBOM mode (`chainrisk fleet <file|dir>...`)** (`internal/cli/fleet.go`): analyzes multiple microservice SBOMs in one pass and ranks shared dependencies hitting multiple services (`text`, `json`, `markdown`).
- **Policy profiles (`"extends": "strict" | "balanced" | "audit-only"`)** in `internal/policy/policy.go` (explicit fields override profile defaults).
- **Raised `diff` set-delta node cap** from `5,000` → `50,000` nodes (`internal/graph/analysis.go`).
- **Keyless Cosign signing for GHCR container images** (`.github/workflows/docker.yml`, SHA-pinned `sigstore/cosign-installer@v3.8.2`).
- **Newcomer guide & PR comment helper:** [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md) (linked prominently from `README.md`) and [`examples/pr-comment-workflow.yml`](examples/pr-comment-workflow.yml).
- **Tests added:** `internal/sbom/v12_test.go`, `internal/vuln/intel_test.go`, `internal/graph/v12_test.go`, `internal/policy/v12_test.go`, `internal/cli/v12_test.go`.

## v1.0.0 (2026-12-30) — Production GA

### Highlights & Verification
- **First stable GA release:** locks CLI commands (`inspect`/`sbom-info`, `blast`, `chokepoints`, `diff`, `metrics`, `policy check|explain`, `completion`, `version`), exit codes `0–4`, SARIF v2.1.0 with SHA-256 `partialFingerprints`, and JSON `schemaVersion: "v1"` (see [`docs/STABILITY.md`](docs/STABILITY.md)).
- **Full pre-release audit passed:**
  - Zero external Go runtime dependencies (`go.sum` empty; `depguard` enforced), zero `os/exec` calls, zero `net/http` clients.
  - All 7 CI jobs passed on `main` (including `Cross-Platform (macos-latest)`, `Cross-Platform (windows-latest)`, `End-to-End Smoke & Scripts`, `Lint (golangci-lint)`, `Vulnerability Scan (govulncheck)`, `Test, Vet and Build`, and `Fuzz Smoke Test`).
  - Static `CGO_ENABLED=0` cross-compiles verified across `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, and `windows/arm64`.
  - End-to-end binary checks confirmed all documented formats (`text`, `json`, `sarif`, `mermaid`, `markdown`, `dot`), shell completions (`bash`, `zsh`, `fish`), real-world fixtures, and exit codes `0`, `1`, `2`, `3`, `4`.
  - `examples/github-workflow.yml` aligned to `Chain-Risk/chainrisk@v1.0.0`.
- **Architecture consolidation (Issue #3):** documented in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and ADRs [`0001`](docs/adr/0001-zero-deps-and-offline-core.md), [`0002`](docs/adr/0002-chainrisk-and-lens-separation.md), and [`0003`](docs/adr/0003-schema-v1-and-exit-codes.md).
- **Release cadence:** ongoing releases move to a **weekly Wednesday schedule** (with `@latest`, `:latest`, and `/releases/latest` always tracking the newest release).

## v0.9.0 (2026-12-30) — Release Candidate

### Added
- **Cross-platform CI matrix** (`.github/workflows/ci.yml`): adds `macos-latest` and `windows-latest` jobs running `go vet`, `go test -cover`, and `CGO_ENABLED=0` static builds (while preserving the required `Test, Vet and Build` check name).
- **End-to-end smoke & invariant enforcement job** (`smoke-e2e` in `.github/workflows/ci.yml`): enforces empty `go.sum`, zero `os/exec` and zero `net/http` imports, `bash -n scripts/*.sh`, and exercises `inspect`, `metrics`, `blast --score`, `chokepoints`, `diff`, and `policy check/explain` against real-world corpus & example fixtures.
- **JSON `schemaVersion: "v1"` stability freeze** ([`internal/cli/schema_freeze_test.go`](internal/cli/schema_freeze_test.go) & [`docs/STABILITY.md`](docs/STABILITY.md)): locks envelope and required top-level keys across all JSON-emitting commands and verifies raw non-sanitized strings inside JSON.
- **Live Syft/Trivy smoke helper** ([`scripts/smoke-live.sh`](scripts/smoke-live.sh)) for local end-to-end validation when `syft` or `trivy` is installed.

## v0.8.0 (2026-12-29)

### Added
- **Cosign + SHA-256 release verification script** ([`scripts/verify-release.sh`](scripts/verify-release.sh)): supports `latest` or pinned `vX.Y.Z` tags, verifies the GitHub OIDC keyless Cosign signature on `checksums.txt`, and checks local archive SHA-256 digests.
- **Homebrew formula renderer** ([`scripts/render-homebrew-formula.sh`](scripts/render-homebrew-formula.sh)): validates all 4 platform SHA-256 digests from `checksums.txt` and renders [`packaging/homebrew/chainrisk.rb.tmpl`](packaging/homebrew/chainrisk.rb.tmpl).
- **GHCR digest inspection & packaging docs** in [`docs/USAGE.md`](docs/USAGE.md).
- Expanded tests for `cmd/chainrisk` (`v08_test.go`), `internal/sbom` (`v08_test.go`), and `internal/safeout` (`v08_test.go`).

## v0.7.0 (2026-12-29)

### Added
- **`chainrisk policy check` & `chainrisk policy explain` subcommands** (`internal/cli/policy.go`, `cmd/chainrisk/main.go`): strictly validate `.chainrisk.json`, report effective scope/thresholds, list active vs expired waivers with reasons and expiry dates, support `--format=text|json` (`schemaVersion: "v1"`), and exit `3` when expired waivers exist with `--fail-on-expired`.
- **SARIF v2.1.0 schema validation tests** (`internal/format/sarif_schema_test.go`): verify required `$schema`, `version`, `tool.driver`, `rules`, `ruleId` membership, valid `level`, sanitized `message.text`, `locations`, and 32-hex SHA-256 `partialFingerprints` across `inspect`, `blast`, and `diff`.
- **`os.Root` symlink-swap race test** (`internal/safeout/race_test.go`): concurrent writer + symlink-swap test under `-race` confirming symlink targets are never overwritten.
- **Initial Architecture Decision Records** (`docs/adr/0001-zero-deps-and-offline-core.md`, `0002-chainrisk-and-lens-separation.md`, `0003-schema-v1-and-exit-codes.md`) fulfilling Issue #3 (Phase 1 Architecture Consolidation).
- Updated `bash`/`zsh`/`fish` shell completions for `policy check|explain` and `--fail-on-expired`.

## v0.6.0 (2026-12-29)

### Performance
- **Single-allocation `ShortestPath` & pre-sized BFS maps** (`internal/graph/blast.go`): `buildShortestPath` now fills the path backwards in one allocation (eliminating intermediate slice regrowth). `BenchmarkDiamondBlast` (6,001 layered diamond nodes): **`41.8 ms → 24.6 ms` (-41.2%)**, **`24.0 MB → 9.5 MB` (-60.6%)**, **`46,554 → 6,146` allocs/op (-86.8%)**.
- **Zero-allocation `EdgeKey` struct** (`internal/graph/graph.go`, `internal/graph/builder.go`): replaces per-edge `from+"\x00"+to` string concatenation with `EdgeKey{From, To}` and pre-sizes `PURLIndex`, `NameIndex`, and `seenEdges`.
- Added `BenchmarkScale50kBuildGraph` (`50,000` nodes / `~100,000` edges builds in **`~316 ms` / `51.5 MB`**).

### Fixed
- **SPDX 3.0 `devToolOf` / `dev_tool_of` normalization** (`internal/sbom/spdx3.go`): maps to `DEV_TOOL_OF` so `--scope=dev` and `--scope=all` pick up SPDX 3.0 dev tool edges consistently.

### Tests & Docs
- Raised statement coverage across core packages (`internal/policy`: `67.9% → 94.3%`, `internal/format`: `65.5% → 92.2%`, `internal/vuln`: `65.1% → 87.8%`, `internal/safeout`: `71.4% → 76.2%`, `internal/sbom`: `72.6% → 74.7%`).
- Documented the zero-`os/exec` shell-pipeline workflow for pairing `chainrisk` with `ChainRisk-Lens` in [`docs/USAGE.md`](docs/USAGE.md).

## v0.5.0 (2026-12-29)

### Added
- **Developer metrics & insights dashboard (`chainrisk metrics`):** computes structural KPIs, health grade (`A–F`), ecosystem breakdown, depth distribution histogram, SBOM hygiene bars (PURL/version/linked coverage), top chokepoints, optional vulnerability exposure, and actionable developer insights — rendered with Unicode box-drawing and ANSI-aware bar charts (respecting `--no-color` / `NO_COLOR`), plus JSON (`schemaVersion: "v1"`) and Markdown formats (`internal/graph/metrics.go`, `internal/cli/metrics.go`, `internal/format/markdown.go`).
- **Offline reachability risk scoring (`blast --score`, `--depth-decay`):** computes a deterministic 0–100 score combining depth decay along shortest paths, edge relationship weights (`STATIC_LINK`/`DYNAMIC_LINK`, `DEPENDS_ON`, `CONTAINS`, dev/build/optional), vulnerability severity, and OpenVEX suppression (`internal/graph/score.go`, `internal/graph/builder.go`).
- **Per-package OpenVEX suppression tracking** (`SuppressedByPackageID` on `vuln.Report` in `internal/vuln/vuln.go`) so suppressed target vulnerabilities clearly report `0.0/100 MINIMAL` under `blast --score`.
- **`latest` install & Action support:** `action.yml` now supports `version: latest` (default, resolved to the newest release tag before Cosign verification) and `command: metrics`. `README.md` and `docs/USAGE.md` now lead with `@latest`, `:latest`, and `/releases/latest` install instructions alongside pinned CI examples.
- Updated shell completions (`bash`/`zsh`/`fish`) and unit/CLI tests (`internal/graph/v05_test.go`, `internal/cli/metrics_test.go`).

## v0.4.0 (2026-12-29)

### Added
- **Set-based `diff` impacted-component delta** (`internal/graph/analysis.go`): tracks exact `newlyImpacted` and `noLongerImpacted` canonical downstream component keys (catching swapped dependents even when total counts remain unchanged) in JSON, text, and Markdown outputs.
- **CycloneDX `services[]` parsing** (`internal/sbom/cyclonedx.go`) into the unified `Document` IR with synthetic ID warnings and duplicate `bom-ref` protection.
- **SPDX `DEV_TOOL_OF` relationship support** under `--scope=dev` and `--scope=all` (`internal/graph/builder.go`).
- **Homebrew formula template** at [`packaging/homebrew/chainrisk.rb.tmpl`](packaging/homebrew/chainrisk.rb.tmpl).
- **Runnable examples suite** under [`examples/`](examples/) (`base.cdx.json`, `head.cdx.json`, `.chainrisk.json`, `trivy-vuln-report.json`, `openvex.json`, `github-workflow.yml`).
- **Dedicated docs hub:** [`docs/USAGE.md`](docs/USAGE.md), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/EXAMPLES.md`](docs/EXAMPLES.md), and mascot illustration (`docs/assets/oswald.jpg`).

### Changed
- Rewrote `README.md` into a friendly, visual home guide featuring Oswald the Octopus and direct links to technical docs.
- Updated `CONTRIBUTING.md` to reference the new docs and match DCO-only (`git commit -s`) repository rulesets.

## v0.3.0 (2026-12-29)

### Added
- **SCC-condensed DAG bitset reachability** (`internal/graph/reachability.go`) computing exact `(direct, transitive, total)` downstream impact for every node in bounded `~128 B * numSCCs` memory via 1024-bit horizontal passes — wired automatically into `chokepoints` and `diff` when no `--max-depth` / tight `--max-nodes` bound is set.
- **Real-world SBOM corpus fixtures** (`testdata/realworld/syft-spdx-2.3.json`, `testdata/realworld/trivy-cdx-1.5.json`) exercising `CONTAINS`, `DYNAMIC_LINK`, `DEPENDENCY_OF`, `NOASSERTION`, `DocumentRef-*`, Maven `group`, npm `@scope/`, nested `components[]`, `optional`/`excluded` scopes, and `metadata.component` roots.
- **GHCR container publishing workflow** (`.github/workflows/docker.yml`, SHA-pinned) publishing `ghcr.io/chain-risk/chainrisk` on `v*` tags.
- `BenchmarkDiamondChokepoints` and multi-chunk SCC-DAG differential equivalence tests (`internal/graph/reachability_test.go`).

### Fixed
- **OpenVEX suppression scoping bug** in `internal/vuln/vuln.go`: empty package names no longer suppress unrelated findings, and versioned OpenVEX `not_affected`/`fixed` statements (`pkg:npm/foo@1.0.0`) no longer suppress different vulnerable versions (`pkg:npm/foo@2.0.0`) installed side by side.
- Expanded test coverage for `internal/vuln` and `internal/policy`.

## v0.2.0 (2026-12-29)

### Added
- **SPDX 3.0 JSON-LD parser** (`internal/sbom/spdx3.go`, `--input-format spdx3`) with `@graph` support, `externalIdentifier` PURL extraction, and `rootElement` capture.
- **CycloneDX 1.4–1.7 enhancements:** preserves `group` and `scope` (`optional`/`excluded`), emits `CONTAINS` edges for nested `components[]`, and honors declared `metadata.component` roots via `DeclaredRootIDs`.
- **Opt-in containment & quality gates:** `--include-contains`, `--fail-on-cycles`, `--fail-on-dangling`, and `--min-purl-coverage=<P>`.
- **Offline vulnerability & VEX correlation** (`internal/vuln`, `--vuln-report`, `--fail-on-vuln-impact=<N>`) supporting Trivy, Grype, OSV-Scanner, and OpenVEX JSON (suppressing `not_affected`/`fixed`).
- **Policy config & expiring waivers** (`internal/policy`, `--policy .chainrisk.json`) with strict unknown-field rejection and RFC3339/`YYYY-MM-DD` expiry warnings.
- **New output formats:** `--format markdown` (PR summary tables) and `--format dot` (escaped Graphviz DOT).
- **Shell completions:** `chainrisk completion bash|zsh|fish`.
- **Minimal container build:** `scratch`-based [`Dockerfile`](Dockerfile).
- **From Phases 1–7:** Strict bounded SPDX 2.3 JSON & CycloneDX JSON parsers, unified `Document` IR, scoped graph engine, `ResolveTarget`, iterative Tarjan SCC, bounded BFS with shortest paths, `chokepoints`, `diff`, `inspect`, `version`, SARIF v2.1.0, Mermaid, `internal/safeout`, `internal/sanitize`, exit codes `0–4`, adversarial fixtures, fuzz targets, GoReleaser v2, Syft SBOMs, keyless Cosign signing, composite `action.yml`, Scorecard, and Dependabot.

### Changed / Fixed
- **Count-only reachability fast path:** `Graph.DownstreamCounts` removes `parent` and `ShortestPath` allocations from `chokepoints` and `diff`.
- **Versionless `diff` matching:** `CanonicalPackageKey` strips `@version`, `?qualifiers`, and `#subpath` (preserving npm `@scope/`), preventing routine patch bumps from triggering false `added+removed` / exit `3` policy failures.
- **SARIF v2.1.0 improvements:** added SHA-256 `partialFingerprints`, `fullDescription`, and `helpUri`; `DiffSARIF` now emits `Added`/`Changed` results when no high-impact breach occurs instead of an empty list.
- **GitHub Action hardening:** `action.yml` handles Windows `.zip` archives, defaults `verify-cosign` to `"true"`, and exposes `policy`, `vuln-report`, and `include-contains`.
- **SHA-pinned workflows:** pinned all GitHub Actions in `.github/workflows/*.yml` to exact commit SHAs.
- Removed stale pre-merge banner from `README.md`.

## v0.1.0
- Initial SPDX JSON parser, dependency graph, and blast-radius CLI.
