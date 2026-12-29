# ChainRisk Architecture

This document explains how `chainrisk` works internally so contributors and security reviewers can reason about data flow, performance characteristics, and trust boundaries.

---

## High-Level Pipeline

```mermaid
flowchart TD
    IN["Input SBOM\n(SPDX 2.3 / SPDX 3.0 JSON-LD / CycloneDX 1.4-1.7 JSON or stdin)"] --> SBOM["internal/sbom\nSafe open, UTF-8, depth/count/dup-key caps"]
    SBOM --> IR["Unified Document IR\nPackages (Group, Scope, PURLs), Relationships, RootIDs"]
    IR --> GRAPH["internal/graph\nID-keyed adjacency & reverse index, scope filter, Tarjan SCC"]
    VULN["Optional --vuln-report\n(Trivy / Grype / OSV / OpenVEX)"] --> CORR["internal/vuln\nExact-version VEX suppression & matching"]
    POL["Optional --policy\n(.chainrisk.json thresholds & waivers)"] --> CLI
    GRAPH --> CORR
    CORR --> CLI["internal/cli\ninspect | blast | chokepoints | diff | metrics"]
    GRAPH --> CLI
    CLI --> FMT["internal/format\ntext | json (v1) | sarif v2.1.0 | mermaid | markdown | dot"]
    FMT --> OUT["stdout or internal/safeout\n(atomic write, symlink-refusing, os.Root)"]
```

---

## Design Invariants

1. **Zero external Go dependencies:** `go.sum` stays empty; enforced in CI by `depguard` in [`.golangci.yml`](../.golangci.yml).
2. **Offline by default:** No HTTP clients, no `os/exec` calls, no telemetry, and external URLs inside SBOMs are never fetched.
3. **Deterministic outputs:** Every adjacency list, package index, diagnostic list, diff key, and impact delta is explicitly sorted.
4. **Sanitization boundary:** Plain-text stdout/stderr, Markdown cells, Mermaid/DOT labels, and SARIF `message.text` pass through `internal/sanitize.Terminal` (and format-specific escaping). `encoding/json` always receives raw strings untouched.

---

## Package Guide

| Package | Responsibility |
| :--- | :--- |
| `cmd/chainrisk` | Per-subcommand strict flag parsing, exit code mapping (`0–4`), help text. |
| `internal/sbom` | Bounded regular-file & stdin reading (`os.Root`, `O_NOFOLLOW`, `io.LimitReader`), streaming JSON decoding with duplicate-key rejection and depth caps, parsers for SPDX 2.3 (`parser.go`), SPDX 3.0 JSON-LD (`spdx3.go`), and CycloneDX 1.4–1.7 including `components[]`, `services[]`, `group`, `scope`, and `metadata.component` (`cyclonedx.go`), unified `Document` IR (`model.go`). |
| `internal/graph` | Graph construction (`builder.go`, recording `EdgeTypes`), scope filtering (`runtime`/`dev`/`build`/`all`, `DEV_TOOL_OF`, opt-in `CONTAINS`), declared root handling (`DeclaredRootIDs`), target disambiguation (`resolve.go`), shortest-path BFS & count-only BFS (`blast.go`), SCC-condensed chunked 1024-bit DAG reachability (`reachability.go`), `Chokepoints`, versionless `DiffGraphs` & set-based impact delta (`analysis.go`), offline reachability risk scoring (`score.go`), and developer metrics & insights (`metrics.go`). |
| `internal/vuln` | Offline parser & graph correlator for Trivy, Grype, OSV-Scanner, and OpenVEX JSON. Tracks per-package VEX suppression (`SuppressedByPackageID`) and enforces exact-version OpenVEX scoping. |
| `internal/policy` | Strict JSON loader (`DisallowUnknownFields`, `1 MiB` cap) for `.chainrisk.json` thresholds and expiring waivers (`YYYY-MM-DD` / RFC3339). |
| `internal/format` | Versioned JSON (`schemaVersion: "v1"`), SARIF v2.1.0 with SHA-256 `partialFingerprints` (`sarif.go`), escaped Mermaid (`mermaid.go`), PR-ready Markdown tables including `MetricsMarkdown` (`markdown.go`), and escaped Graphviz DOT (`dot.go`). |
| `internal/cli` | Command runners, ANSI/Unicode terminal dashboard rendering (`metrics.go`), color suppression (`--no-color` / `NO_COLOR`), and shell completions (`completion.go`). |
| `internal/safeout` | Atomic temp-file + `Sync` + `Rename` writer that refuses overwriting symlinks/non-regular files and honors `--root-dir`. |
| `internal/sanitize` | Strips 7/8-bit ANSI CSI/OSC/DCS/SOS/PM/APC, C0/C1 controls, CRLF, zero-width, BOM, and bidi controls. |

---

## Key Algorithms

### 1. Chunked SCC-Condensed DAG Bitset Reachability (`internal/graph/reachability.go`)
- `Chokepoints`, `DiffGraphs`, and `ComputeMetrics` need exact downstream counts for every node without allocating `parent` maps or `ShortestPath` slices.
- Iterative Tarjan's algorithm condenses `g.Reverse` into SCCs in **reverse topological order** — every condensed edge `s → t` satisfies `t < s`.
- Processing targets in **1024-node horizontal chunks** (`16 × uint64 = 128 bytes` per SCC) keeps peak bitset memory bounded to `~128 B × numSCCs` while bitwise-ORing downstream sets in a single topological sweep.
- When `--max-depth` or a tight `--max-nodes` bound is set, `Chokepoints` automatically falls back to `DownstreamCounts` (count-only bounded BFS).

### 2. Versionless `diff` Matching & Set-Based Impact Delta (`internal/graph/analysis.go`)
- `CanonicalPackageKey` strips `@version`, `?qualifiers`, and `#subpath` from PURLs (preserving npm `@scope/` prefixes like `pkg:npm/@babel/core`), falling back to `group/name`, `name`, then `SPDXID`.
- Patch bumps (e.g., `lodash@4.17.20 → 4.17.21`) are classified as `changed` instead of false `removed + added` high-impact regressions.
- For graphs up to `5,000` nodes, `DiffGraphs` computes `NewlyImpacted` and `NoLongerImpacted` canonical key sets so swapped downstream dependents are caught even when the scalar count stays unchanged.

### 3. Offline Reachability Risk Scoring (`internal/graph/score.go`)
- Computes a deterministic `0–100` score from each downstream entry's shortest path:
  - **Depth decay:** `decay^(depth-1)` (default `decay = 0.7`).
  - **Link weight:** minimum edge weight along the path (`STATIC_LINK`/`DYNAMIC_LINK = 1.0`, `DEPENDS_ON`/`DEPENDENCY_OF`/`RUNTIME_DEPENDENCY_OF = 0.9`, `CONTAINS = 0.7`, dev/build/optional = `0.5`).
  - **Saturation:** `impactFactor = 1 - exp(-weightedImpact / 4)`.
  - **Severity & VEX:** `CRITICAL = 1.0`, `HIGH = 0.8`, `MEDIUM/MODERATE = 0.55`, `LOW = 0.3`, structural baseline = `0.25`, OpenVEX-suppressed = `0.0`.
  - **Final score:** `round1(100 * impactFactor * severityFactor)`.

### 4. Developer Metrics & Health Grade (`internal/graph/metrics.go`)
- Multi-source forward BFS from `RootIDs` computes exact `DepthDistribution`, `MaxDepth`, `AvgDepth`, `DirectDepCount`, `TransitiveDepCount`, and `AmplificationRatio = transitive / direct`.
- Extracts package ecosystems from PURL prefixes (`pkg:<type>/...`), calculates PURL/version/linked coverage, grades SBOM health (`A–F`), and emits actionable `Insight` items.

### 5. Direction Convention
- `Adjacency[A]` contains `B` when `A` depends on `B`.
- `Reverse[B]` contains `A` when `A` depends on `B` — this is the **blast-radius propagation direction** (if `B` fails, `A` is impacted).
- `DEPENDENCY_OF` / `RUNTIME_DEPENDENCY_OF` invert `(a, b)` into `(b, a)` during graph construction so all downstream traversals share one convention.

---

## Architecture Decision Records (ADRs)

- [ADR 0001: Zero External Dependencies & Offline Deterministic Core](adr/0001-zero-deps-and-offline-core.md)
- [ADR 0002: Separation of `chainrisk` and `ChainRisk-Lens`](adr/0002-chainrisk-and-lens-separation.md)
- [ADR 0003: Versioned JSON Schema (`v1`) & Deterministic Exit Codes (`0–4`)](adr/0003-schema-v1-and-exit-codes.md)

---

## Security & Trust Model

See [`SECURITY.md`](../SECURITY.md) and [`THREAT_MODEL.md`](../THREAT_MODEL.md) for full threat boundaries and mitigations.
