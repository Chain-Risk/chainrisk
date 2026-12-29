<p align="center">
  <img src="ChainRisk_logo.png" alt="ChainRisk logo" width="460">
</p>

<h1 align="center">ChainRisk</h1>

<p align="center">
  <strong>Zero-dependency, offline CLI for SBOM dependency graph, blast-radius, chokepoint, and diff analysis.</strong>
</p>

<p align="center">
  <a href="https://github.com/Chain-Risk/chainrisk/actions/workflows/ci.yml"><img src="https://github.com/Chain-Risk/chainrisk/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache 2.0 License"></a>
  <img src="https://img.shields.io/badge/go-1.24.3%2B-00ADD8.svg" alt="Go 1.24.3+">
  <img src="https://img.shields.io/badge/dependencies-zero%20external-brightgreen.svg" alt="Zero External Dependencies">
  <img src="https://img.shields.io/badge/runtime-offline-lightgrey.svg" alt="Offline by Default">
</p>

---

## Overview

**ChainRisk** answers one operational question before you merge a dependency bump or triage an advisory:

> **If a single dependency fails or is compromised, what downstream components are impacted?**

Rather than replacing CVE databases, ChainRisk operates directly on **SPDX 2.3 JSON**, **SPDX 3.0 JSON-LD**, and **CycloneDX 1.4–1.7 JSON** SBOMs (including live pipes via stdin `-`) to produce deterministic dependency graphs, shortest propagation paths, chokepoint rankings, PR-level impact diffs, and optional offline vulnerability/VEX correlation.

### Design Principles

- **Zero external Go runtime dependencies:** Pure Go standard library (`go.sum` is `0` bytes; enforced by `depguard` in `.golangci.yml`).
- **Offline by default:** No HTTP/network calls, no `os/exec` subprocesses, no telemetry, and no fetching of external URLs/refs from SBOMs.
- **Fail-safe for CI and terminals:** Bounded regular-file and streaming JSON reads, optional `os.Root` confinement and `O_NOFOLLOW` symlink checks, atomic symlink-refusing writes, sanitized plain-text/Markdown/SARIF/Mermaid/DOT outputs, and deterministic exit codes `0–4`.
- **Cross-platform static builds:** `linux`, `darwin`, and `windows` (`amd64`/`arm64`) with `CGO_ENABLED=0 -trimpath`, plus a minimal `scratch` [`Dockerfile`](Dockerfile).

---

## Architecture

```text
 SPDX 2.3 / SPDX 3.0 JSON-LD / CycloneDX 1.4–1.7 JSON (file or stdin '-')
                         |
                         v
       internal/sbom  (safe open, UTF-8, depth/count/dup-key caps)
                         |
                         v
             Unified Document IR  (format-agnostic, group/scope/roots)
                         |
                         v
      internal/graph  (ID-keyed, --scope, --include-contains, Tarjan SCC)
                         |
         +---------------+---------------+---------------+
         |               |               |               |
         v               v               v               v
      inspect          blast        chokepoints         diff
         |               |               |               |
         +---------------+---------------+---------------+
                         |
                         v
  optional: internal/vuln (Trivy/Grype/OSV/OpenVEX) + internal/policy (.chainrisk.json)
                         |
                         v
  text | json (v1) | sarif v2.1.0 | mermaid | markdown | dot
                         |
                         v
        stdout or internal/safeout (atomic, symlink-safe)
```

---

## Capabilities

| Capability | Summary |
| :--- | :--- |
| **Hardened CLI & Terminal Safety** | Deterministic exit codes `0–4`, strict per-subcommand flags, `--help`, `completion bash|zsh|fish`, `version` (ldflags `Version`/`Commit`/`Date`), `inspect` alias, `--no-color`/`NO_COLOR`, and `internal/sanitize.Terminal`. |
| **Safe I/O & Multi-Format SBOMs** | `os.Root` (`--root-dir`), Unix `O_NOFOLLOW` (`--no-follow`), `mode.IsRegular()`, `io.LimitReader` (`--max-file-size`, default `64 MiB`), stdin `-`, strict UTF-8/depth/count/dup-key caps, **SPDX 2.3 JSON**, **SPDX 3.0 JSON-LD**, and **CycloneDX 1.4–1.7 JSON** (with `group`, `scope`, `metadata.component` roots, and nested `CONTAINS` edges). |
| **Fast Scoped Graph Engine** | Keyed by `SPDXID`/`bom-ref`; `--scope runtime|dev|build|all`; opt-in `--include-contains`; honors declared `RootIDs` (`metadata.component` / `rootElement`); count-only `DownstreamCounts` fast path for `chokepoints`/`diff`; versionless `diff` matching (patch bumps no longer trigger false `added+removed` high-impact failures); iterative Tarjan SCC; head-cursor BFS with `--max-depth` and `--timeout`. |
| **Offline Vuln/VEX & Policy Waivers** | Optional `--vuln-report` auto-detects **Trivy**, **Grype**, **OSV-Scanner**, and **OpenVEX** JSON (suppressing `not_affected`/`fixed` findings) with `--fail-on-vuln-impact=<N>`. Optional `--policy` (`.chainrisk.json`) configures thresholds and expiring waivers, plus SBOM quality gates (`--fail-on-cycles`, `--fail-on-dangling`, `--min-purl-coverage`). |
| **Daily-Workflow Formats** | `--format text|json|sarif|mermaid|markdown|dot`, `--show-paths`, `--quiet`, `--max-diagram-nodes`, atomic `--output`, versioned `"schemaVersion": "v1"` JSON, SARIF v2.1.0 with `partialFingerprints` (`fullDescription` + `helpUri`, and non-empty `DiffSARIF` default output), PR-ready Markdown tables, escaped Mermaid, and Graphviz DOT. |
| **Hardened Supply Chain & CI** | `.golangci.yml` (v2, `depguard` zero-dep rule), SHA-pinned GitHub Actions across all workflows, OpenSSF Scorecard, weekly Dependabot, GoReleaser v2 (Syft SPDX SBOMs + keyless Cosign signing), Windows `.zip`-aware composite `action.yml` (`verify-cosign: "true"` by default), and minimal `scratch` `Dockerfile`. |

---

## Installation & Verification

### Using Go

```bash
go install github.com/Chain-Risk/chainrisk/cmd/chainrisk@v0.3.0
```

### Build from source (static, no cgo)

```bash
git clone https://github.com/Chain-Risk/chainrisk.git
cd chainrisk
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o chainrisk ./cmd/chainrisk
./chainrisk version
```

### Container image (`ghcr.io/chain-risk/chainrisk`)

```bash
docker run --rm -i ghcr.io/chain-risk/chainrisk:v0.3.0 inspect - < sbom.json
```

### Verify a signed release archive

```bash
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp "https://github.com/Chain-Risk/chainrisk/.github/workflows/release.yml@refs/tags/v0.3.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt
sha256sum -c checksums.txt --ignore-missing
```

---

## Quick Start

### Pipe from `syft` or `trivy` via stdin (`-`)

```bash
syft . -o spdx-json | chainrisk inspect -
trivy fs --format cyclonedx . | chainrisk blast - --target=zlib --show-paths
```

### Core workflows

```bash
# Inspect packages, PURL coverage, scopes, declared roots, cycles, and dangling refs
chainrisk inspect sbom.json --scope=runtime --fail-on-cycles --min-purl-coverage=80

# Downstream blast radius with offline vulnerability/VEX correlation
chainrisk blast sbom.json --target=zlib --vuln-report=trivy.json --fail-on-vuln-impact=5

# Rank highest-impact chokepoints and export Markdown or Graphviz DOT
chainrisk chokepoints sbom.json --top=10 --format=markdown
chainrisk blast sbom.json --target=zlib --format=dot --max-diagram-nodes=50

# Compare base vs head SBOMs (versionless matching avoids patch-bump false positives)
chainrisk diff base.json head.json \
  --policy=.chainrisk.json \
  --fail-on-new-high-impact=5 \
  --format=sarif \
  --output=chainrisk.sarif

# Generate shell completions
chainrisk completion bash > /etc/bash_completion.d/chainrisk

# Print build metadata
chainrisk version
```

---

## CLI Reference

### Commands

| Command | Usage | Purpose |
| :--- | :--- | :--- |
| `inspect` / `sbom-info` | `chainrisk inspect [options] <file\|->` | Print spec/format, package count, PURL coverage, relationship breakdown, roots, cycles, dangling refs, and sorted edges. |
| `blast` | `chainrisk blast [options] <file\|-> --target=<dep>` | Compute downstream blast radius for a target resolved by `SPDXID` → PURL → `name@version` → unique `name`. |
| `chokepoints` | `chainrisk chokepoints [options] <file\|->` | Rank packages by total downstream impact descending (ties: direct impact desc, ID asc). |
| `diff` | `chainrisk diff [options] <base\|-> <head\|->` | Compare added, removed, and version/impact-changed packages across two SBOMs (including cross-format diffs). |
| `completion` | `chainrisk completion <bash\|zsh\|fish>` | Output shell completion script. |
| `version` | `chainrisk version [options]` | Print `chainrisk <Version> (commit: <Commit>, date: <Date>)`. |

### Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--input-format auto\|spdx\|spdx3\|cyclonedx` | `auto` | Input format detection mode. XML is rejected with exit `1` and a JSON-only hint. |
| `--scope runtime\|dev\|build\|all` | `runtime` | Relationship scope included in dependency graph. |
| `--include-contains` | `false` | Include `CONTAINS` relationships (e.g., nested CycloneDX components or container layers). |
| `--format text\|json\|sarif\|mermaid\|markdown\|dot` | `text` | Output format. JSON uses `"schemaVersion": "v1"` without pre-sanitizing raw strings. |
| `--policy <path>` | *(unset)* | Strict JSON policy file (`.chainrisk.json`) with default thresholds and expiring waivers. |
| `--vuln-report <path>` | *(unset)* | Offline Trivy, Grype, OSV-Scanner, or OpenVEX JSON report for correlation. |
| `--target <dep>` | *(required for `blast`)* | Target dependency (may only be specified once). |
| `--show-paths` | `false` | Print shortest propagation paths in text `blast` output. |
| `--top <N>` | `10` | Number of chokepoints displayed by `chokepoints`. |
| `--fail-on-impact <N>` | *(unset)* | `blast`: exit `3` when total downstream impact `>= N` (excludes target). |
| `--fail-on-vuln-impact <N>` | *(unset)* | `blast`/`chokepoints`: exit `3` when a vulnerable package's downstream impact `>= N`. |
| `--fail-on-new-high-impact <N>` | *(unset)* | `diff`: exit `3` when any added or increased-impact package meets `>= N`. |
| `--fail-on-cycles` | `false` | `inspect`: exit `3` when dependency cycle SCCs are detected. |
| `--fail-on-dangling` | `false` | `inspect`: exit `3` when dangling references are detected. |
| `--min-purl-coverage <P>` | *(unset)* | `inspect`: exit `3` when PURL coverage `%` is below `P`. |
| `--output <path>` | stdout | Write atomically via `internal/safeout` (refuses symlinks), or `-` for stdout. |
| `--root-dir <dir>` | *(unset)* | Confine input reads and `--output` writes to `<dir>` using Go 1.24 `os.Root`. |
| `--no-follow` | `false` | Refuse to follow symlinks on input files (`O_NOFOLLOW` on Unix). |
| `--max-file-size <bytes>` | `67108864` (64 MiB) | Maximum input byte size (`0` uses default). |
| `--max-nodes <N>` | `250000` | Maximum graph/visited nodes (`0` uses default). |
| `--max-edges <N>` | `1000000` | Maximum deduplicated graph edges (`0` uses default). |
| `--max-depth <N>` | `0` (unlimited) | Maximum BFS traversal depth. |
| `--timeout <dur>` | `0` (unlimited) | Traversal timeout (e.g. `5s`). |
| `--max-diagram-nodes <N>` | `50` | Truncate Mermaid/DOT output with a comment notice. |
| `--quiet` | `false` | Suppress non-fatal diagnostic warnings on `stderr`. |
| `--no-color` | `false` | Disable colored output (also respects non-empty `NO_COLOR`). |
| `-h`, `--help` | — | Print help to `stderr` and exit `0`. |

### Policy File Example (`.chainrisk.json`)

```json
{
  "scope": "runtime",
  "includeContains": false,
  "failOnImpact": 50,
  "failOnNewHighImpact": 10,
  "failOnVulnImpact": 5,
  "failOnCycles": false,
  "minPurlCoverage": 80,
  "ignore": [
    {
      "key": "pkg:generic/openssl",
      "reason": "Core runtime library tracked separately",
      "expires": "2027-06-30"
    }
  ]
}
```

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success (or `--help`) |
| `1` | Runtime, parse, XML, or analysis error (including unknown or ambiguous target) |
| `2` | Invalid CLI usage or flags |
| `3` | Policy threshold failed (`--fail-on-*` / `--min-purl-coverage`) |
| `4` | Configured resource limit or timeout exceeded |

---

## GitHub Action

```yaml
- uses: Chain-Risk/chainrisk@v0.3.0
  with:
    version: v0.3.0
    command: diff
    file: base.cdx.json
    head-file: head.cdx.json
    format: sarif
    sarif-output: chainrisk.sarif
    policy: .chainrisk.json
    fail-on-new-high-impact: "10"
    verify-cosign: "true" # default
```

Supports Linux, macOS, and Windows (`.zip` archive handling). Outputs: `exit-code` (`0–4`) and `sarif-path`.

---

## Security & Trust Model

- **Sanitization boundary:** Plain-text `stdout`/`stderr`, Markdown tables, Mermaid/DOT labels, and SARIF `message.text` are stripped/escaped; `encoding/json` receives raw strings untouched.
- **No implicit network or shell access:** External refs, URLs, and download locations in SBOMs are never fetched.
- **Supply-chain hardening:** Zero external Go dependencies (`depguard`), SHA-pinned GitHub Actions, OpenSSF Scorecard, GoReleaser v2 with Syft SPDX SBOMs, and keyless Cosign signing.
- **Companion AI tool:** If you want optional local LLM explanations over CycloneDX evidence, see [`Chain-Risk/ChainRisk-Lens`](https://github.com/Chain-Risk/ChainRisk-Lens).
- Full details: [`SECURITY.md`](SECURITY.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md).

---

## Comparison & When NOT to Use This

| Tool | Primary Role | How It Complements ChainRisk |
| :--- | :--- | :--- |
| **Grype / Trivy / OSV-Scanner** | Known-CVE matching | Pass their JSON via `--vuln-report` to prioritize high-blast-radius vulnerable packages. |
| **GUAC** | Org-wide supply-chain graph service | GUAC correlates many artifacts in a backend; ChainRisk is a single offline CLI for local/PR checks. |
| **Dependency-Track** | Continuous SBOM monitoring platform | Dependency-Track runs as a persistent server; ChainRisk needs no database or server. |

**When NOT to use ChainRisk:**
- You need **online CVE database lookups** (run Grype, Trivy, or OSV-Scanner first, then pass `--vuln-report`).
- You need **XML SBOM parsing** (convert SPDX/CycloneDX XML to JSON first).
- You need **continuous org-wide dashboards or tracking** (use Dependency-Track or GUAC).

---

## Roadmap (`v0.3.0` → `v1.0.0`)

- **`v0.4.0`:** Set-based `diff` impacted-component delta, Homebrew formula template, expanded CycloneDX `services` & SPDX edge cases.
- **`v0.5.0`:** Offline reachability risk scoring (`blast --score` with depth decay, link type, vuln severity, OpenVEX).
- **`v0.6.0`:** 50k–100k node memory/parse profiling and 85%+ coverage across `internal/safeout` and `internal/sbom`.
- **`v0.7.0`:** `policy check` / explain mode, SARIF schema validation tests, and `os.Root`/symlink race tests.
- **`v0.8.0`:** Packaging & ecosystem polish (GHCR verification, Homebrew tap automation, Cosign release verify script).
- **`v0.9.0`:** Release candidate (Linux/macOS/Windows CI matrix, live `syft`/`trivy` smoke tests, JSON `v1` freeze).
- **`v1.0.0`:** Production GA release.

---

## Community, Contributing & Governance

- **Contributing:** [`CONTRIBUTING.md`](CONTRIBUTING.md) and [org guidelines](https://github.com/Chain-Risk/.github/blob/main/CONTRIBUTING.md)
- **Security Policy:** [`SECURITY.md`](SECURITY.md) and [org policy](https://github.com/Chain-Risk/.github/blob/main/SECURITY.md)
- **Code of Conduct:** [`Chain-Risk/.github/CODE_OF_CONDUCT.md`](https://github.com/Chain-Risk/.github/blob/main/CODE_OF_CONDUCT.md)
- **Governance:** [`Chain-Risk/.github/GOVERNANCE.md`](https://github.com/Chain-Risk/.github/blob/main/GOVERNANCE.md)
- **Support:** [`Chain-Risk/.github/SUPPORT.md`](https://github.com/Chain-Risk/.github/blob/main/SUPPORT.md)
- **Changelog:** [`CHANGELOG.md`](CHANGELOG.md)

## Maintainers

- Suman Mandal — [@jijo-OO7](https://github.com/jijo-OO7)

## License

Licensed under the [Apache License 2.0](LICENSE).
