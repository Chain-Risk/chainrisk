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

> **Upcoming merge note:** This README reflects the full capability set landing across open PRs [#4](https://github.com/Chain-Risk/chainrisk/pull/4)–[#10](https://github.com/Chain-Risk/chainrisk/pull/10) (Phases 1–7). While those PRs await signature/merge onto `main`, earlier commits on `main` only expose the `v0.1.0` subset (`version`, `sbom-info`, `blast`).

## Overview

**ChainRisk** answers one operational question before you merge a dependency bump or triage an advisory:

> **If a single dependency fails or is compromised, what downstream components are impacted?**

Rather than replicating CVE databases, ChainRisk operates directly on **SPDX 2.3 JSON** and **CycloneDX 1.5–1.7 JSON** SBOMs (including live pipes via stdin `-`) to produce deterministic dependency graphs, shortest propagation paths, chokepoint rankings, and PR-level impact diffs.

### Design Principles

- **Zero external Go runtime dependencies:** Pure Go standard library (`go.sum` is `0` bytes; enforced by `depguard` in `.golangci.yml`).
- **Offline by default:** No HTTP/network calls, no `os/exec` subprocesses, no telemetry, and no fetching of external URLs/refs from SBOMs.
- **Fail-safe for CI and terminals:** Bounded regular-file and streaming JSON reads, optional `os.Root` confinement and `O_NOFOLLOW` symlink checks, atomic symlink-refusing writes, sanitized plain-text/SARIF/Mermaid outputs, and deterministic exit codes `0–4`.
- **Cross-platform static builds:** `linux`, `darwin`, and `windows` (`amd64`/`arm64`) with `CGO_ENABLED=0 -trimpath`.

---

## Architecture

```text
  SPDX 2.3 JSON / CycloneDX 1.5–1.7 JSON (file or stdin '-')
                         |
                         v
       internal/sbom  (safe open, UTF-8, depth/count/dup-key caps)
                         |
                         v
             Unified Document IR  (format-agnostic)
                         |
                         v
      internal/graph  (ID-keyed, --scope filter, Tarjan SCC, BFS)
                         |
         +---------------+---------------+---------------+
         |               |               |               |
         v               v               v               v
      inspect          blast        chokepoints         diff
         |               |               |               |
         +---------------+---------------+---------------+
                         |
                         v
  text (sanitized) | json (raw, v1) | sarif v2.1.0 | mermaid (escaped)
                         |
                         v
        stdout or internal/safeout (atomic, symlink-safe)
```

---

## Capabilities

| Capability | Summary | Source PR |
| :--- | :--- | :--- |
| **Hardened CLI & Terminal Safety** | Deterministic exit codes `0–4`, strict per-subcommand `flag.NewFlagSet`, `--help`, `version` (ldflags `Version`/`Commit`/`Date`), `inspect` alias, `--no-color`/`NO_COLOR`, and `internal/sanitize.Terminal` stripping 7/8-bit ANSI CSI/OSC/DCS/APC/PM/SOS, C0/C1, CRLF, zero-width, BOM, and bidi controls. | [#4](https://github.com/Chain-Risk/chainrisk/pull/4) |
| **Safe I/O & Strict SPDX 2.3** | `os.Root` (`--root-dir`), Unix `O_NOFOLLOW` + documented non-Unix fallback (`--no-follow`), `mode.IsRegular()`, `io.LimitReader` (`--max-file-size`, default `64 MiB`), stdin `-`, UTF-8 check, depth/count/string caps, duplicate-key rejection, case-sensitive retained keys, PURL extraction, and `internal/safeout` atomic writes. | [#5](https://github.com/Chain-Risk/chainrisk/pull/5) |
| **Scoped Graph Engine & Actionable Blast** | Keyed by `SPDXID`/`bom-ref` (duplicate IDs rejected, colliding names never merged); `--scope runtime\|dev\|build\|all`; `STATIC_LINK`/`DYNAMIC_LINK` counted separately; dangling/self/duplicate/orphan/iterative-Tarjan cycle diagnostics; `ResolveTarget` (`SPDXID` → PURL → `name@version` → unique `name` with ambiguity list and 3 closest suggestions); head-cursor mark-on-enqueue BFS with `--max-depth`, `--timeout`, shortest paths, and `--fail-on-impact=<N>` (exit `3`). | [#6](https://github.com/Chain-Risk/chainrisk/pull/6) |
| **Daily-Workflow Formats & Commands** | `--format text\|json\|sarif\|mermaid`, `--show-paths`, `--quiet`, `--max-diagram-nodes` (default `50`), atomic `--output`, versioned `"schemaVersion": "v1"` JSON (raw values untouched), GitHub Code Scanning SARIF v2.1.0, escaped Mermaid diagrams, `chokepoints`, and `diff` (`--fail-on-new-high-impact=<N>`, exit `3`). | [#7](https://github.com/Chain-Risk/chainrisk/pull/7) |
| **CycloneDX 1.5–1.7 JSON & Unified IR** | Format-agnostic `Document` IR, `--input-format auto\|spdx\|cyclonedx`, `metadata.component`, recursive nested `components[]`, duplicate `bom-ref` rejection, deterministic synthetic ID warnings, PURL extraction, XML rejection with JSON-only hint, and cross-format `diff` warnings. | [#8](https://github.com/Chain-Risk/chainrisk/pull/8) |
| **Adversarial Suite, Fuzzing & Benchmarks** | 12 plain-text adversarial fixtures under `testdata/adversarial/`, 3 fuzz targets (`FuzzParseDocument`, `FuzzBuildAndBlast`, `FuzzSanitizeTerminal`) with regression seeds, and `BenchmarkDiamondBlast` (6,001-node layered diamond graph). | [#9](https://github.com/Chain-Risk/chainrisk/pull/9) |
| **Linter, Hardened CI, Releases & Action** | `.golangci.yml` (v2, `depguard` zero-dep rule), hardened CI (`Test, Vet and Build`), OpenSSF Scorecard, weekly Dependabot, GoReleaser v2 (Syft SPDX SBOMs + keyless Cosign signing), composite `action.yml`, `SECURITY.md`, `THREAT_MODEL.md`, `CONTRIBUTING.md`, `CHANGELOG.md`. | [#10](https://github.com/Chain-Risk/chainrisk/pull/10) |

---

## Installation & Verification

### Using Go

```bash
go install github.com/Chain-Risk/chainrisk/cmd/chainrisk@latest
```

### Build from source (static, no cgo)

```bash
git clone https://github.com/Chain-Risk/chainrisk.git
cd chainrisk
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o chainrisk ./cmd/chainrisk
./chainrisk version
```

### Verify a signed release archive (once tagged releases are published)

```bash
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp "https://github.com/Chain-Risk/chainrisk/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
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
# Inspect packages, PURL coverage, scopes, roots, cycles, and dangling refs
chainrisk inspect sbom.json --scope=runtime --format=text
chainrisk sbom-info sbom.json --format=json   # alias

# Downstream blast radius with shortest paths and CI policy gate (>= N)
chainrisk blast sbom.json --target=zlib --show-paths --fail-on-impact=5

# Rank highest-impact chokepoints and export a safe Mermaid diagram
chainrisk chokepoints sbom.json --top=10 --format=mermaid --max-diagram-nodes=50

# Compare base vs head SBOMs (stdin '-' allowed on one side only)
chainrisk diff base.json head.json \
  --fail-on-new-high-impact=5 \
  --format=sarif \
  --output=chainrisk.sarif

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
| `diff` | `chainrisk diff [options] <base\|-> <head\|->` | Compare added, removed, and impact-changed packages across two SBOMs (including cross-format SPDX ↔ CycloneDX). |
| `version` | `chainrisk version [options]` | Print `chainrisk <Version> (commit: <Commit>, date: <Date>)`. |

### Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--input-format auto\|spdx\|cyclonedx` | `auto` | Input format detection mode. XML is rejected with exit `1` and a JSON-only hint. |
| `--scope runtime\|dev\|build\|all` | `runtime` | Relationship scope included in dependency graph. |
| `--format text\|json\|sarif\|mermaid` | `text` | Output format. JSON uses `"schemaVersion": "v1"` without pre-sanitizing raw strings. |
| `--target <dep>` | *(required for `blast`)* | Target dependency (may only be specified once). |
| `--show-paths` | `false` | Print shortest propagation paths in text `blast` output. |
| `--top <N>` | `10` | Number of chokepoints displayed by `chokepoints`. |
| `--fail-on-impact <N>` | *(unset)* | `blast`: exit `3` when total downstream impact `>= N` (excludes target). |
| `--fail-on-new-high-impact <N>` | *(unset)* | `diff`: exit `3` when any added or increased-impact package meets `>= N`. |
| `--output <path>` | stdout | Write atomically via `internal/safeout` (refuses symlinks), or `-` for stdout. |
| `--root-dir <dir>` | *(unset)* | Confine input reads and `--output` writes to `<dir>` using Go 1.24 `os.Root`. |
| `--no-follow` | `false` | Refuse to follow symlinks on input files (`O_NOFOLLOW` on Unix; documented Lstat fallback on non-Unix). |
| `--max-file-size <bytes>` | `67108864` (64 MiB) | Maximum input byte size (`0` uses default). |
| `--max-nodes <N>` | `250000` | Maximum graph/visited nodes (`0` uses default). |
| `--max-edges <N>` | `1000000` | Maximum deduplicated graph edges (`0` uses default). |
| `--max-depth <N>` | `0` (unlimited) | Maximum BFS traversal depth. |
| `--timeout <dur>` | `0` (unlimited) | Traversal timeout (e.g. `5s`). |
| `--max-diagram-nodes <N>` | `50` | Truncate Mermaid output with a comment notice. |
| `--quiet` | `false` | Suppress non-fatal diagnostic warnings on `stderr`. |
| `--no-color` | `false` | Disable colored output (also respects non-empty `NO_COLOR`). |
| `-h`, `--help` | — | Print help to `stderr` and exit `0`. |

Use `--` before filenames that begin with `-` (single `-` reads from stdin).

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success (or `--help`) |
| `1` | Runtime, parse, XML, or analysis error (including unknown or ambiguous target) |
| `2` | Invalid CLI usage or flags |
| `3` | Policy threshold failed (`--fail-on-impact` / `--fail-on-new-high-impact`, using `>= N`) |
| `4` | Configured resource limit or timeout exceeded |

---

## GitHub Action

```yaml
- uses: Chain-Risk/chainrisk@vX.Y.Z # pin via pinact
  with:
    version: vX.Y.Z
    command: diff
    file: base.cdx.json
    head-file: head.cdx.json
    format: sarif
    sarif-output: chainrisk.sarif
    fail-on-new-high-impact: "10"
    verify-cosign: "true"
```

Outputs: `exit-code` (`0–4`) and `sarif-path`.

---

## Measured Performance & Test Coverage

Measured on `feat/phase7-ci-release-docs` (`linux/amd64`, Go `1.24.3`, `Intel(R) Xeon(R) CPU @ 2.00GHz`, 4 vCPU):

| Benchmark / Check | Measured Result |
| :--- | :--- |
| `BenchmarkDiamondBlast-4` (6,001 layered diamond nodes) | `40.5 ms/op`, `24.0 MB/op`, `46,554 allocs/op` |
| `FuzzParseDocument` (`-fuzztime=10s`) | `129,405` execs, `0` failures |
| `FuzzBuildAndBlast` (`-fuzztime=10s`) | `360,602` execs, `0` failures |
| `FuzzSanitizeTerminal` (`-fuzztime=10s`) | `183,582` execs, `0` failures |
| `go test -race -cover ./...` | `cmd/chainrisk` `85.0%` · `cli` `91.1%` · `format` `93.9%` · `graph` `88.4%` · `safeout` `71.4%` · `sanitize` `91.9%` · `sbom` `75.0%` |

---

## Security & Trust Model

- **Sanitization boundary:** Plain-text `stdout`/`stderr`, Mermaid labels, and SARIF `message.text` are stripped/escaped; `encoding/json` receives raw strings untouched.
- **No implicit network or shell access:** External refs, URLs, and download locations in SBOMs are never fetched.
- **Companion AI tool:** If you want optional local LLM explanations over CycloneDX evidence, see [`Chain-Risk/ChainRisk-Lens`](https://github.com/Chain-Risk/ChainRisk-Lens).
- Full details: [`SECURITY.md`](SECURITY.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md).

---

## Comparison & When NOT to Use This

| Tool | Primary Role | How It Complements ChainRisk |
| :--- | :--- | :--- |
| **Grype / Trivy / OSV-Scanner** | Known-CVE matching | Scanners report *what* has a vulnerability; ChainRisk shows *what breaks* downstream. |
| **GUAC** | Org-wide supply-chain graph service | GUAC correlates many artifacts in a backend; ChainRisk is a single offline CLI for local/PR checks. |
| **Dependency-Track** | Continuous SBOM monitoring platform | Dependency-Track runs as a persistent server; ChainRisk needs no database or server. |

**When NOT to use ChainRisk:**
- You need **CVE / vulnerability database lookups** (use Grype, Trivy, or OSV-Scanner).
- You need **XML SBOM parsing** (convert SPDX/CycloneDX XML to JSON first).
- You need **continuous org-wide dashboards or tracking** (use Dependency-Track or GUAC).
- You need **registry resolution** for incomplete SBOMs (ChainRisk reports dangling/missing edges on `stderr` rather than making network calls).

---

## Roadmap

- Upgrade `go.mod` to a newer supported Go toolchain release in CI/releases (currently `go 1.24.3`).
- Pin all GitHub Actions workflow tags via `pinact` before `v1.0.0`.
- First signed `v0.2.0` / `v1.0.0` release via GoReleaser v2, Syft SPDX SBOMs, and keyless Cosign.
- Optional weighted/EPSS-driven risk scoring and policy configuration files (keeping core offline by default).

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
