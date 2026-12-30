# ChainRisk Capabilities & Supported Formats

Welcome! If you're new to **ChainRisk**, this page gives you a plain-English overview of **everything the tool can do**, **every format it reads and writes**, and **where it stops on purpose**.

← Back to **[Home README](../README.md)** · Technical flags: **[`docs/USAGE.md`](USAGE.md)** · Internals: **[`docs/ARCHITECTURE.md`](ARCHITECTURE.md)**

---

## What ChainRisk Can Do

| Capability | Command | Plain-English Summary |
| :--- | :--- | :--- |
| **Inspect & Health-Check an SBOM** | `chainrisk inspect <file\|->` | Shows format, spec version, packages, PURL coverage, root apps, dependency cycles (SCCs), dangling references, and full sorted edges. |
| **Developer Metrics Dashboard** | `chainrisk metrics <file\|->` | Prints a visual terminal dashboard (KPI grid, health grade `A–F`, ecosystem & depth histograms, **license & copyleft breakdown**, top chokepoints, optional vuln exposure, and concrete next steps). |
| **Blast-Radius & Risk Scoring** | `chainrisk blast <file\|-> --target=<dep> --score` | Maps every direct & transitive package hit if `<dep>` breaks or has a CVE, with shortest propagation paths and a deterministic **0–100** score combining depth decay, edge link type, CVE severity, **offline EPSS & CISA KEV**, and OpenVEX suppression. |
| **Find Single Points of Failure** | `chainrisk chokepoints <file\|->` | Ranks the packages with the widest downstream impact across your entire dependency graph using fast SCC-DAG bitsets. |
| **Compare PRs Before Merging** | `chainrisk diff <base\|-> <head\|->` | Uses smart versionless matching (`lodash 4.17.20 → 4.17.21` is a patch bump, not removed+added) and reports exact `newlyImpacted` / `noLongerImpacted` downstream components (up to 50,000 nodes). |
| **Cross-Service Fleet Analysis** | `chainrisk fleet <file\|dir> ...` | Scans a folder of microservice SBOMs in one pass to surface **shared dependencies** hitting multiple services at once. |
| **Policy & Waiver Governance** | `chainrisk policy check\|explain <file>` | Strictly validates `.chainrisk.json`, expands built-in profiles (`strict`, `balanced`, `audit-only`), shows effective thresholds, and flags expired waivers. |
| **Visual & CI Exports** | `--format=<fmt>` | Exports PR-ready Markdown tables, Mermaid diagrams (native in GitHub/VS Code), Graphviz DOT, versioned JSON (`v1`), and SARIF v2.1.0 for GitHub Code Scanning. |
| **Shell Completions** | `chainrisk completion <bash\|zsh\|fish>` | Auto-completes every command, subcommand, and flag. |

---

## Supported Input Formats

### SBOM Formats (`--input-format=auto|spdx|spdx3|cyclonedx`)
| Format | Spec Versions | Notable Fields Parsed |
| :--- | :--- | :--- |
| **SPDX JSON** | `2.3` | `packages[]`, `SPDXID`, `name`, `versionInfo`, `licenseConcluded`, `licenseDeclared`, `externalRefs` (`purl`), `relationships[]` (`DEPENDS_ON`, `DEPENDENCY_OF`, `RUNTIME_DEPENDENCY_OF`, `DEV_DEPENDENCY_OF`, `DEV_TOOL_OF`, `BUILD_DEPENDENCY_OF`, `BUILD_TOOL_OF`, `OPTIONAL_DEPENDENCY_OF`, `STATIC_LINK`, `DYNAMIC_LINK`, `CONTAINS`). |
| **SPDX JSON-LD** | `3.0` | `@graph`, `rootElement`, `software_Package`, `software_packageVersion`, `externalIdentifier` (`packageUrl`), `Relationship` (incl. `devToolOf`). |
| **CycloneDX JSON** | `1.4 – 1.7` | `metadata.component` (declared roots), `components[]` (including nested components as `CONTAINS`), `services[]`, `group`, `scope` (`optional`, `excluded`), `purl`, `licenses[]` (`expression`, `license.id`, `license.name`), `dependencies[]`. |

> **Stdin & Safety:** Pass `-` instead of a filename to pipe straight from `syft` or `trivy`. XML inputs are **rejected cleanly** with exit code `1` and a JSON-only hint.

### Offline Vulnerability, VEX & Exploit-Intel Formats
| Input Flag | Supported Formats | Purpose |
| :--- | :--- | :--- |
| `--vuln-report <file>` | **Trivy** JSON, **Grype** JSON, **OSV-Scanner** JSON, **OpenVEX** JSON | Matches known CVEs to graph nodes and applies exact-version, per-package OpenVEX `not_affected` / `fixed` suppressions. |
| `--epss <file>` | **FIRST EPSS** CSV (`cve,epss,percentile`) or JSON (`{"data":[...]}` / flat map) | Adds exploit-likelihood boost to `blast --score` and `metrics` — 100% offline. |
| `--kev <file>` | **CISA KEV** catalog JSON (`vulnerabilities[].cveID`) or JSON string array | Flags actively exploited CVEs and boosts `blast --score` — 100% offline. |
| `--policy <file>` | `.chainrisk.json` (with optional `"extends": "strict" \| "balanced" \| "audit-only"`) | Sets CI thresholds (`failOnImpact`, `failOnNewHighImpact`, `failOnVulnImpact`, `failOnCycles`, `failOnDangling`, `failOnCopyleft`, `minPurlCoverage`) and expiring waivers. |

---

## Supported Output Formats (`--format`)

| Format | Best For | Key Details |
| :--- | :--- | :--- |
| **`text`** *(default)* | Local terminals | Clean Unicode box cards, ANSI colors & bar charts (auto-disabled with `--no-color` or `NO_COLOR`). Sanitized against terminal injection. |
| **`json`** | Scripts & automation | Stable `"schemaVersion": "v1"` envelope with raw (non-sanitized) values untouched by terminal stripping. |
| **`sarif`** | GitHub Code Scanning | SARIF `2.1.0` with SHA-256 `partialFingerprints` (`chainrisk/v1`) across `inspect`, `blast`, and `diff`. |
| **`markdown`** | Pull request comments | Ready-to-paste summary tables for `inspect`, `blast`, `chokepoints`, `diff`, `metrics`, and `fleet`. |
| **`mermaid`** | GitHub PRs, READMEs, VS Code | Escaped `flowchart` diagrams truncated cleanly with `--max-diagram-nodes`. |
| **`dot`** | Graphviz / SVG / PNG | Escaped `digraph` output you can render via `dot -Tsvg`. |

---

## License & Copyleft Detection
ChainRisk parses SPDX & CycloneDX license identifiers/expressions and flags strong & weak copyleft families (`AGPL`, `GPL`, `LGPL`, `SSPL`, `CPL`, `CDDL`, `EPL`, `MPL`) inside:
- `chainrisk metrics` (**LICENSE BREAKDOWN** chart + actionable insight)
- `chainrisk fleet` (per-service `copyleft=` count)
- CI gates via `--fail-on-copyleft` or `"failOnCopyleft": true` (exit code `3`).

---

## Security & Trust Boundaries
- **Zero external Go dependencies** (`go.sum` empty; enforced by `depguard` in CI).
- **100% offline:** zero `os/exec` subprocess calls, zero `net/http` clients, zero telemetry.
- **Hardened file I/O:** `--root-dir` (`os.Root`), `--no-follow` (`O_NOFOLLOW` on Unix), atomic symlink-refusing writes (`internal/safeout`), `64 MiB` input cap by default.
- **Signed releases & containers:** keyless Cosign + SHA-256 + Syft SPDX SBOMs on GitHub Releases and GHCR container images (`scripts/verify-release.sh`).

---

## What ChainRisk Intentionally Does *Not* Do
- **No XML SBOM parsing** — convert to JSON with `syft`/`trivy` or CycloneDX CLI.
- **No function-level call-graph reachability** — operates at the package/component SBOM level so it works uniformly across languages.
- **No live network CVE lookups** — pass local JSON/CSV snapshots from Trivy, Grype, OSV, OpenVEX, EPSS, or KEV.
- **No built-in LLM execution** — pair with [`Chain-Risk/ChainRisk-Lens`](https://github.com/Chain-Risk/ChainRisk-Lens) for optional local Ollama explanations on CycloneDX SBOMs.
