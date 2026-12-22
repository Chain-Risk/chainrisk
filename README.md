# ChainRisk

<p align="center">
  <img src="ChainRisk_logo.png" alt="chainrisk logo" width="480">
</p>

<p align="center">
  <strong>Offline, zero-dependency CLI for SBOM blast-radius, chokepoint, and diff analysis.</strong>
</p>

ChainRisk answers one operational question before you ship or triage an advisory: **if a dependency breaks or is compromised, what downstream components are impacted?**

- **Zero external Go runtime dependencies** (`go.sum` is empty; pure standard library).
- **Offline by default:** no network calls, no subprocesses, no telemetry.
- **Supports SPDX 2.3 JSON and CycloneDX 1.5–1.7 JSON** (auto-detected, including stdin `-`).
- **Safe for CI and developer terminals:** bounded reads/JSON decoding, atomic symlink-refusing writes, sanitized plain-text/SARIF/Mermaid outputs, deterministic exit codes `0–4`.

## Install & Verify

```bash
go install github.com/Chain-Risk/chainrisk/cmd/chainrisk@latest
```

From source (static binary, no cgo):

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o chainrisk ./cmd/chainrisk
./chainrisk version
```

Verify a signed release archive with Cosign keyless signatures:

```bash
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp "https://github.com/Chain-Risk/chainrisk/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt
sha256sum -c checksums.txt --ignore-missing
```

## Quick Start

### Pipe from `syft` or `trivy` via stdin (`-`)

```bash
syft . -o spdx-json | chainrisk inspect -
trivy fs --format cyclonedx . | chainrisk blast - --target=zlib --show-paths
```

### Commands

```bash
# Inspect packages, PURL coverage, scopes, roots, cycles, and dangling refs
chainrisk inspect sbom.json --scope=runtime --format=text
chainrisk sbom-info sbom.json --format=json   # alias

# Downstream blast radius (resolves SPDXID -> PURL -> name@version -> unique name)
chainrisk blast sbom.json --target=zlib --show-paths --fail-on-impact=5

# Rank highest-impact chokepoints
chainrisk chokepoints sbom.json --top=10 --format=mermaid --max-diagram-nodes=50

# Compare two SBOMs (stdin '-' allowed on one side only)
chainrisk diff base.json head.json --fail-on-new-high-impact=5 --format=sarif --output=diff.sarif

# Print version, commit, and build date
chainrisk version
```

### Key Flags

| Flag | Purpose |
| :--- | :--- |
| `--input-format auto\|spdx\|cyclonedx` | Input format detection mode (default `auto`). XML is rejected with a JSON-only hint. |
| `--scope runtime\|dev\|build\|all` | Relationship scope (default `runtime`). |
| `--format text\|json\|sarif\|mermaid` | Output format (default `text`). JSON uses `"schemaVersion": "v1"` without pre-sanitizing raw strings. |
| `--output <path>` | Atomic temp-file + rename write via `internal/safeout` (refuses symlinks), or `-` for stdout. |
| `--root-dir <dir>` | Confine file reads and writes inside `<dir>` using Go 1.24 `os.Root`. |
| `--no-follow` | Refuse to follow symlinks on input files (`O_NOFOLLOW` on Unix; documented Lstat fallback on Windows). |
| `--max-file-size <bytes>` | Max input size in bytes (default `64 MiB`). |
| `--max-nodes <N>` / `--max-edges <N>` | Graph bounds (defaults `250000` / `1000000`). |
| `--max-depth <N>` / `--timeout <dur>` | BFS traversal depth and timeout limits. |
| `--fail-on-impact <N>` | Exit `3` when `blast` total downstream impact `>= N` (excludes target). |
| `--fail-on-new-high-impact <N>` | Exit `3` when `diff` finds added/increased package impact `>= N`. |
| `--max-diagram-nodes <N>` | Truncate Mermaid output with notice (default `50`). |
| `--quiet` / `--no-color` | Suppress stderr warnings / disable color (also respects `NO_COLOR`). |

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success |
| `1` | Runtime, parse, XML, or analysis error (including unknown/ambiguous target) |
| `2` | Invalid CLI usage or flags |
| `3` | Policy threshold failed (`--fail-on-impact` / `--fail-on-new-high-impact`, using `>= N`) |
| `4` | Configured resource limit or timeout exceeded |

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

## How ChainRisk Compares

| Tool | Primary Role | Overlap / Difference |
| :--- | :--- | :--- |
| **Grype / OSV-Scanner** | Known-CVE matching | Pair with ChainRisk: scanners tell you *what* has a CVE; ChainRisk tells you *what breaks* downstream. |
| **GUAC** | Org-wide supply-chain graph database | GUAC aggregates many artifacts into a service; ChainRisk is a single offline CLI for local/PR checks. |
| **Dependency-Track** | Continuous SBOM monitoring platform | Dependency-Track runs as a persistent server; ChainRisk needs no backend or database. |

## When NOT to Use This

- You need **CVE / vulnerability database matching** (use Grype, Trivy, or OSV-Scanner).
- You need **XML SBOM parsing** (convert SPDX/CycloneDX XML to JSON first).
- You need **org-wide continuous tracking or dashboards** (use Dependency-Track or GUAC).
- You expect **complete transitive graphs from incomplete SBOMs** (ChainRisk reports missing/dangling relationships as warnings rather than fetching registries).

## Docs

- [`SECURITY.md`](SECURITY.md) — Vulnerability disclosure and supported versions
- [`THREAT_MODEL.md`](THREAT_MODEL.md) — Trust boundaries, limits, and mitigations
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Local dev, checks, and PR guidelines
- [`CHANGELOG.md`](CHANGELOG.md) — Release notes

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
