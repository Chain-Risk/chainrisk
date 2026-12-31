# ChainRisk Usage & CLI Reference

Complete technical guide for installing, verifying, configuring, and running `chainrisk`.

---

## Installation

### Go Install

```bash
# Always install the latest release
go install github.com/Chain-Risk/chainrisk/cmd/chainrisk@latest

# Or pin a specific release tag for reproducible CI builds
go install github.com/Chain-Risk/chainrisk/cmd/chainrisk@v1.2.2
```

> **Note:** `@latest` is Go's built-in module version query that automatically resolves to the newest semver release tag (e.g. `v1.2.2`).

### Pre-built Binaries & Signature Verification

Download archives for Linux, macOS, and Windows (`amd64` / `arm64`) from [GitHub Releases (Latest)](https://github.com/Chain-Risk/chainrisk/releases/latest), then verify with [`scripts/verify-release.sh`](../scripts/verify-release.sh) (keyless Cosign + SHA-256):

```bash
# Verify latest release checksums signature (or pass an explicit tag + archive)
./scripts/verify-release.sh latest
./scripts/verify-release.sh v1.2.2 ./chainrisk_1.2.2_linux_amd64.tar.gz
```

Or run `cosign` manually:

```bash
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp "https://github.com/Chain-Risk/chainrisk/.github/workflows/release.yml@refs/tags/v1.2.2" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt

sha256sum -c checksums.txt --ignore-missing
```

### Container Image (GHCR)

```bash
# Latest release (multi-tag: :latest, :1.2, :1.2.2, :v1.2.2)
docker pull ghcr.io/chain-risk/chainrisk:latest
docker run --rm -i ghcr.io/chain-risk/chainrisk:latest metrics - < sbom.json

# Or pinned tag for reproducible CI
docker run --rm -i ghcr.io/chain-risk/chainrisk:v1.2.2 inspect - < sbom.json
```

Verify the keyless Cosign image signature (signed in CI since `v1.2.0`) and inspect the digest:

```bash
cosign verify \
  --certificate-identity-regexp "https://github.com/Chain-Risk/chainrisk/.github/workflows/docker.yml@refs/tags/v1.2.2" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/chain-risk/chainrisk:v1.2.2

docker inspect --format '{{index .RepoDigests 0}}' ghcr.io/chain-risk/chainrisk:latest
```

### Build from Source

```bash
git clone https://github.com/Chain-Risk/chainrisk.git
cd chainrisk
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o chainrisk ./cmd/chainrisk
./chainrisk version
```

### Homebrew (Formula Template & Renderer)

Render [`packaging/homebrew/chainrisk.rb.tmpl`](../packaging/homebrew/chainrisk.rb.tmpl) directly from a release's `checksums.txt` using [`scripts/render-homebrew-formula.sh`](../scripts/render-homebrew-formula.sh):

```bash
./scripts/render-homebrew-formula.sh v1.2.2 checksums.txt Formula/chainrisk.rb
```

---

## Commands

| Command | Usage | Purpose |
| :--- | :--- | :--- |
| `inspect` / `sbom-info` | `chainrisk inspect [options] <file\|->` | Print spec/format, package count, PURL coverage, relationship breakdown, roots, cycles, dangling refs, and sorted edges. |
| `blast` | `chainrisk blast [options] <file\|-> --target=<dep>` | Compute downstream blast radius for a target resolved by `SPDXID` → PURL → `name@version` → unique `name`. |
| `chokepoints` | `chainrisk chokepoints [options] <file\|->` | Rank packages by total downstream impact descending (ties: direct impact desc, ID asc). |
| `diff` | `chainrisk diff [options] <base\|-> <head\|->` | Compare added, removed, version-changed, and exact downstream impacted-component deltas across two SBOMs. |
| `metrics` | `chainrisk metrics [options] <file\|->` | Display a terminal dashboard (or JSON/Markdown) with KPI cards, health grade (`A–F`), ecosystem/license/depth bar charts, quality bars, top chokepoints, vuln exposure, and developer insights. |
| `fleet` | `chainrisk fleet [options] <file\|dir> ...` | Scan multiple SBOMs (or a directory of `.json` SBOMs) and rank shared dependencies across services (`text`, `json`, `markdown`). |
| `policy check` | `chainrisk policy check [--fail-on-expired] [--format=text\|json] <file>` | Validate `.chainrisk.json` strictly (including `"extends"` profiles) and count active vs expired waivers (exit `3` on expired when `--fail-on-expired` is set). |
| `policy explain` | `chainrisk policy explain [--format=text\|json] <file>` | Show effective scope, configured thresholds, active waivers with reasons/expiry dates, and expired waiver warnings. |
| `completion` | `chainrisk completion <bash\|zsh\|fish>` | Output shell completion script. |
| `version` | `chainrisk version [options]` | Print `chainrisk <Version> (commit: <Commit>, date: <Date>)`. |

---

## Flags Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--input-format auto\|spdx\|spdx3\|cyclonedx` | `auto` | Input format detection mode. XML is rejected with exit `1` and a JSON-only hint. |
| `--scope runtime\|dev\|build\|all` | `runtime` | Relationship scope included in dependency graph (`DEV_TOOL_OF` included in `dev`/`all`). |
| `--include-contains` | `false` | Include `CONTAINS` relationships (e.g., nested CycloneDX components or container layers). |
| `--format text\|json\|sarif\|mermaid\|markdown\|dot` | `text` | Output format. JSON uses `"schemaVersion": "v1"` without pre-sanitizing raw strings. |
| `--policy <path>` | *(unset)* | Strict JSON policy file (`.chainrisk.json`) with optional `"extends": "strict"\|"balanced"\|"audit-only"` profile, thresholds, and expiring waivers. |
| `--vuln-report <path>` | *(unset)* | Offline Trivy, Grype, OSV-Scanner, or OpenVEX JSON report for correlation and risk scoring. |
| `--epss <path>` | *(unset)* | Offline FIRST EPSS CSV or JSON snapshot to boost `blast --score` and `metrics` risk scores. |
| `--kev <path>` | *(unset)* | Offline CISA KEV JSON catalog to flag actively exploited CVEs in `blast --score` and `metrics`. |
| `--target <dep>` | *(required for `blast`)* | Target dependency (may only be specified once). |
| `--show-paths` | `false` | Print shortest propagation paths in text `blast` output. |
| `--score` | `false` | `blast`: compute a deterministic 0–100 offline reachability risk score (`depth` decay, link weight, severity, EPSS/KEV, OpenVEX). |
| `--depth-decay <f>` | `0.7` | `blast`/`metrics`: per-hop risk attenuation factor in `(0, 1]`. |
| `--top <N>` | `10` (`5` in `metrics`) | Number of top chokepoints, risky packages, or shared fleet packages displayed. |
| `--fail-on-impact <N>` | *(unset)* | `blast`: exit `3` when total downstream impact `>= N` (excludes target). |
| `--fail-on-vuln-impact <N>` | *(unset)* | `blast`/`chokepoints`: exit `3` when a vulnerable package's downstream impact `>= N`. |
| `--fail-on-new-high-impact <N>` | *(unset)* | `diff`: exit `3` when any added or increased-impact package meets `>= N`. |
| `--fail-on-cycles` | `false` | `inspect`: exit `3` when dependency cycle SCCs are detected. |
| `--fail-on-dangling` | `false` | `inspect`: exit `3` when dangling references are detected. |
| `--fail-on-copyleft` | `false` | `metrics`: exit `3` when copyleft/weak-copyleft licensed packages are detected. |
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

Use `--` before filenames that begin with `-`. A single `-` reads from stdin (at most one side in `diff`).

---

## Policy File (`.chainrisk.json`)

See [`examples/.chainrisk.json`](../examples/.chainrisk.json) for a ready-to-use file. Unknown fields are rejected, policy files are capped at `1 MiB`, and expired waivers (`YYYY-MM-DD` or RFC3339) emit a warning and stop suppressing findings.

---

## Exit Codes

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
- uses: Chain-Risk/chainrisk@v1.2.2
  with:
    version: latest # resolves to newest release tag before Cosign verification (or pin e.g. v1.2.2)
    command: diff
    file: examples/base.cdx.json
    head-file: examples/head.cdx.json
    format: sarif
    sarif-output: chainrisk.sarif
    policy: examples/.chainrisk.json
    fail-on-new-high-impact: "4"
    verify-cosign: "true" # default
```

Supports `inspect`, `blast`, `chokepoints`, `diff`, `metrics`, and `fleet` on Linux, macOS, and Windows (`.zip` archive handling). Outputs: `exit-code` (`0–4`) and `sarif-path`. See [`examples/github-workflow.yml`](../examples/github-workflow.yml).

---

## Pairing with `ChainRisk-Lens` (Optional Local AI)

`chainrisk` intentionally has **no `os/exec` calls and no HTTP clients** so it stays safe in air-gapped and strict CI environments. To get natural-language explanations on CycloneDX SBOMs, run [`ChainRisk-Lens`](https://github.com/Chain-Risk/ChainRisk-Lens) alongside `chainrisk`:

```bash
# 1. Deterministic metrics, blast radius, and scoring (offline, zero subprocesses)
chainrisk metrics sbom.cdx.json --vuln-report=trivy.json
chainrisk blast sbom.cdx.json --target=lodash --score --show-paths

# 2. Optional evidence-validated explanation via local Ollama
chainrisk-lens investigate sbom.cdx.json \
  --target lodash \
  --question "Which downstream services are impacted and what should we check first?"
```

---

## Shell Completions

```bash
chainrisk completion bash > /etc/bash_completion.d/chainrisk
chainrisk completion zsh > "${fpath[1]}/_chainrisk"
chainrisk completion fish > ~/.config/fish/completions/chainrisk.fish
```
