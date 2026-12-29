# ChainRisk Usage & CLI Reference

Complete technical guide for installing, verifying, configuring, and running `chainrisk`.

---

## Installation

### Go Install

```bash
go install github.com/Chain-Risk/chainrisk/cmd/chainrisk@v0.4.0
```

### Pre-built Binaries & Signature Verification

Download archives for Linux, macOS, and Windows (`amd64` / `arm64`) from [GitHub Releases](https://github.com/Chain-Risk/chainrisk/releases/tag/v0.4.0), then verify with Cosign and SHA-256:

```bash
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp "https://github.com/Chain-Risk/chainrisk/.github/workflows/release.yml@refs/tags/v0.4.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt

sha256sum -c checksums.txt --ignore-missing
```

### Container Image (GHCR)

```bash
docker run --rm -i ghcr.io/chain-risk/chainrisk:v0.4.0 inspect - < sbom.json
```

### Build from Source

```bash
git clone https://github.com/Chain-Risk/chainrisk.git
cd chainrisk
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o chainrisk ./cmd/chainrisk
./chainrisk version
```

### Homebrew (Formula Template)

A release formula template is maintained at [`packaging/homebrew/chainrisk.rb.tmpl`](../packaging/homebrew/chainrisk.rb.tmpl). Substitute `{{VERSION}}` and platform SHA-256 values from `checksums.txt` when publishing to a tap.

---

## Commands

| Command | Usage | Purpose |
| :--- | :--- | :--- |
| `inspect` / `sbom-info` | `chainrisk inspect [options] <file\|->` | Print spec/format, package count, PURL coverage, relationship breakdown, roots, cycles, dangling refs, and sorted edges. |
| `blast` | `chainrisk blast [options] <file\|-> --target=<dep>` | Compute downstream blast radius for a target resolved by `SPDXID` → PURL → `name@version` → unique `name`. |
| `chokepoints` | `chainrisk chokepoints [options] <file\|->` | Rank packages by total downstream impact descending (ties: direct impact desc, ID asc). |
| `diff` | `chainrisk diff [options] <base\|-> <head\|->` | Compare added, removed, version-changed, and exact downstream impacted-component deltas across two SBOMs. |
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
- uses: Chain-Risk/chainrisk@v0.4.0
  with:
    version: v0.4.0
    command: diff
    file: examples/base.cdx.json
    head-file: examples/head.cdx.json
    format: sarif
    sarif-output: chainrisk.sarif
    policy: examples/.chainrisk.json
    fail-on-new-high-impact: "4"
    verify-cosign: "true" # default
```

Supports Linux, macOS, and Windows (`.zip` archive handling). Outputs: `exit-code` (`0–4`) and `sarif-path`. See [`examples/github-workflow.yml`](../examples/github-workflow.yml).

---

## Shell Completions

```bash
chainrisk completion bash > /etc/bash_completion.d/chainrisk
chainrisk completion zsh > "${fpath[1]}/_chainrisk"
chainrisk completion fish > ~/.config/fish/completions/chainrisk.fish
```
