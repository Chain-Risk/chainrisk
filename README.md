<p align="center">
  <img src="ChainRisk_logo.png" alt="ChainRisk logo" width="440">
</p>

<h1 align="center">If one package breaks, how big is the splash?</h1>

<p align="center">
  <strong>ChainRisk</strong> is a fast, offline, zero-dependency CLI that maps your SBOM and shows you <em>exactly</em> what gets impacted downstream before you hit merge.
</p>

<p align="center">
  <a href="https://github.com/Chain-Risk/chainrisk/actions/workflows/ci.yml"><img src="https://github.com/Chain-Risk/chainrisk/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Chain-Risk/chainrisk/releases/latest"><img src="https://img.shields.io/badge/release-v1.2.2-0ea5e9.svg" alt="Release v1.2.2"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache 2.0 License"></a>
  <img src="https://img.shields.io/badge/dependencies-zero%20external-brightgreen.svg" alt="Zero External Dependencies">
  <img src="https://img.shields.io/badge/mode-100%25%20offline-lightgrey.svg" alt="100% Offline">
</p>

<p align="center">
  <strong>New here?</strong> Read the plain-English <a href="docs/CAPABILITIES.md"><strong>Capabilities Guide</strong></a> ·
  Try the <a href="https://chain-risk.github.io/game.html"><strong>Interactive <code>hackme.enc</code> Game</strong></a> ·
  Visit <a href="https://chain-risk.github.io/"><strong>chain-risk.github.io</strong></a> →
</p>

---

## Why ChainRisk Exists

Vulnerability scanners are great at shouting *"CVE found in `lodash`!"* — **but they don't tell you how hard your app actually gets hit.**

Is that library used by **one** forgotten script, or is it quietly holding up **every service in production**?

**ChainRisk answers that question in milliseconds — right in your terminal or CI pipeline, without sending a single byte over the internet.**

- 🪶 **Zero bloat:** Pure Go standard library, single static binary, zero external runtime dependencies.
- 🔒 **Offline & private:** Reads your SBOM locally or over stdin (`-`). No accounts, no servers, no telemetry.
- 📊 **Insightful by default:** Rich terminal health cards, ecosystem/depth/license charts, copyleft checks, 0–100 risk scores (with offline EPSS & CISA KEV), and fleet-wide shared-dependency analysis.
- 🚦 **Built for real PRs:** Spots chokepoints, catches newly impacted services on every bump, validates policy profiles (`strict` / `balanced` / `audit-only`), and drops clean Mermaid diagrams or Markdown tables straight into pull requests.

---

## Meet Oswald the Octopus 🐙

<p align="center">
  <img src="docs/assets/oswald.jpg" alt="Oswald the Octopus — official mascot of Chain-Risk" width="220">
</p>

Say hello to **Oswald the Octopus**, the official mascot of the **Chain-Risk** organization! With eight tentacles wrapped around your dependency graph and a shield against sneaky supply-chain surprises, Oswald keeps an eye on every connection so nothing drifts under the radar.

---

## See It in Action (Visual Demo)

One small dependency sitting at the bottom of your stack can ripple all the way to your customer-facing app:

```mermaid
flowchart BT
    L["lodash@4.17.21\n(target)"] --> C["checkout-api"]
    L --> K["cart-service"]
    L --> B["billing-worker (new!)"]
    C --> W["shop-web"]
    K --> W
    B --> W
    style L fill:#ef4444,color:#fff,stroke:#991b1b
    style B fill:#f59e0b,color:#fff,stroke:#92400e
    style W fill:#0f172a,color:#fff,stroke:#0ea5e9
```

> **Want a graphical view?** ChainRisk runs fast in the terminal and outputs **visual dashboards & diagrams** out of the box — run `chainrisk metrics` for terminal KPI cards and bar charts, or export `--format=mermaid` (renders natively in GitHub PRs, READMEs, and VS Code), `--format=dot` (Graphviz / SVG / PNG), and `--format=markdown` (PR comment tables). For optional AI-powered local explanations, pair it with [`Chain-Risk/ChainRisk-Lens`](https://github.com/Chain-Risk/ChainRisk-Lens).

---

## 30-Second Quick Start

### Install Latest Release

```bash
# Always pull the latest release with Go (@latest)
go install github.com/Chain-Risk/chainrisk/cmd/chainrisk@latest

# Or run instantly with Docker (:latest, signed with Cosign)
docker run --rm -i ghcr.io/chain-risk/chainrisk:latest version
```

*(Pre-built binaries for Linux, macOS, and Windows + signed checksums are always at [Releases / Latest](https://github.com/Chain-Risk/chainrisk/releases/latest). For reproducible CI builds, pin an explicit tag like `@v1.2.2` or `:v1.2.2`.)*

### Try the Everyday Scenarios

#### 1. Get instant developer metrics, licenses & insights (`metrics`)
```bash
chainrisk metrics examples/base.cdx.json --vuln-report=examples/trivy-vuln-report.json
```
Prints a clean terminal dashboard with health grade (`A–F`), KPI cards, ecosystem/license/depth histograms, SBOM quality bars, top chokepoints, vulnerability risk exposure, and concrete next steps:
```text
╭──────────────────────────────────────────────────────────────╮
│  ChainRisk Developer Metrics & Insights                      │
│  cyclonedx 1.6  ·  scope: runtime  ·  Health: A (95/100)     │
╰──────────────────────────────────────────────────────────────╯
  PURL Coverage       ██████████████████░░░░   80.0%
  Version Coverage    ██████████████████████  100.0%
  Overall Risk        ████████░░░░░░░░░░░░░░   36.4/100 MEDIUM
```

#### 2. Scan a whole fleet of microservice SBOMs (`fleet`)
```bash
chainrisk fleet ./sboms/ --format=markdown
```

#### 3. Check a PR before merging (`diff`)
```bash
chainrisk diff examples/base.cdx.json examples/head.cdx.json --format=markdown
```
Smart versionless matching knows `lodash` `4.17.20 → 4.17.21` is a **patch bump**, not a scary "removed + added" false alarm — and calls out **`billing-worker`** as newly impacted!

#### 4. Score real risk offline (Trivy / Grype / OSV / OpenVEX / EPSS / KEV)
```bash
chainrisk blast examples/base.cdx.json \
  --target=lodash \
  --vuln-report=examples/trivy-vuln-report.json \
  --epss=epss.csv \
  --kev=kev.json \
  --score
```
Combines depth decay, edge link type (`STATIC_LINK`/`DYNAMIC_LINK` vs `DEPENDS_ON` vs dev links), CVE severity, offline EPSS & CISA KEV boost, and OpenVEX suppression into a single **0–100** score.

#### 5. Pipe straight from `syft` or `trivy`
```bash
syft . -o spdx-json | chainrisk metrics -
trivy fs --format cyclonedx . | chainrisk blast - --target=lodash --show-paths --score
```

> All example files above (including [`examples/pr-comment-workflow.yml`](examples/pr-comment-workflow.yml)) are ready to run right in [`examples/`](examples/).

---

## Documentation Hub

The home README stays light on purpose. Jump straight to the guide you need:

| Guide | What's Inside |
| :--- | :--- |
| **[`docs/CAPABILITIES.md`](docs/CAPABILITIES.md)** | **Start here if you're new!** Plain-English overview of every capability, supported SBOM/vuln/VEX/EPSS/KEV/output formats, license checks, and intentional boundaries. |
| **[`docs/USAGE.md`](docs/USAGE.md)** | Every command, flag, `@latest` vs pinned install, `verify-release.sh`, Homebrew renderer, risk scoring formula, exit codes, `policy check/explain`, `fleet`, GitHub Action, `ChainRisk-Lens` pairing, and shell completions. |
| **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** | System diagrams, unified SBOM IR, SCC-DAG bitset reachability, risk scoring model, metrics pipeline, ADRs (`docs/adr/`), and package layout. |
| **[`docs/STABILITY.md`](docs/STABILITY.md)** | `v1` stability contract (JSON `schemaVersion: "v1"`, SARIF v2.1.0, exit codes `0–4`, weekly Wednesday release cadence). |
| **[`docs/EXAMPLES.md`](docs/EXAMPLES.md)** | Step-by-step walkthrough of every runnable example in [`examples/`](examples/). |
| **[`CONTRIBUTING.md`](CONTRIBUTING.md)** | Hard invariants, local tests, DCO workflow, and links to [Chain-Risk org guidelines](https://github.com/Chain-Risk/.github/blob/main/CONTRIBUTING.md). |
| **[`SECURITY.md`](SECURITY.md)** & **[`THREAT_MODEL.md`](THREAT_MODEL.md)** | Vulnerability reporting, trust boundaries, and security mitigations. |
| **[`CHANGELOG.md`](CHANGELOG.md)** | Full version history through `v1.2.2`. |

---

## How ChainRisk Fits With Your Tools

| Tool | What it answers |
| :--- | :--- |
| **Grype / Trivy / OSV-Scanner** | *"Which packages have known CVEs?"* |
| **ChainRisk** | *"If this package breaks or is vulnerable, **what else gets hit**?"* |
| **ChainRisk-Lens** | *"Explain this blast radius in plain English using a local LLM."* |

---

## Maintainers & License

Maintained by **Suman Mandal** ([@jijo-OO7](https://github.com/jijo-OO7)) under the **[Apache License 2.0](LICENSE)**.
