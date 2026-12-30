# ChainRisk Runnable Examples

Every file under [`examples/`](../examples/) works straight out of the box from the repository root.

---

## Files in `examples/`

| File | Purpose |
| :--- | :--- |
| [`examples/base.cdx.json`](../examples/base.cdx.json) | Baseline CycloneDX 1.6 SBOM with a `services[]` entry (`acme/payment-gateway`). |
| [`examples/head.cdx.json`](../examples/head.cdx.json) | Updated SBOM bumping `lodash` (`4.17.20 → 4.17.21`) and adding `billing-worker`. |
| [`examples/.chainrisk.json`](../examples/.chainrisk.json) | Example policy config with thresholds and an expiring waiver. |
| [`examples/trivy-vuln-report.json`](../examples/trivy-vuln-report.json) | Matching Trivy JSON report containing `CVE-2021-23337` on `lodash@4.17.20`. |
| [`examples/openvex.json`](../examples/openvex.json) | OpenVEX statement marking `CVE-2021-23337` on `lodash@4.17.20` as `not_affected`. |
| [`examples/github-workflow.yml`](../examples/github-workflow.yml) | Copy-paste GitHub Actions PR workflow emitting SARIF to Code Scanning. |
| [`examples/pr-comment-workflow.yml`](../examples/pr-comment-workflow.yml) | Copy-paste workflow posting a Markdown diff, metrics table, and Mermaid blast diagram on PRs. |

---

## Try Them Now

### 1. Inspect the SBOM (including CycloneDX `services[]`)
```bash
chainrisk inspect examples/base.cdx.json
```

### 2. Trace Blast Radius with Shortest Paths
```bash
chainrisk blast examples/head.cdx.json --target=lodash --show-paths
```

### 3. Diff Base vs Head (Patch Bump + Newly Impacted Set Delta)
```bash
chainrisk diff examples/base.cdx.json examples/head.cdx.json --format=markdown
```
Notice `lodash` is reported as **changed** (`4.17.20 → 4.17.21`, `+1 impacted: pkg:npm/billing-worker`) instead of a false removed+added pair.

### 4. Developer Metrics Dashboard & Risk Scoring
```bash
# Terminal KPI cards, ecosystem & depth bar charts, quality bars, and actionable insights
chainrisk metrics examples/base.cdx.json --vuln-report=examples/trivy-vuln-report.json

# Export metrics as Markdown for PR comments or JSON (schemaVersion: "v1")
chainrisk metrics examples/base.cdx.json --vuln-report=examples/trivy-vuln-report.json --format=markdown
chainrisk metrics examples/base.cdx.json --format=json

# Correlate offline Trivy findings with 0-100 reachability risk scoring
chainrisk blast examples/base.cdx.json \
  --target=lodash \
  --vuln-report=examples/trivy-vuln-report.json \
  --policy=examples/.chainrisk.json \
  --score

# Generate a visual diagram for GitHub/VS Code (Mermaid) or Graphviz (DOT)
chainrisk blast examples/head.cdx.json --target=lodash --format=mermaid
chainrisk blast examples/head.cdx.json --target=lodash --format=dot
```

### 5. Real-World Corpus Fixtures
Additional realistic SBOM fixtures live under `testdata/realworld/`:
- `testdata/realworld/syft-spdx-2.3.json` (container image with `CONTAINS`, `DYNAMIC_LINK`, `NOASSERTION`, `DocumentRef-*`)
- `testdata/realworld/trivy-cdx-1.5.json` (Maven `group`, scoped npm `@babel/core`, nested `optional`, `excluded`)
