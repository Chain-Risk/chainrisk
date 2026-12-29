# ADR 0002: Separation of `chainrisk` and `ChainRisk-Lens`

- **Status:** Accepted
- **Date:** 2026-12-29
- **Context:** Issue #3 (Phase 1 Architecture Consolidation)

## Decision
Keep `Chain-Risk/chainrisk` and `Chain-Risk/ChainRisk-Lens` as **separate, loosely coupled binaries** connected through files/stdin pipelines rather than embedding `os/exec` or HTTP clients into `chainrisk`.

## Boundaries
| Responsibility | `chainrisk` | `ChainRisk-Lens` |
| :--- | :--- | :--- |
| SBOM formats | SPDX 2.3, SPDX 3.0 JSON-LD, CycloneDX 1.4–1.7 JSON | CycloneDX JSON |
| Core engine | Multi-scope graph, SCC-DAG bitset, `diff`, `chokepoints`, `metrics`, `blast --score`, `policy`, vuln/VEX | Deterministic impact evidence + `investigate` |
| Network / AI | None (strictly offline, no `os/exec`) | Optional local Ollama HTTP client (`Proxy: nil`, no redirects) |
| Shared invariants | Zero external Go deps, `internal/safeout`, `internal/sanitize`, stdin `-`, exit codes `0–4`, `schemaVersion: "v1"` | Same |

## Consequences
- CI/air-gapped consumers run `chainrisk` with zero risk of subprocess spawning or outbound traffic.
- Interactive users wanting plain-English explanations run `chainrisk-lens investigate` alongside `chainrisk`.
