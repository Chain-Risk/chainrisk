# ADR 0001: Zero External Dependencies & Offline Deterministic Core

- **Status:** Accepted
- **Date:** 2026-12-29
- **Context:** Issue #3 (Phase 1 Architecture Consolidation)

## Decision
`Chain-Risk/chainrisk` uses **only the Go standard library** (`go.sum` remains empty, enforced via `depguard` in `.golangci.yml`), performs **no network calls**, executes **no subprocesses (`os/exec`)**, and collects **no telemetry**.

## Rationale
- `chainrisk` processes untrusted third-party SBOMs inside developer terminals, air-gapped networks, and privileged CI runners.
- Eliminating transitive Go dependencies shrinks the supply-chain attack surface and enables `CGO_ENABLED=0` static binaries and `scratch` container images.
- Avoiding `os/exec` and HTTP clients guarantees deterministic, reproducible results regardless of network or external binary state.

## Consequences
- JSON parsing, graph reachability (SCC-DAG bitsets), risk scoring, terminal sanitization, and SARIF/Mermaid/DOT/Markdown rendering are maintained internally in pure Go.
- Optional features requiring HTTP or LLMs live in separate repositories (see [ADR 0002](0002-chainrisk-and-lens-separation.md)).
