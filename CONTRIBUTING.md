# Contributing to ChainRisk

Thank you for contributing! Please follow the org-wide guidelines in
[`Chain-Risk/.github/CONTRIBUTING.md`](https://github.com/Chain-Risk/.github/blob/main/CONTRIBUTING.md).

## Hard Invariants

- **Zero external Go runtime dependencies** (`go.sum` must stay empty; enforced by `depguard` in `.golangci.yml`).
- **Offline by default:** no network calls, no `os/exec`, no telemetry.
- **Cross-platform:** keep `linux`, `darwin`, `windows` building cleanly with `CGO_ENABLED=0`.
- **Sanitization boundary:** sanitize all plain-text stdout/stderr and SARIF `message.text` with `internal/sanitize.Terminal`; pass raw values straight to `encoding/json`.
- **Deterministic exit codes:** `0` ok, `1` error, `2` usage, `3` policy failed, `4` limit exceeded.

## Local Verification

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go build ./...
```

Optional tools (also run in CI):

```bash
golangci-lint run
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
goreleaser check
go test -fuzz=FuzzParseDocument -fuzztime=10s ./internal/sbom
go test -fuzz=FuzzBuildAndBlast -fuzztime=10s ./internal/graph
go test -fuzz=FuzzSanitizeTerminal -fuzztime=10s ./internal/sanitize
```

## Documentation References

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — internal pipeline, unified IR, SCC-DAG bitsets, and direction conventions
- [`docs/USAGE.md`](docs/USAGE.md) — complete CLI flags, policy config, exit codes, and Action reference
- [`docs/EXAMPLES.md`](docs/EXAMPLES.md) — runnable examples under [`examples/`](examples/)
- [`THREAT_MODEL.md`](THREAT_MODEL.md) & [`SECURITY.md`](SECURITY.md) — threat model and vulnerability reporting

## Branching, Release Cadence & Supervisor Bot

- **One branch per feature or issue:** never push directly to `main` (protected by repository ruleset). Use Conventional prefixes: `feat/<slug>`, `fix/<slug>`, `chore/<slug>`, `docs/<slug>`, or `bot/supervisor-YYYY-MM-DD`.
- **Daily PR cadence & weekly Wednesday releases:** land small, focused PRs daily; cut tagged releases every **Wednesday** via `.github/workflows/release.yml` (tracked for v2 in [Issue #30](https://github.com/Chain-Risk/chainrisk/issues/30)).
- **Antigravity Supervisor Bot** ([`scripts/supervise-main.sh`](scripts/supervise-main.sh), [`.github/workflows/supervisor.yml`](.github/workflows/supervisor.yml)): runs on pushes to `main` and daily at `04:00 UTC`. It verifies hard invariants and tests, detects deprecated Go patterns, EOL Go versions (`go.mod` / `Dockerfile`), and workflow SHA/version drift, invokes Antigravity CLI (`agy -p`) when installed and authenticated (`GEMINI_API_KEY` or cached credentials), updates `CHANGELOG.md` under `## [Unreleased]`, and opens/updates a PR instead of pushing directly to `main`.

```bash
# Run locally in dry-run mode
scripts/supervise-main.sh --dry-run

# Run supervisor self-tests
scripts/test-supervise-main.sh
```

## Commits & Pull Requests

- Use Conventional Commit subjects (`<= 72` chars).
- Keep PRs small and focused, with unit tests for behavior changes.
- Add a DCO sign-off trailer to every commit (`git commit -s`). Cryptographic commit signing (`-S`) is optional and not enforced by repository rulesets.

