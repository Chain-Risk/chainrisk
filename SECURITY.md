# Security Policy

This repository follows the organization-wide security policy at
[`Chain-Risk/.github/SECURITY.md`](https://github.com/Chain-Risk/.github/blob/main/SECURITY.md).

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities.

Use GitHub Security Advisories for private reporting:
<https://github.com/Chain-Risk/chainrisk/security/advisories/new>

Include a minimal reproduction (e.g., synthetic SBOM input and CLI flags), the
version/commit from `chainrisk version`, and expected vs. actual behavior.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| Latest release / `main` | Yes |
| Older pre-1.0 commits | No |

## Security Model

- Zero external Go runtime dependencies (`go.sum` empty).
- Strictly offline: no HTTP calls, no subprocess execution, no URL fetching from SBOM fields.
- Input bounds, symlink controls, output sanitization, and threat assumptions are documented in [`THREAT_MODEL.md`](THREAT_MODEL.md).
