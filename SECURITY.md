# Security Policy

## Supported Versions

`ot-mcp-gate` is currently in pre-`v0.1.0` active development.

| Version | Supported |
| ------- | --------- |
| `main` (pre-0.1.0) | Best-effort |
| `< 0.1.0` | No |

## OT / ICS Safety Scope

`ot-mcp-gate` is a software defense-in-depth proxy for OT/IT DMZ deployments. It is **not** a Safety Instrumented System (SIS) or SIL-rated control and must never be relied upon as a substitute for physical PLC/DCS hardware interlocks or certified safety barriers.

## Reporting a Vulnerability

Please do **not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Instead, report them privately using GitHub Private Vulnerability Reporting:

- <https://github.com/pratamaizzat/ot-mcp-gate/security/advisories/new>

Please include as much of the following information as possible:

- A clear description of the vulnerability and its potential impact
- Steps to reproduce or a minimal proof-of-concept
- Affected version(s), target architecture, and OT/DMZ environment details

## Disclosure Policy

- You can expect an initial acknowledgment within **72 hours**, followed by regular updates as we investigate and prepare a fix.
- We aim to coordinate public disclosure within **90 days** of initial receipt (or sooner once a patched release is available).

## Release Verification

Starting with `v0.1.0`, all official release artifacts include `SHA256SUMS.txt` and GitHub Artifact Build Provenance Attestations:

```sh
sha256sum -c SHA256SUMS.txt
gh attestation verify ot-mcp-gate-* --owner pratamaizzat
```
