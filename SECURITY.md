# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes — current release line |
| `0.1.x` | No — upgrade to `0.2.x` (see [CHANGELOG.md](CHANGELOG.md)) |

## Reporting a vulnerability

Please report security issues **privately** through GitHub's private vulnerability reporting:

**https://github.com/GreyNOC/comply/security/advisories/new**

Do not open a public issue, discussion, or pull request for an unpatched vulnerability. Include:

- Affected version/commit and deployment mode (demo or clean workspace, reverse proxy configuration if relevant).
- A clear description of the issue and its security impact.
- Reproduction steps or a minimal proof of concept (avoid including real secrets, production data, or third-party systems).
- Any suggested fix or mitigation.

This is a community-maintained open-source project; reports are handled on a best-effort basis. We will acknowledge valid reports, investigate, coordinate a fix and release, and credit reporters who wish to be named.

## Scope

In scope:

- The Comply control plane (agent API `/v1/*`, console API `/api/*`, auth/session handling, cryptography, audit chain, backups/restore).
- The Python SDK, CLI, policy engine, and bundled console (including CSP/XSS handling).
- Packaging, container image, and release artifacts.

Out of scope:

- Known demo credentials and demo agent API keys (`comply-admin-demo`, etc.) — these are intentionally public for local evaluation and must never be used in real deployments.
- Misconfiguration of your reverse proxy, TLS certificates, or network exposure.
- Vulnerabilities in dependencies that are already fixed in the latest supported versions (report upstream, or tell us if our version constraints prevent upgrading).
- Social engineering or physical attacks.

## Security documentation

- [Security model and threat model](docs/security.md)
- [Operations runbook](docs/operations.md) — lockdown, backup/restore, key rotation, incident response
- [Release verification process](docs/releasing.md)

## Safe harbor

Good-faith security research that follows this policy, avoids privacy violations and service disruption, and does not access data beyond what is necessary to demonstrate a vulnerability will not be pursued by the project maintainers. Do not test against third-party systems or production deployments without authorization.
