# Changelog

All notable changes to Comply are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-17

Initial public release of Comply — identity and access management for AI agents.

### Added

- **Agent identities and lifecycle** — register, edit, suspend, resume, rotate keys, and permanently revoke agents with owners, teams, environments, models, purposes, risk tiers, and per-agent token TTL and rate limits.
- **Short-lived credentials** — one-time `cmp_sk_…` API keys (stored only as SHA-256 hashes) exchanged for scoped Ed25519-signed JWTs; public JWKS and OpenID-style discovery; token versioning for immediate rotation/suspension/revocation.
- **Policy engine** — deny-by-default entitlements from roles, direct grants/denies, and context-aware allow policies; guardrail precedence `deny › require_approval › allow › default deny`; wildcard action/resource patterns; server-verified context fields; fail-safe tri-state conditions.
- **Human approvals** — single-use, expiring approvals bound to agent, action, resource, client context, and delegation chain; approve/deny with reviewer notes; context-aware reviewer cards.
- **Scoped delegation** — `iam:delegate` token exchange with scope subset checks, TTL clamping, and actor chains recorded in traces.
- **Tamper-evident audit** — SHA-256 hash-chained events for token, authorization, approval, execution, identity, and settings activity; chain verification; searchable console and CSV/JSON exports with chain proof.
- **Web console** — dependency-free ES-module SPA covering Overview, Agents, Agent detail/simulator, Policies & simulator, Approvals, Audit log, Roles, Developers, and Settings, with role-gated admin/approver/viewer access and responsive mobile navigation.
- **Python SDK** — standard-library-only client with `@comply.tool`, automatic context capture, approval callbacks/polling, delegation, execution reporting, and fail-closed behavior.
- **CLI** — `serve`, `init`, `demo`, `reset --demo`, `doctor`, and `user add/list`.
- **Demo workspace** — Northstar Labs seed with 3 operators, 5 teams, 6 role templates, 9 agents, 8 policies, approvals, and a 7-day audit history, plus a 9-scenario live `comply demo`.
- **Branding** — GreyNOC owl mark as SVG/ICO/PNG, Apple touch icon, web app manifest, and social preview/release assets.
- **Packaging and deployment** — `pyproject.toml` wheel/sdist configuration, sdist manifest, Makefile, Dockerfile, Docker Compose, GitHub Actions CI across Python 3.11–3.13.
- **Documentation** — README, architecture, policies, agent integration, API reference, security model, examples, and console screenshots.

### Security

- scrypt password hashing with constant-time verification; login throttling; HttpOnly/SameSite session cookies with optional Secure flag.
- CSRF double-submit protection on all console mutations; strict CSP without `unsafe-eval`; clickjacking and MIME-sniffing protections; same-origin API with no CORS headers; 1 MB body limit; path-traversal-safe static serving.
- API keys stored only as hashes; bearer tokens pinned to `EdDSA`, issuer, audience, and key ID; server-computed authorization context overrides client values.
- SDK fails closed when the control plane is unreachable.

### Quality and release verification

- Automated test suite covers policy engine, credentials/JWKS, authorization/approvals/delegation, audit tampering, control-plane API/RBAC/CSRF, SDK flows, and CLI.
- Live browser QA across desktop, tablet, and mobile widths, admin/approver/viewer roles, full CRUD and approval flows, audit exports, focus trapping, clean non-demo workspace onboarding, and stored-XSS escaping.
- Concurrency checks for single-use approval consumption, parallel authorization writes, audit-chain integrity, and restart persistence.
- Secret scanning (gitleaks) and Python static analysis (Semgrep, pyflakes) clean.
- Wheel and sdist build cleanly (`twine check` passes); 113 tests pass from the extracted sdist; the wheel runs from a clean virtualenv and serves all icon/manifest assets.
- Container image builds and runs under gunicorn as a non-root user; both demo seeding and clean `comply init` workspace flows were validated in-container.
- Release artifacts: wheel, source distribution, `SHA256SUMS.txt`, icon assets, and social preview.

### Fixed during release hardening

- Deferred autofocus in overlays could steal focus from an eager user or automation and misdirect typed text; focus now lands synchronously when an overlay mounts.
- Added an accessible label to the role form's custom-permission input.
- `comply init` now creates a default `Core` team so the first-agent onboarding path works immediately; the agent form also explains how to add a team if none exist.
- Replaced the placeholder shield brand mark with GreyNOC's owl mark across the console, favicons/PWA icons, README, screenshots, brand assets, and release artifacts.

### Notes

- Comply `0.1.0` is a single-node, SQLite-backed control plane with local operator accounts. See [docs/security.md](docs/security.md) for the threat model, production checklist, and known limitations.

[0.1.0]: https://github.com/GreyNOC/comply/releases/tag/v0.1.0
