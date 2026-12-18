# Changelog

All notable changes to Comply are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [0.3.5] - 2026-12-18

Fifth QA/QC patch: SDK redirect and base-URL credential protection, OpenAPI compliance alignment for scopes/actions, and final end-to-end regression.

### Security / hardening

- **SDK refuses HTTP redirects:** the Python SDK previously used `urllib.request.urlopen`, which automatically followed `301/302/303/307/308` redirects and forwarded `Authorization: Bearer …` and `X-Comply-Key` headers to the redirect destination (verified against a local capture server). The SDK now uses a no-redirect opener, fails closed with `ComplyRequestError` (`code=unexpected_redirect`, status 3xx), and never contacts the redirect target.
- **SDK base-URL validation:** `Comply(base_url=…)` accepts only `http://`/`https://` URLs with a host and rejects `file://`, `ftp://`, credentials-free/empty hosts, embedded whitespace, query strings, and fragments before any request is made.
- **OpenAPI contract alignment:** `TokenRequest.scopes` and `DelegateRequest.scopes` items now document the 80-character limit and action-pattern regex enforced by the server (`400 scope_invalid`); `AuthorizeRequest.action` documents the concrete `resource:action` pattern and 80-character limit. `docs/security.md`, `docs/api-reference.md`, and `docs/integrating-agents.md` document the limits and SDK transport protections.

### Verification

- Automated suite: **137 tests pass** (2 new SDK tests: unsafe base URLs rejected; redirect server never receives API key or bearer token; total from repo and sdist).
- Live API and browser regression: health/ready 0.3.5, non-finite/scope validation, concurrent login + authorization load with audit chain intact, session-recovery/focus/XSS browser probe, full axe sweep, and responsive layout matrix at 320/390/768/1440px.
- Static checks (`pyflakes`, `compileall`, Node syntax, OpenAPI 3.1, Markdown links), gitleaks, Semgrep, `pip-audit --strict`, packaging (`twine check`, sdist tests, wheel smoke, CycloneDX SBOM), and container smoke repeated for the release.

## [0.3.4] - 2026-12-18

Fourth QA/QC patch: console session-recovery and overlay accessibility fixes after browser-level probing, plus stored-XSS escape verification across all views.

### Fixed

- **Expired-session re-login works without a page reload:** when an API call returns `401`, the console now refreshes `/api/auth/session` (obtaining a valid CSRF token and current workspace state) before rendering the sign-in view. Previously a freshly expired/lost session cookie left `state.csrf` stale, so submitting valid credentials failed with `403 Invalid or missing CSRF token` until the user manually reloaded.
- **Overlay focus trap and inert background:** drawers/modals now apply `inert` to `#app` while open and restore focus and inert state on close. The Tab handler keeps focus inside the dialog even when focus starts on the dialog panel or an outside element, wraps Shift+Tab/Tab correctly, and keeps focus on the panel if a dialog has no focusable controls.
- **Console markup regression coverage:** extended the markup regression test to lock in the unauthorized-session refresh and overlay `inert`/focus-trap logic.

### Verification

- Automated suite: **135 tests pass**; `pyflakes`, `compileall`, Node ES-module syntax, OpenAPI 3.1, and Markdown link checks clean.
- **Browser probe (19/19):** cookie loss returns to sign-in with expired-session toast; re-login succeeds without reload; Shift+Tab from the drawer panel stays inside; Tab from background focus is trapped; Escape closes the drawer; stored-HTML payload injected into role, team, agent, policy, and approval context fields executes **zero scripts** across overview, agents, agent detail, policies, approvals, audit, audit detail drawer, roles, developers, and settings.
- **Accessibility audit:** **13/13** axe-core scans (0 violations) across login, all console routes, open policy drawer, lockdown confirm modal, audit detail drawer, and mobile navigation.
- Packaging, security, and container verification repeated for the release.

## [0.3.3] - 2026-12-18

Third QA/QC patch: authentication concurrency and input bounds, literal audit search semantics, and health endpoint cache policy.

### Security / hardening

- **Login input bounds:** console sign-in rejects emails longer than 254 characters and passwords longer than 1024 characters with `400 validation_error`, preventing oversized rate-limiter keys and expensive scrypt work on arbitrarily large credentials.
- **Password verification outside the SQLite write transaction:** login now reads the password hash in a read-only query, verifies scrypt outside any transaction, and only opens a `BEGIN IMMEDIATE` write transaction for the successful last-login update and audit event. Slow password checks no longer block agent authorization or other control-plane writes.
- **Audit search treats LIKE metacharacters literally:** `GET /api/audit?q=…` and audit exports now escape `%`, `_`, and `\\` with a SQL `ESCAPE '\\'` clause, so search terms such as `100%` or `Alpha_100%` match only literal occurrences instead of acting as wildcards across every event.
- **Health endpoint caching:** `GET /healthz` now returns `Cache-Control: no-store` (matching `/readyz` and API responses) so proxies do not cache liveness/version responses.

### Verification

- Automated suite: **135 tests pass** (3 new regression tests covering oversized login credentials, write-lock freedom during password verification, and literal audit wildcard search, plus a `/healthz` cache assertion).
- Static checks: `pyflakes`, `compileall`, Node ES-module syntax, OpenAPI 3.1 validation, and Markdown link checks clean.
- Live API probes: oversized credentials return `400`; `/healthz` returns `Cache-Control: no-store`; literal `%`/`_` audit searches no longer return all events; concurrent login + authorization probes complete without lock errors.
- Packaging/security/container verification repeated for the release.

## [0.3.2] - 2026-12-18

Second QA/QC hardening pass: non-finite numeric input rejection and guardrail fail-safe enforcement, token scope validation, bounded login-limiter state, approvals tab accessibility, and simulator/trace contrast fixes.

### Security

- **Numeric guardrail fail-safe fixed:** context values such as `"nan"`, `"NaN"`, `"-inf"`, `"1e999"`, or integers beyond float range previously evaluated numeric comparisons as `false`, allowing deny/require-approval guardrails to be skipped. Non-finite or unrepresentable values are now treated as non-numeric (`unknown`), so numeric guardrails fail safe and require approval/deny as configured.
- **Non-finite numeric inputs rejected with 400 instead of 500/acceptance:** JSON `NaN`, `Infinity`, and `-Infinity` (and fractional floats for integer fields) are rejected in authorization/simulation contexts, policy condition values (`eq`/`in`/numeric), execution `duration_ms`, workspace settings, agent limits, and token TTLs. `coerce_int` rejects non-finite/fractional values; `canonical_json` uses `allow_nan=False`.
- **Scope validation:** requested and delegated token scopes must be valid action patterns (`resource:action`, wildcard forms, or `*`) up to 80 characters; malformed or oversized scopes are rejected with `400 scope_invalid` before grant matching.
- **Login limiter memory bound:** `LoginLimiter` now prunes stale entries and caps tracked IP/email keys (default 4096), evicting the oldest keys under distributed failed-login probing.

### Fixed

- **Approvals tabs accessibility:** status tabs now use tab IDs, `aria-controls`, roving `tabindex`, and an `ARIA tabpanel`; ArrowLeft/ArrowRight/Home/End navigate tabs and focus is restored to the active tab after re-render.
- **Simulator, trace, and trend contrast:** `.sim-result-kicker`, `.sim-trace-title`, `.sim-note`, `.trace-detail`, `.trace-step-detail`, and `.trend-flat` now meet WCAG AA on tinted result backgrounds and raised surfaces.
- Added regression tests for non-finite values across policy conditions, guardrails, settings, agents, tokens, executions, and simulations, plus scope syntax/length validation, limiter eviction, and approvals tab markup.

### Verification

- Automated suite: **132 tests pass** from the repository and extracted source distribution.
- Live API probes: all non-finite/fractional inputs return structured `400` errors (no `500`s); string `"nan"`/`"-inf"`/`"1e999"` and huge-integer contexts fail safe to `require_approval`; raw JSON `NaN`/`Infinity` contexts return `400 validation_error`.
- Browser QA: **64/64** responsive layout checks across all routes at 320/360/390/768/1024/1440px plus narrow drawers/modals; **39/39** deep lifecycle/simulator/approvals/audit/settings/accessibility checks; **21/21** core login/policy/role/viewer/lockdown/mobile flows; **22/22** full-page axe-core scans (0 violations) across login, error and locked login, all admin/viewer routes, settings lockdown banner, and mobile menu; zero unexpected console/network errors.
- Static checks (`pyflakes`, `compileall`, Node ES-module syntax, OpenAPI 3.1, Markdown links), security scans (gitleaks, Semgrep, `pip-audit --strict`), packaging (wheel/sdist, `twine check`, sdist tests, wheel smoke, CycloneDX SBOM), and container smoke (non-root gunicorn, `/readyz`, fonts, theme assets) repeated for the release.

## [0.3.1] - 2026-12-18

QA/QC patch release: accessibility remediation across the Seshat console, audit CSV export hardening, API contract corrections, and small operational fixes. No schema, auth, or authorization behavior changes.

### Fixed

- **Accessibility remediation (axe-core WCAG 2 A/AA + best-practice audit now reports zero violations)**:
  - Raised `--sx-faint` to `#99a1ae` so small metadata text meets ≥4.5:1 contrast on all console surfaces; fixed method pills (`GET`/`DELETE`/`PATCH`/`PUT`), `.approval-expiry`, `.code-lang`, and audit-summary badges.
  - Added the `<main>` landmark to the login screen; removed aria-label/text mismatches from brand links and the approval bell (dynamic label now `Pending approvals: N` and the visual badge is `aria-hidden`); added an accessible name to the collapsed mobile API & SDK link.
  - Corrected heading order (policy and role cards now `h2`; empty states now `h2`), replaced the verification modal's invalid `dt`/`dd` wrapper with `<dl>`, and scoped `.audit-summary-copy p` so it no longer overrides badge colors.
  - Implemented proper ARIA tabs for the Developers quickstart (`role="tab"`, `aria-selected`, roving tabindex, `role="tabpanel"`, ArrowLeft/ArrowRight/Home/End keyboard support) and `aria-expanded`/Escape handling for the mobile navigation toggle.
- **Audit CSV export hardening**: string cells starting with `=`, `+`, `-`, `@`, tab, or carriage return (or those characters after leading whitespace) are prefixed with `'`, neutralizing spreadsheet formula injection while leaving JSON exports unchanged.
- **Narrow-viewport layout**: agent status segmented filters now wrap below 380px, removing horizontal overflow at 320px.
- **Font MIME type**: `.woff2` is registered as `font/woff2` at startup so bundled IBM Plex fonts are served with the correct Content-Type in slim containers that lack `/etc/mime.types`.
- **Login rate limiting**: `429` responses now include a standard `Retry-After` header.
- **API contract alignment**: OpenAPI and the API reference now list `duration_ms` as required on `POST /v1/executions`, and clarify that explicit `ttl_seconds` values above the effective cap are rejected with `400 ttl_exceeds_max` (they are not silently clamped).
- **Regression tests**: added tests for CSV formula neutralization, execution duration validation, `Retry-After`, WOFF2 Content-Type, and console accessibility markup.

### Verification

- Automated suite: **123 tests pass** from the repository and from the extracted source distribution.
- Static checks: `pyflakes`, `compileall`, Node ES-module syntax checks, OpenAPI 3.1 validation, Markdown links — all clean.
- Live API QA: **131/131 checks passed** (auth/CSRF/RBAC, agent lifecycle, token rotation/revocation, JWKS/offline JWT verification, policies, approvals, delegation, rate limits, simulator, audit exports, lockdown, error handling, `/readyz` failure/recovery); concurrent approval consumption confirmed single-use.
- Browser QA: **51/51 functional flows passed** (login errors/demo prefill, agent registration + one-time key copy + suspend/resume, policy create/toggle/edit/delete, role create/edit/delete, workspace/team settings + duplicate error, developer tabs/copy, audit verify/search/detail/CSV download, viewer read-only UI, approval approve/deny, typed lockdown confirmation + locked login notice + unlock, mobile nav, 320px overflow, logout) with no unexpected console/network errors.
- Accessibility: **axe-core 0 violations** on login, locked login, all console routes, drawers, confirm modal, audit verification modal, viewer read-only views, and the mobile menu; keyboard focus trap/Escape/arrow-key tab behavior and visible focus outlines verified.
- Security/packaging/container checks repeated for the patch release (gitleaks, Semgrep, `pip-audit --strict`, wheel/sdist + `twine check`, sdist tests, clean-venv wheel smoke, CycloneDX SBOM, non-root gunicorn container smoke including `font/woff2`).

## [0.3.0] - 2026-12-18

Seshat-style console redesign: Comply now uses the dark technical visual system of GreyNOC's [Seshat OSINT app](https://chat.grey-noc.com/osint) while keeping Comply's owl identity and full functionality.

### Added

- **Seshat dark visual system** (`comply/server/static/css/seshat-theme.css`, loaded after the base stylesheet): charcoal canvas `#1d2025`, rail `#191c20`, top bar `#23272d`, cards `#262a30`, fields `#1a1d21`, borders `#3a4048`/`#30353b`, IBM Plex typography, compact 3–4px radii, flat bordered cards, and Seshat status colors (blue `#4c90f0`/`#2d72d2`, green `#3dba7a`, amber `#ec9a3c`, red `#e76a6e`).
- **Top bar + rail app shell**: sticky 48px top bar with the real white owl mark, uppercase `COMPLY` wordmark, `AGENT IAM` tag, `by GreyNOC` divider, workspace → page breadcrumb, API & SDK link, approval bell with compact badge, user/role, and logout; 220px left rail with grouped navigation, 32px rows, blue inset active bar, and control-plane status footer.
- **Seshat-style dark login**: top-bar brand lockup, dark technical grid canvas, bold IBM Plex headline with blue accent, a Seshat-style live authorization window with window-dot chrome and monospace rows, and a bordered sign-in/demo-access card.
- **IBM Plex typography**: locally bundled IBM Plex Sans (400/500/600/700) and IBM Plex Mono (400/500) WOFF2 files plus `ibm-plex-OFL.txt`; removed the old Inter/Instrument Serif/JetBrains font files and declarations.
- **Complete dark coverage**: all console pages (Overview, Agents, Agent detail/simulator, Policies, Approvals, Audit log/drawer, Roles & permissions, Developers, Settings), modals, drawers, confirm dialogs, forms, tables, badges/chips, decision traces, approval cards, toasts, empty states, charts/sparklines, and the emergency lockdown banner/card/login notice.
- **Refreshed visual assets**: new Seshat-style `assets/social-preview.png` (1200×630) and regenerated `docs/screenshots/` (including sign-in, roles, agent detail/simulator, and active lockdown).
- **Theme regression test** (`test_seshat_theme_fonts_and_assets`) covering dark HTML metadata, the theme stylesheet, all IBM Plex font files, the OFL license, and removal of the old fonts.

### Changed

- `site.webmanifest` `theme_color`/`background_color` and `<meta name="theme-color">` now `#1d2025`; `color-scheme` is `dark`.
- Boot/loading screen, login brand, top-bar lockup, and audit system chips now use the white owl on dark surfaces; the owl badge remains the favicon/PWA/app icon.
- Chart grid/background/track colors and sparkline colors updated to the Seshat palette.
- Version bumped to `0.3.0` across package metadata, CLI, SDK User-Agent, console UI, docs, and OpenAPI examples.

### Fixed during theme QA

- Replaced remaining light-theme leftovers caught by the computed-style audit: Roles `.info-strip`, Developers `.flow-card` request-lifecycle panel, audit `.code-json` recorded-context block, and developer code card surfaces now use dark surfaces and borders.
- Tightened the top-bar approval badge so the notification bell remains visible; adjusted mobile top-bar spacing and off-canvas rail positioning below the fixed 48px bar.
- Corrected responsive login layout so the hero collapses cleanly and the sign-in card spans mobile widths without overflow.

### Verification

- Automated suite: **121 tests pass** (including new Seshat theme/font asset checks).
- Static checks: `pyflakes`, `compileall`, Node ES-module syntax checks, OpenAPI 3.1 validation, and Markdown link checks.
- Browser QA: **49/49 checks passed** at 1440px and 390px across every route, modal, drawer, confirm dialog, lockdown state, and locked login: computed-style audit found zero unintended light backgrounds or low-contrast dark text; zero console errors, page errors, failed requests, or horizontal overflow.
- Functional browser flows re-verified in the new theme: login, agent registration drawer validation, policy/role dialogs, audit detail drawer, simulator approval result, approval consumption, viewer RBAC denial, lockdown engage/confirm/banner/login notice/unlock, and audit chain verification.
- Security scans (gitleaks, Semgrep `p/python`, `pip-audit --strict`), packaging (wheel/sdist, `twine check`, clean-venv wheel smoke, sdist tests, CycloneDX SBOM), and container (gunicorn, non-root) checks repeated for the release; published assets verified against `SHA256SUMS.txt`.

## [0.2.0] - 2026-12-17

Operational hardening release: emergency lockdown, validated backups/restores, async SDK support, readiness probes, stricter browser security headers, and a fuller documentation set.

### Added

- **Emergency workspace lockdown** — admin-only card in Settings with typed confirmation, persistent console banner, and login-page notice; `POST /api/settings/lockdown` API. While active, token exchange and delegation return `423 workspace_locked_down` (`lockdown_reason` included), every authorization and simulation denies with code `workspace_locked_down` and a leading `workspace_lockdown` trace step, and operators keep login, audit review, and unlock access. Transitions write `workspace.lockdown_enabled` / `workspace.lockdown_disabled` audit events and are idempotent when repeated.
- **Validated backup and restore** — `comply backup` uses the SQLite backup API for a consistent WAL-safe snapshot, verifies integrity and the audit chain, writes a manifest with SHA-256 checksums, counts, schema version, and chain proof, and emits a `0600` `.tar.gz` (refusing overwrite). `comply restore` enforces an archive member allow-list (rejecting traversal, links, duplicates, and oversized entries), checks checksums, SQLite integrity, operator presence, and the manifest's audit-chain proof before writing `0600` files in a `0700` directory; requires `--yes` non-interactively and `--force` over existing data.
- **Async Python SDK** — `@comply.tool` supports `async def` tools; added `authorize_async`, `get_approval_async`, `wait_for_approval_async`, `delegate_async`, and `me_async`. Sync or async `on_approval_required` callbacks work; blocking HTTP calls run via `asyncio.to_thread` and polling uses `asyncio.sleep`. Fail-closed behavior is preserved. Added [`examples/async_agent.py`](examples/async_agent.py).
- **Readiness probe** — `GET /readyz` verifies database access, schema version, and signing-key presence (`200 ready` / `503 not_ready`, `Cache-Control: no-store`); Docker healthcheck now uses `/readyz`.
- **Hardened browser headers** — CSP now includes `object-src 'none'`, `manifest-src 'self'`, and `worker-src 'self'`; added `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-Permitted-Cross-Domain-Policies: none`, broader `Permissions-Policy`; secure-cookie mode adds `Strict-Transport-Security` and CSP `upgrade-insecure-requests`.
- **Documentation set** — new [operations runbook](docs/operations.md), [branding guide](docs/branding.md), [release process](docs/releasing.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), machine-readable [OpenAPI 3.1 spec](docs/openapi.yaml), async integration docs, and lockdown screenshot; README, API reference, policies, architecture, and security docs updated.
- **Release/developer tooling** — 512px and ICO owl brand assets under `assets/`; Makefile targets for `lint`, `doctor`, `backup`, and `restore`; `pyflakes` in dev dependencies and CI lint step; async example and expanded test coverage.

### Changed

- `comply doctor` now reports the database schema version and whether workspace lockdown is active; `comply reset --demo` materializes signing and session keys immediately so backups and doctor checks work before the next `serve`.
- Login-page lockdown notice now formats the lockdown reason as a sentence with terminal punctuation.
- Version bumped to `0.2.0` across package metadata, CLI, SDK User-Agent, console UI, and API examples.

### Security

- Emergency lockdown provides an immediate workspace-wide kill switch for agent traffic without locking operators out of audit or recovery.
- Backup archives are validated for member safety, integrity, and audit-chain consistency before restore, and secrets remain `0600` inside a `0700` directory.
- Added COOP/CORP, HSTS in secure mode, stricter CSP directives, and `X-Permitted-Cross-Domain-Policies: none`.

### Verification

- Automated suite: **120 tests pass** from the repository and from the extracted source distribution (policy engine, credentials/JWKS, authorization/approvals/delegation, lockdown, readiness/headers, audit tampering, control-plane RBAC/CSRF, sync + async SDK, CLI, backup/restore round-trip, unsafe/tampered archive rejection).
- Static checks clean: `pyflakes` (4.0.3/4.1.0), `compileall`, Node ES-module syntax checks for every console script, relative Markdown link check, and OpenAPI 3.1 validation with `openapi-spec-validator`.
- Live browser QA: **31/31 checks passed** with zero console errors, page errors, failed requests, or 5xx responses — login version/owl assets, all console routes, readyz/headers, simulator approval result, full lockdown cycle (validation, typed confirm, banner, `423` token exchange, locked login notice, unlock recovery), viewer RBAC form/API denial, approval consumption via UI, and chain verification. A separate mobile audit across 9 routes passed **9/9** at 390px with no horizontal overflow.
- Security scans: `gitleaks` no leaks (`.gitleaks.toml`), Semgrep `p/python` clean, and `pip-audit --strict` against the clean wheel environment reports no known vulnerabilities.
- Packaging: wheel and sdist build cleanly and pass `twine check`; clean-venv wheel smoke validates `comply --version` (0.2.0), `comply init`, `comply doctor`, `/readyz`, manifest, favicon, and both owl marks; CycloneDX 1.6 SBOM generated for the 11 runtime components.
- Container: image builds and runs under gunicorn 27.0.1 (1 worker, 16 threads) as non-root `comply` (uid 10001); clean-init volume, `/readyz`, hardened headers, manifest, and owl assets verified.
- Operations: live WAL-safe backup while serving (277 events, mode `0600`) restores into a clean directory with matching audit-chain proof; `comply doctor` reports schema version, active lockdown warning (`[WARN] workspace lockdown is ACTIVE`), and unlocked state.
- Published release assets, SBOM, and `SHA256SUMS.txt` verified after upload (see GitHub release `v0.2.0`).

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

[0.3.5]: https://github.com/GreyNOC/comply/releases/tag/v0.3.5
[0.3.4]: https://github.com/GreyNOC/comply/releases/tag/v0.3.4
[0.3.3]: https://github.com/GreyNOC/comply/releases/tag/v0.3.3
[0.3.2]: https://github.com/GreyNOC/comply/releases/tag/v0.3.2
[0.3.1]: https://github.com/GreyNOC/comply/releases/tag/v0.3.1
[0.3.0]: https://github.com/GreyNOC/comply/releases/tag/v0.3.0
[0.2.0]: https://github.com/GreyNOC/comply/releases/tag/v0.2.0
[0.1.0]: https://github.com/GreyNOC/comply/releases/tag/v0.1.0
