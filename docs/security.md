# Security model

This document describes what Comply protects against, the controls it implements, and the boundaries you must operate correctly when adapting it for real use.

## Threat model

Comply is designed for teams deploying LLM-driven agents that call tools with real side effects (payments, deployments, data access, email). Primary risks addressed:

| Risk | Comply control |
| --- | --- |
| Agent exceeds its intended role or performs actions it was never granted | Deny-by-default authorization; role + direct entitlements; action-scoped tokens; live entitlement checks on every call. |
| Agent fabricates context to bypass a guardrail (e.g. claims amount is small) | Guardrails are evaluated on tool/request context plus **server-computed** facts. Environment, team, risk tier, weekday, hour, and delegation chain cannot be spoofed. Missing context fails guardrails safe. |
| Prompt-injected agent tries a destructive or high-value action | Deny policies hard-block prohibited actions; approval policies pause sensitive actions for a human with full request context. |
| Runaway agent fleet or suspicious burst across multiple agents | **Emergency workspace lockdown** immediately pauses token issuance/delegation (`423`) and denies every authorization with `workspace_locked_down`, while keeping operator login, audit, and unlock available; transitions are audited and shown in the console. |
| Stolen API key or token used later | API keys are stored only as SHA-256 hashes; tokens are short-lived and action-scoped; key rotation, suspension, and revocation immediately bump `token_version` and invalidate all outstanding tokens; revocation clears the key. |
| Agent delegates broadly or escalates privileges | Delegation requires `iam:delegate`; requested scopes must be a subset of both parent token scopes and target agent potential scopes; TTL is clamped to the parent's remaining lifetime; actor chain is recorded. |
| Insider or attacker edits the audit log to hide activity | Append-only SHA-256 hash chain; `GET /api/audit/verify` and `comply doctor` recompute the chain and report the first broken event. |
| Local tool or admin API called without proper authority | Operator routes require a session, CSRF token, and role check (`admin` / `approver` / `viewer`). Agent routes require an API key or signed token. |
| Tool call proceeds when Comply is down or unreachable | SDK fails closed: network errors raise `ControlPlaneUnavailable` and never execute the wrapped function. `@comply.tool` runs the body only on an explicit `allow`. |
| XSS, clickjacking, script injection in the console | Strict CSP (`script-src 'self'`, `object-src 'none'`, no `unsafe-eval`, `frame-ancestors 'none'`), COOP/CORP, no inline scripts or event handlers, HTML escaping in every dynamic view, HttpOnly SameSite=Lax session cookies. |

Out of scope for the single-node design:

- A compromised host/root user can read `signing_key.pem`, `session_secret.key`, and the SQLite database, and can recompute a modified audit chain. Use disk encryption, least-privilege OS accounts, and external anchoring if this matters.
- Compromise of a downstream tool or the agent's own runtime (malicious code can misuse a token until it expires or is revoked).
- Denial of service at the network layer (put a reverse proxy / rate limiter in front).
- Enterprise identity federation (SSO/OIDC/SAML/SCIM) and fine-grained operator permissions beyond the three built-in roles are not built in; see "Extending Comply" below.

## Implemented controls

### Agent credentials

- **API keys:** `cmp_sk_<8 hex>_<43 chars>` from 32 random bytes (`secrets.token_urlsafe(32)`). Stored as `SHA-256(full_key)`; lookup by unique prefix then `hmac.compare_digest` comparison. Plaintext is returned only on creation/rotation.
- **Tokens:** Ed25519-signed JWTs (EdDSA) minted with `cryptography`; verification pins `algorithms=["EdDSA"]`, `audience="comply-api"`, `issuer=COMPLY_PUBLIC_URL`, and `kid`. Default lifetime 15 minutes; hard caps at agent and workspace level.
- **Revocation:** `agents.token_version` is embedded as `ver` and checked on every authenticated request and authorization. Rotation, suspension, and revocation increment it. Authorization additionally checks live agent status and entitlements.
- **Signing key:** generated on first start (`signing_key.pem`, mode 0600) in the data directory. JWKS is published at `/.well-known/jwks.json` and cached for 5 minutes.

### Authorization

- Default deny. Entitlements come from roles, direct grants, and matching allow policies; direct denies remove grants.
- Guardrail precedence: `deny` › `require_approval` › `allow` › default deny.
- Fail-safe: guardrails apply when required context is missing or malformed.
- Token scope must include the requested action; actions are concrete `resource:action` strings (wildcards rejected at authorize time).
- Per-agent sliding-window rate limit (authorization attempts per minute, default from the agent record). Excess requests are denied and audited.
- Policy conditions are interpreted, never evaluated as code or regex. Only `*` is a wildcard.

### Approvals

- Single-use, expiring (default 15 minutes, workspace-configurable).
- Bound to `(agent_id, normalized action, resource, client context, delegation chain)` via SHA-256.
- Only the owning agent can poll an approval (`404` otherwise). Consumption requires `status='approved'`, matching binding, unused, and unexpired. Consumption is atomic inside the authorization transaction.
- A deny policy re-evaluated on retry still blocks even with an approval.

### Operator authentication and session security

- Passwords hashed with Werkzeug scrypt. Unknown emails run a dummy hash check for timing parity.
- Login failures limited in memory (8 per IP+email per 5 minutes; HTTP 429).
- Session cookie `comply_session`: `HttpOnly`, `SameSite=Lax`, `Secure` when `COMPLY_SECURE_COOKIES=1` or config enabled; signed with a persisted random secret (mode 0600) or `COMPLY_SECRET_KEY`. Lifetime 12 hours.
- Every mutating console request requires `X-CSRF-Token` matching the session token (`hmac.compare_digest`).
- Login and session responses are `Cache-Control: no-store`.
- Role checks on every protected route: `admin`, `approver`, `viewer`. Viewer mutations return `403`; approver cannot manage identities or policies. Only active sessions for existing users are accepted.

### Network & browser hardening

- Security headers on all responses: `Content-Security-Policy` (`default-src 'self'`, `script-src 'self'`, `object-src 'none'`, `manifest-src 'self'`, `worker-src 'self'`, `frame-ancestors 'none'`, no `unsafe-eval`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, restrictive `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, and `X-Permitted-Cross-Domain-Policies: none`.
- When `COMPLY_SECURE_COOKIES=1` (HTTPS deployments), responses also add `Strict-Transport-Security: max-age=31536000; includeSubDomains` and CSP `upgrade-insecure-requests`.
- No CORS headers are enabled; console APIs are same-origin only.
- Request body limit 1 MB (`413 payload_too_large`).
- API JSON errors never include tracebacks; unexpected errors return a generic 500 envelope.
- Frontend rendering uses an `esc()` helper on all dynamic values; inline event handlers are absent (CSP-compatible); copy buttons use `data-copy` attributes; lockdown banner text is injected with `textContent`.
- The Python SDK accepts only `http://`/`https://` base URLs without query/fragment and refuses HTTP redirects instead of following them, so API keys and bearer tokens are never forwarded to a redirect destination.
- Static file serving uses `send_from_directory` (path traversal safe); `/readyz` checks DB, schema version, and signing-key presence without exposing details beyond readiness.
- Backup archives restrict members to an allow-list, verify SHA-256 checksums, SQLite integrity, and audit-chain proof, and are created with `0600` permissions.

### Audit trail

- All security-relevant events are appended in the same write transaction as the action they describe: identity lifecycle, role/policy/team/settings changes, workspace lockdown enable/lift transitions, operator login/logout, token issuance/delegation, every authorization decision (allow/deny/approval-required/lockdown), approval decisions, and execution outcomes.
- SHA-256 chain with canonical JSON over all hashed fields. Verification recomputes every hash and link.
- CSV/JSON exports include hashes and the current chain verification result.

## Operational guidance

### Data directory

The data directory contains:

| File | Sensitivity |
| --- | --- |
| `comply.db` (+ `-wal`, `-shm`) | All identities, policies, audit events, password hashes, API key hashes, approval context. |
| `signing_key.pem` | Ed25519 private key. Its compromise allows forging agent tokens (though `/v1/authorize` still checks live status and entitlements). |
| `session_secret.key` | Flask session signing secret. Its compromise allows forging operator session cookies until rotated. |

Recommendations:

- Run as a dedicated OS user; keep the directory mode `0700` and files `0600`.
- Back up `comply.db` and both keys together; test restores.
- Rotating `session_secret.key` invalidates operator sessions. Rotating `signing_key.pem` invalidates all agent tokens (agents automatically re-exchange via API key).
- Do not commit the data directory. It is ignored by `.gitignore`.

### Audit anchoring

A hash chain proves internal consistency, not immutability against someone who can rewrite the database and recompute the chain. Periodically export or record the head hash from `/api/audit/verify` (and optionally full JSON exports) in an append-only store such as object-lock storage, a SIEM, or a transparency log. To verify later, compare a historical head hash against the chain at that point.

### Context data

Tool context and approval context are stored in audit events and displayed to reviewers. Avoid sending raw secrets, full payment card numbers, government IDs, or unnecessary PII. Send the facts needed for policy and review (e.g. `amount_usd`, `currency`, `vendor`, `data_classification`) instead of raw payloads.

### Emergency lockdown and backups

- **Lockdown** is a workspace-wide kill switch: while active, token exchange/delegation returns `423 workspace_locked_down`, and every authorization and simulation is denied with code `workspace_locked_down`. Operators can still sign in, inspect audit events, view approvals, and lift lockdown in Settings. Both transitions are audited and appear in a persistent console/login banner. Procedures are in [Operations](operations.md#emergency-lockdown).
- **Backup archives** contain the database, Ed25519 signing key, and session secret; they are created with mode `0600` and should be encrypted at rest and stored off-host. Restore rejects path traversal, unexpected/duplicate entries, checksum mismatches, failed SQLite integrity checks, and chain-proof mismatches. See [Operations](operations.md#backup-and-restore).

### Revocation and incident response

| Situation | Action |
| --- | --- |
| Suspected API key leak | Rotate the agent key (invalidates key + all tokens) and update the secret in the agent runtime. |
| Agent behaving unexpectedly | Suspend the agent: existing tokens are revoked immediately and new token requests are blocked, while preserving the key for later resume. |
| Multiple agents acting suspiciously / scope unknown | Engage **workspace lockdown** with a reason; investigate audit/decision traces; lift lockdown after containment. |
| Agent decommissioned or compromised | Revoke the agent permanently: clears key, invalidates tokens, prevents resume; history stays intact. |
| Stolen operator session | Rotate `session_secret.key` (invalidates all operator sessions) and change the operator password. |
| Signing key compromise | Replace `signing_key.pem`, restart, and treat outstanding tokens as potentially forged until expiry; check audit log for anomalies. |
| Suspected policy bypass | Use the decision trace and simulator to reproduce, then disable or tighten the policy/role. Audit events retain the trace of past decisions. |

### Production checklist

- [ ] Initialize with `comply init` (no demo users or demo agent keys).
- [ ] Add operators with `comply user add` using unique strong passwords; use reverse-proxy SSO if available.
- [ ] Serve over TLS behind a hardened reverse proxy; set `COMPLY_PUBLIC_URL` to the HTTPS origin.
- [ ] Set `COMPLY_SECURE_COOKIES=1`; set a strong `COMPLY_SECRET_KEY` or protect `session_secret.key`.
- [ ] Run one gunicorn worker with multiple threads (SQLite + node-local limiter state).
- [ ] Keep the data directory on encrypted storage (`0700`) with restrictive permissions.
- [ ] Schedule encrypted off-host `comply backup` archives, define retention, and rehearse `comply restore` + `comply doctor` into a scratch directory.
- [ ] Monitor `/healthz`, `/readyz`, pending approvals, denied/rate-limited spikes, and audit-chain verification; configure an external anchor for chain heads and export logs to your SIEM.
- [ ] Document who can engage/lift **workspace lockdown** and test the procedure in staging.
- [ ] Review tool context for sensitive data before wide rollout.
- [ ] Protect the control plane admin UI at the network edge (VPN / allowlist / SSO proxy).
- [ ] Test `comply doctor`, lockdown, agent rotation, suspension, and an approval flow in staging.

## Extending Comply

Common extension points for production adaptations:

- **SSO / OIDC at the edge.** Put an authenticated reverse proxy in front of the console and map its identity header to an operator record, or add an OIDC callback to `routes_control.py` that establishes the same session cookie (`user_id` + `csrf`).
- **Approval notifications.** The SDK's `on_approval_required` callback is the simplest hook. For notifications independent of the agent, poll `GET /api/approvals?status=pending` or emit webhooks from `decide_approval` and the approval-creation branch in `decisions.py`.
- **External key management.** Replace `KeyManager._load_or_create_private_key` with a KMS/HSM-backed Ed25519 signer; keep the JWKS and `kid` behavior.
- **PostgreSQL / Redis.** Swap `db.py` for a PostgreSQL connection/transaction layer and move login/rate-limit counters to Redis for multi-replica deployments.
- **SIEM / immutable audit.** Ship JSON exports and periodic `/api/audit/verify` head hashes to object-lock storage or a SIEM; use the chain to detect gaps or edits.
- **Additional operator roles.** Role checks are a single decorator (`control_api(roles=(...))`) with three built-in roles; extend the `users.role` check and `_permissions()` mapping to add scoped operator roles.

## Known limitations (by design for v0.3)

- **Single-node SQLite.** No horizontal read replicas or multi-region failover. Write throughput is bounded by one SQLite writer; sufficient for typical agent control-plane traffic.
- **Local operator auth only.** No built-in OIDC/SAML/SCIM. Put SSO in front via reverse proxy or extend the session layer.
- **In-memory login limiter.** Per-process; resets on restart and is not shared across replicas.
- **No webhook/email delivery for approvals.** The SDK callback and approval URL let you wire Slack/email/PagerDuty; delivery itself is left to your integration.
- **Audit chain is tamper-evident, not externally immutable.** Anchor head hashes externally for stronger guarantees.
- **Offline JWKS verification checks tokens, not permissions.** Call `/v1/authorize` for a live decision on sensitive actions.
- **Demo mode** exposes known admin credentials and demo agent keys on the login page and in `seed.py`. Never enable demo seeding in a production workspace.
- **No field-level encryption at rest.** Database encryption is delegated to the filesystem/volume.
- **No dynamic secrets or tool proxying.** Comply decides and audits; your gateway executes tools using your own credentials.

## Reporting security issues

If you adapt Comply for your organization, establish a private disclosure channel for security reports before rollout. Include reproduction steps, affected version/commit, and impact. Do not test against production agents or third-party systems without authorization.
