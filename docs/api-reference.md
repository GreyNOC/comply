# API reference

Base URL: `http://localhost:8420` (or your `COMPLY_PUBLIC_URL`).

- Agent routes under `/v1/*` accept either `X-Comply-Key: cmp_sk_…` (token exchange only) or `Authorization: Bearer <agent-jwt>`.
- Console routes under `/api/*` use the `comply_session` HttpOnly cookie. Mutating requests also require `X-CSRF-Token` from `GET /api/auth/session` or the login response.
- JSON error envelope: `{ "error": "human readable", "code": "machine_code", ...extra }`.

---

## Agent API (`/v1`)

### `POST /v1/auth/token`

Exchange an agent API key for a short-lived Ed25519-signed JWT.

**Auth:** `X-Comply-Key: cmp_sk_…` (or JSON `api_key`, or `Authorization: Bearer cmp_sk_…`).

**Body (optional):**

```json
{
  "scopes": ["payments:charge", "payments:read"],
  "ttl_seconds": 300,
  "purpose": "vendor payment"
}
```

- `scopes` / `scope` — optional subset of the agent's potential scopes. Each scope must be a valid action pattern (`resource:action`, wildcard forms, or `*`) of at most 80 characters; malformed or oversized scopes return `400 scope_invalid`. Wildcards are only granted if literally held by the agent as a pattern (or if it holds `*`). Omit to receive all potential scopes.
- `ttl_seconds` — optional; default is the workspace default TTL, capped by `min(agent.max_token_ttl_seconds, workspace.max_token_ttl_minutes × 60)`. An explicit value above that cap is rejected with `400 ttl_exceeds_max`.
- `purpose` — optional free text stored on the token audit event.

**200 response:**

```json
{
  "access_token": "<EdDSA JWT>",
  "token_type": "Bearer",
  "expires_in": 300,
  "expires_at": "2026-12-17T16:35:00Z",
  "scope": "payments:charge payments:read",
  "scopes": ["payments:charge", "payments:read"],
  "jti": "tok_…",
  "purpose": "vendor payment",
  "agent": {
    "id": "agt_finance_ops",
    "name": "Finance Ops",
    "owner_name": "Daniel Okafor",
    "team_id": "team_finance",
    "team_name": "Finance",
    "environment": "production",
    "risk_tier": "high",
    "status": "active"
  }
}
```

**Errors:** `400 ttl_exceeds_max` (`max_ttl_seconds` included), `400 ttl_invalid`, `400 scope_invalid`, `401 missing_api_key`, `401 invalid_api_key`, `403 agent_inactive` (`agent_status` included), `403 scope_not_granted` (`scope`, `granted_scopes`), `403 no_scopes`, `423 workspace_locked_down` (`lockdown_reason` included).

**JWT claims:** `iss` (public URL), `aud` (`comply-api`), `sub` (agent ID), `iat`, `nbf`, `exp`, `jti`, `scope` (space-delimited), `scopes` (array), `agent_name`, `env`, `team_id`, `risk_tier`, `ver` (token version), `purpose`, `amr` (`["api_key"]` or `["token_exchange"]`), and `act` (actor chain array) when delegated. Header: `alg=EdDSA`, `kid`.

### `POST /v1/auth/delegate`

Issue a narrower, shorter token for the same or another active agent.

**Auth:** Bearer token that includes `iam:delegate`.

**Body:**

```json
{
  "agent_id": "agt_web_worker",
  "scopes": ["web:search", "docs:read"],
  "ttl_seconds": 300,
  "purpose": "Fetch competitor pricing pages"
}
```

- `agent_id` optional; defaults to the parent agent (self-narrowing).
- `scopes` required, non-empty; must be a subset of the parent token scopes and target agent potential scopes.
- `ttl_seconds` optional; defaults to `min(300, cap)`. Must not exceed the parent's remaining lifetime, target max TTL, or workspace max TTL.

**200 response:** same shape as token exchange plus `"act": [{ "sub": "<parent-agent-id>", "agent_name": "<parent name>" }]`. Nested delegation appends to the chain.

**Errors:** `400 scope_invalid`, `400 ttl_exceeds_max`, `403 delegation_not_allowed` (no `iam:delegate`), `403 scope_exceeds_parent` (`scope`, `parent_scopes`), `403 scope_not_granted` (`scope`, `target_scopes`), `403 agent_inactive`, `404 agent_not_found`, `401` token errors, `423 workspace_locked_down`.

### `POST /v1/authorize`

Evaluate policy for a concrete action. Always returns HTTP 200 for policy outcomes (`allow`, `deny`, `require_approval`).

**Auth:** Bearer token.

**Body:**

```json
{
  "action": "payments:charge",
  "resource": "payments/vendor/northwind-cloud",
  "context": { "amount_usd": 1250, "currency": "USD" },
  "approval_id": null
}
```

- `action` — concrete `resource:action` value; wildcards are rejected.
- `resource` — defaults to `"*"`.
- `context` — optional JSON object (≤ 16 KB). Server-verified fields override matching client keys.
- `approval_id` — optional; retry a paused request after a reviewer approves.

**Decision values:**

| `decision` | `allowed` | Typical `code` | Meaning |
| --- | --- | --- | --- |
| `allow` | `true` | `allowed` | Execute the tool. |
| `deny` | `false` | `policy_denied`, `no_entitlement`, `token_scope`, `agent_inactive`, `rate_limited`, `approval_invalid`, `workspace_locked_down` | Do not execute. |
| `require_approval` | `false` | `approval_required` | Paused; includes `approval_id`, `approval_url`, `expires_at`. |

The response also contains `action`, `resource`, `request_id`, `reason`, and a full `trace` (`steps`, `matched_policies`, `effective_grants`, optional `required_approval_policy_ids`, `approval_record`, `delegation`). When `approved_by` is present, the approval was consumed by this request. When the workspace is in **emergency lockdown**, every request returns `deny` / `workspace_locked_down`, includes `lockdown_reason`, and adds a first `workspace_lockdown` trace step.

**Errors:** `400 validation_error`, `400 invalid_json`, `401` token errors, `404` none.

### `GET /v1/approvals/{approval_id}`

Poll an approval belonging to the authenticated agent. Pending and approved-but-unused approvals past `expires_at` are lazily marked `expired`.

**200 response:**

```json
{
  "id": "apr_…",
  "agent_id": "agt_finance_ops",
  "action": "payments:charge",
  "resource": "payments/vendor/northwind-cloud",
  "context": { "amount_usd": 1250, "currency": "USD", "env": "production" },
  "reason": "Human approval required by: 'High-value payments need approval'.",
  "policy_ids": ["pol_payment_approval"],
  "status": "approved",
  "requested_at": "2026-12-17T16:29:00Z",
  "expires_at": "2026-12-17T16:44:00Z",
  "decided_at": "2026-12-17T16:31:00Z",
  "decided_by": "Maya Chen",
  "decision_note": "PO confirmed",
  "consumed_at": null,
  "consumed_request_id": null,
  "approval_url": "http://localhost:8420/#/approvals?focus=apr_…",
  "agent": { "id": "agt_finance_ops", "name": "Finance Ops", "environment": "production", "risk_tier": "high" }
}
```

**Errors:** `404 approval_not_found` (also returned for another agent's approval), `403 agent_inactive`.

### `POST /v1/executions`

Report the outcome of an allowed authorization so it is linked in the audit trail. Idempotent per request ID.

**Body:**

```json
{ "request_id": "req_…", "status": "success", "duration_ms": 148.2, "error": null }
```

`request_id` is required and must reference an allowed authorization for the calling agent. `status` is required (`success` or `error`); `duration_ms` is required (0–3,600,000); `error` is an optional string (truncated to 500 chars).

**200 response:** `{ "ok": true, "duplicate": false, "event_id": 123, "event_type": "execution.completed" }` (or `execution.failed`). A duplicate report returns `{ "ok": true, "duplicate": true, "event_id": … }`.

**Errors:** `400 validation_error`, `404 unknown_request` (no allowed authorization for this agent + request ID), `401`, `403`.

### `GET /v1/me`

Returns the authenticated agent identity, entitlements, and current token claims.

```json
{
  "agent": { "id": "agt_research_scout", "name": "Research Scout", "roles": [], "effective_permissions": [], "potential_scopes": [], "...": "..." },
  "entitlements": { "effective_permissions": ["..."], "potential_scopes": ["..."], "roles": [{"id": "role_research", "name": "Research Analyst"}] },
  "token": { "jti": "tok_…", "scopes": ["web:search"], "purpose": "agent-sdk", "amr": ["api_key"], "issued_at": "…", "expires_at": "…", "delegation_chain": [], "issuer": "http://localhost:8420", "audience": "comply-api" }
}
```

### `GET /.well-known/jwks.json` (and `/v1/jwks.json`)

Returns `{ "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": "…", "kid": "k_…", "use": "sig", "alg": "EdDSA" }] }`. Cached publicly for 5 minutes.

### `GET /.well-known/openid-configuration`

Returns issuer, `jwks_uri`, token endpoint, algorithm metadata, and supported claims.

---

## Console API (`/api`)

### Authentication

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/auth/session` | None | Returns `{authenticated, user?, permissions?, csrf_token, workspace, demo_mode, demo_accounts}` and establishes a session CSRF token. `workspace` is `{name, lockdown, lockdown_reason, lockdown_at}`. |
| `POST` | `/api/auth/login` | Session + `X-CSRF-Token` | Body `{email, password}`. Rate-limited. Rotates the session and CSRF token. |
| `POST` | `/api/auth/logout` | Session + CSRF | Clears the session and audits `user.logout`. |

Operator roles: `admin` (all), `approver` (read + approve/deny), `viewer` (read + simulator).

### Overview, metadata, simulation

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/overview` | Any | Stats, 7-day decision series, pending approvals, recent events, guardrail hits, top agents, chain integrity. |
| `GET` | `/api/meta` | Any | Teams, roles, agents summary, permission catalog, condition fields/operators, settings. |
| `POST` | `/api/simulate` | Any | Body `{agent_id, action, resource?, context?}`. Returns `{simulated: true, decision, allowed, code, reason, trace, context, token_scopes, evaluated_at, agent}`. No side effects. During workspace lockdown it returns the same `workspace_locked_down` denial with a `workspace_lockdown` trace step. |

### Agents

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/agents` | Any | `{agents: [...]}` with roles, effective permissions, potential scopes, key hint (never the hash or plaintext). |
| `POST` | `/api/agents` | Admin | Create; returns `201 {agent, api_key, warning}`. Plaintext key is shown once. |
| `GET` | `/api/agents/{id}` | Any | Agent detail plus `roles` expanded and `recent_events` (15). |
| `PATCH` | `/api/agents/{id}` | Admin | Update identity fields, roles, direct grants/denies, limits. Rejected on revoked agents (`409`). |
| `POST` | `/api/agents/{id}/suspend` | Admin | Body `{reason?}`. Bumps token version; blocks token exchange; keeps key for resume. |
| `POST` | `/api/agents/{id}/resume` | Admin | Restores active status. |
| `POST` | `/api/agents/{id}/revoke` | Admin | Permanent. Clears API key, bumps token version. |
| `POST` | `/api/agents/{id}/rotate-key` | Admin | Active agents only. Returns `{agent, api_key, warning}`; invalidates old key and tokens. |

Create/update payload fields: `name`, `purpose`, `owner_name`, `owner_email`, `team_id`, `environment` (`production|staging|development`), `model`, `risk_tier` (`low|medium|high|critical`), `role_ids`, `extra_permissions`, `denied_permissions`, `max_token_ttl_seconds` (60–86400), `rate_limit_per_min` (1–100000). Unknown fields return `400`.

### Policies

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/policies` | Any | `{policies: [...]}` ordered by priority then creation. |
| `POST` | `/api/policies` | Admin | Create. Returns `201 {policy}`. |
| `PATCH` | `/api/policies/{id}` | Admin | Update any subset of fields (e.g. `{enabled: false}`). |
| `DELETE` | `/api/policies/{id}` | Admin | Custom policies only; built-ins return `409 builtin_policy`. |

Policy fields are documented in [`policies.md`](policies.md). Validation errors return `400 validation_error`; duplicate names return `400`.

### Roles

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/roles` | Any | `{roles: [...]}` including `agent_count`. |
| `POST` | `/api/roles` | Admin | Body `{name, description?, permissions[]}`. Returns `201 {role}`. |
| `PATCH` | `/api/roles/{id}` | Admin | Update name (custom only), description, permissions. Built-in rename → `409 builtin_role`. |
| `DELETE` | `/api/roles/{id}` | Admin | Built-ins → `409`; assigned roles → `409 role_in_use` with `details.agent_count`. |

### Approvals

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/approvals?status=pending\|approved\|denied\|expired\|all` | Any | `{approvals: [...]}`. Lazily expires stale rows. |
| `POST` | `/api/approvals/{id}/approve` | Admin, Approver | Body `{note?}`. `409 approval_not_pending` if already decided/expired. |
| `POST` | `/api/approvals/{id}/deny` | Admin, Approver | Body `{note?}`. |

Each approval includes `agent`, parsed `context`, `policy_ids`, timestamps, `decided_by`, `decision_note`, and consumption details.

### Audit

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/audit` | Any | Filters: `q`, `decision=allow\|deny\|require_approval\|system\|all`, `event`, `agent_id`, `range=24h\|7d\|30d\|all`, `limit` (1–200, default 50), `offset`. Returns newest-first `{events, total, limit, offset}`. |
| `GET` | `/api/audit/verify` | Any | `{valid, count, head, checked, broken_at, reason}` from recomputing the hash chain. |
| `GET` | `/api/audit/export?format=csv\|json` | Any | Attachment download. Uses the same filters (no pagination). JSON includes `exported_at`, `workspace`, `chain`, `event_count`, `events`. CSV includes context/trace JSON and both hashes. |

### Settings & teams

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/settings` | Any | `{settings, system}`. `settings` includes `workspace_name`, approval/token TTLs, and lockdown fields `lockdown`, `lockdown_reason`, `lockdown_at`, `lockdown_by`. `system` includes public URL, issuer, audience, JWKS, key ID, algorithm, version, demo mode, counts, endpoints (including `/readyz`), permission catalog. |
| `PUT` | `/api/settings` | Admin | Update `workspace_name`, `approval_ttl_minutes`, `default_token_ttl_minutes`, `max_token_ttl_minutes` (1–1440). Default TTL cannot exceed max TTL. Lockdown cannot be changed through this route. |
| `POST` | `/api/settings/lockdown` | Admin | Body `{locked: boolean, reason?: string}`. Enabling requires a reason of at least 3 characters. While locked, token exchange/delegation return `423` and authorizations/simulations deny with `workspace_locked_down`. Transitions write `workspace.lockdown_enabled` / `workspace.lockdown_disabled` audit events; repeating the current state is a no-op. Returns `{settings, system}`. |
| `POST` | `/api/teams` | Admin | Body `{name, description?}`. Returns `201 {team}`. Duplicate names → `409 team_name_conflict`. |

### Health and web console assets

- `GET /healthz` → `{ "status": "ok", "service": "Comply", "version": "0.3.5", "time": "…" }` (liveness/version; `Cache-Control: no-store`).
- `GET /readyz` → `200 {"status":"ready","checks":{"database":"ok","schema_version":"1","signing_key":"ok"}}` when ready; `503` with `"status":"not_ready"` if the database/schema or signing key is unavailable. `Cache-Control: no-store`.
- `GET /manifest.webmanifest` → PWA manifest (`application/manifest+json`) referencing the Comply owl 192px, 512px, and maskable icons.
- `GET /favicon.ico`, `GET /apple-touch-icon.png`, `GET /static/favicon.svg` → GreyNOC owl icon variants; `GET /static/owl-white.png` and `/static/owl-ink.png` serve the white and ink owl marks used by the console.
- `GET /` and `GET /static/<path>` → console SPA and local assets (CSS, ES modules, bundled fonts, icons). Fonts, icons, and `owl-*` brand assets are cached for one day; other static assets are served with `no-cache`.
- A machine-readable OpenAPI 3.1 description of the public and `/v1` agent API is available at [`docs/openapi.yaml`](openapi.yaml).

---

## Status & error codes

| HTTP | `code` examples | When |
| --- | --- | --- |
| 400 | `validation_error`, `invalid_json`, `ttl_exceeds_max`, `ttl_invalid`, `scope_invalid` | Malformed or invalid input. |
| 401 | `unauthenticated`, `missing_token`, `invalid_token`, `token_expired`, `token_revoked`, `invalid_api_key`, `missing_api_key`, `invalid_credentials` | Missing/invalid credentials. |
| 403 | `forbidden`, `csrf_failed`, `agent_inactive`, `scope_not_granted`, `no_scopes`, `delegation_not_allowed`, `scope_exceeds_parent` | Authenticated but not allowed. |
| 404 | `not_found`, `agent_not_found`, `policy_not_found`, `role_not_found`, `approval_not_found`, `unknown_request` | Resource missing or hidden by tenant boundary. |
| 409 | `builtin_policy`, `builtin_role`, `role_in_use`, `approval_not_pending`, `agent_revoked`, `agent_already_suspended`, `agent_already_active`, `agent_already_revoked`, `*_conflict` | State conflict. |
| 413 | `payload_too_large` | Body exceeds 1 MB. |
| 423 | `workspace_locked_down` | Workspace emergency lockdown is active (token exchange/delegation paused). |
| 429 | `rate_limited` | Too many failed operator logins, or an agent exceeded its authorization rate limit. |
| 500 | `internal_error` | Unexpected server error (details are logged, not returned). |
| 503 | `service_unavailable` | Readiness probe failed (database/schema/signing key), or the service is temporarily unavailable. |
