# Architecture

Comply is a single-binary-style control plane (Flask + SQLite + local Ed25519 keys) with an embedded web console, a dependency-free Python agent SDK, and a CLI. It is designed for fast adoption: one process, one data directory, no external services required.

## Components

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                              Comply process                                │
│                                                                            │
│  ┌──────────────────────┐   ┌──────────────────────┐   ┌────────────────┐  │
│  │  Agent API (/v1/*)   │   │ Console API (/api/*) │   │ Web console    │  │
│  │  token exchange      │   │ session + CSRF auth  │   │ (static SPA)   │  │
│  │  delegation          │   │ agents / policies    │   │ HTML/CSS/JS    │  │
│  │  authorize           │   │ approvals / audit    │   │ ES modules     │  │
│  │  approvals / execute │   │ roles / settings     │   │ local fonts    │  │
│  │  JWKS / discovery    │   │ simulate             │   │                │  │
│  └──────────┬───────────┘   └──────────┬───────────┘   └────────────────┘  │
│             │                          │                                   │
│             ▼                          ▼                                   │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │                          Domain services                             │  │
│  │  authz.py (pure policy engine)   decisions.py (runtime + approvals)  │  │
│  │  services.py (identities, roles, policies, token issuance)           │  │
│  │  audit.py (hash chain)           security.py (Ed25519, keys, scrypt) │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
│             │                                                              │
│             ▼                                                              │
│  ┌──────────────────────┐   ┌────────────────────┐   ┌─────────────────┐  │
│  │ SQLite (WAL)         │   │ data/signing_key   │   │ data/session_   │  │
│  │ comply.db            │   │ Ed25519 PEM (0600) │   │ secret.key      │  │
│  └──────────────────────┘   └────────────────────┘   └─────────────────┘  │
└────────────────────────────────────────────────────────────────────────────┘
          ▲                                              ▲
          │ HTTPS/JSON                                   │ Verified offline via JWKS
          │                                              │
   ┌──────┴────────┐                            ┌────────┴────────────┐
   │ Agent + SDK   │                            │ Downstream resource │
   │ @comply.tool  │                            │ servers / gateways  │
   └───────────────┘                            └─────────────────────┘
```

### Key modules

| File | Responsibility |
| --- | --- |
| `comply/sdk.py` | Stdlib-only agent client: token cache/refresh, `@comply.tool` for sync and `async def` tools, approvals polling, delegation, execution reporting, fail-closed networking, and async helpers. |
| `comply/errors.py` | SDK exception hierarchy. |
| `comply/cli.py` | `serve`, `init`, `demo`, `reset`, `doctor`, `user`, and validated `backup`/`restore`. |
| `comply/server/app.py` | Flask app factory, configuration, `/healthz` + `/readyz`, hardened security headers, JSON error envelopes. |
| `comply/server/authz.py` | Pure, storage-free policy engine: pattern matching, subject scoping, tri-state conditions, entitlements, guardrail precedence, decision traces, context canonicalization. |
| `comply/server/services.py` | Validated CRUD for agents, roles, policies, teams, settings, users; emergency lockdown; token issuance; API-key authentication. |
| `comply/server/decisions.py` | Transactional authorization runtime, lockdown override, approval lifecycle, execution reporting, overview analytics, audit queries/exports. |
| `comply/server/audit.py` | Append-only hash chaining, serialization, chain verification. |
| `comply/server/security.py` | Ed25519 key management, JWKS, EdDSA JWTs, API-key hashing, scrypt password hashing, session secrets. |
| `comply/server/db.py` | SQLite schema, WAL setup, explicit read/`BEGIN IMMEDIATE` transaction helpers. |
| `comply/server/routes_agent.py` | Agent-facing HTTP routes. |
| `comply/server/routes_control.py` | Console API, operator sessions, CSRF, permission checks, exports. |
| `comply/server/seed.py` | Clean workspace initialization and fully-chained Northstar Labs demo dataset. |
| `comply/server/static/` | Zero-build console: semantic HTML, legacy layout CSS + `css/seshat-theme.css` dark Seshat visual system, ES modules, inline SVG UI icons, bundled IBM Plex WOFF2 fonts, and the GreyNOC owl brand assets (favicon/PWA/Apple icons). |

## Data model

```text
users ─────────────── operators (admin / approver / viewer), scrypt password hashes
teams ─────────────── ownership + policy subject grouping
roles ─────────────── named permission bundles (JSON array)
agents ────────────── identities; role_ids, direct grants/denies, limits, API-key prefix/hash, token_version
policies ──────────── effect, actions[], resources[], subject scope, conditions[], enabled, priority
approvals ─────────── single-use human approval requests bound to (agent, action, resource, context_hash)
audit_events ──────── append-only events with previous_hash and hash
settings / meta ───── workspace defaults, TTLs, emergency lockdown state (flag/reason/actor/time), schema/demo markers
```

### Agent credential state

- `agents.api_key_prefix` and `agents.api_key_hash` store the prefix (for lookup/display) and SHA-256 of the full key. The plaintext key is returned once at creation or rotation.
- `agents.token_version` increments on key rotation, suspension, and revocation. Every JWT embeds `ver`; a mismatch invalidates all previously issued tokens immediately.
- Suspended agents keep their API key so they can be resumed, but token exchange is blocked while suspended. Revoked agents have their key cleared and can never authenticate again.
- Audit rows are never deleted when identities or policies are removed.

## End-to-end request lifecycle

### 1. Token exchange

```text
Agent                         Comply
  │  POST /v1/auth/token          │
  │  X-Comply-Key: cmp_sk_…       │
  ├──────────────────────────────►│ lookup prefix → constant-time hash check
  │                               │ check status == active
  │                               │ compute potential scopes (roles + extras − denies + allow policies)
  │                               │ clamp TTL to min(agent max, workspace max)
  │                               │ sign EdDSA JWT (sub, scope, ver, jti, exp, act?)
  │                               │ audit token.issued
  │◄──────────────────────────────┤ access_token + expires_in + scopes
```

Default token lifetime is 15 minutes (configurable). Per-agent limits and the workspace maximum cap it. Agent tokens are stateless for verification but live authorization always reloads the agent and current roles/policies from the database.

### 2. Authorization

```text
Agent                         Comply
  │  POST /v1/authorize           │
  │  Bearer token                 │
  │  {action, resource, context}  │
  ├──────────────────────────────►│ verify signature, alg, kid, aud, iss, exp, ver
  │                               │ open write transaction (BEGIN IMMEDIATE)
  │                               │ canonicalize context (server fields override client)
  │                               │ eval: token scope, status, rate limit, entitlements, guardrails
  │                               │ if require_approval: dedupe or create approval row
  │                               │ append audit event (hash chain)
  │◄──────────────────────────────┤ decision + reason + trace + approval info?
```

Every decision is computed in a single write transaction. Entitlement and guardrail evaluation are pure functions in `authz.py`, which makes the logic deterministic and unit-testable without a database.

### 3. Human approval

```text
Agent                    Reviewer (console)               Comply
  │ POST /v1/authorize                                      │
  ├────────────────────────────────────────────────────────►│ create pending approval
  │◄──────────────── require_approval + approval_url ───────┤ (15 min TTL default)
  │ GET /v1/approvals/{id} (poll)                           │
  ├────────────────────────────────────────────────────────►│
  │                           POST /api/approvals/{id}/approve
  │                           X-CSRF-Token, note            │
  │                           ──────────────────────────────►│ status = approved, audit approval.approved
  │ POST /v1/authorize (same context + approval_id)         │
  ├────────────────────────────────────────────────────────►│ verify binding hash, unused, unexpired
  │                                                         │ consume approval (single use)
  │                                                         │ audit authz.allow with trace
  │◄──────────────── allow + approved_by ───────────────────┤
  │ execute tool → POST /v1/executions                      │ audit execution.completed/failed
```

Approval binding hash covers `agent_id`, normalized `action`, `resource`, the **client-supplied context**, and the delegation actor chain (if any). Clock-derived fields (`weekday`, `hour_utc`, `after_hours`) are not part of the binding so an approval remains valid while the policy is re-evaluated fresh on retry.

A deny policy is re-evaluated on retry and still wins even if an approval existed.

### 4. Delegation

```text
Parent token (must include iam:delegate)
   │ POST /v1/auth/delegate {agent_id?, scopes, ttl_seconds, purpose}
   ▼
check target active
check requested scopes ⊆ parent token scopes
check requested scopes ⊆ target agent's potential scopes
clamp TTL to min(requested, parent remaining lifetime, target/global max)
child JWT: sub = target, scope = requested, act = parent chain + parent, ver = target version
audit token.delegated (actor = parent, agent_id = target)
```

Delegation can target the same agent (narrowing one's own token) or another active agent. The worker does not need its own API key when it only receives delegated tokens. Further delegation requires `iam:delegate` to be included in the delegated scope set.

## Operational safeguards

- **Emergency lockdown:** administrators can immediately pause agent traffic from Settings or `POST /api/settings/lockdown`. While active, `/v1/auth/token` and `/v1/auth/delegate` return `423 workspace_locked_down`, and every authorization (and simulator evaluation) is denied with a leading `workspace_lockdown` trace step. Operator login, audit review, approval visibility, execution reporting, and unlocking remain available. Transitions are audited and shown in a global console/login banner. See [Operations](operations.md#emergency-lockdown).
- **Readiness and liveness:** `/healthz` reports liveness/version; `/readyz` checks database access, schema version, and signing-key presence, returning `503` when not ready. The Docker healthcheck uses `/readyz`.
- **Backup and restore:** `comply backup` takes a consistent SQLite snapshot (including WAL), records file SHA-256 hashes and an audit-chain proof in a manifest, and writes a `0600` archive containing the database and signing/session secrets. `comply restore` validates archive allow-lists, checksums, SQLite integrity, and the audit chain before writing targets. See [Operations](operations.md#backup-and-restore).
- **Defense-in-depth headers:** strict CSP (`object-src 'none'`, `manifest-src 'self'`, no `unsafe-eval`), COOP/CORP, `X-Permitted-Cross-Domain-Policies: none`, frame denial, MIME sniffing protection, and HSTS + `upgrade-insecure-requests` when secure cookies are enabled.

## Audit hash chain

Each audit row stores:

- `ts`, `event_type`, `actor_type`, `actor_id`, `actor_name`, `agent_id`, `action`, `resource`, `decision`, `reason`, `context`, `trace`, `request_id`
- `previous_hash` (the prior row's hash, or 64 zeros for the first event)
- `hash = SHA-256(previous_hash + canonical_json(fields))`

`GET /api/audit/verify` and `comply doctor` recompute every hash and verify every link. Modifying or deleting any event breaks verification at that point.

The chain is tamper-evident within the database, not tamper-proof against someone who can rewrite the entire database and recompute all hashes. For stronger guarantees, periodically anchor the head hash in an external append-only log or transparency service.

## Concurrency and transactions

- SQLite runs in WAL mode with `foreign_keys=ON` and a 10-second busy timeout.
- Reads use short-lived autocommit connections.
- Every write uses `BEGIN IMMEDIATE`, so authorization decisions, approval consumption, and audit appends serialize cleanly across request threads.
- Audit hash-chain reads and inserts happen inside the same immediate transaction, preventing forked chains under concurrent requests.
- The built-in development server is threaded. For gunicorn, keep **one worker** with multiple threads; multiple processes would each have node-local login throttles and SQLite write contention (SQLite still serializes writes, but in-memory limiter state is not shared).

## Scaling path

Comply intentionally starts simple. If you outgrow a single node:

- **Database** — move from `db.py` to PostgreSQL; the domain services use a narrow set of SQL statements and transactions.
- **Rate limits / login throttling** — move to Redis or your API gateway.
- **Operator auth** — terminate SSO/OIDC at a reverse proxy that injects a trusted identity header, or extend `routes_control.py` with an OIDC flow.
- **Key management** — load the Ed25519 key from a KMS/HSM/secret manager instead of `signing_key.pem`.
- **Approvals at scale** — queue approval notifications (Slack, email, PagerDuty) from the `on_approval_required` callback or a webhook consumer.
- **Audit anchoring** — ship verified head hashes and/or JSON/CSV exports to immutable storage on a schedule.

The HTTP contracts, policy semantics, token format, and SDK remain unchanged.

## Trust boundaries

| Boundary | Trust assumption |
| --- | --- |
| Agent runtime → control plane | Agent API keys and bearer tokens are secrets; use TLS in production. Agents are untrusted with respect to context spoofing — canonical fields override client context. |
| Operator browser → control plane | Session cookie is HttpOnly + SameSite=Lax; mutations require CSRF token; use `COMPLY_SECURE_COOKIES=1` behind HTTPS. |
| Downstream service | Verifies EdDSA signature, issuer, audience, expiry via JWKS. Live policy/revocation is enforced by calling `/v1/authorize`; don't accept an agent token alone as proof that an action is currently permitted. |
| Data directory | Anyone with file access can read signing/session keys and the SQLite DB; restrict filesystem permissions and back up securely. |
| Local demo credentials | Publicly known and only appropriate for local evaluation. `comply init` creates a clean workspace with real credentials. |
