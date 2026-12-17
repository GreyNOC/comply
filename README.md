<p align="center">
  <img src="assets/comply-icon.svg" width="76" height="76" alt="Comply owl icon">
</p>

<h1 align="center">Comply</h1>

<p align="center">
  <a href="https://github.com/GreyNOC/comply/actions/workflows/ci.yml"><img src="https://github.com/GreyNOC/comply/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
</p>

<p align="center"><strong>Identity and access management for AI agents.</strong><br>Give every agent a verifiable identity, short-lived credentials, least-privilege scopes, policy guardrails, human approvals, and a tamper-evident audit trail — without slowing your teams down.</p>

![Comply overview](docs/screenshots/overview.png)

Comply is a local-first IAM framework for companies and labs deploying autonomous agents. It is designed to be adopted incrementally: register an agent, wrap a tool with `@comply.tool(...)`, and get deny-by-default authorization and auditability in minutes. As your agent fleet grows, add roles, context-aware guardrails, approval gates, and delegation.

---

## What Comply gives you

- **Agent identities** — first-class records with owner, team, environment, model, purpose, risk tier, status, and lifecycle controls (suspend, resume, revoke).
- **Short-lived Ed25519 credentials** — agents exchange an API key for a scoped EdDSA JWT (15 minutes by default) and refresh automatically. Downstream services can verify tokens offline via JWKS.
- **Least-privilege access** — roles and direct grants define entitlements; direct denies subtract from them; anything not granted is denied.
- **Policy guardrails** — allow, deny, and require-approval rules matched on action, resource, subject, and request context, with deny-by-default semantics and fail-safe handling for missing context.
- **Human-in-the-loop approvals** — sensitive actions pause with full context and a policy reason. Approvals are single-use, expiring, and bound to the agent, action, resource, and request context.
- **Scoped delegation** — an agent with `iam:delegate` can mint a narrower, shorter token for itself or another active agent, with an actor chain recorded in every decision.
- **Tamper-evident audit trail** — every identity, token, decision, approval, and execution is appended to a SHA-256 hash chain. Verify integrity with one click or `comply doctor`.
- **Control plane console** — a self-contained web console for agents, policies, approvals, audit, roles, developers, and workspace settings.
- **Dependency-free Python SDK + REST API** — the SDK uses only the standard library, so agents can adopt it without changing their runtime stack.

---

## How it works

```text
┌──────────────────────────┐
│  Agent + @comply.tool    │
└────────────┬─────────────┘
             │ 1. exchange API key (X-Comply-Key)
             ▼
   ┌─────────────────────┐        2. short-lived Ed25519 JWT (scoped)
   │   Comply control    │◄──────────────────────────────────────────┐
   │       plane         │                                           │
   └─────────┬───────────┘                                           │
             │ 3. POST /v1/authorize  (Bearer token + action, resource, context)
             ▼
   ┌────────────────────────────────────────────────────────────┐
   │ token scope → agent status → rate limit → entitlements     │
   │            → guardrails: deny › require approval › allow   │
   │            → default deny                                  │
   └─────────┬───────────────────┬───────────────────┬──────────┘
             │ allow             │ require_approval  │ deny
             ▼                   ▼                   ▼
     tool body executes     reviewer decides     blocked + audited
             │             in console inbox
             │                   │ approved → single-use retry → allow
             ▼                   ▼
    POST /v1/executions    audit event
             │
             ▼
   hash-chained audit log + console + exports
```

**Decision precedence:** `deny` › `require_approval` › `allow` › default deny.
**Guardrails fail safe:** if a deny or approval guardrail's condition cannot be evaluated because required context is missing, the guardrail still applies (approval is required or access is denied rather than silently allowed). Calendar, environment, team, and risk fields are computed server-side so agents cannot spoof them.

---

## Quickstart

From this directory (Python 3.11+; the environment already has Flask, PyJWT, and cryptography):

```bash
cd ~/Desktop/Comply

# 1. Start the control plane. The first run seeds the Northstar Labs demo workspace.
python3 -m comply serve
```

Open **http://localhost:8420** and sign in with a demo account:

| Role | Email | Password |
| --- | --- | --- |
| Admin | `admin@northstar.ai` | `comply-admin-demo` |
| Approver | `approver@northstar.ai` | `comply-approver-demo` |
| Viewer | `viewer@northstar.ai` | `comply-viewer-demo` |

In a second terminal, exercise the SDK against the live control plane:

```bash
python3 -m comply demo
```

The demo runs nine real scenarios: least-privilege allow, an allow policy granting a scoped capability, two guardrail denials, two human approval gates, a below-threshold payment, and scoped delegation to a worker agent. Every call goes through the real API and creates real audit events.

Approve a high-value payment in the console, then watch the full flow complete end-to-end:

```bash
python3 -m comply demo --wait
```

> Demo credentials and demo agent keys are for local evaluation only. Run `comply init` for a clean workspace before real use.

### Optional: install the `comply` command

```bash
python3 -m pip install -e ".[dev]"   # adds the `comply` console script
comply --version
make test                            # 113 automated tests
```

All commands in the docs work with `python3 -m comply ...` even without installing. Prebuilt wheels, source distributions, checksums, and brand assets are attached to [GitHub Releases](https://github.com/GreyNOC/comply/releases).

---

## Guard any tool in a few lines

```python
import os
from comply import Comply, ApprovalRequired, PolicyDenied

comply = Comply(api_key=os.environ["COMPLY_API_KEY"])  # base_url defaults to $COMPLY_URL or http://localhost:8420

@comply.tool(
    "payments:charge",
    resource="payments/vendor/{vendor_id}",
    wait_for_approval=True,
    approval_timeout=300,
    on_approval_required=lambda err: print("Review:", err.approval_url),
)
def charge_vendor(vendor_id: str, amount_usd: float, currency: str = "USD"):
    # Scalar arguments are auto-captured as authorization context, so
    # amount_usd=1250 triggers the high-value payment guardrail.
    return gateway.charge(vendor_id, amount_usd, currency)

try:
    charge_vendor("northwind-cloud", 1250)
except PolicyDenied as exc:
    print("Blocked:", exc.reason)
```

What happens when `charge_vendor` is called?

1. The SDK exchanges the agent API key for a short-lived, action-scoped EdDSA token (cached and refreshed automatically).
2. Before the function body runs, it calls `POST /v1/authorize` with `action`, `resource`, and context.
3. Comply evaluates the token scope, agent status, rate limit, entitlements, and guardrails.
4. The function runs only on `allow`. If it needs approval, the SDK notifies your callback, polls, and retries with the single-use approval once a human approves.
5. The SDK reports execution status and duration to `/v1/executions`, closing the audit loop.
6. If Comply is unreachable, the call **fails closed** — `ControlPlaneUnavailable` is raised and the tool never runs.

See [`docs/integrating-agents.md`](docs/integrating-agents.md) for delegation, error handling, raw HTTP, and downstream token verification.

---

## Core concepts

| Concept | What it means in Comply |
| --- | --- |
| **Agent** | A registered non-human identity (`agt_…`) with an owner, team, environment, purpose, risk tier, credential limits, and status. |
| **API key** | A high-entropy secret (`cmp_sk_…`) shown once at creation/rotation and stored only as a SHA-256 hash. It is used only to obtain short-lived tokens. |
| **Agent token** | An Ed25519-signed JWT (EdDSA) with `sub`, `scope`, `ver`, `jti`, short `exp`, and optional `act` chain for delegation. Verified offline via `/.well-known/jwks.json`. |
| **Role** | A named bundle of action permissions such as `payments:charge` or `deploy:*`. |
| **Direct overrides** | Per-agent extra permissions and denied permissions. Direct denies subtract from role grants and win over them. |
| **Allow policy** | A context-aware rule that can grant entitlement (e.g. the Research team may `reports:publish` on `reports/*`). |
| **Guardrail policy** | A `deny` or `require_approval` rule evaluated on action, resource, subject, and context. Deny always wins. |
| **Approval** | A single-use, expiring request bound to agent + action + resource + context hash. Reviewers approve or deny in the console. |
| **Delegation** | Token exchange that mints a narrower token for the same or another active agent. Requires `iam:delegate` and records the actor chain. |
| **Audit event** | An append-only record containing actor, action, decision, context, trace, and hashes linking it to the prior event. |

### Canonical context fields

Comply computes these fields server-side on every authorization request; agent-supplied values cannot override them:

`agent_id`, `agent_name`, `env` / `environment`, `team_id`, `team`, `risk_tier`, `weekday` (`Mon`…`Sun`, UTC), `hour_utc`, `after_hours` (before 08:00 or from 18:00 UTC), and `evaluated_at`.

Tools can add context such as `amount_usd`, `currency`, `data_classification`, `external_domain`, or any custom field your policies reference.

### Example guardrails

| Guardrail | Effect | Rule |
| --- | --- | --- |
| Production deletes are prohibited | `deny` | action `deploy:delete`, `infra:delete` on `prod/*` |
| Block restricted data exports | `deny` | action `data:export` if `data_classification in [restricted, pii]` (missing classification fails safe) |
| High-value payments need approval | `require_approval` | action `payments:charge` if `amount_usd >= 500` |
| Refunds over $250 need approval | `require_approval` | action `refunds:issue` if `amount_usd >= 250` |
| Weekend production deploys need approval | `require_approval` | action `deploy:prod` on `prod/*` if `weekday in [Sat, Sun]` |
| Research team can publish reports | `allow` | team `team_research`, action `reports:publish` on `reports/*` |

Full schema, operators, and fail-safe semantics are in [`docs/policies.md`](docs/policies.md).

---

## Inside the console

| Policies & live simulator | Human approval inbox |
| --- | --- |
| ![Policies](docs/screenshots/policies.png) | ![Approvals](docs/screenshots/approvals.png) |

| Tamper-evident audit log | Agent detail & what-if simulator |
| --- | --- |
| ![Audit log](docs/screenshots/audit.png) | ![Agent detail](docs/screenshots/agent-simulator.png) |

- **Overview** — active identities, 24-hour decision volume, blocked requests, pending approvals, 7-day stacked decision chart, recent activity, and top guardrail hits.
- **Agents** — register, search, filter, inspect effective permissions, simulate requests, rotate keys, suspend, resume, or revoke with typed confirmation. The API key is shown once with a copy-ready snippet.
- **Policies** — visual policy builder (effect, subject scope, action/resource patterns, conditions) and a live simulator with example presets.
- **Approvals** — rich pending cards with business context (amount, vendor, customer, order), policy reason, expiry, optional review note, and full decision history.
- **Audit log** — search and filter by decision, agent, and time range; inspect decision traces; verify the hash chain; export CSV or JSON with chain proof.
- **Roles & permissions** — permission catalog editor, custom permissions, and assignment-aware deletion rules.
- **Developers** — copy-ready Python SDK, cURL, and TypeScript snippets plus the HTTP API reference.
- **Settings** — workspace defaults, teams, signing trust/JWKS details, and CLI shortcuts.

The console is responsive and works down to mobile widths (off-canvas navigation, scrollable tables, stacked cards).

---

## CLI

| Command | Purpose |
| --- | --- |
| `comply serve [--host 127.0.0.1] [--port 8420] [--no-demo]` | Run the control plane and console. Auto-seeds the demo workspace on an empty database unless `--no-demo`. |
| `comply init --email … --password … --workspace "Acme AI"` | Initialize a clean, non-demo workspace with an admin account, role templates, and a default `Core` team. |
| `comply demo [--url http://localhost:8420] [--wait]` | Run the scripted 9-scenario SDK demo against a running demo server. `--wait` waits for human approval of the high-value payment. |
| `comply doctor` | Check database, operators, signing key, mode, and audit hash-chain integrity. |
| `comply reset --demo --yes` | Delete local data and recreate a fresh Northstar Labs demo workspace. |
| `comply user add --email … --name … --role admin\|approver\|viewer` | Add an operator account to an existing workspace. |
| `comply user list` | List operator accounts. |

Useful global flags on data commands: `--data-dir` (default `./data`, or `$COMPLY_DATA_DIR`) and `--db`.

---

## HTTP API at a glance

Base URL: `http://localhost:8420` (configurable). Full request/response examples are in [`docs/api-reference.md`](docs/api-reference.md).

| Method | Endpoint | Auth | Purpose |
| --- | --- | --- | --- |
| `POST` | `/v1/auth/token` | `X-Comply-Key: cmp_sk_…` | Exchange an agent API key for a short-lived scoped token. |
| `POST` | `/v1/auth/delegate` | Bearer + `iam:delegate` | Mint a narrower token for the same or another active agent. |
| `POST` | `/v1/authorize` | Bearer | Evaluate policy and return `allow`, `deny`, or `require_approval` with a trace. |
| `GET` | `/v1/approvals/{id}` | Bearer | Poll a pending approval's status. |
| `POST` | `/v1/executions` | Bearer | Report a tool execution outcome and duration. |
| `GET` | `/v1/me` | Bearer | Inspect the authenticated agent, token claims, and entitlements. |
| `GET` | `/.well-known/jwks.json` | Public | Ed25519 public key for offline token verification. |
| `GET` | `/.well-known/openid-configuration` | Public | Issuer and key discovery metadata. |
| `POST` | `/api/simulate` | Console session | Run a what-if evaluation with no side effects or audit events. |
| `GET` | `/healthz` | Public | Liveness/version check. |

Console API routes under `/api/*` use an HttpOnly session cookie plus a CSRF token (`GET /api/auth/session` → `X-CSRF-Token` on mutations). Roles: `admin` (full control + approvals), `approver` (read + approve/deny), `viewer` (read-only + simulator).

---

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `COMPLY_DATA_DIR` | `./data` | Directory for SQLite database, Ed25519 signing key, and session secret. |
| `COMPLY_DB_PATH` | `<data-dir>/comply.db` | Override the SQLite path. |
| `COMPLY_PUBLIC_URL` | `http://localhost:8420` | Public URL used as token issuer (`iss`) and in approval links. Keep it stable. |
| `COMPLY_SECRET_KEY` | auto-generated in data dir | Flask session signing secret. Set explicitly when running multiple replicas. |
| `COMPLY_SECURE_COOKIES` | `0` | Set to `1` when serving over HTTPS. |
| `COMPLY_SEED_DEMO` | `0` (CLI auto-seeds on empty demo serve) | Set `1` to seed demo data at app startup (used by Docker Compose). |
| `COMPLY_HOST` / `COMPLY_PORT` | `127.0.0.1` / `8420` | Defaults for `comply serve`. |

Demo API keys used by `comply demo` live in `comply/server/seed.py` and are only valid for the local demo workspace.

---

## Production notes

Comply is a single-node, SQLite-backed control plane designed to be simple to run and easy to embed. For a real deployment:

1. **Start clean** with `comply init` and add real operators (`comply user add`) instead of using demo data.
2. **Serve behind TLS** with a reverse proxy and run on gunicorn: `python3 -m pip install -e ".[prod]"` then
   `gunicorn --workers 1 --threads 16 --bind 127.0.0.1:8420 "comply.server.app:create_app()"`.
   Keep **one worker** because SQLite, login throttling, and rate-limit state are node-local; use threads for concurrency.
3. **Set** `COMPLY_PUBLIC_URL` to your HTTPS origin, set a strong `COMPLY_SECRET_KEY` (or mounted secret file), and enable `COMPLY_SECURE_COOKIES=1`.
4. **Protect the data directory**: `signing_key.pem`, `session_secret.key`, and `comply.db` are sensitive. Back them up together; rotating the signing key invalidates live tokens (agents simply fetch new ones).
5. **Anchor audit integrity externally**: periodically store the head hash from `/api/audit/verify` (or JSON exports) in an append-only system.
6. **Know the boundaries**: operator login is local (wire SSO/OIDC at your reverse proxy or extend `routes_control.py`), there is no multi-region replication, and audit context can contain business data — review what you send as tool context. Details and threat model are in [`docs/security.md`](docs/security.md).

### Docker

```bash
docker compose up --build
# Console: http://localhost:8420 (demo workspace enabled by default in compose)
```

For a clean container workspace, run init once and start with demo seeding disabled:

```bash
docker compose run --rm comply python -m comply init --email admin@yourco.com --password '…'
# then start the service with COMPLY_SEED_DEMO=0
```

---

## Project layout

```text
Comply/
├── comply/
│   ├── __init__.py          # SDK exports
│   ├── sdk.py               # Dependency-free Python SDK (@comply.tool, approvals, delegation)
│   ├── errors.py            # SDK exception hierarchy
│   ├── cli.py               # serve / init / demo / reset / doctor / user
│   └── server/
│       ├── app.py           # Flask app factory, security headers, error handling
│       ├── authz.py         # Pure policy engine (entitlements, conditions, trace)
│       ├── decisions.py     # Authorization runtime, approvals, executions, overview, audit queries
│       ├── services.py      # Agents, roles, policies, tokens, settings, validation
│       ├── audit.py         # SHA-256 hash-chained audit log + verification
│       ├── security.py      # Ed25519 keys/JWTs, API keys, passwords, session secret
│       ├── db.py            # SQLite schema and transaction helpers
│       ├── seed.py          # Demo workspace + clean workspace initialization
│       ├── routes_agent.py  # /v1/* agent API + JWKS
│       ├── routes_control.py# /api/* console API + sessions
│       ├── catalog.py       # Permission catalog and condition field reference
│       └── static/          # Dependency-free console (HTML/CSS/ES modules, local fonts)
├── tests/                   # 113 pytest tests (policy engine, API, SDK, CLI, audit tampering)
├── examples/                # Runnable reference agents
├── docs/                    # Architecture, policies, integration, API, security, screenshots
├── assets/                  # Comply icon (SVG/PNG) and 1200×630 social preview
├── .github/workflows/ci.yml # CI: Python 3.11–3.13 tests + package smoke test
├── CHANGELOG.md             # Release history
├── Dockerfile / docker-compose.yml
├── pyproject.toml / MANIFEST.in
└── Makefile
```

---

## Development

```bash
make install    # pip install -e ".[dev]"
make test       # pytest
make serve      # python3 -m comply serve
make demo       # python3 -m comply demo
make reset-demo # fresh Northstar Labs demo workspace
```

The test suite covers:

- Pure policy engine semantics (wildcards, tri-state conditions, subject matching, fail-safe, precedence, entitlements, allow policies, canonical context).
- Ed25519 token issuance/verification via JWKS, scopes, TTL caps, lifecycle (rotation, suspension, revocation, expiry, forged tokens).
- Authorization runtime, approvals (dedupe, approve, deny, expiry, context binding, replay protection, tenant boundaries), delegation, rate limits, execution reporting.
- Audit hash chain integrity and detection of modified/deleted events.
- Control-plane CRUD, validation, RBAC, CSRF, upload limits, security headers, audit filtering/export, and simulations with no side effects.
- SDK end-to-end flows against a live local server, including waiting for approval, denial, timeout, fail-closed behavior, and suspended agents.
- CLI init, doctor, user management, reset, and a full `serve` + `demo` subprocess integration.

---

## Documentation

- [Architecture](docs/architecture.md) — components, data model, request lifecycle, trust boundaries, scaling notes.
- [Policies](docs/policies.md) — full policy schema, matching rules, condition operators, fail-safe semantics, and authoring guide.
- [Integrating agents](docs/integrating-agents.md) — SDK patterns, approvals, delegation, raw HTTP, downstream JWKS verification, framework adapters.
- [API reference](docs/api-reference.md) — endpoints, request/response shapes, error codes, status codes.
- [Security](docs/security.md) — threat model, implemented controls, operations checklist, and known limitations.
- [Changelog](CHANGELOG.md) — release history and verification notes.

---

## Brand assets

Comply uses **GreyNOC's owl mark** across the console favicon, Apple touch icon, web app manifest, README, and release assets. Brand files live in [`assets/`](assets/):

- [`assets/comply-icon.svg`](assets/comply-icon.svg) — canonical owl badge mark (embedded PNG, readable on light and dark surfaces)
- [`assets/comply-icon-1024.png`](assets/comply-icon-1024.png) — 1024px owl badge icon
- [`assets/owl-white.png`](assets/owl-white.png) — white owl for dark surfaces
- [`assets/owl-ink.png`](assets/owl-ink.png) — ink owl for light surfaces
- [`assets/social-preview.png`](assets/social-preview.png) — 1200×630 release/social banner

Console variants are served from `comply/server/static/` (`favicon.svg`, `favicon.ico`, `icons/`, `owl-white.png`, `owl-ink.png`, and `site.webmanifest`).

---

## License

MIT © 2026 Comply. Bundled fonts (Inter, Instrument Serif, JetBrains Mono) are licensed under the SIL Open Font License 1.1 — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
