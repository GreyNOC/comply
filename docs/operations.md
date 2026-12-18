# Operations runbook

This guide covers running Comply beyond local evaluation: process supervision, TLS termination, monitoring, backups/restores, key rotation, emergency lockdown, audit anchoring, upgrades, and incident response.

## Deployment topology

Comply `0.3.5` is a single-node control plane backed by SQLite and a local data directory. A typical production layout:

```text
agents/SDKs ──HTTPS──► reverse proxy (TLS, rate limits) ──HTTP──► gunicorn (1 worker, N threads)
                                                                     │
                                                                     ├── data/comply.db (SQLite WAL)
                                                                     ├── data/signing_key.pem (0600)
                                                                     └── data/session_secret.key (0600)
downstream services ──HTTPS GET──► /.well-known/jwks.json (verify tokens offline)
```

Keep **one gunicorn worker** with multiple threads. SQLite serializes writes, and the login limiter and polling helpers are node-local. Scaling horizontally requires PostgreSQL and shared rate-limit/session state (see [Architecture](architecture.md#scaling-path)).

### Process supervision (systemd example)

```ini
# /etc/systemd/system/comply.service
[Unit]
Description=Comply agent IAM control plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=comply
Group=comply
WorkingDirectory=/opt/comply
Environment=COMPLY_DATA_DIR=/var/lib/comply
Environment=COMPLY_PUBLIC_URL=https://comply.example.com
Environment=COMPLY_SECURE_COOKIES=1
Environment=COMPLY_SECRET_KEY=replace-with-a-long-random-secret
ExecStart=/opt/comply/.venv/bin/gunicorn --workers 1 --threads 16 --timeout 60 --bind 127.0.0.1:8420 --access-logfile - --error-logfile - "comply.server.app:create_app()"
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/comply

[Install]
WantedBy=multi-user.target
```

Install with `python3 -m pip install "comply-iam[prod] @ file:///path/to/comply_iam-0.3.5-py3-none-any.whl"` (or `pip install .[prod]` from a checkout). Protect `/var/lib/comply` as owner-only (`0700`).

### Reverse proxy and TLS

Set `COMPLY_PUBLIC_URL` to the exact HTTPS origin; it is embedded as the token `iss` and in approval links. Enable `COMPLY_SECURE_COOKIES=1` so session cookies get `Secure` and responses include HSTS plus `upgrade-insecure-requests`.

```nginx
# /etc/nginx/sites-available/comply
server {
    listen 443 ssl;
    http2 on;
    server_name comply.example.com;

    ssl_certificate     /etc/letsencrypt/live/comply.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/comply.example.com/privkey.pem;

    client_max_body_size 2m;

    # Add proxy-level rate limits on /api/auth/login and /v1/auth/token.
    location / {
        proxy_pass http://127.0.0.1:8420;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 60s;
    }
}
```

Comply does not blindly trust `X-Forwarded-*` headers; it enforces CSRF with same-origin cookies and uses `COMPLY_PUBLIC_URL` for issuer/approval links. If you need client-IP-aware throttling behind a proxy, put rate limits at the proxy or add a carefully configured `ProxyFix` in your own deployment wrapper.

## Health, readiness, and monitoring

| Endpoint | Purpose | Expected |
| --- | --- | --- |
| `GET /healthz` | Liveness + version | `200 {"status":"ok", ...}` |
| `GET /readyz` | Readiness: DB query, schema version, signing key present | `200 {"status":"ready","checks":{...}}` or `503` |
| `GET /api/audit/verify` | Full audit hash-chain verification (requires operator session) | `{"valid": true, "count": N, "head": "..."}` |
| `comply doctor` | Offline DB, schema, chain, key, lockdown check | Exit `0` when checks pass |

`/readyz` is intentionally cheap and does **not** recompute the full audit chain. Use `comply doctor` or `/api/audit/verify` on a schedule (for example every 5–15 minutes) for chain verification.

Useful alerts:

- `/readyz` non-200 for more than one minute.
- `workspace.lockdown_enabled` audit events or the workspace lockdown flag in `/api/settings`.
- Audit chain verification failure (`valid: false`) — treat as a security incident.
- Pending approvals older than your SLA, and spikes in `authz.deny` / `rate_limited` decisions.
- Failed operator sign-ins (`401`/`429` responses) and unusual token issuance volumes.
- Disk usage on the data directory (SQLite WAL files grow during write bursts).

## Backup and restore

Comply ships a validated backup format that captures a consistent SQLite snapshot, the Ed25519 signing key, the session secret, and a SHA-256 manifest with an audit-chain proof.

### Create a backup

```bash
comply backup --data-dir /var/lib/comply --out /var/backups/comply/comply-$(date -u +%Y%m%d-%H%M%S).tar.gz
```

What `comply backup` does:

1. Uses the SQLite backup API for a consistent snapshot even while the server is running (WAL included).
2. Runs `PRAGMA integrity_check` and the audit hash-chain verifier against the snapshot.
3. Records workspace counts, schema version, app version, file sizes, SHA-256 checksums, and chain head in `backup-manifest.json`.
4. Writes a `0600` `.tar.gz` archive containing `comply.db`, `signing_key.pem`, `session_secret.key` (when present), and `backup-manifest.json`.
5. Prints the archive path and SHA-256. The command refuses to overwrite an existing path.

**The archive contains secrets.** Encrypt it at rest and copy it off-host, for example:

```bash
comply backup --out /tmp/comply-backup.tar.gz
age -r age1... -o /backups/comply-$(date -u +%Y%m%d).tar.gz.age /tmp/comply-backup.tar.gz
shred -u /tmp/comply-backup.tar.gz
```

(Use your organization's approved encryption tool if `age` is not available.)

### Restore from a backup

Restore into a fresh or stopped target directory:

```bash
comply restore --from /var/backups/comply/comply-20261217-210000.tar.gz \
  --data-dir /var/lib/comply-restored --yes
comply doctor --data-dir /var/lib/comply-restored
```

Safety properties:

- Non-interactive shells require `--yes`; interactive runs require typing `restore`.
- Existing Comply data in the target is refused unless `--force` is supplied.
- Archive members are strictly allow-listed (`comply.db`, `signing_key.pem`, `session_secret.key`, `backup-manifest.json`); absolute paths, `..`, symlinks, duplicate entries, and oversized archives are rejected.
- Each file's SHA-256 is checked against the manifest.
- The restored database must pass `PRAGMA integrity_check`, contain operator accounts, and have a valid audit hash chain matching the manifest's count and head.
- Restored files are written with `0600` permissions inside a `0700` data directory; stale WAL/SHM sidecars are removed on overwrite.

### Scheduling and retention

Run a daily backup (or more frequently for busy deployments) from cron/systemd timers:

```cron
15 2 * * * comply backup --data-dir /var/lib/comply --out /var/backups/comply/comply-$(date -u +\%Y\%m\%d).tar.gz >> /var/log/comply-backup.log 2>&1
```

Keep several generations, encrypt at rest, and test restores periodically. Also back up any reverse-proxy TLS material separately; it is not part of the Comply data directory.

## Emergency lockdown

Lockdown is a workspace-wide kill switch for agent traffic:

- **Token exchange** (`POST /v1/auth/token`) and **delegation** (`POST /v1/auth/delegate`) return `423 workspace_locked_down`.
- **Every authorization** (`POST /v1/authorize`) returns `decision: "deny"`, `code: "workspace_locked_down"` with a `workspace_lockdown` trace step — regardless of grants or approvals.
- The **simulator** returns the same denial so what-if testing matches runtime.
- Operators can still sign in, inspect agents/policies/audit, export events, review approvals, and lift the lockdown.
- `GET /v1/me`, approval polling, and execution reporting remain available so existing work can be diagnosed and audited.

### Engage or lift via the console

1. Sign in as an administrator and open **Settings**.
2. Under **Emergency lockdown**, enter a reason and choose **Engage lockdown**.
3. Type `LOCKDOWN` in the confirmation dialog.
4. A persistent red banner appears across the console and on the login page until the lockdown is lifted.
5. To resume, choose **Lift lockdown** and confirm (an optional note is recorded in the audit event).

![Emergency lockdown active](screenshots/lockdown.png)

### Engage or lift via the API

```bash
# Fetch CSRF token and sign in (cookie jar required)
curl -s -c cookies.txt http://localhost:8420/api/auth/session > /tmp/sess.json
CSRF=$(jq -r .csrf_token /tmp/sess.json)
curl -s -b cookies.txt -c cookies.txt -X POST http://localhost:8420/api/auth/login \
  -H "Content-Type: application/json" -H "X-CSRF-Token: $CSRF" \
  -d '{"email":"admin@northstar.ai","password":"comply-admin-demo"}' > /tmp/login.json
CSRF=$(jq -r .csrf_token /tmp/login.json)

curl -s -b cookies.txt -X POST http://localhost:8420/api/settings/lockdown \
  -H "Content-Type: application/json" -H "X-CSRF-Token: $CSRF" \
  -d '{"locked":true,"reason":"Suspicious vendor payment burst"}'
```

Use `{"locked":false,"reason":"Incident resolved"}` to lift. Both transitions are written to the audit chain as `workspace.lockdown_enabled` / `workspace.lockdown_disabled`. Repeating the same state is a no-op and does not create duplicate audit events.

`comply doctor` also reports lockdown state:

```text
[WARN] workspace lockdown is ACTIVE: Suspicious vendor payment burst
```

## Key and secret rotation

### Agent API keys

Use **Agents → Rotate API key** or `POST /api/agents/{id}/rotate-key`. The old key and all outstanding tokens are invalidated immediately (`token_version` bump). Update the agent runtime's secret store and restart/refresh the agent; the SDK re-exchanges automatically on the next call.

### Ed25519 signing key

The signing key signs all agent tokens and is published through `/.well-known/jwks.json` (cached by consumers and Comply for 5 minutes).

1. Back up the data directory.
2. Stop Comply.
3. Move or delete `data/signing_key.pem`.
4. Start Comply; a new key and `kid` are generated.
5. Existing agent tokens become unverifiable; SDKs automatically fetch new tokens using their API keys on the next call. Downstream verifiers must refresh JWKS after the cache expires, or you can pre-publish the new key by restarting before rotating traffic.
6. Run `comply doctor` and verify `/.well-known/jwks.json` shows the new `kid`.

### Session secret

`session_secret.key` (or `COMPLY_SECRET_KEY`) signs operator session cookies. Rotating it signs out all operators and rotates CSRF tokens. Restart the service after rotation. Existing agent tokens are unaffected.

## Audit anchoring

The hash chain makes edits or deletions evident, but an attacker with full database write access could recompute it. To strengthen tamper evidence:

- Periodically record the chain head returned by `GET /api/audit/verify` or `comply doctor` in an append-only store (object-lock bucket, SIEM, transparency log, or a signed commit to a separate repository).
- Export audit events on a schedule via `GET /api/audit/export?format=json` (includes `chain` proof) or CSV.
- Store the exported head alongside the timestamp and event count. Later, compare a historical head against the chain up to that point.
- Backups include a manifest audit-chain proof, so a restored database can be checked against the head recorded at backup time.

## Upgrades

1. Read [CHANGELOG.md](../CHANGELOG.md) for behavior changes.
2. Create and verify a backup (`comply backup`).
3. Install the new wheel or checkout and restart the service.
4. On startup Comply initializes missing tables/settings idempotently (for example `0.2.0` added lockdown settings). There are no destructive migrations in the `0.1 → 0.3` path; `0.3.0` was a console/theme release and `0.3.1`–`0.3.5` are QA/QC patches with no schema changes.
5. Verify `GET /readyz`, `comply doctor`, the audit chain, and a test agent authorization.
6. Keep the previous wheel and backup until the rollout is confirmed healthy.

## Incident response quick reference

| Situation | Immediate action | Follow-up |
| --- | --- | --- |
| Rogue or compromised agent | **Suspend** (reversible, keeps key) or **Revoke** the agent; optionally engage **workspace lockdown** if scope is unknown. | Review that agent's audit trail; rotate keys of any parent/child delegation agents; verify chain. |
| Leaked agent API key | **Rotate** the key; tokens are invalidated by `ver` bump. | Check audit for unexpected `token.issued` / `authz.*` events; update secret store. |
| Suspicious burst / unknown scope | Engage **workspace lockdown** with a reason. | Investigate audit decisions, approvals, and IP/proxy logs; lift only after containment. |
| Suspected signing-key compromise | Stop service, replace `signing_key.pem`, restart, refresh downstream JWKS. | Treat outstanding tokens as untrusted; audit decisions around the exposure window. |
| Stolen operator session | Rotate `session_secret.key` (signs out everyone), change affected passwords. | Review `user.login`, policy/role/agent/settings events. |
| Audit chain verification fails | Stop writes, preserve the database and logs, do not overwrite. | Compare against external anchored heads/exports; restore from a verified backup if tampering is confirmed. |
| Accidental policy lockout | Use **Simulator** to reproduce; disable/tighten the policy or role. | Review `policy.updated` / `settings.updated` audit events. |

## Capacity and housekeeping

- SQLite in WAL mode handles high read concurrency and serialized writes. Authorization writes are short; keep `busy_timeout` defaults and monitor request latency.
- Ensure the filesystem has free space for WAL growth and backups; do not run the data directory on network filesystems that break SQLite locking.
- Rotate/export audit logs according to your retention policy; Comply does not auto-delete audit events.
- Keep the console protected at the network edge (VPN, allowlist, or SSO proxy) in addition to operator accounts.
