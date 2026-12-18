"""Authentication, operator sessions, API keys, Ed25519 tokens, JWKS, and agent lifecycle."""

from __future__ import annotations

import base64

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from comply.server.audit import verify_chain
from comply.server.security import AUDIENCE
from comply.server.seed import DEMO_AGENT_KEYS, DEMO_LEGACY_KEY

from conftest import ADMIN, VIEWER, bearer, get_token, login

ISSUER = "http://localhost:8420"


def test_demo_seed_counts_and_audit_chain(app, client):
    with app.extensions["comply_db"].read() as conn:
        counts = {
            table: conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()["c"]
            for table in ("users", "teams", "roles", "agents", "policies", "approvals", "audit_events")
        }
        chain = verify_chain(conn)
    assert counts["users"] == 3
    assert counts["teams"] == 5
    assert counts["roles"] == 6
    assert counts["agents"] == 9
    assert counts["policies"] == 8
    assert counts["approvals"] == 6
    assert counts["audit_events"] > 200
    assert chain["valid"] is True
    assert chain["broken_at"] is None
    assert chain["count"] == counts["audit_events"]


def test_control_plane_requires_login_and_csrf(client):
    assert client.get("/api/agents").status_code == 401
    assert client.get("/api/overview").status_code == 401
    session = client.get("/api/auth/session").get_json()
    csrf = session["csrf_token"]
    # Login requires CSRF.
    assert client.post("/api/auth/login", json=ADMIN).status_code == 403
    login(client, ADMIN)
    # Mutations require the refreshed CSRF token.
    assert client.post("/api/policies", json={}).status_code == 403
    headers = {"X-CSRF-Token": csrf}
    assert client.post("/api/teams", json={"name": "Nope"}, headers=headers).status_code == 403


def test_role_based_access_for_operator_accounts(app, client):
    session = client.get("/api/auth/session").get_json()
    # Viewer can read but cannot mutate.
    csrf = login(client, VIEWER)
    assert client.get("/api/agents").status_code == 200
    assert client.post("/api/teams", json={"name": "Viewer Team"}, headers=csrf).status_code == 403
    assert client.put("/api/settings", json={"workspace_name": "Hacked"}, headers=csrf).status_code == 403
    assert client.post("/api/approvals/apr_seed_pending_payment/approve", json={}, headers=csrf).status_code == 403
    # Approver can approve but cannot manage identities or policies.
    client.post("/api/auth/logout", json={}, headers=csrf)
    approver_csrf = login(client, {"email": "approver@northstar.ai", "password": "comply-approver-demo"})
    assert client.post("/api/policies", json={}, headers=approver_csrf).status_code == 403
    approval = client.post(
        "/api/approvals/apr_seed_pending_payment/approve",
        json={"note": "Approved by approver"},
        headers=approver_csrf,
    )
    assert approval.status_code == 200
    assert approval.get_json()["approval"]["decided_by"] == "Jon Bell"
    assert session["authenticated"] is False


def test_login_limiter_blocks_after_repeated_failures(app, client):
    from comply.server.routes_control import LoginLimiter

    app.extensions["login_limiter"] = LoginLimiter(max_attempts=2, window_seconds=60)
    session = client.get("/api/auth/session").get_json()
    csrf = session["csrf_token"]
    bad = {"email": ADMIN["email"], "password": "wrong-password"}
    for _ in range(2):
        response = client.post("/api/auth/login", json=bad, headers={"X-CSRF-Token": csrf})
        assert response.status_code == 401
    blocked = client.post("/api/auth/login", json=bad, headers={"X-CSRF-Token": csrf})
    assert blocked.status_code == 429
    assert blocked.get_json()["code"] == "rate_limited"
    assert blocked.headers["Retry-After"] == "60"
    # A successful login from another client clears nothing global except its own key.
    app.extensions["login_limiter"] = LoginLimiter()


def test_login_limiter_bounds_tracked_keys():
    from comply.server.routes_control import LoginLimiter

    limiter = LoginLimiter(max_attempts=2, window_seconds=60, max_keys=3)
    for i in range(20):
        limiter.record_failure(f"10.0.0.{i}:user{i}@example.com")
    assert len(limiter._failures) <= 3
    assert limiter.is_blocked("10.0.0.19:user19@example.com") is False
    limiter.record_failure("10.0.0.19:user19@example.com")
    assert limiter.is_blocked("10.0.0.19:user19@example.com") is True


def test_login_rejects_oversized_credentials(client):
    csrf = client.get("/api/auth/session").get_json()["csrf_token"]
    for email, password in (("a" * 255 + "@example.com", "x"), ("admin@northstar.ai", "x" * 1025)):
        response = client.post(
            "/api/auth/login",
            json={"email": email, "password": password},
            headers={"X-CSRF-Token": csrf},
        )
        assert response.status_code == 400
        assert response.get_json()["code"] == "validation_error"


def test_login_verifies_password_outside_write_transaction(app, client, monkeypatch):
    import sqlite3

    from comply.server import routes_control

    real_verify = routes_control.verify_password
    lock_state = {"checked": False, "free": False}

    def spy(password_hash, password):
        probe = sqlite3.connect(app.extensions["comply_db"].path, timeout=0.1, isolation_level=None)
        try:
            probe.execute("PRAGMA busy_timeout = 50")
            try:
                probe.execute("BEGIN IMMEDIATE")
                lock_state["free"] = True
                probe.execute("ROLLBACK")
            except sqlite3.OperationalError:
                lock_state["free"] = False
        finally:
            probe.close()
        lock_state["checked"] = True
        return real_verify(password_hash, password)

    monkeypatch.setattr(routes_control, "verify_password", spy)
    login(client, ADMIN)
    assert lock_state == {"checked": True, "free": True}


def test_login_does_not_leak_password_hashes(client):
    response = client.get("/api/auth/session")
    csrf = response.get_json()["csrf_token"]
    login_response = client.post(
        "/api/auth/login",
        json=ADMIN,
        headers={"X-CSRF-Token": csrf},
    )
    assert login_response.status_code == 200
    user = login_response.get_json()["user"]
    assert "password_hash" not in user
    assert user["email"] == ADMIN["email"]
    assert login_response.get_json()["permissions"] == {"role": "admin", "manage": True, "approve": True}


def test_token_exchange_returns_verifiable_ed25519_jwt(client):
    result = get_token(client, "agt_finance_ops", ttl_seconds=300)
    assert result["token_type"] == "Bearer"
    assert result["expires_in"] == 300
    assert result["scope"] == " ".join(result["scopes"])
    assert "payments:charge" in result["scopes"]
    token = result["access_token"]

    header = jwt.get_unverified_header(token)
    assert header["alg"] == "EdDSA"
    assert header["kid"].startswith("k_")

    jwks = client.get("/.well-known/jwks.json").get_json()
    key = jwks["keys"][0]
    assert key["kty"] == "OKP"
    assert key["crv"] == "Ed25519"
    assert key["alg"] == "EdDSA"
    assert key["kid"] == header["kid"]
    pad = "=" * (-len(key["x"]) % 4)
    public_key = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(key["x"] + pad))

    claims = jwt.decode(
        token,
        public_key,
        algorithms=["EdDSA"],
        audience=AUDIENCE,
        issuer=ISSUER,
    )
    assert claims["sub"] == "agt_finance_ops"
    assert claims["aud"] == "comply-api"
    assert claims["iss"] == ISSUER
    assert claims["ver"] == 1
    assert claims["agent_name"] == "Finance Ops"
    assert claims["env"] == "production"
    assert claims["exp"] - claims["iat"] == 300
    assert set(claims["scopes"]) == set(result["scopes"])
    assert claims["jti"] == result["jti"]

    config = client.get("/.well-known/openid-configuration").get_json()
    assert config["issuer"] == ISSUER
    assert config["jwks_uri"].endswith("/.well-known/jwks.json")
    assert config["id_token_signing_alg_values_supported"] == ["EdDSA"]


def test_me_endpoint_returns_identity_and_entitlements(client):
    token = get_token(client, "agt_research_scout", ttl_seconds=120)["access_token"]
    response = client.get("/v1/me", headers=bearer(token))
    assert response.status_code == 200
    data = response.get_json()
    assert data["agent"]["id"] == "agt_research_scout"
    assert "api_key_hash" not in data["agent"]
    assert data["agent"]["api_key_hint"].endswith("••••••••")
    assert "iam:delegate" in data["entitlements"]["effective_permissions"]
    assert "reports:publish" in data["entitlements"]["potential_scopes"]
    # Includes reports:publish, granted by the Research team allow policy.
    assert data["token"]["scopes"] == [
        "crm:read",
        "datasets:read",
        "docs:read",
        "iam:delegate",
        "reports:publish",
        "reports:read",
        "reports:write",
        "web:search",
    ]
    assert data["token"]["issued_at"].endswith("Z")
    assert data["token"]["expires_at"].endswith("Z")


def test_token_scope_subset_and_validation(client):
    # Narrow scopes are allowed.
    narrow = client.post(
        "/v1/auth/token",
        json={"scopes": ["payments:read"]},
        headers={"X-Comply-Key": DEMO_AGENT_KEYS["agt_finance_ops"]},
    )
    assert narrow.status_code == 200
    assert narrow.get_json()["scopes"] == ["payments:read"]

    # Asking for an ungranted scope is rejected.
    too_broad = client.post(
        "/v1/auth/token",
        json={"scopes": ["payments:read", "deploy:prod"]},
        headers={"X-Comply-Key": DEMO_AGENT_KEYS["agt_finance_ops"]},
    )
    assert too_broad.status_code == 403
    assert too_broad.get_json()["code"] == "scope_not_granted"
    assert too_broad.get_json()["scope"] == "deploy:prod"

    # Wildcard scope requests are only granted when the agent literally holds that wildcard.
    wildcard = client.post(
        "/v1/auth/token",
        json={"scopes": ["payments:*"]},
        headers={"X-Comply-Key": DEMO_AGENT_KEYS["agt_finance_ops"]},
    )
    assert wildcard.status_code == 403

    # Malformed or oversized scope strings are rejected before grant matching.
    for bad_scope in ("", ":read", "payments", "two words", "a" * 81 + ":read", 123):
        invalid = client.post(
            "/v1/auth/token",
            json={"scopes": [bad_scope]},
            headers={"X-Comply-Key": DEMO_AGENT_KEYS["agt_finance_ops"]},
        )
        assert invalid.status_code == 400, bad_scope
        assert invalid.get_json()["code"] == "scope_invalid"

    # TTL caps.
    too_long = client.post(
        "/v1/auth/token",
        json={"ttl_seconds": 700},
        headers={"X-Comply-Key": DEMO_AGENT_KEYS["agt_finance_ops"]},
    )
    assert too_long.status_code == 400
    assert too_long.get_json()["code"] == "ttl_exceeds_max"
    assert too_long.get_json()["max_ttl_seconds"] == 600  # Finance Ops per-agent cap
    for bad_ttl in (0, -5, "soon", True, 1.5):
        response = client.post(
            "/v1/auth/token",
            json={"ttl_seconds": bad_ttl},
            headers={"X-Comply-Key": DEMO_AGENT_KEYS["agt_finance_ops"]},
        )
        assert response.status_code == 400
    for raw in ('{"ttl_seconds": Infinity}', '{"ttl_seconds": NaN}'):
        response = client.post(
            "/v1/auth/token",
            data=raw,
            content_type="application/json",
            headers={"X-Comply-Key": DEMO_AGENT_KEYS["agt_finance_ops"]},
        )
        assert response.status_code == 400
        assert response.get_json()["code"] == "ttl_invalid"

    # Default TTL respects the per-agent cap (Finance Ops max is 600s < default 900s).
    defaulted = get_token(client, "agt_finance_ops")
    assert defaulted["expires_in"] == 600


def test_invalid_keys_and_inactive_agents_cannot_get_tokens(client):
    missing = client.post("/v1/auth/token", json={})
    assert missing.status_code == 401
    assert missing.get_json()["code"] == "missing_api_key"

    bad = client.post("/v1/auth/token", headers={"X-Comply-Key": "cmp_sk_deadbeef_wrong"})
    assert bad.status_code == 401
    assert bad.get_json()["code"] == "invalid_api_key"

    wrong_secret = DEMO_AGENT_KEYS["agt_finance_ops"][:-4] + "xxxx"
    assert client.post("/v1/auth/token", headers={"X-Comply-Key": wrong_secret}).status_code == 401

    suspended = client.post("/v1/auth/token", headers={"X-Comply-Key": DEMO_LEGACY_KEY})
    assert suspended.status_code == 403
    assert suspended.get_json()["code"] == "agent_inactive"
    assert suspended.get_json()["agent_status"] == "suspended"


def test_agent_lifecycle_rotation_suspension_and_revocation(app, client):
    csrf = login(client, ADMIN)
    created = client.post(
        "/api/agents",
        json={
            "name": "Lifecycle Agent",
            "purpose": "Exercises credential lifecycle",
            "owner_name": "Maya Chen",
            "owner_email": "maya@northstar.ai",
            "team_id": "team_finance",
            "environment": "staging",
            "risk_tier": "medium",
            "role_ids": ["role_finance"],
            "extra_permissions": [],
            "denied_permissions": [],
            "max_token_ttl_seconds": 300,
            "rate_limit_per_min": 30,
        },
        headers=csrf,
    )
    assert created.status_code == 201
    agent = created.get_json()["agent"]
    first_key = created.get_json()["api_key"]
    assert first_key.startswith("cmp_sk_")
    assert "api_key_hash" not in agent
    assert agent["api_key_hint"].endswith("••••••••")

    agent_id = agent["id"]
    token1 = get_token(client, agent_id, key=first_key)["access_token"]
    assert client.get("/v1/me", headers=bearer(token1)).status_code == 200

    # Rotating immediately invalidates both the old key and old tokens.
    rotated = client.post(f"/api/agents/{agent_id}/rotate-key", headers=csrf)
    assert rotated.status_code == 200
    second_key = rotated.get_json()["api_key"]
    assert second_key != first_key
    assert client.post("/v1/auth/token", headers={"X-Comply-Key": first_key}).status_code == 401
    assert client.get("/v1/me", headers=bearer(token1)).status_code == 401
    assert client.get("/v1/me", headers=bearer(token1)).get_json()["code"] == "token_revoked"

    token2 = get_token(client, agent_id, key=second_key)["access_token"]
    assert client.get("/v1/me", headers=bearer(token2)).status_code == 200

    # Suspension revokes tokens and blocks token exchange until resumed.
    suspended = client.post(f"/api/agents/{agent_id}/suspend", json={"reason": "Investigating"}, headers=csrf)
    assert suspended.status_code == 200
    assert suspended.get_json()["agent"]["status"] == "suspended"
    assert client.get("/v1/me", headers=bearer(token2)).status_code == 401
    blocked = client.post("/v1/auth/token", headers={"X-Comply-Key": second_key})
    assert blocked.status_code == 403
    assert blocked.get_json()["code"] == "agent_inactive"
    # Suspended agents cannot rotate keys or be edited into a bypass.
    assert client.post(f"/api/agents/{agent_id}/rotate-key", headers=csrf).status_code == 409

    resumed = client.post(f"/api/agents/{agent_id}/resume", headers=csrf)
    assert resumed.status_code == 200
    assert resumed.get_json()["agent"]["status"] == "active"
    token3 = get_token(client, agent_id, key=second_key)["access_token"]
    assert client.get("/v1/me", headers=bearer(token3)).status_code == 200

    # Revocation is permanent, deletes the key, and invalidates tokens.
    revoked = client.post(f"/api/agents/{agent_id}/revoke", json={"reason": "Done"}, headers=csrf)
    assert revoked.status_code == 200
    assert revoked.get_json()["agent"]["status"] == "revoked"
    assert revoked.get_json()["agent"]["api_key_prefix"] is None
    assert revoked.get_json()["agent"]["api_key_hint"] is None
    assert client.get("/v1/me", headers=bearer(token3)).status_code == 401
    assert client.post("/v1/auth/token", headers={"X-Comply-Key": second_key}).status_code == 401
    assert client.post(f"/api/agents/{agent_id}/resume", headers=csrf).status_code == 409
    assert client.patch(f"/api/agents/{agent_id}", json={"model": "x"}, headers=csrf).status_code == 409

    # Audit chain still verifies after all lifecycle events.
    with app.extensions["comply_db"].read() as conn:
        chain = verify_chain(conn)
        events = [row["event_type"] for row in conn.execute("SELECT event_type FROM audit_events WHERE agent_id = ?", (agent_id,)).fetchall()]
    assert chain["valid"] is True
    assert "agent.key_rotated" in events
    assert "agent.suspended" in events
    assert "agent.resumed" in events
    assert "agent.revoked" in events


def test_expired_or_tampered_token_is_rejected(app, client):
    csrf = login(client, ADMIN)
    # Create an agent with a 60s minimum lifetime; forge an expired token with the real key.
    created = client.post(
        "/api/agents",
        json={
            "name": "Short Lived",
            "owner_name": "Maya Chen",
            "owner_email": "maya@northstar.ai",
            "team_id": "team_research",
            "role_ids": ["role_research"],
        },
        headers=csrf,
    )
    agent_id = created.get_json()["agent"]["id"]
    keys = app.extensions["comply_keys"]
    with app.extensions["comply_db"].read() as conn:
        from comply.server.services import load_agent

        agent = load_agent(conn, agent_id)
    expired_token, _ = keys.sign_agent_token(agent, ["web:search"], -10)
    assert client.get("/v1/me", headers=bearer(expired_token)).status_code == 401
    assert client.get("/v1/me", headers=bearer(expired_token)).get_json()["code"] == "token_expired"

    # Token signed by a different Ed25519 key is rejected.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    bogus = jwt.encode(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": agent_id,
            "iat": 1,
            "nbf": 1,
            "exp": 4102444800,
            "jti": "tok_bogus",
            "ver": agent["token_version"],
            "scope": "web:search",
        },
        Ed25519PrivateKey.generate(),
        algorithm="EdDSA",
        headers={"kid": keys.kid},
    )
    response = client.get("/v1/me", headers=bearer(bogus))
    assert response.status_code == 401
    assert response.get_json()["code"] == "invalid_token"
