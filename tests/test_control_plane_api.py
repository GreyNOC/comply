"""Control-plane API tests: overview, agents, policies, roles, teams, approvals, audit, settings, and security headers."""

from __future__ import annotations

import csv
import io
import json

from comply.server.app import create_app
from comply.server.seed import DEMO_AGENT_KEYS
from conftest import APPROVER, ADMIN, VIEWER, bearer, get_token, login


def db_counts(app):
    with app.extensions["comply_db"].read() as conn:
        return {
            table: conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()["c"]
            for table in ("agents", "policies", "roles", "teams", "approvals", "audit_events")
        }


def test_overview_shape_and_seed_metrics(admin):
    client, headers = admin
    response = client.get("/api/overview")
    assert response.status_code == 200
    data = response.get_json()
    stats = data["stats"]
    assert stats["active_agents"] == 7
    assert stats["total_agents"] == 9
    assert stats["suspended_agents"] == 1
    assert stats["revoked_agents"] == 1
    assert stats["pending_approvals"] == 2
    assert stats["decisions_24h"] > 0
    assert stats["denied_24h"] >= 1  # seeded recent blocked attempts
    assert len(data["decision_series"]) == 7
    for day in data["decision_series"]:
        assert day["total"] == day["allowed"] + day["require_approval"] + day["denied"]
        assert day["label"] in ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
    assert len(data["pending_approvals"]) == 2
    assert len(data["recent_events"]) == 8
    assert len(data["policy_hits"]) >= 1
    assert all(hit["count"] >= 1 and hit["effect"] in ("deny", "require_approval") for hit in data["policy_hits"])
    assert data["integrity"]["valid"] is True
    assert data["workspace"]["name"] == "Northstar Labs"
    assert response.headers["Cache-Control"] == "no-store"


def test_meta_and_settings(client):
    headers = login(client, ADMIN)
    meta = client.get("/api/meta").get_json()
    assert len(meta["teams"]) == 5
    assert len(meta["roles"]) == 6
    assert len(meta["agents"]) == 9
    assert any(group["group"] == "Finance" for group in meta["permission_catalog"])
    assert any(field["field"] == "amount_usd" for field in meta["condition_fields"])
    assert {op["op"] for op in meta["condition_ops"]} >= {"eq", "gte", "in", "contains"}

    settings_payload = client.get("/api/settings").get_json()
    settings = settings_payload["settings"]
    system = settings_payload["system"]
    assert settings == {
        "workspace_name": "Northstar Labs",
        "approval_ttl_minutes": 15,
        "default_token_ttl_minutes": 15,
        "max_token_ttl_minutes": 60,
        "lockdown": False,
        "lockdown_reason": "",
        "lockdown_at": "",
        "lockdown_by": "",
    }
    assert system["endpoints"]["readyz"] == "http://localhost:8420/readyz"
    assert system["public_url"] == "http://localhost:8420"
    assert system["jwks_url"] == "http://localhost:8420/.well-known/jwks.json"
    assert system["audience"] == "comply-api"
    assert system["algorithm"] == "EdDSA"
    assert system["key_id"].startswith("k_")
    assert system["demo_mode"] is True
    assert system["counts"]["agents"] == 9

    updated = client.put(
        "/api/settings",
        json={
            "workspace_name": "Acme AI Labs",
            "approval_ttl_minutes": 30,
            "default_token_ttl_minutes": 20,
            "max_token_ttl_minutes": 120,
        },
        headers=headers,
    )
    assert updated.status_code == 200
    assert updated.get_json()["settings"]["workspace_name"] == "Acme AI Labs"
    assert updated.get_json()["settings"]["approval_ttl_minutes"] == 30

    # Default TTL cannot exceed max TTL.
    invalid = client.put(
        "/api/settings",
        json={"default_token_ttl_minutes": 200, "max_token_ttl_minutes": 60},
        headers=headers,
    )
    assert invalid.status_code == 400
    assert invalid.get_json()["code"] == "validation_error"
    assert client.put("/api/settings", json={"bogus": 1}, headers=headers).status_code == 400
    assert client.put("/api/settings", json={"approval_ttl_minutes": 0}, headers=headers).status_code == 400
    assert client.put("/api/settings", json={"workspace_name": ""}, headers=headers).status_code == 400
    for raw in (
        '{"approval_ttl_minutes": Infinity}',
        '{"approval_ttl_minutes": NaN}',
        '{"approval_ttl_minutes": 1.5}',
    ):
        response = client.put("/api/settings", data=raw, content_type="application/json", headers=headers)
        assert response.status_code == 400
        assert response.get_json()["code"] == "validation_error"

    # New approval TTL applies to newly created approvals (30 minutes).
    finance = get_token(client, "agt_finance_ops")["access_token"]
    auth = client.post(
        "/v1/authorize",
        json={"action": "payments:charge", "resource": "payments/vendor/acme", "context": {"amount_usd": 900}},
        headers={"Authorization": f"Bearer {finance}"},
    ).get_json()
    assert auth["decision"] == "require_approval"

    # Verify the audit trail recorded the settings change.
    audit = client.get("/api/audit?event=settings.updated", headers=headers).get_json()
    assert audit["total"] == 1
    assert audit["events"][0]["context"]["changes"]["workspace_name"] == "Acme AI Labs"


def test_non_finite_and_fractional_fields_rejected(admin):
    client, headers = admin
    for raw in (
        '{"name":"Bad TTL","owner_name":"QA","owner_email":"qa@example.com","max_token_ttl_seconds":Infinity}',
        '{"name":"Bad TTL","owner_name":"QA","owner_email":"qa@example.com","max_token_ttl_seconds":NaN}',
        '{"name":"Bad TTL","owner_name":"QA","owner_email":"qa@example.com","max_token_ttl_seconds":1.5}',
        '{"name":"Bad Rate","owner_name":"QA","owner_email":"qa@example.com","rate_limit_per_min":Infinity}',
    ):
        response = client.post("/api/agents", data=raw, content_type="application/json", headers=headers)
        assert response.status_code == 400, response.get_data(as_text=True)
        assert response.get_json()["code"] == "validation_error"
    for raw in (
        '{"name":"Bad NaN","effect":"deny","actions":["qa:x"],"conditions":[{"field":"amount_usd","op":"eq","value":NaN}]}',
        '{"name":"Bad Inf","effect":"deny","actions":["qa:x"],"conditions":[{"field":"amount_usd","op":"gte","value":Infinity}]}',
        '{"name":"Bad In","effect":"deny","actions":["qa:x"],"conditions":[{"field":"amount_usd","op":"in","value":[NaN]}]}',
        '{"name":"Bad Priority","effect":"deny","actions":["qa:x"],"priority":Infinity}',
        '{"name":"Bad Fraction","effect":"deny","actions":["qa:x"],"priority":1.5}',
    ):
        response = client.post("/api/policies", data=raw, content_type="application/json", headers=headers)
        assert response.status_code == 400, response.get_data(as_text=True)
        assert response.get_json()["code"] == "validation_error"
    assert client.get("/api/audit?limit=Infinity", headers=headers).status_code == 400


def test_approval_ttl_setting_controls_new_approvals(client):
    headers = login(client, ADMIN)
    client.put("/api/settings", json={"approval_ttl_minutes": 30}, headers=headers)
    finance = get_token(client, "agt_finance_ops")["access_token"]
    decision = client.post(
        "/v1/authorize",
        json={"action": "payments:charge", "resource": "payments/vendor/ttl-test", "context": {"amount_usd": 950}},
        headers={"Authorization": f"Bearer {finance}"},
    ).get_json()
    assert decision["decision"] == "require_approval"
    approval = client.get(f"/v1/approvals/{decision['approval_id']}", headers={"Authorization": f"Bearer {finance}"}).get_json()
    from comply.server.util import parse_iso

    requested = parse_iso(approval["requested_at"])
    expires = parse_iso(approval["expires_at"])
    assert int((expires - requested).total_seconds()) == 30 * 60


def test_agent_creation_validation_and_crud(admin):
    client, headers = admin
    base = {
        "name": "Reconciler",
        "purpose": "Reconciles invoices",
        "owner_name": "Maya Chen",
        "owner_email": "maya@northstar.ai",
        "team_id": "team_finance",
        "environment": "production",
        "model": "claude-sonnet-4.5",
        "risk_tier": "high",
        "role_ids": ["role_finance"],
        "extra_permissions": ["reports:publish"],
        "denied_permissions": ["payments:charge"],
        "max_token_ttl_seconds": 600,
        "rate_limit_per_min": 45,
    }
    created = client.post("/api/agents", json=base, headers=headers)
    assert created.status_code == 201
    body = created.get_json()
    agent = body["agent"]
    api_key = body["api_key"]
    assert api_key.startswith("cmp_sk_")
    assert agent["status"] == "active"
    assert agent["api_key_prefix"] == "_".join(api_key.split("_")[:3])
    assert agent["api_key_hint"].endswith("••••••••")
    assert "api_key_hash" not in agent
    assert "payments:charge" not in agent["effective_permissions"]
    assert "reports:publish" in agent["potential_scopes"]
    assert agent["roles"][0]["name"] == "Finance Agent"

    # The key works immediately.
    token = get_token(client, agent["id"], key=api_key, scopes=["payments:read"])["access_token"]
    assert client.get("/v1/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200

    # Validation failures.
    bad_cases = [
        ({**base, "name": ""}, "name"),
        ({**base, "name": "X" * 100}, "name"),
        ({**base, "owner_email": "not-an-email"}, "email"),
        ({**base, "team_id": "team_missing"}, "team"),
        ({**base, "role_ids": ["role_missing"]}, "role"),
        ({**base, "environment": "moon"}, "environment"),
        ({**base, "risk_tier": "extreme"}, "risk_tier"),
        ({**base, "extra_permissions": ["Not A Permission!"]}, "permission"),
        ({**base, "max_token_ttl_seconds": 10}, "ttl"),
        ({**base, "rate_limit_per_min": 0}, "rate"),
        ({**base, "unknown_field": 1}, "unknown"),
    ]
    for payload, label in bad_cases:
        response = client.post("/api/agents", json=payload, headers=headers)
        assert response.status_code == 400, f"{label}: {response.get_json()}"
        assert response.get_json()["code"] == "validation_error"

    # List and detail.
    agents = client.get("/api/agents").get_json()["agents"]
    assert len(agents) == 10
    detail = client.get(f"/api/agents/{agent['id']}").get_json()["agent"]
    assert detail["recent_events"]
    assert any(e["event_type"] == "agent.created" for e in detail["recent_events"])

    # Update access, limits, owner.
    updated = client.patch(
        f"/api/agents/{agent['id']}",
        json={
            "role_ids": ["role_finance", "role_data"],
            "denied_permissions": ["payments:charge", "data:export"],
            "extra_permissions": [],
            "risk_tier": "medium",
            "max_token_ttl_seconds": 300,
            "rate_limit_per_min": 20,
            "model": "gpt-5.1",
        },
        headers=headers,
    )
    assert updated.status_code == 200
    agent2 = updated.get_json()["agent"]
    assert agent2["risk_tier"] == "medium"
    assert agent2["max_token_ttl_seconds"] == 300
    assert agent2["rate_limit_per_min"] == 20
    assert agent2["model"] == "gpt-5.1"
    assert "data:query" in agent2["effective_permissions"]
    assert "data:export" not in agent2["effective_permissions"]
    assert "payments:charge" not in agent2["effective_permissions"]

    # New limits apply to new tokens.
    short = get_token(client, agent["id"], key=api_key, ttl_seconds=300)
    assert short["expires_in"] == 300
    capped = client.post("/v1/auth/token", json={"ttl_seconds": 301}, headers={"X-Comply-Key": api_key})
    assert capped.status_code == 400

    # Unknown agent or no-op update.
    assert client.get("/api/agents/agt_missing").status_code == 404
    assert client.patch("/api/agents/agt_missing", json={"model": "x"}, headers=headers).status_code == 404
    assert client.patch(f"/api/agents/{agent['id']}", json={}, headers=headers).status_code == 200

    # Status transitions.
    assert client.post(f"/api/agents/{agent['id']}/resume", headers=headers).status_code == 409
    suspended = client.post(f"/api/agents/{agent['id']}/suspend", json={"reason": "QA"}, headers=headers)
    assert suspended.status_code == 200
    assert suspended.get_json()["agent"]["status_reason"] == "QA"
    assert client.post(f"/api/agents/{agent['id']}/suspend", headers=headers).status_code == 409
    assert client.post(f"/api/agents/{agent['id']}/resume", headers=headers).status_code == 200
    revoked = client.post(f"/api/agents/{agent['id']}/revoke", headers=headers)
    assert revoked.status_code == 200
    assert client.post(f"/api/agents/{agent['id']}/revoke", headers=headers).status_code == 409
    assert client.post(f"/api/agents/{agent['id']}/suspend", headers=headers).status_code == 409
    assert client.post(f"/api/agents/{agent['id']}/rotate-key", headers=headers).status_code == 409

    # Agent with no scopes can authenticate as an identity but cannot get a token.
    empty = client.post(
        "/api/agents",
        json={
            "name": "No Scopes Agent",
            "owner_name": "Maya Chen",
            "owner_email": "maya@northstar.ai",
            "team_id": "team_finance",
            "role_ids": [],
        },
        headers=headers,
    )
    assert empty.status_code == 201
    no_scope_key = empty.get_json()["api_key"]
    denied_token = client.post("/v1/auth/token", headers={"X-Comply-Key": no_scope_key})
    assert denied_token.status_code == 403
    assert denied_token.get_json()["code"] == "no_scopes"


def test_policy_crud_validation_and_simulation_effect(admin):
    client, headers = admin
    created = client.post(
        "/api/policies",
        json={
            "name": "Acme vendor payments need review",
            "description": "Review mid-size payments to Acme vendors",
            "effect": "require_approval",
            "actions": ["payments:charge"],
            "resources": ["payments/vendor/acme*"],
            "subject_type": "team",
            "subject_ids": ["team_finance"],
            "conditions": [{"field": "amount_usd", "op": "gte", "value": 100}],
            "enabled": True,
            "priority": 40,
        },
        headers=headers,
    )
    assert created.status_code == 201
    policy = created.get_json()["policy"]
    assert policy["builtin"] is False
    assert policy["conditions"] == [{"field": "amount_usd", "op": "gte", "value": 100}]
    policy_id = policy["id"]

    # Simulator sees the new guardrail for matching team/resource/context.
    sim = client.post(
        "/api/simulate",
        json={
            "agent_id": "agt_finance_ops",
            "action": "payments:charge",
            "resource": "payments/vendor/acme-corp",
            "context": {"amount_usd": 150},
        },
        headers=headers,
    ).get_json()
    assert sim["decision"] == "require_approval"
    assert "Acme vendor payments need review" in sim["reason"]
    # Non-matching resource does not trigger the custom rule (amount is still under the $500 built-in threshold).
    sim_other = client.post(
        "/api/simulate",
        json={
            "agent_id": "agt_finance_ops",
            "action": "payments:charge",
            "resource": "payments/vendor/other",
            "context": {"amount_usd": 150},
        },
        headers=headers,
    ).get_json()
    assert sim_other["decision"] == "allow"

    # Validation failures.
    bad_payloads = [
        {"name": "Bad", "effect": "explode", "actions": ["payments:charge"]},
        {"name": "Bad", "effect": "deny", "actions": []},
        {"name": "Bad", "effect": "deny", "actions": ["not a pattern"]},
        {"name": "Bad", "effect": "deny", "actions": ["payments:charge"], "subject_type": "team", "subject_ids": []},
        {"name": "Bad", "effect": "deny", "actions": ["payments:charge"], "subject_type": "team", "subject_ids": ["team_nope"]},
        {"name": "Bad", "effect": "deny", "actions": ["payments:charge"], "conditions": [{"field": "amount_usd", "op": "gte", "value": "free"}]},
        {"name": "Bad", "effect": "deny", "actions": ["payments:charge"], "priority": 0},
        {"name": "Acme vendor payments need review", "effect": "deny", "actions": ["payments:charge"]},
    ]
    for payload in bad_payloads:
        response = client.post("/api/policies", json=payload, headers=headers)
        assert response.status_code == 400, f"{payload}: {response.get_json()}"

    # Update: tighten condition and disable.
    updated = client.patch(
        f"/api/policies/{policy_id}",
        json={"conditions": [{"field": "amount_usd", "op": "gte", "value": 250}], "enabled": False, "priority": 41},
        headers=headers,
    )
    assert updated.status_code == 200
    assert updated.get_json()["policy"]["enabled"] is False
    assert updated.get_json()["policy"]["priority"] == 41
    sim_disabled = client.post(
        "/api/simulate",
        json={
            "agent_id": "agt_finance_ops",
            "action": "payments:charge",
            "resource": "payments/vendor/acme-corp",
            "context": {"amount_usd": 300},
        },
        headers=headers,
    ).get_json()
    assert sim_disabled["decision"] == "allow"

    # Built-in policies can be disabled but not deleted.
    disable = client.patch("/api/policies/pol_payment_approval", json={"enabled": False}, headers=headers)
    assert disable.status_code == 200
    sim_after_disable = client.post(
        "/api/simulate",
        json={"agent_id": "agt_finance_ops", "action": "payments:charge", "resource": "payments/vendor/x", "context": {"amount_usd": 5000}},
        headers=headers,
    ).get_json()
    assert sim_after_disable["decision"] == "allow"
    builtin_delete = client.delete("/api/policies/pol_payment_approval", headers=headers)
    assert builtin_delete.status_code == 409
    assert builtin_delete.get_json()["code"] == "builtin_policy"

    # Custom policies can be deleted.
    deleted = client.delete(f"/api/policies/{policy_id}", headers=headers)
    assert deleted.status_code == 200
    assert client.patch(f"/api/policies/{policy_id}", json={"enabled": True}, headers=headers).status_code == 404
    assert client.delete("/api/policies/pol_missing", headers=headers).status_code == 404

    # Audit records the policy lifecycle.
    events = client.get("/api/audit?event=policy.updated", headers=headers).get_json()
    assert events["total"] >= 2


def test_role_crud_validation_and_assignment_rules(admin):
    client, headers = admin
    created = client.post(
        "/api/roles",
        json={
            "name": "Billing Reviewer",
            "description": "Reads invoices and approves billing changes",
            "permissions": ["invoices:read", "billing:approve", "payments:read"],
        },
        headers=headers,
    )
    assert created.status_code == 201
    role = created.get_json()["role"]
    assert role["builtin"] is False
    assert role["agent_count"] == 0
    role_id = role["id"]

    # Validation.
    assert client.post("/api/roles", json={"name": "Billing Reviewer", "permissions": ["payments:read"]}, headers=headers).status_code == 409
    assert client.post("/api/roles", json={"name": "Empty Role", "permissions": []}, headers=headers).status_code == 400
    assert client.post("/api/roles", json={"name": "", "permissions": ["payments:read"]}, headers=headers).status_code == 400
    assert client.post("/api/roles", json={"name": "Bad Perms", "permissions": ["nope!"]}, headers=headers).status_code == 400

    # Update custom role (rename + permissions).
    updated = client.patch(
        f"/api/roles/{role_id}",
        json={"name": "Senior Billing Reviewer", "permissions": ["invoices:read", "billing:approve", "payments:read", "reports:read"]},
        headers=headers,
    )
    assert updated.status_code == 200
    assert updated.get_json()["role"]["name"] == "Senior Billing Reviewer"
    assert len(updated.get_json()["role"]["permissions"]) == 4

    # Built-in roles can be edited but not renamed or deleted.
    assert client.patch("/api/roles/role_research", json={"name": "Hacked"}, headers=headers).status_code == 409
    assert client.delete("/api/roles/role_research", headers=headers).status_code == 409
    edited_builtin = client.patch(
        "/api/roles/role_observer",
        json={"permissions": ["*:read", "web:search", "docs:read"]},
        headers=headers,
    )
    assert edited_builtin.status_code == 200

    # A role assigned to an agent cannot be deleted.
    agent = client.post(
        "/api/agents",
        json={
            "name": "Billing Bot",
            "owner_name": "Maya Chen",
            "owner_email": "maya@northstar.ai",
            "team_id": "team_finance",
            "role_ids": [role_id],
        },
        headers=headers,
    ).get_json()["agent"]
    in_use = client.delete(f"/api/roles/{role_id}", headers=headers)
    assert in_use.status_code == 409
    assert in_use.get_json()["code"] == "role_in_use"
    assert in_use.get_json()["details"]["agent_count"] == 1

    # Unassign and delete.
    assert client.patch(f"/api/agents/{agent['id']}", json={"role_ids": []}, headers=headers).status_code == 200
    assert client.delete(f"/api/roles/{role_id}", headers=headers).status_code == 200
    assert client.delete(f"/api/roles/{role_id}", headers=headers).status_code == 404


def test_team_creation_and_duplicate_validation(admin):
    client, headers = admin
    created = client.post("/api/teams", json={"name": "Legal", "description": "Contracts and compliance"}, headers=headers)
    assert created.status_code == 201
    team = created.get_json()["team"]
    assert team["name"] == "Legal"
    assert team["id"].startswith("team_")
    assert client.post("/api/teams", json={"name": "Legal"}, headers=headers).status_code == 409
    assert client.post("/api/teams", json={"name": ""}, headers=headers).status_code == 400
    meta = client.get("/api/meta").get_json()
    assert any(t["name"] == "Legal" for t in meta["teams"])


def test_approvals_endpoints_and_roles(client):
    admin_headers = login(client, ADMIN)
    pending = client.get("/api/approvals?status=pending").get_json()["approvals"]
    assert len(pending) == 2
    assert all(a["status"] == "pending" for a in pending)
    assert all(a["agent"]["name"] for a in pending)
    assert client.get("/api/approvals?status=bogus").status_code == 400

    approval_id = "apr_seed_pending_payment"
    detail = [a for a in pending if a["id"] == approval_id][0]
    assert detail["context"]["amount_usd"] == 1250
    assert detail["policy_ids"] == ["pol_payment_approval"]

    approved = client.post(f"/api/approvals/{approval_id}/approve", json={"note": "PO confirmed"}, headers=admin_headers)
    assert approved.status_code == 200
    assert approved.get_json()["approval"]["status"] == "approved"
    assert approved.get_json()["approval"]["decision_note"] == "PO confirmed"
    conflict = client.post(f"/api/approvals/{approval_id}/deny", json={}, headers=admin_headers)
    assert conflict.status_code == 409
    assert conflict.get_json()["code"] == "approval_not_pending"
    assert client.post("/api/approvals/apr_missing/approve", headers=admin_headers).status_code == 404

    approved_list = client.get("/api/approvals?status=approved").get_json()["approvals"]
    assert approval_id in [a["id"] for a in approved_list]
    all_list = client.get("/api/approvals?status=all").get_json()["approvals"]
    assert len(all_list) == 6

    # Approver account may also decide requests.
    client.post("/api/auth/logout", json={}, headers=admin_headers)
    approver_headers = login(client, APPROVER)
    denied = client.post("/api/approvals/apr_seed_pending_refund/deny", json={"note": "Insufficient evidence"}, headers=approver_headers)
    assert denied.status_code == 200
    assert denied.get_json()["approval"]["decided_by"] == "Jon Bell"


def test_audit_filters_pagination_and_exports(admin):
    client, headers = admin
    all_events = client.get("/api/audit?range=all&limit=200", headers=headers).get_json()
    assert all_events["total"] > 200
    assert len(all_events["events"]) == 200

    # Pagination.
    page1 = client.get("/api/audit?range=all&limit=10&offset=0", headers=headers).get_json()
    page2 = client.get("/api/audit?range=all&limit=10&offset=10", headers=headers).get_json()
    assert len(page1["events"]) == 10
    assert len(page2["events"]) == 10
    assert {e["id"] for e in page1["events"]}.isdisjoint({e["id"] for e in page2["events"]})
    assert page1["events"][0]["id"] > page1["events"][-1]["id"]  # newest first in UI listing
    assert client.get("/api/audit?limit=0", headers=headers).status_code == 400
    assert client.get("/api/audit?limit=500", headers=headers).status_code == 400
    assert client.get("/api/audit?range=century", headers=headers).status_code == 400

    # Decision filter only returns authorization events.
    denied = client.get("/api/audit?decision=deny&range=all&limit=200", headers=headers).get_json()
    assert denied["total"] >= 1
    assert all(e["event_type"].startswith("authz.") and e["decision"] == "deny" for e in denied["events"])

    # "system" filter returns only non-authz lifecycle events.
    other = client.get("/api/audit?decision=system&range=all&limit=50", headers=headers).get_json()
    assert other["total"] > 0
    assert all(not e["event_type"].startswith("authz.") for e in other["events"])

    # Search across action/resource/reason.
    searched = client.get("/api/audit?q=legacy-db&range=all", headers=headers).get_json()
    assert searched["total"] >= 1
    assert all("legacy-db" in json.dumps(e) for e in searched["events"])

    # Agent + event filters.
    finance = client.get("/api/audit?agent_id=agt_finance_ops&event=authz.allow&range=all&limit=200", headers=headers).get_json()
    assert finance["total"] >= 1
    assert all(e["agent_id"] == "agt_finance_ops" and e["event_type"] == "authz.allow" for e in finance["events"])

    # Time range narrows the result.
    recent = client.get("/api/audit?range=24h&limit=200", headers=headers).get_json()
    assert 0 < recent["total"] < all_events["total"]

    # CSV export.
    csv_response = client.get("/api/audit/export?format=csv&range=all", headers=headers)
    assert csv_response.status_code == 200
    assert csv_response.headers["Content-Type"].startswith("text/csv")
    assert "attachment; filename=\"comply-audit-" in csv_response.headers["Content-Disposition"]
    rows = list(csv.reader(io.StringIO(csv_response.get_data(as_text=True))))
    assert rows[0][:6] == ["id", "timestamp", "event_type", "decision", "actor_type", "actor_id"]
    assert len(rows) - 1 == all_events["total"]
    assert "hash" in rows[0] and "previous_hash" in rows[0]

    # JSON export includes chain proof.
    json_response = client.get("/api/audit/export?format=json&range=7d", headers=headers)
    assert json_response.status_code == 200
    assert "attachment" in json_response.headers["Content-Disposition"]
    document = json.loads(json_response.get_data(as_text=True))
    assert document["workspace"]["name"] == "Northstar Labs" if isinstance(document["workspace"], dict) else document["workspace"] == "Northstar Labs"
    assert document["chain"]["valid"] is True
    assert document["event_count"] == len(document["events"])
    assert all("hash" in event for event in document["events"])
    assert client.get("/api/audit/export?format=xml", headers=headers).status_code == 400


def test_audit_search_treats_like_wildcards_literally(admin):
    client, headers = admin
    first = client.post(
        "/api/agents",
        json={"name": "Alpha_100% QA", "owner_name": "QA", "owner_email": "qa@example.com"},
        headers=headers,
    )
    second = client.post(
        "/api/agents",
        json={"name": "AlphaX1000 QA", "owner_name": "QA", "owner_email": "qa@example.com"},
        headers=headers,
    )
    assert first.status_code == 201 and second.status_code == 201
    literal = client.get(
        "/api/audit",
        query_string={"q": "Alpha_100%", "range": "all", "limit": 50},
        headers=headers,
    ).get_json()
    assert literal["total"] == 1
    assert "Alpha_100% QA" in json.dumps(literal["events"])
    all_total = client.get("/api/audit?range=all&limit=1", headers=headers).get_json()["total"]
    percent_only = client.get(
        "/api/audit",
        query_string={"q": "%", "range": "all", "limit": 1},
        headers=headers,
    ).get_json()
    assert percent_only["total"] < all_total
    # "100%" must not match "AlphaX1000 QA" via an unescaped percent wildcard.
    literal_percent = client.get(
        "/api/audit",
        query_string={"q": "100%", "range": "all", "limit": 50},
        headers=headers,
    ).get_json()
    assert literal_percent["total"] == 1
    assert "Alpha_100% QA" in json.dumps(literal_percent["events"])


def test_audit_csv_export_neutralizes_spreadsheet_formulas(admin):
    client, headers = admin
    created = client.post(
        "/api/agents",
        json={
            "name": "=2+2 QA",
            "owner_name": "QA",
            "owner_email": "qa@example.com",
            "role_ids": ["role_research"],
        },
        headers=headers,
    )
    assert created.status_code == 201
    key = created.get_json()["api_key"]
    token_response = client.post("/v1/auth/token", json={}, headers={"X-Comply-Key": key})
    assert token_response.status_code == 200
    token = token_response.get_json()["access_token"]
    allowed = client.post(
        "/v1/authorize",
        json={"action": "web:search", "resource": "web/search"},
        headers=bearer(token),
    )
    assert allowed.status_code == 200 and allowed.get_json()["decision"] == "allow"

    csv_response = client.get("/api/audit/export?format=csv&range=all", headers=headers)
    rows = list(csv.reader(io.StringIO(csv_response.get_data(as_text=True))))
    actor_name_col = rows[0].index("actor_name")
    actor_names = [row[actor_name_col] for row in rows[1:]]
    assert "'=2+2 QA" in actor_names
    assert not any(cell.startswith(("=", "+", "-", "@", "\t", "\r")) for row in rows[1:] for cell in row)


def test_simulate_has_no_side_effects(admin, app):
    client, headers = admin
    before = db_counts(app)
    response = client.post(
        "/api/simulate",
        json={
            "agent_id": "agt_finance_ops",
            "action": "payments:charge",
            "resource": "payments/vendor/northwind-cloud",
            "context": {"amount_usd": 1250},
        },
        headers=headers,
    )
    assert response.status_code == 200
    result = response.get_json()
    assert result["simulated"] is True
    assert result["decision"] == "require_approval"
    assert result["agent"]["id"] == "agt_finance_ops"
    assert result["trace"]["simulation"] is True
    assert result["context"]["env"] == "production"
    assert "amount_usd" in result["context"]

    after = db_counts(app)
    assert after["approvals"] == before["approvals"]
    assert after["audit_events"] == before["audit_events"]

    # PII blocked and missing context fails safe.
    blocked = client.post(
        "/api/simulate",
        json={"agent_id": "agt_atlas_analyst", "action": "data:export", "resource": "exports/x", "context": {"data_classification": "pii"}},
        headers=headers,
    ).get_json()
    assert blocked["decision"] == "deny"
    no_context = client.post(
        "/api/simulate",
        json={"agent_id": "agt_atlas_analyst", "action": "data:export", "resource": "exports/x", "context": {}},
        headers=headers,
    ).get_json()
    assert no_context["decision"] == "deny"
    assert "failed safe" in no_context["reason"].lower() or "could not be evaluated" in no_context["reason"].lower()

    # Input validation.
    assert client.post("/api/simulate", json={"agent_id": "agt_missing", "action": "payments:read"}, headers=headers).status_code == 404
    assert client.post("/api/simulate", json={"agent_id": "agt_finance_ops", "action": "*"}, headers=headers).status_code == 400
    assert client.post("/api/simulate", json={"agent_id": "agt_finance_ops", "action": "payments:read", "context": "nope"}, headers=headers).status_code == 400
    assert client.post("/api/simulate", json={"agent_id": "agt_finance_ops", "action": "payments:read", "context": [1, 2, 3]}, headers=headers).status_code == 400
    raw_nan = '{"agent_id":"agt_finance_ops","action":"payments:charge","resource":"payments/vendor/x","context":{"amount_usd":NaN}}'
    nan_sim = client.post("/api/simulate", data=raw_nan, content_type="application/json", headers=headers)
    assert nan_sim.status_code == 400
    assert nan_sim.get_json()["code"] == "validation_error"

    # Viewers can run read-only simulations.
    client.post("/api/auth/logout", json={}, headers=headers)
    viewer_headers = login(client, VIEWER)
    viewer_before = db_counts(app)  # login/logout events are audited; simulations are not
    viewer_sim = client.post(
        "/api/simulate",
        json={"agent_id": "agt_research_scout", "action": "web:search", "resource": "web/search", "context": {}},
        headers=viewer_headers,
    )
    assert viewer_sim.status_code == 200
    assert viewer_sim.get_json()["decision"] == "allow"
    viewer_after = db_counts(app)
    assert viewer_after["audit_events"] == viewer_before["audit_events"]
    assert viewer_after["approvals"] == viewer_before["approvals"]


def test_logout_flow_and_session_cookie(client):
    headers = login(client, ADMIN)
    assert client.get("/api/auth/session").get_json()["authenticated"] is True
    assert client.get("/api/agents").status_code == 200
    assert client.post("/api/auth/logout", json={}, headers=headers).status_code == 200
    session = client.get("/api/auth/session").get_json()
    assert session["authenticated"] is False
    assert session["user"] is None
    assert client.get("/api/agents").status_code == 401
    # Logout itself is auditor-visible.
    headers2 = login(client, ADMIN)
    events = client.get("/api/audit?event=user.logout", headers=headers2).get_json()
    assert events["total"] >= 1


def test_health_static_spa_and_security_headers(client):
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.get_json()["status"] == "ok"
    assert health.get_json()["service"] == "Comply"

    ready = client.get("/readyz")
    assert ready.status_code == 200
    ready_data = ready.get_json()
    assert ready_data["status"] == "ready"
    assert ready_data["checks"]["database"] == "ok"
    assert ready_data["checks"]["signing_key"] == "ok"
    assert ready_data["checks"]["schema_version"]
    assert ready.headers["Cache-Control"] == "no-store"

    index = client.get("/")
    assert index.status_code == 200
    html = index.get_data(as_text=True)
    assert '<div id="app">' in html
    assert '/static/js/app.js' in html
    csp = index.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp
    assert "manifest-src 'self'" in csp
    assert "unsafe-eval" not in csp
    assert index.headers["X-Content-Type-Options"] == "nosniff"
    assert index.headers["X-Frame-Options"] == "DENY"
    assert index.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert index.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert index.headers["X-Permitted-Cross-Domain-Policies"] == "none"
    assert "Referrer-Policy" in index.headers
    assert "Permissions-Policy" in index.headers
    assert "Strict-Transport-Security" not in index.headers
    assert health.headers["Cache-Control"] == "no-store"

    js = client.get("/static/js/app.js")
    assert js.status_code == 200
    assert "javascript" in js.headers["Content-Type"]
    font = client.get("/static/fonts/ibm-plex-sans-400.woff2")
    assert font.status_code == 200
    assert "max-age" in font.headers.get("Cache-Control", "")
    theme = client.get("/static/css/seshat-theme.css")
    assert theme.status_code == 200
    assert "text/css" in theme.headers["Content-Type"]
    assert theme.headers.get("Cache-Control") == "no-cache"

    api_404 = client.get("/api/does-not-exist")
    assert api_404.status_code == 404
    assert api_404.get_json()["code"] == "not_found"
    v1_404 = client.get("/v1/does-not-exist")
    assert v1_404.status_code == 404
    assert v1_404.get_json()["code"] == "not_found"
    assert client.get("/favicon.ico").status_code == 200


def test_secure_cookie_config_enables_hsts_and_upgrade_directives(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "DATA_DIR": str(tmp_path / "secure-data"),
            "PUBLIC_URL": "https://comply.example.test",
            "SEED_DEMO": True,
            "SESSION_COOKIE_SECURE": True,
        }
    )
    client = app.test_client()
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"
    assert "upgrade-insecure-requests" in response.headers["Content-Security-Policy"]
    ready = client.get("/readyz")
    assert ready.status_code == 200
    assert ready.get_json()["checks"]["signing_key"] == "ok"


def test_workspace_lockdown_blocks_agents_and_is_audited(app, client):
    # Viewers cannot change lockdown state.
    viewer_client = app.test_client()
    viewer_headers = login(viewer_client, VIEWER)
    denied = viewer_client.post(
        "/api/settings/lockdown", json={"locked": True, "reason": "No permission"}, headers=viewer_headers
    )
    assert denied.status_code == 403
    assert denied.get_json()["code"] == "forbidden"

    headers = login(client, ADMIN)
    session = client.get("/api/auth/session").get_json()
    assert session["workspace"]["lockdown"] is False
    assert client.post("/api/settings/lockdown", json={"locked": True}, headers=headers).status_code == 400
    assert client.post("/api/settings/lockdown", json={"locked": "yes", "reason": "bad"}, headers=headers).status_code == 400
    assert client.post("/api/settings/lockdown", json={"locked": True, "reason": "ab"}, headers=headers).status_code == 400
    assert (
        client.post(
            "/api/settings/lockdown", json={"locked": True, "reason": "bad field", "extra": 1}, headers=headers
        ).status_code
        == 400
    )
    # A token issued before lockdown still parses, but live authorization denies it.
    token = get_token(client, "agt_finance_ops")["access_token"]

    engaged = client.post(
        "/api/settings/lockdown",
        json={"locked": True, "reason": "Suspicious vendor payments"},
        headers=headers,
    )
    assert engaged.status_code == 200
    settings = engaged.get_json()["settings"]
    assert settings["lockdown"] is True
    assert settings["lockdown_reason"] == "Suspicious vendor payments"
    assert settings["lockdown_by"] == "Maya Chen"
    assert settings["lockdown_at"].endswith("Z")

    session = client.get("/api/auth/session").get_json()
    assert session["workspace"]["lockdown"] is True
    assert session["workspace"]["lockdown_reason"] == "Suspicious vendor payments"

    # Token exchange and delegation are paused with 423.
    exchange = client.post("/v1/auth/token", headers={"X-Comply-Key": DEMO_AGENT_KEYS["agt_finance_ops"]})
    assert exchange.status_code == 423
    assert exchange.get_json()["code"] == "workspace_locked_down"
    assert exchange.get_json()["lockdown_reason"] == "Suspicious vendor payments"

    # Existing tokens are denied for every action, with an explicit trace step.
    decision = client.post(
        "/v1/authorize",
        json={"action": "payments:charge", "resource": "payments/vendor/x", "context": {"amount_usd": 10}},
        headers=bearer(token),
    )
    assert decision.status_code == 200
    body = decision.get_json()
    assert body["decision"] == "deny"
    assert body["allowed"] is False
    assert body["code"] == "workspace_locked_down"
    assert "Suspicious vendor payments" in body["reason"]
    assert body["trace"]["steps"][0]["step"] == "workspace_lockdown"
    assert body["trace"]["steps"][0]["status"] == "fail"

    # The simulator reflects the lockdown instead of suggesting an action is allowed.
    simulated = client.post(
        "/api/simulate",
        json={
            "agent_id": "agt_finance_ops",
            "action": "payments:charge",
            "resource": "payments/vendor/x",
            "context": {"amount_usd": 10},
        },
        headers=headers,
    )
    assert simulated.status_code == 200
    assert simulated.get_json()["decision"] == "deny"
    assert simulated.get_json()["code"] == "workspace_locked_down"

    # Re-engaging while already locked is a no-op and does not duplicate audit events.
    again = client.post("/api/settings/lockdown", json={"locked": True, "reason": "Duplicate"}, headers=headers)
    assert again.status_code == 200
    assert again.get_json()["settings"]["lockdown_reason"] == "Suspicious vendor payments"
    events = client.get("/api/audit?event=workspace.lockdown_enabled", headers=headers).get_json()
    assert events["total"] == 1
    assert events["events"][0]["context"]["reason"] == "Suspicious vendor payments"
    assert client.get("/api/audit/verify", headers=headers).get_json()["valid"] is True

    # Lifting lockdown restores normal behavior immediately.
    lifted = client.post(
        "/api/settings/lockdown", json={"locked": False, "reason": "Incident resolved"}, headers=headers
    )
    assert lifted.status_code == 200
    assert lifted.get_json()["settings"]["lockdown"] is False
    assert lifted.get_json()["settings"]["lockdown_reason"] == ""
    fresh_token = get_token(client, "agt_finance_ops")["access_token"]
    allowed = client.post(
        "/v1/authorize",
        json={"action": "payments:charge", "resource": "payments/vendor/cloudsmith", "context": {"amount_usd": 20}},
        headers=bearer(fresh_token),
    )
    assert allowed.get_json()["decision"] == "allow"
    assert client.get("/api/audit?event=workspace.lockdown_disabled", headers=headers).get_json()["total"] == 1
    assert client.get("/api/audit/verify", headers=headers).get_json()["valid"] is True


def test_brand_icons_manifest_and_owl_assets(client):
    html = client.get("/").get_data(as_text=True)
    assert '/static/favicon.svg' in html
    assert '/static/favicon.ico' in html
    assert '/static/icons/apple-touch-icon.png' in html
    assert '/static/owl-white.png' in html
    assert '/static/css/seshat-theme.css' in html
    assert '/manifest.webmanifest' in html

    manifest = client.get("/manifest.webmanifest")
    assert manifest.status_code == 200
    assert manifest.headers["Content-Type"].startswith("application/manifest+json")
    data = manifest.get_json(force=True)
    assert data["short_name"] == "Comply"
    assert data["theme_color"] == "#1d2025"
    assert data["background_color"] == "#1d2025"
    icon_srcs = {icon["src"] for icon in data["icons"]}
    assert icon_srcs == {
        "/static/icons/icon-192.png",
        "/static/icons/icon-512.png",
        "/static/icons/icon-maskable-512.png",
    }
    for src in icon_srcs:
        icon = client.get(src)
        assert icon.status_code == 200
        assert icon.headers["Content-Type"] == "image/png"
        assert "max-age" in icon.headers.get("Cache-Control", "")
        assert icon.data.startswith(b"\x89PNG\r\n\x1a\n")

    ico = client.get("/favicon.ico")
    assert ico.status_code == 200
    assert ico.headers["Content-Type"] == "image/x-icon"
    assert ico.data.startswith(b"\x00\x00\x01\x00")

    apple = client.get("/apple-touch-icon.png")
    assert apple.status_code == 200
    assert apple.headers["Content-Type"] == "image/png"
    assert "max-age" in apple.headers.get("Cache-Control", "")

    svg = client.get("/static/favicon.svg")
    assert svg.status_code == 200
    assert b"data:image/png;base64," in svg.data
    assert b"<image" in svg.data
    assert b'aria-label="Comply"' in svg.data

    for owl_path in ("/static/owl-white.png", "/static/owl-ink.png"):
        owl = client.get(owl_path)
        assert owl.status_code == 200
        assert owl.headers["Content-Type"] == "image/png"
        assert "max-age" in owl.headers.get("Cache-Control", "")
        assert owl.data.startswith(b"\x89PNG\r\n\x1a\n")


def test_seshat_theme_fonts_and_assets(client):
    html = client.get("/").get_data(as_text=True)
    assert 'class="sx-app"' in html
    assert 'name="color-scheme" content="dark"' in html
    assert 'name="theme-color" content="#1D2025"' in html

    theme = client.get("/static/css/seshat-theme.css")
    assert theme.status_code == 200
    assert theme.headers["Content-Type"].startswith("text/css")
    css = theme.get_data(as_text=True)
    assert "--sx-bg: #1d2025" in css
    assert "IBM Plex Sans" in css and "IBM Plex Mono" in css
    assert "@font-face" in css
    assert ".topbar" in css and ".sidebar" in css and ".login-body" in css
    assert "--sx-faint: #99a1ae" in css
    assert "@media (max-width: 380px)" in css
    assert ".method-get" in css and "var(--sx-blue-ink)" in css

    for font in (
        "ibm-plex-sans-400.woff2",
        "ibm-plex-sans-500.woff2",
        "ibm-plex-sans-600.woff2",
        "ibm-plex-sans-700.woff2",
        "ibm-plex-mono-400.woff2",
        "ibm-plex-mono-500.woff2",
    ):
        response = client.get(f"/static/fonts/{font}")
        assert response.status_code == 200
        assert response.data.startswith(b"wOF2")
        assert response.headers["Content-Type"].startswith("font/woff2")

    assert client.get("/static/fonts/ibm-plex-OFL.txt").status_code == 200
    for removed in (
        "inter-normal-400-700.woff2",
        "instrument-serif-normal.woff2",
        "instrument-serif-italic.woff2",
        "jetbrains-mono-normal-400-600.woff2",
    ):
        assert client.get(f"/static/fonts/{removed}").status_code == 404


def test_console_accessibility_markup_regressions(client):
    app_js = client.get("/static/js/app.js").get_data(as_text=True)
    assert 'aria-label="Comply home"' not in app_js
    assert 'aria-label="API &amp; SDK"' in app_js
    assert 'id="topbar-bell-badge" aria-hidden="true"' in app_js
    assert 'aria-controls="primary-nav"' in app_js
    assert 'id="primary-nav"' in app_js

    login_js = client.get("/static/js/pages/login.js").get_data(as_text=True)
    assert '<main class="login-body">' in login_js and "</main>" in login_js
    assert 'aria-label="Comply"' not in login_js

    policies_js = client.get("/static/js/pages/policies.js").get_data(as_text=True)
    assert '<h2 class="policy-name">' in policies_js
    roles_js = client.get("/static/js/pages/roles.js").get_data(as_text=True)
    assert "<h2>" in roles_js and "</h2>" in roles_js
    developers_js = client.get("/static/js/pages/developers.js").get_data(as_text=True)
    assert 'role="tab"' in developers_js
    assert 'role="tabpanel"' in developers_js
    assert 'aria-selected="true"' in developers_js

    assert 'window.addEventListener("comply:unauthorized", async () => {' in app_js
    assert "await loadSession().catch" in app_js

    ui_js = client.get("/static/js/ui.js").get_data(as_text=True)
    assert '<h2 class="empty-title">' in ui_js
    assert 'appRoot.setAttribute("inert", "")' in ui_js
    assert 'appRoot.removeAttribute("inert")' in ui_js
    assert "!panel.contains(active) || active === panel" in ui_js
    audit_js = client.get("/static/js/pages/audit.js").get_data(as_text=True)
    assert '<dl class="verify-meta">' in audit_js and "</dl>" in audit_js
    approvals_js = client.get("/static/js/pages/approvals.js").get_data(as_text=True)
    assert 'role="tabpanel"' in approvals_js
    assert 'aria-controls="approval-tabpanel"' in approvals_js
    assert "focusActiveTabAfterRender" in approvals_js


def test_oversized_payload_is_rejected(client):
    headers = login(client, ADMIN)
    huge = {"name": "X", "description": "a" * (1024 * 1024 + 100)}
    response = client.post("/api/policies", json=huge, headers=headers)
    assert response.status_code == 413
    assert response.get_json()["code"] == "payload_too_large"
