"""Authorization decisions, guardrails, approvals, executions, delegation, rate limits, and audit tamper detection."""

from __future__ import annotations

from datetime import timedelta

from comply.server.audit import verify_chain
from comply.server.seed import DEMO_AGENT_KEYS
from comply.server.util import iso, utcnow

from conftest import ADMIN, bearer, get_token, login


def authorize(client, token, action, resource="*", context=None, approval_id=None):
    body = {"action": action, "resource": resource, "context": context or {}}
    if approval_id:
        body["approval_id"] = approval_id
    response = client.post("/v1/authorize", json=body, headers=bearer(token))
    assert response.status_code == 200, response.get_json()
    return response.get_json()


def create_agent(client, csrf, **overrides):
    payload = {
        "name": "Boundary Agent",
        "purpose": "Integration test agent",
        "owner_name": "Maya Chen",
        "owner_email": "maya@northstar.ai",
        "team_id": "team_finance",
        "environment": "production",
        "risk_tier": "medium",
        "role_ids": ["role_finance"],
        "max_token_ttl_seconds": 900,
        "rate_limit_per_min": 60,
    }
    payload.update(overrides)
    response = client.post("/api/agents", json=payload, headers=csrf)
    assert response.status_code == 201, response.get_json()
    return response.get_json()["agent"], response.get_json()["api_key"]


class TestSeedPolicyDecisions:
    def test_small_and_large_payments(self, client):
        token = get_token(client, "agt_finance_ops")["access_token"]
        small = authorize(client, token, "payments:charge", "payments/vendor/cloudsmith", {"amount_usd": 85, "currency": "USD"})
        assert small["decision"] == "allow"
        assert small["allowed"] is True
        assert "Finance Agent" in small["reason"]

        large = authorize(client, token, "payments:charge", "payments/vendor/northwind-cloud", {"amount_usd": 1250, "currency": "USD"})
        assert large["decision"] == "require_approval"
        assert large["allowed"] is False
        assert large["code"] == "approval_required"
        assert large["approval_id"].startswith("apr_")
        assert large["approval_url"].endswith(f"#/approvals?focus={large['approval_id']}")
        assert large["approval_status"] == "pending"
        assert large["expires_at"].endswith("Z")
        guardrail = {s["step"]: s for s in large["trace"]["steps"]}["guardrails"]
        assert guardrail["status"] == "approval_required"

    def test_boundary_at_exact_threshold(self, client):
        token = get_token(client, "agt_finance_ops")["access_token"]
        at_threshold = authorize(client, token, "payments:charge", "payments/vendor/x", {"amount_usd": 500})
        assert at_threshold["decision"] == "require_approval"
        just_below = authorize(client, token, "payments:charge", "payments/vendor/y", {"amount_usd": 499.99})
        assert just_below["decision"] == "allow"

    def test_missing_amount_fails_safe_for_approval(self, client):
        token = get_token(client, "agt_finance_ops")["access_token"]
        missing = authorize(client, token, "payments:charge", "payments/vendor/x", {})
        assert missing["decision"] == "require_approval"
        assert "could not be evaluated" in missing["reason"] or "failed safe" in missing["reason"].lower()
        guardrail = {s["step"]: s for s in missing["trace"]["steps"]}["guardrails"]
        relevant = [e for e in guardrail["evaluations"] if e["policy_id"] == "pol_payment_approval"][0]
        assert relevant["matched"] is True
        assert relevant["fail_safe"] is True
        assert relevant["condition_state"] == "unknown"

    def test_non_finite_like_amounts_fail_safe_and_raw_non_finite_json_rejected(self, client):
        token = get_token(client, "agt_finance_ops")["access_token"]
        for poison in ("nan", "NaN", "-inf", "1e999", 10**400):
            result = authorize(client, token, "payments:charge", "payments/vendor/poison", {"amount_usd": poison})
            assert result["decision"] == "require_approval", f"poison {poison!r} bypassed approval gate"
            assert result["allowed"] is False
            assert "failed safe" in result["reason"].lower() or "could not be evaluated" in result["reason"].lower()
        for raw in (
            '{"action":"payments:charge","resource":"payments/vendor/x","context":{"amount_usd":NaN}}',
            '{"action":"payments:charge","resource":"payments/vendor/x","context":{"amount_usd":Infinity}}',
            '{"action":"payments:charge","resource":"payments/vendor/x","context":{"amount_usd":-Infinity}}',
        ):
            response = client.post("/v1/authorize", data=raw, content_type="application/json", headers=bearer(token))
            assert response.status_code == 400
            assert response.get_json()["code"] == "validation_error"

    def test_pii_export_policy_and_fail_safe(self, client):
        token = get_token(client, "agt_atlas_analyst")["access_token"]
        restricted = authorize(client, token, "data:export", "exports/customer-pii", {"data_classification": "restricted"})
        assert restricted["decision"] == "deny"
        assert restricted["code"] == "policy_denied"
        assert "Block restricted data exports" in restricted["reason"]

        missing = authorize(client, token, "data:export", "exports/customer-pii", {})
        assert missing["decision"] == "deny"
        assert missing["code"] == "policy_denied"
        assert "could not be evaluated" in missing["reason"] or "failed safe" in missing["reason"].lower()

        internal = authorize(client, token, "data:export", "exports/q4-cohort", {"data_classification": "internal"})
        assert internal["decision"] == "allow"

    def test_support_contact_export_and_release_delete_are_blocked(self, client):
        support = get_token(client, "agt_support_triage")["access_token"]
        blocked = authorize(client, support, "contacts:export", "contacts/all", {})
        assert blocked["decision"] == "deny"
        assert "Support cannot bulk-export contacts" in blocked["reason"]

        release = get_token(client, "agt_release_captain")["access_token"]
        delete = authorize(client, release, "deploy:delete", "prod/legacy-db", {})
        assert delete["decision"] == "deny"
        assert "Production deletes are prohibited" in delete["reason"]

        staging_delete = authorize(client, release, "deploy:delete", "staging/old-db", {})
        assert staging_delete["decision"] == "allow"  # the deny rule is scoped to prod/*

    def test_allow_policy_grants_publish_to_research_team_only(self, client):
        research = get_token(client, "agt_research_scout")["access_token"]
        allowed = authorize(client, research, "reports:publish", "reports/q4-competitor-brief", {})
        assert allowed["decision"] == "allow"
        assert "allow policy" in allowed["reason"]
        match = [p for p in allowed["trace"]["matched_policies"] if p["id"] == "pol_research_publish_allow"]
        assert match and match[0]["effect"] == "allow"

        finance = get_token(client, "agt_finance_ops")["access_token"]
        not_granted = authorize(client, finance, "reports:publish", "reports/q4-competitor-brief", {})
        assert not_granted["decision"] == "deny"

    def test_weekend_deploy_requires_approval(self, app, client):
        release_key = DEMO_AGENT_KEYS["agt_release_captain"]
        token = get_token(client, "agt_release_captain")["access_token"]
        # Determine whether today is a weekend and assert corresponding behavior.
        weekday = utcnow().strftime("%a")
        decision = authorize(client, token, "deploy:prod", "prod/api-gateway", {})
        if weekday in ("Sat", "Sun"):
            assert decision["decision"] == "require_approval"
        else:
            assert decision["decision"] == "allow"
        assert release_key  # seeded key used above


class TestLiveEntitlementsAndRateLimits:
    def test_role_change_revokes_live_entitlement_while_token_still_valid(self, client):
        csrf = login(client, ADMIN)
        token = get_token(client, "agt_research_scout")["access_token"]  # includes reports:write
        first = authorize(client, token, "reports:write", "reports/draft", {})
        assert first["decision"] == "allow"

        roles = client.get("/api/roles").get_json()["roles"]
        research_role = next(r for r in roles if r["id"] == "role_research")
        updated_permissions = [p for p in research_role["permissions"] if p != "reports:write"]
        response = client.patch(
            "/api/roles/role_research",
            json={"permissions": updated_permissions},
            headers=csrf,
        )
        assert response.status_code == 200

        second = authorize(client, token, "reports:write", "reports/draft", {})
        assert second["decision"] == "deny"
        assert second["code"] == "no_entitlement"
        assert "Default deny" in second["reason"]
        steps = {s["step"]: s for s in second["trace"]["steps"]}
        assert steps["token_scope"]["status"] == "pass"
        assert steps["entitlement"]["status"] == "fail"

    def test_rate_limit_blocks_and_audits_excess_requests(self, app, client):
        csrf = login(client, ADMIN)
        agent, key = create_agent(client, csrf, name="Rate Limited Agent", rate_limit_per_min=1, role_ids=["role_research"])
        token = get_token(client, agent["id"], key=key)["access_token"]
        first = authorize(client, token, "web:search", "web/search", {})
        assert first["decision"] == "allow"
        second = authorize(client, token, "web:search", "web/search", {})
        assert second["decision"] == "deny"
        assert second["code"] == "rate_limited"
        assert second["retry_after_seconds"] == 60
        assert "Rate limit exceeded" in second["reason"]
        trace_steps = {s["step"]: s for s in second["trace"]["steps"]}
        assert trace_steps["rate_limit"]["status"] == "fail"
        with app.extensions["comply_db"].read() as conn:
            rows = conn.execute(
                "SELECT decision, reason FROM audit_events WHERE agent_id = ? AND event_type LIKE 'authz.%' ORDER BY id",
                (agent["id"],),
            ).fetchall()
        assert [row["decision"] for row in rows] == ["allow", "deny"]


class TestApprovalWorkflow:
    def test_approval_approve_consume_and_replay_protection(self, app, client):
        csrf = login(client, ADMIN)
        finance = get_token(client, "agt_finance_ops")["access_token"]
        support = get_token(client, "agt_support_triage")["access_token"]
        context = {"amount_usd": 1250, "currency": "USD", "vendor": "Northwind Cloud", "invoice_id": "INV-2041"}
        resource = "payments/vendor/northwind-cloud"

        first = authorize(client, finance, "payments:charge", resource, context)
        assert first["decision"] == "require_approval"
        approval_id = first["approval_id"]

        # Pending approvals deduplicate identical requests.
        duplicate = authorize(client, finance, "payments:charge", resource, context)
        assert duplicate["approval_id"] == approval_id
        assert duplicate["decision"] == "require_approval"

        poll = client.get(f"/v1/approvals/{approval_id}", headers=bearer(finance))
        assert poll.status_code == 200
        assert poll.get_json()["status"] == "pending"
        assert poll.get_json()["approval_url"].endswith(approval_id)

        # Another agent cannot read someone else's approval.
        assert client.get(f"/v1/approvals/{approval_id}", headers=bearer(support)).status_code == 404

        # Wrong context cannot consume the approval after it is granted.
        approved = client.post(f"/api/approvals/{approval_id}/approve", json={"note": "PO verified"}, headers=csrf)
        assert approved.status_code == 200
        assert approved.get_json()["approval"]["status"] == "approved"
        assert approved.get_json()["approval"]["decided_by"] == "Maya Chen"

        wrong_context = authorize(client, finance, "payments:charge", resource, {**context, "amount_usd": 9999}, approval_id=approval_id)
        assert wrong_context["decision"] == "deny"
        assert wrong_context["code"] == "approval_invalid"
        assert "does not match" in wrong_context["reason"]

        # Still approved and unconsumed after the mismatched attempt.
        assert client.get(f"/v1/approvals/{approval_id}", headers=bearer(finance)).get_json()["status"] == "approved"

        consumed = authorize(client, finance, "payments:charge", resource, context, approval_id=approval_id)
        assert consumed["decision"] == "allow"
        assert consumed["allowed"] is True
        assert consumed["approved_by"] == "Maya Chen"
        assert "Approved by Maya Chen" in consumed["reason"]
        assert consumed["approval_status"] == "approved"
        assert consumed["trace"]["approval_record"]["decision_note"] == "PO verified"

        replay = authorize(client, finance, "payments:charge", resource, context, approval_id=approval_id)
        assert replay["decision"] == "deny"
        assert replay["code"] == "approval_invalid"
        assert "already been used" in replay["reason"]

        # Another agent cannot use finance's approval even if it somehow knew the ID.
        other_attempt = client.post(
            "/v1/authorize",
            json={"action": "payments:charge", "resource": resource, "context": context, "approval_id": approval_id},
            headers=bearer(get_token(client, "agt_growth_sdr")["access_token"]),
        )
        assert other_attempt.status_code == 200
        assert other_attempt.get_json()["decision"] in ("deny", "require_approval")

        with app.extensions["comply_db"].read() as conn:
            row = conn.execute("SELECT status, consumed_at, consumed_request_id FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        assert row["status"] == "approved"
        assert row["consumed_at"] is not None
        assert row["consumed_request_id"] == consumed["request_id"]

    def test_denied_approval_blocks_and_new_request_creates_new_approval(self, client):
        csrf = login(client, ADMIN)
        support = get_token(client, "agt_support_triage")["access_token"]
        context = {"amount_usd": 420, "currency": "USD", "order_id": "ORD-1", "reason": "Damaged"}
        first = authorize(client, support, "refunds:issue", "refunds/order/ORD-1", context)
        approval_id = first["approval_id"]
        denied = client.post(f"/api/approvals/{approval_id}/deny", json={"note": "Needs photo evidence"}, headers=csrf)
        assert denied.status_code == 200
        assert denied.get_json()["approval"]["status"] == "denied"

        poll = client.get(f"/v1/approvals/{approval_id}", headers=bearer(support)).get_json()
        assert poll["status"] == "denied"
        assert poll["decision_note"] == "Needs photo evidence"

        retry = authorize(client, support, "refunds:issue", "refunds/order/ORD-1", context, approval_id=approval_id)
        assert retry["decision"] == "deny"
        assert retry["code"] == "approval_invalid"
        assert "denied" in retry["reason"].lower()

        # A fresh request without the denied approval ID creates a new pending approval.
        fresh = authorize(client, support, "refunds:issue", "refunds/order/ORD-1", context)
        assert fresh["decision"] == "require_approval"
        assert fresh["approval_id"] != approval_id

    def test_already_decided_approval_cannot_be_changed(self, client):
        csrf = login(client, ADMIN)
        approval_id = "apr_seed_pending_refund"
        first = client.post(f"/api/approvals/{approval_id}/approve", headers=csrf)
        assert first.status_code == 200
        second = client.post(f"/api/approvals/{approval_id}/deny", headers=csrf)
        assert second.status_code == 409
        assert second.get_json()["code"] == "approval_not_pending"

    def test_approved_but_expired_approval_cannot_be_consumed(self, app, client):
        csrf = login(client, ADMIN)
        support = get_token(client, "agt_support_triage")["access_token"]
        context = {"amount_usd": 300, "order_id": "ORD-EXP"}
        first = authorize(client, support, "refunds:issue", "refunds/order/ORD-EXP", context)
        approval_id = first["approval_id"]
        assert client.post(f"/api/approvals/{approval_id}/approve", headers=csrf).status_code == 200
        past = iso(utcnow() - timedelta(minutes=1))
        with app.extensions["comply_db"].tx() as conn:
            conn.execute("UPDATE approvals SET expires_at = ? WHERE id = ?", (past, approval_id))
        retry = authorize(client, support, "refunds:issue", "refunds/order/ORD-EXP", context, approval_id=approval_id)
        assert retry["decision"] == "deny"
        assert retry["code"] == "approval_invalid"
        assert "expired" in retry["reason"].lower()

    def test_pending_approval_expires_lazily(self, app, client):
        csrf = login(client, ADMIN)
        support = get_token(client, "agt_support_triage")["access_token"]
        context = {"amount_usd": 275, "order_id": "ORD-LAZY"}
        first = authorize(client, support, "refunds:issue", "refunds/order/ORD-LAZY", context)
        approval_id = first["approval_id"]
        past = iso(utcnow() - timedelta(seconds=5))
        with app.extensions["comply_db"].tx() as conn:
            conn.execute("UPDATE approvals SET expires_at = ? WHERE id = ?", (past, approval_id))
        poll = client.get(f"/v1/approvals/{approval_id}", headers=bearer(support)).get_json()
        assert poll["status"] == "expired"
        # Approving an expired request fails cleanly.
        response = client.post(f"/api/approvals/{approval_id}/approve", headers=csrf)
        assert response.status_code == 409

    def test_tenant_boundary_wrong_agent_cannot_consume_approval(self, client):
        csrf = login(client, ADMIN)
        support = get_token(client, "agt_support_triage")["access_token"]
        finance = get_token(client, "agt_finance_ops")["access_token"]
        first = authorize(client, support, "refunds:issue", "refunds/order/ORD-T", {"amount_usd": 500, "order_id": "ORD-T"})
        approval_id = first["approval_id"]
        client.post(f"/api/approvals/{approval_id}/approve", headers=csrf)
        forged = authorize(client, finance, "refunds:issue", "refunds/order/ORD-T", {"amount_usd": 500, "order_id": "ORD-T"}, approval_id=approval_id)
        # Finance Ops does not have refunds:issue? It does, via role_finance. But the approval belongs to Support Triage.
        assert forged["decision"] == "deny"
        assert forged["code"] == "approval_invalid"
        assert "different agent" in forged["reason"].lower() or "not valid" in forged["reason"].lower()


class TestDelegation:
    def test_delegation_narrows_scopes_and_records_actor_chain(self, client):
        parent_token = get_token(client, "agt_research_scout")["access_token"]
        delegated = client.post(
            "/v1/auth/delegate",
            json={"agent_id": "agt_web_worker", "scopes": ["web:search", "docs:read"], "ttl_seconds": 120, "purpose": "Fetch pricing"},
            headers=bearer(parent_token),
        )
        assert delegated.status_code == 200, delegated.get_json()
        payload = delegated.get_json()
        assert payload["scopes"] == ["web:search", "docs:read"]
        assert payload["expires_in"] == 120
        assert payload["agent"]["id"] == "agt_web_worker"
        assert payload["act"] == [{"sub": "agt_research_scout", "agent_name": "Research Scout"}]

        child = payload["access_token"]
        allowed = authorize(client, child, "web:search", "web/page/pricing", {})
        assert allowed["decision"] == "allow"
        assert allowed["trace"]["delegation"][0]["sub"] == "agt_research_scout"

        # The worker is normally entitled to crm:read, but the delegated token is narrower.
        denied = authorize(client, child, "crm:read", "crm/accounts", {})
        assert denied["decision"] == "deny"
        assert denied["code"] == "token_scope"

        # A delegated token without iam:delegate cannot delegate further.
        further = client.post(
            "/v1/auth/delegate",
            json={"scopes": ["web:search"], "ttl_seconds": 60},
            headers=bearer(child),
        )
        assert further.status_code == 403
        assert further.get_json()["code"] == "delegation_not_allowed"

    def test_delegation_requires_iam_delegate_scope(self, client):
        finance = get_token(client, "agt_finance_ops")["access_token"]
        response = client.post(
            "/v1/auth/delegate",
            json={"scopes": ["payments:read"], "ttl_seconds": 60},
            headers=bearer(finance),
        )
        assert response.status_code == 403
        assert response.get_json()["code"] == "delegation_not_allowed"

    def test_delegation_cannot_exceed_parent_or_target(self, client):
        parent = get_token(client, "agt_research_scout")["access_token"]
        # Parent does not hold payments:charge.
        exceed_parent = client.post(
            "/v1/auth/delegate",
            json={"agent_id": "agt_web_worker", "scopes": ["payments:charge"], "ttl_seconds": 60},
            headers=bearer(parent),
        )
        assert exceed_parent.status_code == 403
        assert exceed_parent.get_json()["code"] == "scope_exceeds_parent"

        # Target Finance Ops does not hold web:search.
        target_lacks = client.post(
            "/v1/auth/delegate",
            json={"agent_id": "agt_finance_ops", "scopes": ["web:search"], "ttl_seconds": 60},
            headers=bearer(parent),
        )
        assert target_lacks.status_code == 403
        assert target_lacks.get_json()["code"] == "scope_not_granted"

        # Target Web Fetch Worker max TTL is 300s.
        too_long = client.post(
            "/v1/auth/delegate",
            json={"agent_id": "agt_web_worker", "scopes": ["web:search"], "ttl_seconds": 600},
            headers=bearer(parent),
        )
        assert too_long.status_code == 400
        assert too_long.get_json()["code"] == "ttl_exceeds_max"

        # Suspended target cannot receive delegated tokens.
        inactive_target = client.post(
            "/v1/auth/delegate",
            json={"agent_id": "agt_legacy_crawler", "scopes": ["docs:read"], "ttl_seconds": 60},
            headers=bearer(parent),
        )
        assert inactive_target.status_code == 403
        assert inactive_target.get_json()["code"] == "agent_inactive"

    def test_delegation_without_scopes_is_rejected(self, client):
        parent = get_token(client, "agt_research_scout")["access_token"]
        response = client.post("/v1/auth/delegate", json={"agent_id": "agt_web_worker"}, headers=bearer(parent))
        assert response.status_code == 400
        assert response.get_json()["code"] == "scope_invalid"


class TestExecutionReporting:
    def test_execution_lifecycle_is_audited_and_idempotent(self, app, client):
        finance = get_token(client, "agt_finance_ops")["access_token"]
        support = get_token(client, "agt_support_triage")["access_token"]
        decision = authorize(client, finance, "payments:read", "payments/ledger", {})
        assert decision["decision"] == "allow"
        request_id = decision["request_id"]

        completed = client.post(
            "/v1/executions",
            json={"request_id": request_id, "status": "success", "duration_ms": 42.5},
            headers=bearer(finance),
        )
        assert completed.status_code == 200
        assert completed.get_json()["duplicate"] is False
        assert completed.get_json()["event_type"] == "execution.completed"

        duplicate = client.post(
            "/v1/executions",
            json={"request_id": request_id, "status": "success", "duration_ms": 42.5},
            headers=bearer(finance),
        )
        assert duplicate.status_code == 200
        assert duplicate.get_json()["duplicate"] is True
        assert duplicate.get_json()["event_id"] == completed.get_json()["event_id"]

        # Another agent cannot report an execution for finance's request.
        foreign = client.post(
            "/v1/executions",
            json={"request_id": request_id, "status": "success", "duration_ms": 1},
            headers=bearer(support),
        )
        assert foreign.status_code == 404
        assert foreign.get_json()["code"] == "unknown_request"

        # Failed execution.
        second = authorize(client, finance, "invoices:read", "invoices/INV-1", {})
        failed = client.post(
            "/v1/executions",
            json={"request_id": second["request_id"], "status": "error", "duration_ms": 1200, "error": "gateway timeout"},
            headers=bearer(finance),
        )
        assert failed.status_code == 200
        assert failed.get_json()["event_type"] == "execution.failed"

        # A denied request cannot have an execution reported against it.
        denied = authorize(client, finance, "payments:charge", "payments/vendor/x", {"amount_usd": 5000})
        assert denied["decision"] == "require_approval"
        unknown = client.post(
            "/v1/executions",
            json={"request_id": denied["request_id"], "status": "success", "duration_ms": 1},
            headers=bearer(finance),
        )
        assert unknown.status_code == 404

        # Validation.
        assert client.post("/v1/executions", json={"request_id": request_id, "status": "success"}, headers=bearer(finance)).status_code == 400
        assert client.post("/v1/executions", json={"request_id": request_id, "status": "success", "duration_ms": -1}, headers=bearer(finance)).status_code == 400
        assert client.post("/v1/executions", json={"request_id": request_id, "status": "weird", "duration_ms": 1}, headers=bearer(finance)).status_code == 400
        for raw in (
            f'{{"request_id":"{request_id}","status":"success","duration_ms":NaN}}',
            f'{{"request_id":"{request_id}","status":"success","duration_ms":Infinity}}',
        ):
            response = client.post("/v1/executions", data=raw, content_type="application/json", headers=bearer(finance))
            assert response.status_code == 400
            assert response.get_json()["code"] == "validation_error"

        with app.extensions["comply_db"].read() as conn:
            rows = conn.execute("SELECT event_type, reason FROM audit_events WHERE request_id = ? ORDER BY id", (request_id,)).fetchall()
        assert [r["event_type"] for r in rows] == ["authz.allow", "execution.completed"]
        assert "Tool executed in 42.5 ms" == rows[1]["reason"]


class TestAuditIntegrity:
    def test_verify_detects_modified_event(self, app, client):
        with app.extensions["comply_db"].read() as conn:
            chain = verify_chain(conn)
            assert chain["valid"] is True
            target = conn.execute("SELECT id FROM audit_events ORDER BY id LIMIT 1 OFFSET 25").fetchone()["id"]
        with app.extensions["comply_db"].tx() as conn:
            conn.execute("UPDATE audit_events SET reason = 'tampered with' WHERE id = ?", (target,))
        with app.extensions["comply_db"].read() as conn:
            broken = verify_chain(conn)
        assert broken["valid"] is False
        assert broken["broken_at"] == target
        assert "hash" in broken["reason"].lower()
        csrf = login(client, ADMIN)
        api_result = client.get("/api/audit/verify", headers=csrf)
        assert api_result.status_code == 200
        assert api_result.get_json()["valid"] is False
        assert api_result.get_json()["broken_at"] == target

    def test_verify_detects_deleted_event_as_broken_link(self, app):
        with app.extensions["comply_db"].tx() as conn:
            victim = conn.execute("SELECT id FROM audit_events ORDER BY id LIMIT 1 OFFSET 10").fetchone()["id"]
            conn.execute("DELETE FROM audit_events WHERE id = ?", (victim,))
        with app.extensions["comply_db"].read() as conn:
            result = verify_chain(conn)
        assert result["valid"] is False
        assert "link" in result["reason"].lower()

    def test_audit_events_are_append_only_chain(self, app, client):
        finance = get_token(client, "agt_finance_ops")["access_token"]
        before = client.get("/api/audit/verify").status_code  # unauthenticated control route -> 401
        assert before == 401
        authorize(client, finance, "payments:read", "payments/ledger", {})
        csrf = login(client, ADMIN)
        after = client.get("/api/audit/verify", headers=csrf).get_json()
        assert after["valid"] is True
        events = client.get("/api/audit?agent_id=agt_finance_ops&event=authz.allow&limit=1", headers=csrf).get_json()
        assert events["total"] >= 1
        assert events["events"][0]["agent_id"] == "agt_finance_ops"
        assert events["events"][0]["hash"] == events["events"][0]["hash"].lower()
        assert len(events["events"][0]["hash"]) == 64
