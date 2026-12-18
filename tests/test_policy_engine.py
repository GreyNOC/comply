"""Unit tests for the pure policy engine (no database or HTTP)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from comply.server.authz import (
    build_context,
    context_binding_hash,
    evaluate_access,
    eval_condition,
    eval_conditions,
    match_pattern,
    potential_scopes,
    static_permissions,
    subject_matches,
    validate_action_pattern,
    validate_condition,
)


def make_agent(**overrides):
    agent = {
        "id": "agt_test",
        "name": "Test Agent",
        "team_id": "team_finance",
        "environment": "production",
        "risk_tier": "high",
        "status": "active",
        "status_reason": None,
        "role_ids": ["role_finance"],
        "extra_permissions": [],
        "denied_permissions": [],
    }
    agent.update(overrides)
    return agent


ROLES = {
    "role_finance": {
        "id": "role_finance",
        "name": "Finance Agent",
        "permissions": ["payments:read", "payments:charge", "refunds:issue", "reports:read"],
    },
    "role_data": {
        "id": "role_data",
        "name": "Data Engineer",
        "permissions": ["data:query", "data:export"],
    },
    "role_research": {
        "id": "role_research",
        "name": "Research Analyst",
        "permissions": ["web:search", "reports:write"],
    },
}


def policy(**overrides):
    base = {
        "id": "pol_test",
        "name": "Test Policy",
        "effect": "require_approval",
        "actions": ["payments:charge"],
        "resources": ["*"],
        "subject_type": "any",
        "subject_ids": [],
        "conditions": [],
        "enabled": True,
        "priority": 100,
    }
    base.update(overrides)
    return base


class TestPatterns:
    def test_match_pattern_supports_only_star(self):
        assert match_pattern("payments:charge", "payments:charge")
        assert match_pattern("payments:*", "payments:charge")
        assert match_pattern("*:read", "payments:read")
        assert match_pattern("*", "anything:at:all")
        assert match_pattern("deploy:*", "DEPLOY:prod")
        assert not match_pattern("payments:*", "paymentsx:charge")
        assert not match_pattern("payments:charge", "payments:charge:extra")
        # Brackets are literal, not fnmatch character classes.
        assert not match_pattern("payments:[a-z]*", "payments:charge")
        assert match_pattern("payments:[a-z]*", "payments:[a-z]charge")

    @pytest.mark.parametrize(
        "pattern,expected",
        [
            ("payments:charge", "payments:charge"),
            ("PAYMENTS:CHARGE", "payments:charge"),
            ("deploy:*", "deploy:*"),
            ("*:read", "*:read"),
            ("*", "*"),
        ],
    )
    def test_validate_action_pattern(self, pattern, expected):
        assert validate_action_pattern(pattern) == expected

    @pytest.mark.parametrize("bad", ["", "payments", "payments:", ":read", "two words", "a:b:c!", "*:read:?"])
    def test_invalid_action_patterns(self, bad):
        with pytest.raises(ValueError):
            validate_action_pattern(bad)


class TestConditions:
    def test_condition_normalization(self):
        cond = validate_condition({"field": "Amount_USD", "op": "GTE", "value": "500"})
        assert cond == {"field": "amount_usd", "op": "gte", "value": 500}
        with pytest.raises(ValueError):
            validate_condition({"field": "bad field", "op": "eq", "value": 1})
        with pytest.raises(ValueError):
            validate_condition({"field": "amount", "op": "between", "value": 1})
        with pytest.raises(ValueError):
            validate_condition({"field": "amount", "op": "gte", "value": "abc"})
        with pytest.raises(ValueError):
            validate_condition({"field": "env", "op": "in", "value": "production"})

    def test_condition_rejects_non_finite_numbers(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            for op in ("eq", "neq", "contains"):
                with pytest.raises(ValueError, match="finite"):
                    validate_condition({"field": "amount_usd", "op": op, "value": bad})
            for op in ("in", "not_in"):
                with pytest.raises(ValueError, match="finite"):
                    validate_condition({"field": "amount_usd", "op": op, "value": [bad]})
            with pytest.raises(ValueError, match="finite"):
                validate_condition({"field": "amount_usd", "op": "gte", "value": bad})

    @pytest.mark.parametrize(
        "cond,ctx,expected",
        [
            ({"field": "amount_usd", "op": "gte", "value": 500}, {"amount_usd": 500}, "true"),
            ({"field": "amount_usd", "op": "gte", "value": 500}, {"amount_usd": 499.99}, "false"),
            ({"field": "amount_usd", "op": "gt", "value": 500}, {"amount_usd": "501"}, "true"),
            ({"field": "amount_usd", "op": "gte", "value": 500}, {}, "unknown"),
            ({"field": "amount_usd", "op": "gte", "value": 500}, {"amount_usd": "many"}, "unknown"),
            ({"field": "amount_usd", "op": "gte", "value": 500}, {"amount_usd": "nan"}, "unknown"),
            ({"field": "amount_usd", "op": "gte", "value": 500}, {"amount_usd": "-inf"}, "unknown"),
            ({"field": "amount_usd", "op": "gte", "value": 500}, {"amount_usd": "1e999"}, "unknown"),
            ({"field": "amount_usd", "op": "gte", "value": 500}, {"amount_usd": 10**400}, "unknown"),
            ({"field": "env", "op": "eq", "value": "production"}, {"env": "PRODUCTION"}, "true"),
            ({"field": "env", "op": "neq", "value": "prod"}, {"env": "staging"}, "true"),
            ({"field": "env", "op": "in", "value": ["staging", "development"]}, {"env": "staging"}, "true"),
            ({"field": "env", "op": "not_in", "value": ["staging"]}, {"env": "production"}, "true"),
            ({"field": "external_domain", "op": "eq", "value": True}, {"external_domain": True}, "true"),
            ({"field": "external_domain", "op": "eq", "value": True}, {"external_domain": 1}, "false"),
            ({"field": "tags", "op": "contains", "value": "pii"}, {"tags": ["customer", "pii"]}, "true"),
            ({"field": "recipient", "op": "contains", "value": "@vendor"}, {"recipient": "a@vendor.io"}, "true"),
            ({"field": "domain", "op": "starts_with", "value": "partner."}, {"domain": "partner.acme.io"}, "true"),
            ({"field": "missing", "op": "neq", "value": "x"}, {}, "unknown"),
        ],
    )
    def test_eval_condition_tri_state(self, cond, ctx, expected):
        state, _ = eval_condition(cond, ctx)
        assert state == expected

    def test_and_conditions_false_dominates_unknown(self):
        conds = [
            {"field": "amount_usd", "op": "gte", "value": 500},
            {"field": "currency", "op": "eq", "value": "USD"},
        ]
        assert eval_conditions(conds, {"amount_usd": 100})[0] == "false"
        assert eval_conditions(conds, {"amount_usd": 900})[0] == "unknown"
        assert eval_conditions(conds, {"amount_usd": 900, "currency": "usd"})[0] == "true"


class TestEntitlements:
    def test_static_permissions_union_and_direct_deny(self):
        agent = make_agent(
            role_ids=["role_finance", "role_data"],
            extra_permissions=["iam:delegate"],
            denied_permissions=["payments:*", "data:export"],
        )
        perms = static_permissions(agent, ROLES)
        assert "iam:delegate" in perms
        assert "data:query" in perms
        assert "payments:read" not in perms
        assert "payments:charge" not in perms
        assert "data:export" not in perms

    def test_subject_matching(self):
        agent = make_agent()
        assert subject_matches(policy(subject_type="any"), agent)
        assert subject_matches(policy(subject_type="team", subject_ids=["team_finance"]), agent)
        assert subject_matches(policy(subject_type="role", subject_ids=["role_finance"]), agent)
        assert subject_matches(policy(subject_type="agent", subject_ids=["agt_test"]), agent)
        assert subject_matches(policy(subject_type="environment", subject_ids=["production"]), agent)
        assert not subject_matches(policy(subject_type="team", subject_ids=["team_research"]), agent)
        assert not subject_matches(policy(subject_type="role", subject_ids=[]), agent)

    def test_potential_scopes_include_allow_policy_actions(self):
        agent = make_agent(
            role_ids=["role_research"],
            team_id="team_research",
            extra_permissions=["iam:delegate"],
            denied_permissions=["web:search"],
        )
        policies = [
            policy(
                id="pol_publish",
                effect="allow",
                actions=["reports:publish"],
                resources=["reports/*"],
                subject_type="team",
                subject_ids=["team_research"],
            ),
            policy(
                id="pol_finance_only",
                effect="allow",
                actions=["payments:approve"],
                subject_type="role",
                subject_ids=["role_finance"],
            ),
        ]
        scopes = potential_scopes(agent, ROLES, policies)
        assert "reports:publish" in scopes
        assert "iam:delegate" in scopes
        assert "web:search" not in scopes
        assert "payments:approve" not in scopes


class TestEvaluateAccess:
    def test_allow_by_role(self):
        result = evaluate_access(
            make_agent(), ROLES, [], ["payments:charge"], "payments:charge", "payments/vendor/acme", {"amount_usd": 50}
        )
        assert result["decision"] == "allow"
        assert result["allowed"] is True
        assert result["code"] == "allowed"
        assert "Finance Agent" in result["reason"]
        steps = {s["step"]: s for s in result["trace"]["steps"]}
        assert steps["token_scope"]["status"] == "pass"
        assert steps["entitlement"]["status"] == "pass"
        assert steps["decision"]["status"] == "allow"

    def test_default_deny_without_entitlement(self):
        result = evaluate_access(make_agent(), ROLES, [], ["deploy:prod"], "deploy:prod", "prod/api", {})
        assert result["decision"] == "deny"
        assert result["code"] in ("token_scope", "no_entitlement")
        # Even with token scope, there is no entitlement.
        result2 = evaluate_access(make_agent(), ROLES, [], ["deploy:prod"], "deploy:prod", "prod/api", {})
        assert result2["decision"] == "deny"

    def test_token_scope_is_enforced(self):
        result = evaluate_access(make_agent(), ROLES, [], ["payments:read"], "payments:charge", "payments/vendor/acme", {})
        assert result["decision"] == "deny"
        assert result["code"] == "token_scope"

    def test_inactive_agent_is_denied(self):
        result = evaluate_access(
            make_agent(status="suspended", status_reason="Paused"),
            ROLES,
            [],
            ["payments:charge"],
            "payments:charge",
            "payments/vendor/acme",
            {},
        )
        assert result["decision"] == "deny"
        assert result["code"] == "agent_inactive"

    def test_approval_gate_condition(self):
        gate = policy(conditions=[{"field": "amount_usd", "op": "gte", "value": 500}])
        small = evaluate_access(
            make_agent(), ROLES, [gate], ["payments:charge"], "payments:charge", "payments/vendor/acme", {"amount_usd": 100}
        )
        assert small["decision"] == "allow"
        large = evaluate_access(
            make_agent(), ROLES, [gate], ["payments:charge"], "payments:charge", "payments/vendor/acme", {"amount_usd": 750}
        )
        assert large["decision"] == "require_approval"
        assert large["trace"]["required_approval_policy_ids"] == ["pol_test"]

    def test_guardrail_fails_safe_when_context_missing(self):
        gate = policy(conditions=[{"field": "amount_usd", "op": "gte", "value": 500}])
        missing = evaluate_access(
            make_agent(), ROLES, [gate], ["payments:charge"], "payments:charge", "payments/vendor/acme", {}
        )
        assert missing["decision"] == "require_approval"
        assert "failed safe" in missing["reason"].lower() or "could not be evaluated" in missing["reason"].lower()
        deny = policy(effect="deny", actions=["data:export"], conditions=[{"field": "data_classification", "op": "in", "value": ["restricted"]}])
        agent = make_agent(role_ids=["role_data"])
        missing_deny = evaluate_access(agent, ROLES, [deny], ["data:export"], "data:export", "exports/x", {})
        assert missing_deny["decision"] == "deny"
        assert missing_deny["code"] == "policy_denied"
        safe = evaluate_access(agent, ROLES, [deny], ["data:export"], "data:export", "exports/x", {"data_classification": "internal"})
        assert safe["decision"] == "allow"

    def test_numeric_guardrail_fails_safe_for_non_finite_context_values(self):
        gate = policy(conditions=[{"field": "amount_usd", "op": "gte", "value": 500}])
        for poison in ("nan", "NaN", "-inf", "1e999", 10**400):
            result = evaluate_access(
                make_agent(), ROLES, [gate], ["payments:charge"], "payments:charge", "payments/vendor/acme", {"amount_usd": poison}
            )
            assert result["decision"] == "require_approval", f"poison value {poison!r} bypassed guardrail"
            assert result["allowed"] is False
            assert "failed safe" in result["reason"].lower() or "could not be evaluated" in result["reason"].lower()

    def test_deny_beats_approval(self):
        gate = policy(id="pol_gate", name="Gate", effect="require_approval")
        block = policy(id="pol_block", name="Block", effect="deny", actions=["payments:charge"])
        result = evaluate_access(make_agent(), ROLES, [gate, block], ["payments:charge"], "payments:charge", "*", {"amount_usd": 1000})
        assert result["decision"] == "deny"
        assert result["code"] == "policy_denied"

    def test_resource_patterns_apply(self):
        gate = policy(actions=["deploy:prod"], resources=["prod/*"], effect="require_approval")
        agent = make_agent(role_ids=["role_platform"])
        roles = {"role_platform": {"id": "role_platform", "name": "Platform Operator", "permissions": ["deploy:prod"]}}
        prod = evaluate_access(agent, roles, [gate], ["deploy:prod"], "deploy:prod", "prod/eu-db", {})
        staging = evaluate_access(agent, roles, [gate], ["deploy:prod"], "deploy:prod", "staging/eu-db", {})
        assert prod["decision"] == "require_approval"
        assert staging["decision"] == "allow"

    def test_allow_policy_grants_entitlement(self):
        allow = policy(
            id="pol_allow_publish",
            name="Research can publish",
            effect="allow",
            actions=["reports:publish"],
            resources=["reports/*"],
            subject_type="team",
            subject_ids=["team_research"],
        )
        agent = make_agent(role_ids=["role_research"], team_id="team_research")
        ok = evaluate_access(agent, ROLES, [allow], ["reports:publish"], "reports:publish", "reports/q4", {})
        wrong_resource = evaluate_access(agent, ROLES, [allow], ["reports:publish"], "reports:publish", "billing/q4", {})
        assert ok["decision"] == "allow"
        assert ok["trace"]["matched_policies"][0]["effect"] == "allow"
        assert wrong_resource["decision"] == "deny"

    def test_direct_deny_removes_role_grant(self):
        agent = make_agent(denied_permissions=["payments:charge"])
        result = evaluate_access(agent, ROLES, [], ["payments:charge"], "payments:charge", "payments/vendor/acme", {})
        assert result["decision"] == "deny"
        assert result["code"] == "no_entitlement"
        assert "direct deny" in result["reason"].lower()


class TestContext:
    def test_build_context_canonical_fields_cannot_be_spoofed(self):
        agent = make_agent()
        now = datetime(2026, 12, 19, 23, 30, tzinfo=timezone.utc)  # Saturday
        ctx = build_context(
            agent,
            {"env": "development", "weekday": "Mon", "hour_utc": 3, "amount_usd": 50, "risk_tier": "low"},
            team_name="Finance",
            now=now,
        )
        assert ctx["env"] == "production"
        assert ctx["environment"] == "production"
        assert ctx["weekday"] == "Sat"
        assert ctx["hour_utc"] == 23
        assert ctx["after_hours"] is True
        assert ctx["risk_tier"] == "high"
        assert ctx["team"] == "Finance"
        assert ctx["amount_usd"] == 50

    def test_context_binding_hash_is_stable_and_includes_delegation(self):
        a = context_binding_hash("agt_a", "payments:charge", "payments/vendor/x", {"b": 2, "a": 1})
        b = context_binding_hash("agt_a", "PAYMENTS:CHARGE", "payments/vendor/x", {"a": 1, "b": 2})
        assert a == b
        c = context_binding_hash("agt_a", "payments:charge", "payments/vendor/x", {"a": 1, "b": 2}, [{"sub": "agt_parent"}])
        assert c != a
        d = context_binding_hash("agt_b", "payments:charge", "payments/vendor/x", {"a": 1, "b": 2})
        assert d != a
