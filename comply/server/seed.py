"""Workspace initialization and a realistic, fully-chained demo dataset."""

from __future__ import annotations

import json
import random
import sqlite3
from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from itertools import count
from typing import Any

from .audit import log_event
from .authz import build_context, context_binding_hash, match_pattern
from .db import set_meta, set_setting
from .security import api_key_prefix_from, hash_api_key, hash_password
from .util import canonical_json, iso, utcnow

DEMO_ACCOUNTS = [
    {
        "id": "usr_admin",
        "email": "admin@northstar.ai",
        "password": "comply-admin-demo",
        "name": "Maya Chen",
        "role": "admin",
        "title": "Head of AI Platform",
    },
    {
        "id": "usr_approver",
        "email": "approver@northstar.ai",
        "password": "comply-approver-demo",
        "name": "Jon Bell",
        "role": "approver",
        "title": "Security Review Lead",
    },
    {
        "id": "usr_viewer",
        "email": "viewer@northstar.ai",
        "password": "comply-viewer-demo",
        "name": "Priya Nair",
        "role": "viewer",
        "title": "Compliance Analyst",
    },
]

TEAM_TEMPLATES = [
    ("team_research", "Research", "Competitive intelligence, product research, and data analysis."),
    ("team_support", "Customer Ops", "Support automation, triage, and customer communications."),
    ("team_finance", "Finance", "Payments, billing operations, refunds, and ledger reconciliation."),
    ("team_platform", "Platform", "Deployments, infrastructure operations, and incident response."),
    ("team_growth", "Growth", "Outbound prospecting, lead research, and lifecycle campaigns."),
]

ROLE_TEMPLATES = [
    {
        "id": "role_research",
        "name": "Research Analyst",
        "description": "Researches the web, internal docs, and CRM; drafts reports for the product team.",
        "permissions": ["web:search", "docs:read", "crm:read", "datasets:read", "reports:read", "reports:write"],
    },
    {
        "id": "role_support",
        "name": "Support Copilot",
        "description": "Triages and replies to tickets, reads CRM context, and issues refunds under guardrails.",
        "permissions": [
            "tickets:read",
            "tickets:write",
            "tickets:reply",
            "crm:read",
            "docs:read",
            "refunds:read",
            "refunds:issue",
            "contacts:export",
        ],
    },
    {
        "id": "role_finance",
        "name": "Finance Agent",
        "description": "Handles invoices, payments, refunds, and ledger entries with human approval gates.",
        "permissions": [
            "invoices:read",
            "payments:read",
            "payments:charge",
            "refunds:issue",
            "ledger:read",
            "ledger:write",
            "reports:read",
        ],
    },
    {
        "id": "role_platform",
        "name": "Platform Operator",
        "description": "Operates staging and production deployments, logs, and incidents.",
        "permissions": [
            "deploy:read",
            "deploy:staging",
            "deploy:prod",
            "deploy:delete",
            "infra:read",
            "infra:delete",
            "logs:read",
            "incidents:write",
        ],
    },
    {
        "id": "role_data",
        "name": "Data Engineer",
        "description": "Queries and prepares datasets and exports data under classification guardrails.",
        "permissions": ["data:query", "data:export", "datasets:read", "datasets:write", "pipelines:run"],
    },
    {
        "id": "role_observer",
        "name": "Read-only Observer",
        "description": "Can read any resource and search the web, but cannot change state.",
        "permissions": ["*:read", "web:search"],
    },
]

DEMO_POLICIES = [
    {
        "id": "pol_prod_delete_block",
        "name": "Production deletes are prohibited",
        "description": "Hard stop: no agent may delete production infrastructure or deployments, even with approval.",
        "effect": "deny",
        "actions": ["deploy:delete", "infra:delete"],
        "resources": ["prod/*"],
        "subject_type": "any",
        "subject_ids": [],
        "conditions": [],
        "priority": 5,
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol_pii_export_block",
        "name": "Block restricted data exports",
        "description": "Prevents exporting restricted or PII-classified data. Missing classification fails closed, so callers must explicitly label exports as internal or public.",
        "effect": "deny",
        "actions": ["data:export"],
        "resources": ["*"],
        "subject_type": "any",
        "subject_ids": [],
        "conditions": [{"field": "data_classification", "op": "in", "value": ["restricted", "pii"]}],
        "priority": 10,
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol_support_export_block",
        "name": "Support cannot bulk-export contacts",
        "description": "Support Copilot carries contacts:export for legacy compatibility, but this guardrail blocks bulk exports.",
        "effect": "deny",
        "actions": ["contacts:export"],
        "resources": ["*"],
        "subject_type": "role",
        "subject_ids": ["role_support"],
        "conditions": [],
        "priority": 15,
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol_payment_approval",
        "name": "High-value payments need approval",
        "description": "Payments of $500 or more pause for a human reviewer before funds move.",
        "effect": "require_approval",
        "actions": ["payments:charge"],
        "resources": ["*"],
        "subject_type": "any",
        "subject_ids": [],
        "conditions": [{"field": "amount_usd", "op": "gte", "value": 500}],
        "priority": 20,
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol_refund_approval",
        "name": "Refunds over $250 need approval",
        "description": "Customer refunds of $250 or more require a reviewer to confirm the reason before money is returned.",
        "effect": "require_approval",
        "actions": ["refunds:issue"],
        "resources": ["*"],
        "subject_type": "any",
        "subject_ids": [],
        "conditions": [{"field": "amount_usd", "op": "gte", "value": 250}],
        "priority": 25,
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol_weekend_deploy_approval",
        "name": "Weekend production deploys need approval",
        "description": "Production deployments on Saturday or Sunday (UTC) need an on-call reviewer.",
        "effect": "require_approval",
        "actions": ["deploy:prod"],
        "resources": ["prod/*"],
        "subject_type": "any",
        "subject_ids": [],
        "conditions": [{"field": "weekday", "op": "in", "value": ["Sat", "Sun"]}],
        "priority": 30,
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol_external_email_approval",
        "name": "External email needs approval",
        "description": "Outbound email to an external domain needs a human check. Include external_domain in tool context; missing values fail safe.",
        "effect": "require_approval",
        "actions": ["email:send"],
        "resources": ["*"],
        "subject_type": "any",
        "subject_ids": [],
        "conditions": [{"field": "external_domain", "op": "eq", "value": True}],
        "priority": 35,
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol_research_publish_allow",
        "name": "Research team can publish reports",
        "description": "Grants the Research team a resource-scoped publish capability without changing its role.",
        "effect": "allow",
        "actions": ["reports:publish"],
        "resources": ["reports/*"],
        "subject_type": "team",
        "subject_ids": ["team_research"],
        "conditions": [],
        "priority": 100,
        "enabled": True,
        "builtin": True,
    },
]

# Deterministic keys used only by the local demo workspace.
DEMO_AGENT_KEYS = {
    "agt_research_scout": "cmp_sk_7e4a1b2c_research_scout_demo_4f9a2c7e1b6d",
    "agt_support_triage": "cmp_sk_9c2d3e4f_support_triage_demo_8a1b3c5d7e9f",
    "agt_finance_ops": "cmp_sk_5a6b7c8d_finance_ops_demo_2d4f6a8c0e1b",
    "agt_release_captain": "cmp_sk_1f2e3d4c_release_captain_demo_7b9d1f3a5c6e",
    "agt_atlas_analyst": "cmp_sk_8b9a0c1d_atlas_analyst_demo_3e5a7c9f1b2d",
    "agt_growth_sdr": "cmp_sk_3d4e5f6a_growth_sdr_demo_6c8e0a2c4f6b",
    "agt_web_worker": "cmp_sk_6c7b8a9f_web_worker_demo_1a3c5e7f9b0d",
}
DEMO_LEGACY_KEY = "cmp_sk_b4c5d6e7_legacy_crawler_demo_5f7a9c1e3b6d"

DEMO_AGENTS = [
    {
        "id": "agt_research_scout",
        "name": "Research Scout",
        "purpose": "Scans the web, internal docs, and CRM to brief the product team on competitors and customer signals.",
        "owner_name": "Maya Chen",
        "owner_email": "maya@northstar.ai",
        "team_id": "team_research",
        "environment": "production",
        "model": "claude-sonnet-4.5",
        "risk_tier": "low",
        "role_ids": ["role_research"],
        "extra_permissions": ["iam:delegate"],
        "denied_permissions": [],
        "max_token_ttl_seconds": 900,
        "rate_limit_per_min": 120,
        "status": "active",
        "status_reason": None,
        "token_version": 1,
    },
    {
        "id": "agt_support_triage",
        "name": "Support Triage",
        "purpose": "Reads incoming tickets, fetches CRM context, drafts replies, and escalates refunds that need review.",
        "owner_name": "Elena Ruiz",
        "owner_email": "elena@northstar.ai",
        "team_id": "team_support",
        "environment": "production",
        "model": "gpt-5.1-mini",
        "risk_tier": "medium",
        "role_ids": ["role_support"],
        "extra_permissions": [],
        "denied_permissions": [],
        "max_token_ttl_seconds": 600,
        "rate_limit_per_min": 120,
        "status": "active",
        "status_reason": None,
        "token_version": 1,
    },
    {
        "id": "agt_finance_ops",
        "name": "Finance Ops",
        "purpose": "Reconciles invoices, prepares ledger entries, and initiates vendor payments with approval gates above $500.",
        "owner_name": "Daniel Okafor",
        "owner_email": "daniel@northstar.ai",
        "team_id": "team_finance",
        "environment": "production",
        "model": "claude-sonnet-4.5",
        "risk_tier": "high",
        "role_ids": ["role_finance"],
        "extra_permissions": [],
        "denied_permissions": [],
        "max_token_ttl_seconds": 600,
        "rate_limit_per_min": 60,
        "status": "active",
        "status_reason": None,
        "token_version": 1,
    },
    {
        "id": "agt_release_captain",
        "name": "Release Captain",
        "purpose": "Promotes builds through staging to production, watches rollout health, and opens incidents when needed.",
        "owner_name": "Samir Patel",
        "owner_email": "samir@northstar.ai",
        "team_id": "team_platform",
        "environment": "production",
        "model": "gpt-5.1",
        "risk_tier": "high",
        "role_ids": ["role_platform"],
        "extra_permissions": [],
        "denied_permissions": [],
        "max_token_ttl_seconds": 600,
        "rate_limit_per_min": 60,
        "status": "active",
        "status_reason": None,
        "token_version": 1,
    },
    {
        "id": "agt_atlas_analyst",
        "name": "Atlas Analyst",
        "purpose": "Answers product questions from the warehouse, builds cohorts, and exports only internal or public datasets.",
        "owner_name": "Maya Chen",
        "owner_email": "maya@northstar.ai",
        "team_id": "team_research",
        "environment": "production",
        "model": "claude-opus-4.6",
        "risk_tier": "medium",
        "role_ids": ["role_data", "role_research"],
        "extra_permissions": ["iam:delegate"],
        "denied_permissions": [],
        "max_token_ttl_seconds": 900,
        "rate_limit_per_min": 90,
        "status": "active",
        "status_reason": None,
        "token_version": 1,
    },
    {
        "id": "agt_growth_sdr",
        "name": "Growth SDR",
        "purpose": "Researches target accounts, drafts personalized outbound, and sends email after external-recipient review.",
        "owner_name": "Nadia Osei",
        "owner_email": "nadia@northstar.ai",
        "team_id": "team_growth",
        "environment": "production",
        "model": "gpt-5.1-mini",
        "risk_tier": "medium",
        "role_ids": ["role_research"],
        "extra_permissions": ["email:send"],
        "denied_permissions": [],
        "max_token_ttl_seconds": 900,
        "rate_limit_per_min": 90,
        "status": "active",
        "status_reason": None,
        "token_version": 1,
    },
    {
        "id": "agt_web_worker",
        "name": "Web Fetch Worker",
        "purpose": "Narrow sub-agent that fetches and summarizes public pages for Research Scout using delegated tokens only.",
        "owner_name": "Maya Chen",
        "owner_email": "maya@northstar.ai",
        "team_id": "team_research",
        "environment": "production",
        "model": "gpt-5-nano",
        "risk_tier": "low",
        "role_ids": ["role_research"],
        "extra_permissions": [],
        "denied_permissions": [],
        "max_token_ttl_seconds": 300,
        "rate_limit_per_min": 180,
        "status": "active",
        "status_reason": None,
        "token_version": 1,
    },
    {
        "id": "agt_legacy_crawler",
        "name": "Legacy Crawler",
        "purpose": "Legacy staging crawler kept for benchmark replay; paused after an outbound traffic anomaly.",
        "owner_name": "Maya Chen",
        "owner_email": "maya@northstar.ai",
        "team_id": "team_research",
        "environment": "staging",
        "model": "llama-4-scout",
        "risk_tier": "high",
        "role_ids": ["role_research", "role_observer"],
        "extra_permissions": [],
        "denied_permissions": ["reports:write"],
        "max_token_ttl_seconds": 900,
        "rate_limit_per_min": 120,
        "status": "suspended",
        "status_reason": "Anomalous outbound request volume — paused pending owner review.",
        "token_version": 2,
    },
    {
        "id": "agt_contract_reviewer",
        "name": "Contract Reviewer",
        "purpose": "Pilot agent that extracted renewal terms from vendor contracts. Decommissioned after the pilot.",
        "owner_name": "Daniel Okafor",
        "owner_email": "daniel@northstar.ai",
        "team_id": "team_finance",
        "environment": "staging",
        "model": "claude-sonnet-4.5",
        "risk_tier": "high",
        "role_ids": ["role_finance"],
        "extra_permissions": [],
        "denied_permissions": [],
        "max_token_ttl_seconds": 900,
        "rate_limit_per_min": 60,
        "status": "revoked",
        "status_reason": "Pilot ended — decommissioned and credentials revoked.",
        "token_version": 2,
    },
]


def _policy_by_id() -> dict[str, dict[str, Any]]:
    return {policy["id"]: policy for policy in DEMO_POLICIES}


def _role_by_id() -> dict[str, dict[str, Any]]:
    return {role["id"]: role for role in ROLE_TEMPLATES}


def _team_names() -> dict[str, str]:
    return {team_id: name for team_id, name, _ in TEAM_TEMPLATES}


def _mk_eval(policy: dict[str, Any], *, result: str = "true") -> dict[str, Any]:
    conditions = []
    for condition in policy.get("conditions", []):
        conditions.append(
            {
                "field": condition["field"],
                "op": condition["op"],
                "value": condition["value"],
                "result": result,
            }
        )
    return {
        "policy_id": policy["id"],
        "policy_name": policy["name"],
        "effect": policy["effect"],
        "action_match": True,
        "resource_match": True,
        "subject_match": True,
        "condition_state": result if policy.get("conditions") else "true",
        "conditions": conditions,
        "matched": True,
        "fail_safe": False,
    }


def _seed_trace(
    *,
    decision: str,
    reason: str,
    effective_grants: list[str],
    token_ok: bool = True,
    token_detail: str | None = None,
    entitlement_ok: bool = True,
    entitlement_detail: str = "",
    grant_details: list[dict[str, Any]] | None = None,
    guardrail_status: str = "clear",
    guardrail_detail: str = "No deny or approval guardrails triggered.",
    evaluations: list[dict[str, Any]] | None = None,
    matched_policies: list[dict[str, Any]] | None = None,
    approval_status: str | None = None,
    approval_detail: str | None = None,
    approval_id: str | None = None,
    expires_at: str | None = None,
    approval_record: dict[str, Any] | None = None,
    delegation: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if token_detail is None:
        token_detail = "Token includes the requested action scope." if token_ok else "Token does not include the requested action scope."
    if approval_status is None:
        if decision == "require_approval":
            approval_status = "required"
            approval_detail = approval_detail or "Waiting for a human reviewer."
        else:
            approval_status = "not_required"
            approval_detail = approval_detail or "No human approval required."
    approval_step: dict[str, Any] = {
        "step": "approval",
        "label": "Human approval",
        "status": approval_status,
        "detail": approval_detail,
    }
    if approval_id:
        approval_step["approval_id"] = approval_id
    if expires_at:
        approval_step["expires_at"] = expires_at
    trace = {
        "steps": [
            {"step": "token_scope", "label": "Token scope", "status": "pass" if token_ok else "fail", "detail": token_detail},
            {"step": "agent_status", "label": "Agent status", "status": "pass", "detail": "Agent is active."},
            {
                "step": "entitlement",
                "label": "Entitlement",
                "status": "pass" if entitlement_ok else "fail",
                "detail": entitlement_detail,
                "matched_grants": grant_details or [],
            },
            {
                "step": "guardrails",
                "label": "Guardrails",
                "status": guardrail_status,
                "detail": guardrail_detail,
                "evaluations": evaluations or [],
            },
            approval_step,
            {"step": "decision", "label": "Decision", "status": decision, "detail": reason},
        ],
        "matched_policies": matched_policies or [],
        "effective_grants": sorted(effective_grants),
    }
    required_ids = [p["id"] for p in (matched_policies or []) if p.get("effect") == "require_approval"]
    if required_ids:
        trace["required_approval_policy_ids"] = required_ids
    if approval_record:
        trace["approval_record"] = approval_record
    if delegation:
        trace["delegation"] = delegation
    return trace


@dataclass
class SeedApproval:
    id: str
    agent_id: str
    action: str
    resource: str
    client_context: dict[str, Any]
    policy_id: str
    status: str
    requested_at: datetime
    expires_at: datetime
    decided_at: datetime | None = None
    decided_by: str | None = None
    decided_by_id: str | None = None
    decision_note: str = ""
    consumed_at: datetime | None = None
    consumed_request_id: str | None = None


def _build_scenarios() -> list[dict[str, Any]]:
    return [
        # Research Scout
        {"w": 9, "agent": "agt_research_scout", "action": "web:search", "resource": "web/search", "kind": "allow"},
        {"w": 5, "agent": "agt_research_scout", "action": "docs:read", "resource": "docs/product/handbook", "kind": "allow"},
        {"w": 5, "agent": "agt_research_scout", "action": "crm:read", "resource": "crm/accounts", "kind": "allow"},
        {
            "w": 3,
            "agent": "agt_research_scout",
            "action": "reports:publish",
            "resource": "reports/q4-competitor-brief",
            "kind": "allow_policy",
            "policy_id": "pol_research_publish_allow",
        },
        {"w": 1, "agent": "agt_research_scout", "action": "contacts:export", "resource": "contacts/all", "kind": "token_deny"},
        # Support Triage
        {"w": 9, "agent": "agt_support_triage", "action": "tickets:read", "resource": "tickets/queue", "kind": "allow"},
        {"w": 7, "agent": "agt_support_triage", "action": "tickets:reply", "resource": "tickets/T-4821", "kind": "allow"},
        {"w": 4, "agent": "agt_support_triage", "action": "crm:read", "resource": "crm/customers/cus_441", "kind": "allow"},
        {
            "w": 3,
            "agent": "agt_support_triage",
            "action": "refunds:issue",
            "resource": "refunds/order/ORD-88120",
            "context": {"amount_usd": 180, "currency": "USD"},
            "kind": "allow",
        },
        {
            "w": 2,
            "agent": "agt_support_triage",
            "action": "contacts:export",
            "resource": "contacts/all",
            "kind": "deny_policy",
            "policy_id": "pol_support_export_block",
        },
        # Finance Ops
        {"w": 6, "agent": "agt_finance_ops", "action": "payments:read", "resource": "payments/ledger", "kind": "allow"},
        {"w": 6, "agent": "agt_finance_ops", "action": "invoices:read", "resource": "invoices/INV-2041", "kind": "allow"},
        {"w": 4, "agent": "agt_finance_ops", "action": "ledger:write", "resource": "ledger/entries", "kind": "allow"},
        {
            "w": 4,
            "agent": "agt_finance_ops",
            "action": "payments:charge",
            "resource": "payments/vendor/cloudsmith",
            "context": {"amount_usd": 240, "currency": "USD"},
            "kind": "allow",
        },
        # Release Captain
        {"w": 6, "agent": "agt_release_captain", "action": "deploy:staging", "resource": "staging/api", "kind": "allow"},
        {
            "w": 4,
            "agent": "agt_release_captain",
            "action": "deploy:prod",
            "resource": "prod/api-gateway",
            "kind": "allow",
            "weekdays_only": True,
        },
        {"w": 5, "agent": "agt_release_captain", "action": "logs:read", "resource": "logs/api-gateway", "kind": "allow"},
        {
            "w": 2,
            "agent": "agt_release_captain",
            "action": "deploy:delete",
            "resource": "prod/legacy-db",
            "kind": "deny_policy",
            "policy_id": "pol_prod_delete_block",
        },
        # Atlas Analyst
        {"w": 7, "agent": "agt_atlas_analyst", "action": "data:query", "resource": "warehouse/events", "kind": "allow"},
        {
            "w": 4,
            "agent": "agt_atlas_analyst",
            "action": "data:export",
            "resource": "exports/q4-cohort",
            "context": {"data_classification": "internal"},
            "kind": "allow",
        },
        {
            "w": 2,
            "agent": "agt_atlas_analyst",
            "action": "data:export",
            "resource": "exports/q4-cohort",
            "context": {"data_classification": "restricted"},
            "kind": "deny_policy",
            "policy_id": "pol_pii_export_block",
        },
        {"w": 5, "agent": "agt_atlas_analyst", "action": "datasets:read", "resource": "datasets/customer_health", "kind": "allow"},
        # Growth SDR
        {"w": 5, "agent": "agt_growth_sdr", "action": "web:search", "resource": "web/search", "kind": "allow"},
        {"w": 4, "agent": "agt_growth_sdr", "action": "crm:read", "resource": "crm/leads", "kind": "allow"},
        {
            "w": 3,
            "agent": "agt_growth_sdr",
            "action": "email:send",
            "resource": "email/outbound",
            "context": {"external_domain": False},
            "kind": "allow",
            "weekdays_only": True,
        },
        {"w": 1, "agent": "agt_growth_sdr", "action": "contacts:export", "resource": "contacts/all", "kind": "token_deny"},
        # Web Fetch Worker (delegated by Research Scout)
        {
            "w": 5,
            "agent": "agt_web_worker",
            "action": "web:search",
            "resource": "web/page/competitor-pricing",
            "kind": "allow",
            "delegated": True,
        },
        {
            "w": 3,
            "agent": "agt_web_worker",
            "action": "docs:read",
            "resource": "docs/public/whitepaper",
            "kind": "allow",
            "delegated": True,
        },
    ]


def _make_authz_event(
    *,
    agents_by_id: dict[str, dict[str, Any]],
    roles_by_id: dict[str, dict[str, Any]],
    policies_by_id: dict[str, dict[str, Any]],
    team_names: dict[str, str],
    scenario: dict[str, Any],
    ts: datetime,
    request_id: str,
) -> dict[str, Any]:
    agent = agents_by_id[scenario["agent"]]
    action = scenario["action"]
    resource = scenario["resource"]
    client_context = dict(scenario.get("context") or {})
    roles = [roles_by_id[r] for r in agent["role_ids"] if r in roles_by_id]
    effective = sorted({p for role in roles for p in role["permissions"]} | set(agent["extra_permissions"]))
    context = build_context(agent, client_context, team_name=team_names.get(agent["team_id"]), now=ts, source="api")
    delegation = (
        [{"sub": "agt_research_scout", "agent_name": "Research Scout"}] if scenario.get("delegated") else None
    )
    if delegation:
        context["delegation_chain"] = ["agt_research_scout"]
        context["delegated_by"] = "agt_research_scout"

    matching_role = None
    matching_pattern = None
    for role in roles:
        for permission in role["permissions"]:
            if match_pattern(permission, action):
                matching_role = role["name"]
                matching_pattern = permission
                break
        if matching_role:
            break
    matching_extra = next((p for p in agent["extra_permissions"] if match_pattern(p, action)), None)
    labels: list[str] = []
    if matching_role:
        labels.append(matching_role)
    if matching_extra:
        labels.append("Direct grant")
    grant_details = [{"pattern": matching_pattern or matching_extra, "sources": labels}] if labels else []

    kind = scenario["kind"]
    if kind == "token_deny":
        reason = f"Token scope does not include '{action}'."
        trace = _seed_trace(
            decision="deny",
            reason=reason,
            effective_grants=effective,
            token_ok=False,
            token_detail=reason,
            entitlement_ok=False,
            entitlement_detail=f"No role, direct grant, or allow policy entitles this agent to '{action}'.",
            delegation=delegation,
        )
        decision = "deny"
    elif kind == "deny_policy":
        policy = policies_by_id[scenario["policy_id"]]
        reason = f"Blocked by policy: '{policy['name']}'."
        trace = _seed_trace(
            decision="deny",
            reason=reason,
            effective_grants=effective,
            entitlement_detail=f"Granted by role/direct grant ({', '.join(labels) or 'assigned role'}).",
            grant_details=grant_details,
            guardrail_status="blocked",
            guardrail_detail=reason,
            evaluations=[_mk_eval(policy)],
            matched_policies=[{"id": policy["id"], "name": policy["name"], "effect": policy["effect"], "fail_safe": False}],
            delegation=delegation,
        )
        decision = "deny"
    elif kind == "allow_policy":
        policy = policies_by_id[scenario["policy_id"]]
        reason = f"Allowed by allow policy '{policy['name']}'."
        trace = _seed_trace(
            decision="allow",
            reason=reason,
            effective_grants=effective,
            entitlement_detail=f"Granted by allow policy '{policy['name']}'.",
            grant_details=[{"pattern": policy["name"], "sources": ["Allow policy"]}],
            matched_policies=[{"id": policy["id"], "name": policy["name"], "effect": "allow", "fail_safe": False}],
            delegation=delegation,
        )
        decision = "allow"
    else:
        source_label = f"role {matching_role}" if matching_role else "direct grant"
        reason = f"Allowed by {source_label}."
        trace = _seed_trace(
            decision="allow",
            reason=reason,
            effective_grants=effective,
            entitlement_detail=f"Granted by role/direct grant ({', '.join(labels) or source_label}).",
            grant_details=grant_details,
            delegation=delegation,
        )
        decision = "allow"

    return {
        "ts": iso(ts),
        "event_type": f"authz.{decision}",
        "actor_type": "agent",
        "actor_id": agent["id"],
        "actor_name": agent["name"],
        "agent_id": agent["id"],
        "action": action,
        "resource": resource,
        "decision": decision,
        "reason": reason,
        "context": context,
        "trace": trace,
        "request_id": request_id,
    }


def _approval_specs(now: datetime) -> list[SeedApproval]:
    return [
        SeedApproval(
            id="apr_seed_hist_01",
            agent_id="agt_support_triage",
            action="refunds:issue",
            resource="refunds/order/ORD-87991",
            client_context={"amount_usd": 320, "currency": "USD", "order_id": "ORD-87991", "customer": "Brightline Goods", "reason": "Duplicate charge"},
            policy_id="pol_refund_approval",
            status="approved",
            requested_at=now - timedelta(days=1, hours=3, minutes=2),
            expires_at=now - timedelta(days=1, hours=2, minutes=47),
            # expires_at is requested_at + 15 minutes (the workspace approval TTL)
            decided_at=now - timedelta(days=1, hours=3) + timedelta(minutes=4),
            decided_by="Jon Bell",
            decided_by_id="usr_approver",
            decision_note="Verified duplicate charge in Stripe.",
            consumed_at=now - timedelta(days=1, hours=3) + timedelta(minutes=5),
            consumed_request_id="req_seed_hist_01_allow",
        ),
        SeedApproval(
            id="apr_seed_hist_02",
            agent_id="agt_growth_sdr",
            action="email:send",
            resource="email/outbound",
            client_context={"external_domain": True, "recipient_domain": "unknown-domain.io", "recipient": "partners@unknown-domain.io"},
            policy_id="pol_external_email_approval",
            status="denied",
            requested_at=now - timedelta(days=2, hours=1, minutes=5),
            expires_at=now - timedelta(days=2, minutes=50),
            decided_at=now - timedelta(days=2, hours=1) + timedelta(minutes=6),
            decided_by="Maya Chen",
            decided_by_id="usr_admin",
            decision_note="Recipient domain is not on the approved vendor list.",
        ),
        SeedApproval(
            id="apr_seed_hist_03",
            agent_id="agt_finance_ops",
            action="payments:charge",
            resource="payments/vendor/northwind-cloud",
            client_context={"amount_usd": 2400, "currency": "USD", "vendor": "Northwind Cloud", "po_number": "PO-4471"},
            policy_id="pol_payment_approval",
            status="approved",
            requested_at=now - timedelta(days=3, hours=4, minutes=9),
            expires_at=now - timedelta(days=3, hours=3, minutes=54),
            decided_at=now - timedelta(days=3, hours=4) + timedelta(minutes=8),
            decided_by="Jon Bell",
            decided_by_id="usr_approver",
            decision_note="PO #4471 confirmed against the Q4 budget.",
            consumed_at=now - timedelta(days=3, hours=4) + timedelta(minutes=9),
            consumed_request_id="req_seed_hist_03_allow",
        ),
        SeedApproval(
            id="apr_seed_hist_04",
            agent_id="agt_support_triage",
            action="refunds:issue",
            resource="refunds/order/ORD-87002",
            client_context={"amount_usd": 280, "currency": "USD", "order_id": "ORD-87002", "customer": "Linden Supply"},
            policy_id="pol_refund_approval",
            status="expired",
            requested_at=now - timedelta(days=5, hours=1, minutes=12),
            expires_at=now - timedelta(days=5, hours=1, minutes=12) + timedelta(minutes=15),
        ),
        SeedApproval(
            id="apr_seed_pending_payment",
            agent_id="agt_finance_ops",
            action="payments:charge",
            resource="payments/vendor/northwind-cloud",
            client_context={"amount_usd": 1250, "currency": "USD", "vendor": "Northwind Cloud", "invoice_id": "INV-2041"},
            policy_id="pol_payment_approval",
            status="pending",
            requested_at=now - timedelta(minutes=2),
            expires_at=now + timedelta(minutes=13),
        ),
        SeedApproval(
            id="apr_seed_pending_refund",
            agent_id="agt_support_triage",
            action="refunds:issue",
            resource="refunds/order/ORD-88213",
            client_context={
                "amount_usd": 420,
                "currency": "USD",
                "order_id": "ORD-88213",
                "customer": "Halcyon Retail",
                "reason": "Duplicate shipment",
            },
            policy_id="pol_refund_approval",
            status="pending",
            requested_at=now - timedelta(seconds=65),
            expires_at=now + timedelta(minutes=14),
        ),
    ]


def init_workspace(
    conn: sqlite3.Connection,
    *,
    admin_email: str,
    admin_name: str,
    admin_password: str,
    workspace_name: str,
) -> dict[str, Any]:
    """Create a clean, non-demo workspace with an admin, role templates, and a default team."""
    now = utcnow()
    now_ts = iso(now)
    set_setting(conn, "workspace_name", workspace_name)
    set_meta(conn, "demo_seeded", "0")
    set_meta(conn, "initialized_at", now_ts)
    # A default team keeps the "register your first agent" onboarding path productive.
    conn.execute(
        "INSERT INTO teams(id, name, description) VALUES (?, ?, ?)",
        ("team_core", "Core", "Default team for your first agents. Add more teams in Settings."),
    )
    for role in ROLE_TEMPLATES:
        conn.execute(
            "INSERT INTO roles(id, name, description, permissions, builtin, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)",
            (role["id"], role["name"], role["description"], json.dumps(role["permissions"]), now_ts, now_ts),
        )
    email = admin_email.strip().lower()
    password_hash = hash_password(admin_password)
    conn.execute(
        "INSERT INTO users(id, email, name, role, title, password_hash, created_at) VALUES (?, ?, ?, 'admin', 'Workspace Admin', ?, ?)",
        ("usr_admin", email, admin_name.strip(), password_hash, now_ts),
    )
    log_event(
        conn,
        event_type="workspace.initialized",
        actor_type="system",
        actor_id="system",
        actor_name="Comply",
        action="workspace:init",
        resource="workspace",
        decision="initialized",
        reason=f"Initialized workspace '{workspace_name}' with a clean security baseline",
        context={"workspace_name": workspace_name, "admin_email": email, "default_team": "Core"},
        ts=now_ts,
    )
    return {"id": "usr_admin", "email": email, "name": admin_name.strip(), "role": "admin", "title": "Workspace Admin"}


def seed_demo(db: Any, *, workspace_name: str = "Northstar Labs") -> bool:
    """Populate the database with the Northstar Labs demo workspace.

    Returns True when data was created, False when the database already had users.
    """
    with db.tx() as conn:
        existing_users = int(conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"])
        if existing_users:
            return False
        now = utcnow()
        now_ts = iso(now)
        rng = random.Random(20261217)
        set_setting(conn, "workspace_name", workspace_name)
        set_setting(conn, "approval_ttl_minutes", "15")
        set_setting(conn, "default_token_ttl_minutes", "15")
        set_setting(conn, "max_token_ttl_minutes", "60")
        set_meta(conn, "demo_seeded", "1")
        set_meta(conn, "initialized_at", now_ts)

        # Users
        users_created = iso(now - timedelta(days=15))
        for account in DEMO_ACCOUNTS:
            conn.execute(
                "INSERT INTO users(id, email, name, role, title, password_hash, created_at, last_login_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    account["id"],
                    account["email"],
                    account["name"],
                    account["role"],
                    account["title"],
                    hash_password(account["password"]),
                    users_created,
                    iso(now - timedelta(hours=2)),
                ),
            )

        # Teams
        for team_id, name, description in TEAM_TEMPLATES:
            conn.execute(
                "INSERT INTO teams(id, name, description) VALUES (?, ?, ?)",
                (team_id, name, description),
            )

        # Roles
        roles_created = iso(now - timedelta(days=15))
        for role in ROLE_TEMPLATES:
            conn.execute(
                "INSERT INTO roles(id, name, description, permissions, builtin, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)",
                (role["id"], role["name"], role["description"], json.dumps(role["permissions"]), roles_created, roles_created),
            )

        # Agents
        agents_by_id: dict[str, dict[str, Any]] = {}
        agent_created_times: dict[str, datetime] = {}
        for index, agent in enumerate(DEMO_AGENTS):
            created = now - timedelta(days=14) + timedelta(hours=index)
            agent_created_times[agent["id"]] = created
            agents_by_id[agent["id"]] = {**agent, "created_at": iso(created), "updated_at": iso(created)}
            if agent["id"] in DEMO_AGENT_KEYS:
                key = DEMO_AGENT_KEYS[agent["id"]]
            elif agent["id"] == "agt_legacy_crawler":
                key = DEMO_LEGACY_KEY
            else:
                key = None
            prefix = api_key_prefix_from(key) if key else None
            key_hash = hash_api_key(key) if key else None
            conn.execute(
                """
                INSERT INTO agents (
                    id, name, purpose, owner_name, owner_email, team_id, environment, model, risk_tier,
                    status, status_reason, role_ids, extra_permissions, denied_permissions,
                    max_token_ttl_seconds, rate_limit_per_min, api_key_prefix, api_key_hash,
                    api_key_rotated_at, token_version, created_at, updated_at, last_seen_at, created_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'usr_admin')
                """,
                (
                    agent["id"],
                    agent["name"],
                    agent["purpose"],
                    agent["owner_name"],
                    agent["owner_email"],
                    agent["team_id"],
                    agent["environment"],
                    agent["model"],
                    agent["risk_tier"],
                    agent["status"],
                    agent["status_reason"],
                    json.dumps(agent["role_ids"]),
                    json.dumps(agent["extra_permissions"]),
                    json.dumps(agent["denied_permissions"]),
                    agent["max_token_ttl_seconds"],
                    agent["rate_limit_per_min"],
                    prefix,
                    key_hash,
                    iso(created) if key else None,
                    agent["token_version"],
                    iso(created),
                    iso(created),
                ),
            )

        # Policies
        for index, policy in enumerate(DEMO_POLICIES):
            created = now - timedelta(days=13) + timedelta(hours=index)
            conn.execute(
                """
                INSERT INTO policies (
                    id, name, description, effect, actions, resources, subject_type, subject_ids,
                    conditions, enabled, priority, builtin, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    policy["id"],
                    policy["name"],
                    policy["description"],
                    policy["effect"],
                    json.dumps(policy["actions"]),
                    json.dumps(policy["resources"]),
                    policy["subject_type"],
                    json.dumps(policy["subject_ids"]),
                    json.dumps(policy["conditions"]),
                    1 if policy["enabled"] else 0,
                    policy["priority"],
                    1,
                    iso(created),
                    iso(created),
                ),
            )

        policies_by_id = _policy_by_id()
        roles_by_id = _role_by_id()
        team_names = _team_names()
        timeline: list[dict[str, Any]] = []
        order_counter = count()

        def add_event(event: dict[str, Any]) -> None:
            event["_order"] = next(order_counter)
            timeline.append(event)

        # Setup audit events
        for agent in DEMO_AGENTS:
            created = agent_created_times[agent["id"]]
            add_event(
                {
                    "ts": iso(created),
                    "event_type": "agent.created",
                    "actor_type": "human",
                    "actor_id": "usr_admin",
                    "actor_name": "Maya Chen",
                    "agent_id": agent["id"],
                    "action": "agent:create",
                    "resource": agent["id"],
                    "decision": "created",
                    "reason": f"Registered agent '{agent['name']}'",
                    "context": {
                        "name": agent["name"],
                        "team_id": agent["team_id"],
                        "environment": agent["environment"],
                        "risk_tier": agent["risk_tier"],
                        "role_ids": agent["role_ids"],
                    },
                    "trace": None,
                    "request_id": None,
                }
            )
        for index, policy in enumerate(DEMO_POLICIES):
            created = now - timedelta(days=13) + timedelta(hours=index)
            add_event(
                {
                    "ts": iso(created),
                    "event_type": "policy.created",
                    "actor_type": "human",
                    "actor_id": "usr_admin",
                    "actor_name": "Maya Chen",
                    "agent_id": None,
                    "action": "policy:create",
                    "resource": policy["id"],
                    "decision": "created",
                    "reason": f"Created {policy['effect'].replace('_', ' ')} policy '{policy['name']}'",
                    "context": {k: v for k, v in policy.items() if k not in ("builtin",)},
                    "trace": None,
                    "request_id": None,
                }
            )

        # Agent lifecycle events for suspended / revoked demo agents
        suspended_at = now - timedelta(days=2, hours=2, minutes=14)
        add_event(
            {
                "ts": iso(suspended_at),
                "event_type": "agent.suspended",
                "actor_type": "human",
                "actor_id": "usr_admin",
                "actor_name": "Maya Chen",
                "agent_id": "agt_legacy_crawler",
                "action": "agent:suspend",
                "resource": "agt_legacy_crawler",
                "decision": "suspended",
                "reason": "Anomalous outbound request volume — paused pending owner review.",
                "context": {
                    "previous_status": "active",
                    "new_status": "suspended",
                    "reason": "Anomalous outbound request volume — paused pending owner review.",
                },
                "trace": None,
                "request_id": None,
            }
        )
        revoked_at = now - timedelta(days=3, hours=4, minutes=20)
        add_event(
            {
                "ts": iso(revoked_at),
                "event_type": "agent.revoked",
                "actor_type": "human",
                "actor_id": "usr_admin",
                "actor_name": "Maya Chen",
                "agent_id": "agt_contract_reviewer",
                "action": "agent:revoke",
                "resource": "agt_contract_reviewer",
                "decision": "revoked",
                "reason": "Pilot ended — decommissioned and credentials revoked.",
                "context": {
                    "previous_status": "active",
                    "new_status": "revoked",
                    "reason": "Pilot ended — decommissioned and credentials revoked.",
                },
                "trace": None,
                "request_id": None,
            }
        )

        # Random authorization decisions over the past seven days
        scenarios = _build_scenarios()
        day_counts = [13, 17, 15, 20, 17, 21, 10]
        req_counter = count(1)
        for day_index, events_for_day in enumerate(day_counts):
            day_date = (now - timedelta(days=6 - day_index)).date()
            day_start = datetime.combine(day_date, time.min, tzinfo=timezone.utc)
            if day_index == 6:
                upper = now - timedelta(seconds=25)
                lower = max(day_start, now - timedelta(hours=10))
                if upper <= lower:
                    lower = upper - timedelta(minutes=3)
                span = max(1.0, (upper - lower).total_seconds())
                pick = lambda: lower + timedelta(seconds=rng.uniform(0, span))  # noqa: E731
            else:
                day_end = day_start + timedelta(days=1) - timedelta(seconds=5)
                span = (day_end - day_start).total_seconds()
                pick = lambda: day_start + timedelta(seconds=rng.uniform(0, span))  # noqa: E731

            for _ in range(events_for_day):
                ts = pick()
                eligible = [
                    scenario
                    for scenario in scenarios
                    if not scenario.get("weekdays_only") or ts.weekday() < 5
                ]
                # Avoid delegating to the worker outside plausible working hours only lightly; keep it varied.
                scenario = rng.choices(eligible, weights=[s["w"] for s in eligible], k=1)[0]
                request_id = f"req_seed_{next(req_counter):04d}"
                authz_event = _make_authz_event(
                    agents_by_id=agents_by_id,
                    roles_by_id=roles_by_id,
                    policies_by_id=policies_by_id,
                    team_names=team_names,
                    scenario=scenario,
                    ts=ts,
                    request_id=request_id,
                )
                add_event(authz_event)
                if authz_event["decision"] == "allow":
                    duration_ms = round(rng.uniform(38, 860), 1)
                    delta_seconds = rng.uniform(0.8, 4.0)
                    exec_ts = ts + timedelta(seconds=delta_seconds)
                    if exec_ts > now - timedelta(seconds=2):
                        exec_ts = max(ts, now - timedelta(seconds=2))
                    failed = rng.random() < 0.05
                    agent = agents_by_id[scenario["agent"]]
                    error_text = "upstream timeout after 8s" if failed else None
                    add_event(
                        {
                            "ts": iso(exec_ts),
                            "event_type": "execution.failed" if failed else "execution.completed",
                            "actor_type": "agent",
                            "actor_id": agent["id"],
                            "actor_name": agent["name"],
                            "agent_id": agent["id"],
                            "action": authz_event["action"],
                            "resource": authz_event["resource"],
                            "decision": "error" if failed else "success",
                            "reason": f"Tool failed: {error_text}" if failed else f"Tool executed in {duration_ms:.1f} ms",
                            "context": {
                                "duration_ms": duration_ms,
                                "error": error_text,
                                "authorization_request_id": request_id,
                            },
                            "trace": None,
                            "request_id": request_id,
                        }
                    )

        # Recent blocked attempts so the dashboard always reflects live guardrail pressure
        for scenario, when in (
            (
                {
                    "agent": "agt_atlas_analyst",
                    "action": "data:export",
                    "resource": "exports/customer-pii",
                    "context": {"data_classification": "restricted"},
                    "kind": "deny_policy",
                    "policy_id": "pol_pii_export_block",
                },
                now - timedelta(minutes=41),
            ),
            (
                {
                    "agent": "agt_release_captain",
                    "action": "deploy:delete",
                    "resource": "prod/legacy-db",
                    "kind": "deny_policy",
                    "policy_id": "pol_prod_delete_block",
                },
                now - timedelta(minutes=18),
            ),
        ):
            add_event(
                _make_authz_event(
                    agents_by_id=agents_by_id,
                    roles_by_id=roles_by_id,
                    policies_by_id=policies_by_id,
                    team_names=team_names,
                    scenario=scenario,
                    ts=when,
                    request_id=f"req_seed_recent_{next(req_counter):04d}",
                )
            )

        # Historical activity for the suspended / revoked agents while they were active
        for scenario, when in (
            ({"w": 1, "agent": "agt_legacy_crawler", "action": "web:search", "resource": "web/search", "kind": "allow"}, now - timedelta(days=4, hours=6)),
            ({"w": 1, "agent": "agt_legacy_crawler", "action": "docs:read", "resource": "docs/product/handbook", "kind": "allow"}, now - timedelta(days=3, hours=5)),
            ({"w": 1, "agent": "agt_contract_reviewer", "action": "invoices:read", "resource": "invoices/INV-1980", "kind": "allow"}, now - timedelta(days=6, hours=4)),
            ({"w": 1, "agent": "agt_contract_reviewer", "action": "payments:read", "resource": "payments/ledger", "kind": "allow"}, now - timedelta(days=4, hours=8)),
        ):
            req_id = f"req_seed_hist_{next(req_counter):04d}"
            event = _make_authz_event(
                agents_by_id=agents_by_id,
                roles_by_id=roles_by_id,
                policies_by_id=policies_by_id,
                team_names=team_names,
                scenario=scenario,
                ts=when,
                request_id=req_id,
            )
            add_event(event)
            duration_ms = round(rng.uniform(50, 400), 1)
            add_event(
                {
                    "ts": iso(when + timedelta(seconds=2)),
                    "event_type": "execution.completed",
                    "actor_type": "agent",
                    "actor_id": scenario["agent"],
                    "actor_name": agents_by_id[scenario["agent"]]["name"],
                    "agent_id": scenario["agent"],
                    "action": scenario["action"],
                    "resource": scenario["resource"],
                    "decision": "success",
                    "reason": f"Tool executed in {duration_ms:.1f} ms",
                    "context": {"duration_ms": duration_ms, "error": None, "authorization_request_id": req_id},
                    "trace": None,
                    "request_id": req_id,
                }
            )

        # Approvals (pending, approved/consumed, denied, expired) + their audit trail
        approval_specs = _approval_specs(now)
        for spec in approval_specs:
            agent = agents_by_id[spec.agent_id]
            policy = policies_by_id[spec.policy_id]
            roles = [roles_by_id[r] for r in agent["role_ids"] if r in roles_by_id]
            effective = sorted({p for role in roles for p in role["permissions"]} | set(agent["extra_permissions"]))
            matching_role = next(
                (role["name"] for role in roles if any(match_pattern(p, spec.action) for p in role["permissions"])),
                None,
            )
            evaluated_context = build_context(
                agent,
                spec.client_context,
                team_name=team_names.get(agent["team_id"]),
                now=spec.requested_at,
                source="api",
            )
            binding = context_binding_hash(spec.agent_id, spec.action, spec.resource, spec.client_context)
            conn.execute(
                """
                INSERT INTO approvals (
                    id, agent_id, action, resource, context, context_hash, reason, policy_ids, status,
                    requested_at, expires_at, decided_at, decided_by, decision_note, consumed_at, consumed_request_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    spec.id,
                    spec.agent_id,
                    spec.action,
                    spec.resource,
                    canonical_json(evaluated_context),
                    binding,
                    f"Human approval required by: '{policy['name']}'.",
                    json.dumps([policy["id"]]),
                    spec.status,
                    iso(spec.requested_at),
                    iso(spec.expires_at),
                    iso(spec.decided_at) if spec.decided_at else None,
                    spec.decided_by,
                    spec.decision_note or None,
                    iso(spec.consumed_at) if spec.consumed_at else None,
                    spec.consumed_request_id,
                ),
            )
            policy_match = {
                "id": policy["id"],
                "name": policy["name"],
                "effect": policy["effect"],
                "fail_safe": False,
            }
            grant_details = [
                {
                    "pattern": next(
                        (p for role in roles for p in role["permissions"] if match_pattern(p, spec.action)),
                        spec.action,
                    ),
                    "sources": [matching_role] if matching_role else ["Direct grant"],
                }
            ]
            req_reason = f"Human approval required by: '{policy['name']}'."
            req_trace = _seed_trace(
                decision="require_approval",
                reason=req_reason,
                effective_grants=effective,
                entitlement_detail=f"Granted by role/direct grant ({matching_role or 'assigned role'}).",
                grant_details=grant_details,
                guardrail_status="approval_required",
                guardrail_detail=req_reason,
                evaluations=[_mk_eval(policy)],
                matched_policies=[policy_match],
                approval_status="required",
                approval_detail=f"Waiting for human approval ({spec.id}).",
                approval_id=spec.id,
                expires_at=iso(spec.expires_at),
            )
            req_id = f"{spec.id}_request"
            add_event(
                {
                    "ts": iso(spec.requested_at),
                    "event_type": "authz.require_approval",
                    "actor_type": "agent",
                    "actor_id": agent["id"],
                    "actor_name": agent["name"],
                    "agent_id": agent["id"],
                    "action": spec.action,
                    "resource": spec.resource,
                    "decision": "require_approval",
                    "reason": req_reason,
                    "context": evaluated_context,
                    "trace": req_trace,
                    "request_id": req_id,
                }
            )
            if spec.status == "approved" and spec.decided_at:
                decision_reason = f"Approved by {spec.decided_by}"
                if spec.decision_note:
                    decision_reason += f": {spec.decision_note}"
                add_event(
                    {
                        "ts": iso(spec.decided_at),
                        "event_type": "approval.approved",
                        "actor_type": "human",
                        "actor_id": spec.decided_by_id or "usr_approver",
                        "actor_name": spec.decided_by or "Jon Bell",
                        "agent_id": agent["id"],
                        "action": "approval:approve",
                        "resource": spec.resource,
                        "decision": "approved",
                        "reason": decision_reason,
                        "context": {
                            "approval_id": spec.id,
                            "action": spec.action,
                            "request_context": evaluated_context,
                            "note": spec.decision_note,
                            "expires_at": iso(spec.expires_at),
                        },
                        "trace": None,
                        "request_id": None,
                    }
                )
                if spec.consumed_at and spec.consumed_request_id:
                    allow_reason = f"Approved by {spec.decided_by} and authorized for {agent['name']}."
                    allow_trace = _seed_trace(
                        decision="allow",
                        reason=allow_reason,
                        effective_grants=effective,
                        entitlement_detail=f"Granted by role/direct grant ({matching_role or 'assigned role'}).",
                        grant_details=grant_details,
                        guardrail_status="approval_required",
                        guardrail_detail=req_reason,
                        evaluations=[_mk_eval(policy)],
                        matched_policies=[policy_match],
                        approval_status="pass",
                        approval_detail=f"Approved by {spec.decided_by}. Note: {spec.decision_note}",
                        approval_id=spec.id,
                        approval_record={
                            "id": spec.id,
                            "decided_by": spec.decided_by,
                            "decided_at": iso(spec.decided_at),
                            "decision_note": spec.decision_note,
                        },
                    )
                    add_event(
                        {
                            "ts": iso(spec.consumed_at),
                            "event_type": "authz.allow",
                            "actor_type": "agent",
                            "actor_id": agent["id"],
                            "actor_name": agent["name"],
                            "agent_id": agent["id"],
                            "action": spec.action,
                            "resource": spec.resource,
                            "decision": "allow",
                            "reason": allow_reason,
                            "context": evaluated_context,
                            "trace": allow_trace,
                            "request_id": spec.consumed_request_id,
                        }
                    )
                    duration_ms = round(rng.uniform(120, 640), 1)
                    add_event(
                        {
                            "ts": iso(spec.consumed_at + timedelta(seconds=1)),
                            "event_type": "execution.completed",
                            "actor_type": "agent",
                            "actor_id": agent["id"],
                            "actor_name": agent["name"],
                            "agent_id": agent["id"],
                            "action": spec.action,
                            "resource": spec.resource,
                            "decision": "success",
                            "reason": f"Tool executed in {duration_ms:.1f} ms",
                            "context": {
                                "duration_ms": duration_ms,
                                "error": None,
                                "authorization_request_id": spec.consumed_request_id,
                            },
                            "trace": None,
                            "request_id": spec.consumed_request_id,
                        }
                    )
            elif spec.status == "denied" and spec.decided_at:
                decision_reason = f"Denied by {spec.decided_by}"
                if spec.decision_note:
                    decision_reason += f": {spec.decision_note}"
                add_event(
                    {
                        "ts": iso(spec.decided_at),
                        "event_type": "approval.denied",
                        "actor_type": "human",
                        "actor_id": spec.decided_by_id or "usr_admin",
                        "actor_name": spec.decided_by or "Maya Chen",
                        "agent_id": agent["id"],
                        "action": "approval:deny",
                        "resource": spec.resource,
                        "decision": "denied",
                        "reason": decision_reason,
                        "context": {
                            "approval_id": spec.id,
                            "action": spec.action,
                            "request_context": evaluated_context,
                            "note": spec.decision_note,
                            "expires_at": iso(spec.expires_at),
                        },
                        "trace": None,
                        "request_id": None,
                    }
                )

        # A couple of token lifecycle events for audit variety
        research = agents_by_id["agt_research_scout"]
        add_event(
            {
                "ts": iso(now - timedelta(hours=2, minutes=5)),
                "event_type": "token.issued",
                "actor_type": "agent",
                "actor_id": "agt_research_scout",
                "actor_name": "Research Scout",
                "agent_id": "agt_research_scout",
                "action": "auth:token",
                "resource": "agt_research_scout",
                "decision": "allow",
                "reason": "Issued short-lived token (7 scope(s), 900s)",
                "context": {
                    "scopes": ["crm:read", "datasets:read", "docs:read", "iam:delegate", "reports:read", "reports:write", "web:search"],
                    "ttl_seconds": 900,
                    "purpose": "agent-sdk",
                    "jti": "tok_seed_research_001",
                },
                "trace": None,
                "request_id": None,
            }
        )
        add_event(
            {
                "ts": iso(now - timedelta(minutes=47)),
                "event_type": "token.delegated",
                "actor_type": "agent",
                "actor_id": "agt_research_scout",
                "actor_name": "Research Scout",
                "agent_id": "agt_web_worker",
                "action": "auth:delegate",
                "resource": "agt_web_worker",
                "decision": "allow",
                "reason": "Issued delegated token for Web Fetch Worker (2 scope(s), 300s)",
                "context": {
                    "scopes": ["docs:read", "web:search"],
                    "ttl_seconds": 300,
                    "purpose": "Fetch competitor pricing pages",
                    "jti": "tok_seed_delegated_001",
                    "act": [{"sub": research["id"], "agent_name": research["name"]}],
                },
                "trace": None,
                "request_id": None,
            }
        )

        # Chain and insert the timeline in chronological order.
        timeline.sort(key=lambda event: (event["ts"], event["_order"]))
        for event in timeline:
            log_event(
                conn,
                event_type=event["event_type"],
                actor_type=event["actor_type"],
                actor_id=event.get("actor_id"),
                actor_name=event.get("actor_name"),
                agent_id=event.get("agent_id"),
                action=event.get("action"),
                resource=event.get("resource"),
                decision=event.get("decision"),
                reason=event.get("reason"),
                context=event.get("context"),
                trace=event.get("trace"),
                request_id=event.get("request_id"),
                ts=event["ts"],
            )

        # Last-seen timestamps derived from activity (with explicit values for inactive agents)
        rows = conn.execute(
            "SELECT agent_id, MAX(ts) AS last_ts FROM audit_events WHERE agent_id IS NOT NULL GROUP BY agent_id"
        ).fetchall()
        last_seen = {row["agent_id"]: row["last_ts"] for row in rows}
        last_seen["agt_legacy_crawler"] = iso(suspended_at)
        last_seen["agt_contract_reviewer"] = iso(now - timedelta(days=5, hours=2))
        for agent in DEMO_AGENTS:
            conn.execute(
                "UPDATE agents SET last_seen_at = ? WHERE id = ?",
                (last_seen.get(agent["id"]) or iso(now - timedelta(hours=6)), agent["id"]),
            )
            if agent["status"] == "suspended":
                conn.execute("UPDATE agents SET updated_at = ? WHERE id = ?", (iso(suspended_at), agent["id"]))
            elif agent["status"] == "revoked":
                conn.execute("UPDATE agents SET updated_at = ? WHERE id = ?", (iso(revoked_at), agent["id"]))

        return True


def demo_accounts_public() -> list[dict[str, str]]:
    """Demo credentials shown on the login page only when demo mode is active."""
    return [
        {
            "name": account["name"],
            "email": account["email"],
            "password": account["password"],
            "role": account["role"],
            "title": account["title"],
        }
        for account in DEMO_ACCOUNTS
    ]
