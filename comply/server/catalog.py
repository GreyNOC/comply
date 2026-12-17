"""Static reference data used by validation, the console, and documentation."""

from __future__ import annotations

from .authz import VALID_ENVIRONMENTS, VALID_RISK_TIERS, VALID_SUBJECT_TYPES, VALID_WEEKDAYS

PERMISSION_CATALOG = [
    {
        "group": "Research & knowledge",
        "permissions": [
            {"action": "web:search", "label": "Search the web"},
            {"action": "docs:read", "label": "Read internal docs"},
            {"action": "docs:write", "label": "Edit internal docs"},
            {"action": "reports:read", "label": "Read reports"},
            {"action": "reports:write", "label": "Draft reports"},
            {"action": "reports:publish", "label": "Publish reports"},
        ],
    },
    {
        "group": "CRM & support",
        "permissions": [
            {"action": "crm:read", "label": "Read CRM records"},
            {"action": "crm:write", "label": "Update CRM records"},
            {"action": "contacts:export", "label": "Bulk export contacts"},
            {"action": "tickets:read", "label": "Read support tickets"},
            {"action": "tickets:write", "label": "Update support tickets"},
            {"action": "tickets:reply", "label": "Reply to customers"},
            {"action": "refunds:read", "label": "View refunds"},
            {"action": "refunds:issue", "label": "Issue refunds"},
        ],
    },
    {
        "group": "Finance",
        "permissions": [
            {"action": "invoices:read", "label": "Read invoices"},
            {"action": "payments:read", "label": "View payments"},
            {"action": "payments:charge", "label": "Charge a payment method"},
            {"action": "ledger:read", "label": "Read the ledger"},
            {"action": "ledger:write", "label": "Post ledger entries"},
        ],
    },
    {
        "group": "Data",
        "permissions": [
            {"action": "data:query", "label": "Run data queries"},
            {"action": "data:export", "label": "Export datasets"},
            {"action": "datasets:read", "label": "Read datasets"},
            {"action": "datasets:write", "label": "Write datasets"},
            {"action": "pipelines:run", "label": "Run pipelines"},
        ],
    },
    {
        "group": "Engineering & operations",
        "permissions": [
            {"action": "deploy:read", "label": "View deployments"},
            {"action": "deploy:staging", "label": "Deploy to staging"},
            {"action": "deploy:prod", "label": "Deploy to production"},
            {"action": "deploy:delete", "label": "Delete deployments"},
            {"action": "infra:read", "label": "Inspect infrastructure"},
            {"action": "infra:delete", "label": "Delete infrastructure"},
            {"action": "logs:read", "label": "Read logs"},
            {"action": "incidents:write", "label": "Manage incidents"},
        ],
    },
    {
        "group": "Communications",
        "permissions": [
            {"action": "email:send", "label": "Send email"},
        ],
    },
    {
        "group": "Platform & identity",
        "permissions": [
            {"action": "secrets:read", "label": "Read secrets"},
            {"action": "iam:delegate", "label": "Delegate scoped credentials"},
        ],
    },
]

CONDITION_FIELDS = [
    {
        "field": "amount_usd",
        "label": "Amount (USD)",
        "type": "number",
        "hint": "Transaction, refund, or invoice amount",
    },
    {
        "field": "currency",
        "label": "Currency",
        "type": "string",
        "hint": "ISO currency code, e.g. USD",
    },
    {
        "field": "data_classification",
        "label": "Data classification",
        "type": "enum",
        "values": ["public", "internal", "confidential", "restricted", "pii"],
        "hint": "Classify exported data; missing values fail guardrails safe",
    },
    {
        "field": "external_domain",
        "label": "External recipient",
        "type": "boolean",
        "hint": "True when an email leaves the company domain",
    },
    {
        "field": "vendor_risk",
        "label": "Vendor risk",
        "type": "enum",
        "values": ["low", "medium", "high", "critical"],
    },
    {
        "field": "weekday",
        "label": "Weekday (UTC)",
        "type": "enum",
        "values": list(VALID_WEEKDAYS),
        "hint": "Computed by Comply: Mon, Tue, Wed, Thu, Fri, Sat, Sun",
    },
    {
        "field": "hour_utc",
        "label": "Hour (UTC)",
        "type": "number",
        "hint": "Computed by Comply: 0–23",
    },
    {
        "field": "after_hours",
        "label": "After hours (UTC)",
        "type": "boolean",
        "hint": "Computed by Comply: before 08:00 or from 18:00 UTC",
    },
    {
        "field": "env",
        "label": "Agent environment",
        "type": "enum",
        "values": list(VALID_ENVIRONMENTS),
        "hint": "Computed by Comply from the agent record",
    },
    {
        "field": "risk_tier",
        "label": "Agent risk tier",
        "type": "enum",
        "values": list(VALID_RISK_TIERS),
        "hint": "Computed by Comply from the agent record",
    },
    {
        "field": "team_id",
        "label": "Team ID",
        "type": "string",
        "hint": "Computed by Comply from the agent record",
    },
]

CONDITION_OPS = [
    {"op": "eq", "label": "equals"},
    {"op": "neq", "label": "does not equal"},
    {"op": "in", "label": "is one of"},
    {"op": "not_in", "label": "is not one of"},
    {"op": "gte", "label": "is at least"},
    {"op": "lte", "label": "is at most"},
    {"op": "gt", "label": "is greater than"},
    {"op": "lt", "label": "is less than"},
    {"op": "contains", "label": "contains"},
    {"op": "starts_with", "label": "starts with"},
]

ENVIRONMENT_OPTIONS = [
    {"value": "production", "label": "Production"},
    {"value": "staging", "label": "Staging"},
    {"value": "development", "label": "Development"},
]

RISK_OPTIONS = [
    {"value": "low", "label": "Low"},
    {"value": "medium", "label": "Medium"},
    {"value": "high", "label": "High"},
    {"value": "critical", "label": "Critical"},
]

SUBJECT_TYPE_OPTIONS = [
    {"value": "any", "label": "Any agent"},
    {"value": "team", "label": "Agents in selected teams"},
    {"value": "role", "label": "Agents with selected roles"},
    {"value": "agent", "label": "Specific agents"},
    {"value": "environment", "label": "Agents in selected environments"},
]

VALID_SUBJECT_TYPE_VALUES = VALID_SUBJECT_TYPES


def catalog_actions() -> list[str]:
    return [item["action"] for group in PERMISSION_CATALOG for item in group["permissions"]]
