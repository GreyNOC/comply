# Policies & guardrails

Comply authorizes every agent action against a deterministic, explainable policy model. Roles and direct grants define what an agent is *entitled* to do; policies add context-aware allow rules and guardrails on top.

## Decision order

For every `POST /v1/authorize` request:

0. **Workspace lockdown** — if an administrator has engaged emergency lockdown, every request is denied with `workspace_locked_down` (with a `workspace_lockdown` trace step) before entitlements or approvals are considered. Token exchange and delegation return `423 workspace_locked_down` while locked.
1. **Token scope** — the bearer token must include the requested action (wildcards allowed in scopes).
2. **Agent status** — the agent must be `active`.
3. **Rate limit** — the agent must be within its per-minute authorization budget.
4. **Guardrails** — evaluate all enabled policies (deny, require_approval, allow) against action, resource, subject, and context.
   - Any matched **deny** → denied. Deny is final; approvals can never override it.
   - Any matched **require_approval** → paused for a human (or denied if no entitlement exists).
5. **Entitlement** — at least one of:
   - a role permission matched by the action,
   - a direct extra permission matched by the action,
   - an `allow` policy that matches action, resource, subject, **and** conditions.
   Direct denied permissions remove matching grants first.
6. **Default deny** — no entitlement means no access.

If several rules match, `deny` › `require_approval` › `allow` › default deny.

The decision response includes a `trace` with every step, effective grants, policy evaluations, and the reason. The same trace is stored in the audit log and rendered in the console.

## Policy schema

```json
{
  "name": "High-value payments need approval",
  "description": "Payments of $500 or more pause for a human reviewer.",
  "effect": "require_approval",
  "actions": ["payments:charge"],
  "resources": ["*"],
  "subject_type": "any",
  "subject_ids": [],
  "conditions": [
    { "field": "amount_usd", "op": "gte", "value": 500 }
  ],
  "enabled": true,
  "priority": 20
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `name` | string | Required, ≤ 120 chars, unique case-insensitively. |
| `description` | string | Optional, ≤ 600 chars. |
| `effect` | `allow` \| `require_approval` \| `deny` | Required. |
| `actions` | string[] | Required, non-empty. Patterns use `resource:action` syntax with `*` wildcards (e.g. `payments:charge`, `deploy:*`, `*:read`, `*`). Lowercased on save. |
| `resources` | string[] | Defaults to `["*"]`. Patterns like `prod/*`, `reports/q4/*`. Matching is case-insensitive. |
| `subject_type` | `any` \| `agent` \| `team` \| `role` \| `environment` | Who the policy applies to. |
| `subject_ids` | string[] | Empty for `any`; otherwise one or more existing IDs/environments. |
| `conditions` | object[] | Optional AND-list; see below. |
| `enabled` | boolean | Disabled policies are skipped. |
| `priority` | integer 1–1000 | Evaluation order for the trace; **does not** change precedence between effects. |

Admin-managed via `/api/policies` or the **Policies** page in the console. Built-in policies can be edited or disabled but not deleted.

## Pattern matching

- Only `*` is a wildcard. It matches any sequence of characters (including `:` and `/`).
- Matching is case-insensitive for both actions and resources.
- Bracket expressions and other glob syntax are treated literally (not `fnmatch` classes).
- Examples:
  - `payments:*` matches `payments:charge`, `payments:read`; does not match `paymentsx:charge`.
  - `*:read` matches `crm:read`, `payments:read`.
  - `prod/*` matches `prod/eu-db`, `prod/api/v2`; does not match `staging/prod/x`.
  - `*` matches everything.

Action validation accepts `*` alone or colon-separated segments made of lowercase letters, digits, `_`, `.`, `-`, and `*`. Resource patterns may be any printable string up to 240 characters.

## Subjects

- `any` — every agent.
- `agent` — only listed agent IDs.
- `team` — agents whose `team_id` is listed.
- `role` — agents holding any listed role ID.
- `environment` — agents whose `environment` is listed (`production`, `staging`, `development`).

Subject changes take effect on the next authorization request. Existing tokens remain scoped, but live policy evaluation uses the current agent, role, and policy records.

## Conditions

Each condition is `{ "field": "<snake_case>", "op": "<operator>", "value": <...> }`. All conditions in a policy must match (logical AND).

### Operators

| Operator | Meaning | Example value |
| --- | --- | --- |
| `eq` | equals | `"production"`, `500`, `true` |
| `neq` | does not equal | `"staging"` |
| `in` | is one of a list | `["restricted", "pii"]` |
| `not_in` | is not one of a list | `["development"]` |
| `gte`, `lte`, `gt`, `lt` | numeric comparisons | `500` |
| `contains` | substring, list membership, or key in object | `"@vendor"` or `"pii"` |
| `starts_with` | case-insensitive string prefix | `"partner."` |

Comparison notes:

- Booleans are kept distinct from numbers (`true` does not equal `1`).
- Numeric comparisons coerce numeric strings (`"501"` works); non-numeric values produce `unknown`.
- `eq`/`neq` compare numbers numerically and strings case-insensitively.
- `in`/`not_in` require a non-empty list of 1–50 scalar values.

### Server-verified context fields

These fields are always computed by Comply and cannot be overridden by the agent's request context:

| Field | Type | Value |
| --- | --- | --- |
| `agent_id` | string | Agent ID (`agt_…`) |
| `agent_name` | string | Display name |
| `env` / `environment` | enum | `production` \| `staging` \| `development` |
| `team_id` | string | Team ID |
| `team` | string | Team display name |
| `risk_tier` | enum | `low` \| `medium` \| `high` \| `critical` |
| `weekday` | enum | `Mon`, `Tue`, `Wed`, `Thu`, `Fri`, `Sat`, `Sun` (UTC) |
| `hour_utc` | number | 0–23 (UTC) |
| `after_hours` | boolean | True when hour < 8 or hour ≥ 18 UTC |
| `evaluated_at` | timestamp | ISO-8601 UTC |
| `delegated_by` | string | Present when the request used a delegated token |
| `delegation_chain` | string[] | Present when delegated |

### Tool-supplied context fields

The SDK auto-captures scalar function arguments (and small lists of scalars) when no explicit `context` is provided. Common fields in the demo:

- `amount_usd` (number)
- `currency` (string)
- `data_classification` (enum: `public`, `internal`, `confidential`, `restricted`, `pii`)
- `external_domain` (boolean)
- `vendor_risk` (enum: `low`, `medium`, `high`, `critical`)
- `order_id`, `invoice_id`, `customer`, `vendor`, `reason`, etc. for reviewer context.

You can use any custom snake_case field name in policies. Explicit `context={...}` or a callable replaces auto-capture.

## Fail-safe semantics for missing context

Condition evaluation is three-valued: `true`, `false`, or `unknown` (field missing, `null`, or a type mismatch such as a non-numeric value for `gte`).

For an AND-list:

- If any condition is `false` → overall `false`.
- Else if any condition is `unknown` → overall `unknown`.
- Else → `true`.

How effects handle those states:

| Effect | `true` | `false` | `unknown` |
| --- | --- | --- | --- |
| `deny` | **Applies (blocks)** | Does not apply | **Applies (fails safe)** |
| `require_approval` | **Applies (pauses)** | Does not apply | **Applies (fails safe)** |
| `allow` | Grants entitlement | Does not apply | Does not apply |

This means a guardrail cannot be bypassed by simply omitting a field. The trace marks failed-safe evaluations with `fail_safe: true` and explains that context could not be evaluated.

Example: the "Block restricted data exports" deny policy has `data_classification in [restricted, pii]`. Exporting with `data_classification="internal"` matches the action and scope, condition is `false`, so the guardrail does not apply and the role entitlement allows. Exporting without a classification yields `unknown`, so the guardrail applies and the export is denied with a fail-safe explanation.

## Entitlements and allow policies

Static entitlements:

```text
(union of role permissions + direct extra permissions)
  − any grant matching a direct denied permission
```

An enabled `allow` policy adds entitlement only when action, resource, subject, and conditions all match. Allow policies can therefore express scoped capabilities without editing roles — for example, letting the Research team publish reports while other teams cannot.

The agent's **potential scopes** (used to validate token requests when the agent asks for a subset) include static grants plus action patterns from enabled allow policies that target the agent. Requesting a scope not in potential scopes returns `403 scope_not_granted`.

Entitlement is always re-evaluated at authorization time. If a role or allow policy changes after a token was issued, the old token cannot exceed the new entitlement.

## Guardrail patterns

- **Hard stop:** `effect: deny`, action patterns, optional resource scope, conditions only when describing truly prohibited context.
- **Human gate:** `effect: require_approval` with amount/time/classification thresholds.
- **Scoped capability:** `effect: allow` with team/role subject, narrow action and resource patterns.

Use priorities to order how rules appear in the explanation trace and console list. They do not let an `allow` override a `deny`.

## Simulator

The console's simulator (and `POST /api/simulate`) runs the same pure policy engine with the selected agent's potential scopes and a read-only context. It:

- returns the decision, reason, full trace, evaluated context, and token scopes used;
- never executes tools, creates approvals, or writes audit events;
- marks the trace with `"simulation": true`.

## Validation summary

- Policy names are required and unique (case-insensitive).
- Action/resource lists must be non-empty and within pattern limits.
- Subject IDs must reference existing teams/roles/agents or valid environments.
- Conditions are validated on save: snake_case fields, supported operators, numeric values for numeric operators, list values for `in`/`not_in`, non-empty strings for `starts_with`.
- Priority must be an integer from 1 to 1000.
- Built-in policies cannot be deleted; disable them instead.
