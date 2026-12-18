"""Comply policy engine.

Decision model
--------------
1. The agent must be active and the bearer token must carry the action scope.
2. Entitlement: a role permission, direct extra permission, or matching enabled
   ``allow`` policy must grant the action. Otherwise access is denied by default.
3. Guardrails: enabled ``deny`` policies override everything; enabled
   ``require_approval`` policies pause the action for a human reviewer.
4. Guardrails fail safe: if a matched guardrail's condition cannot be evaluated
   because context is missing, the guardrail applies rather than being skipped.

Policy precedence: deny > require_approval > allow > default deny.
"""

from __future__ import annotations

import math
import re
from datetime import datetime
from functools import lru_cache
from typing import Any

from .util import canonical_json, ok_json_safe, sha256_hex, utcnow

VALID_EFFECTS = ("allow", "deny", "require_approval")
VALID_SUBJECT_TYPES = ("any", "agent", "team", "role", "environment")
VALID_ENVIRONMENTS = ("production", "staging", "development")
VALID_RISK_TIERS = ("low", "medium", "high", "critical")
VALID_OPS = ("eq", "neq", "in", "not_in", "gt", "gte", "lt", "lte", "contains", "starts_with")
VALID_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")

ACTION_PATTERN_RE = re.compile(r"^(?:\*|[a-z0-9_.*-]+(?::[a-z0-9_.*-]+)+)$")
FIELD_RE = re.compile(r"^[a-z_][a-z0-9_]*$")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

TRI_TRUE = "true"
TRI_FALSE = "false"
TRI_UNKNOWN = "unknown"

_ACTION_LABELS = {
    "token_scope": "Token scope",
    "agent_status": "Agent status",
    "entitlement": "Entitlement",
    "guardrails": "Guardrails",
    "approval": "Human approval",
    "decision": "Decision",
}


# ---------------------------------------------------------------------------
# Pattern matching & validation
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1024)
def _compile_pattern(pattern: str) -> re.Pattern[str]:
    parts = [re.escape(part) for part in str(pattern).lower().split("*")]
    return re.compile("^" + ".*".join(parts) + "$", re.IGNORECASE | re.DOTALL)


def match_pattern(pattern: str, value: str) -> bool:
    """Match with ``*`` as the only wildcard. Matching is case-insensitive."""
    return bool(_compile_pattern(str(pattern)).match(str(value)))


def matches_any(patterns: list[str] | tuple[str, ...], value: str) -> bool:
    return any(match_pattern(pattern, value) for pattern in patterns)


def normalize_action(value: Any) -> str:
    return str(value).strip().lower()


def validate_action_pattern(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("Action patterns must be strings")
    normalized = value.strip().lower()
    if not normalized or len(normalized) > 80 or not ACTION_PATTERN_RE.match(normalized):
        raise ValueError(
            f"Invalid action pattern '{value}'. Use resource:action (for example payments:charge), "
            "a wildcard such as deploy:* or *:read, or *."
        )
    return normalized


def validate_resource_pattern(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("Resource patterns must be strings")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 240:
        raise ValueError("Resource patterns must be between 1 and 240 characters")
    if CONTROL_CHARS_RE.search(cleaned):
        raise ValueError("Resource patterns cannot contain control characters")
    return cleaned


def normalize_action_list(values: Any, *, field: str = "actions", limit: int = 25) -> list[str]:
    if not isinstance(values, list) or not values:
        raise ValueError(f"{field} must contain at least one pattern")
    if len(values) > limit:
        raise ValueError(f"{field} may contain at most {limit} patterns")
    out: list[str] = []
    for value in values:
        normalized = validate_action_pattern(value)
        if normalized not in out:
            out.append(normalized)
    return out


def normalize_resource_list(values: Any, *, field: str = "resources", limit: int = 25) -> list[str]:
    if values is None:
        return ["*"]
    if not isinstance(values, list) or not values:
        raise ValueError(f"{field} must contain at least one pattern")
    if len(values) > limit:
        raise ValueError(f"{field} may contain at most {limit} patterns")
    out: list[str] = []
    for value in values:
        normalized = validate_resource_pattern(value)
        if normalized not in out:
            out.append(normalized)
    return out


def _numeric_value(value: Any, field: str) -> int | float:
    if isinstance(value, bool) or value is None:
        raise ValueError(f"{field} must be a number")
    if isinstance(value, (int, float)):
        number = value
    elif isinstance(value, str):
        try:
            number = float(value.strip())
        except ValueError as exc:
            raise ValueError(f"{field} must be a number") from exc
    else:
        raise ValueError(f"{field} must be a number")
    if number != number or number in (float("inf"), float("-inf")):
        raise ValueError(f"{field} must be a finite number")
    if isinstance(number, float) and number.is_integer():
        return int(number)
    return number


def _validate_scalar(value: Any, field: str) -> Any:
    if value is None or isinstance(value, (dict, list)):
        raise ValueError(f"{field} must be a string, number, or boolean")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"{field} must be a finite number")
    return value


def validate_condition(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("Each condition must be an object")
    field = str(raw.get("field", "")).strip().lower()
    if not FIELD_RE.match(field) or len(field) > 60:
        raise ValueError("Condition field must be snake_case (for example amount_usd)")
    op = str(raw.get("op", "")).strip().lower()
    if op not in VALID_OPS:
        raise ValueError(f"Condition operator must be one of: {', '.join(VALID_OPS)}")
    value = raw.get("value")
    if op in ("in", "not_in"):
        if not isinstance(value, list) or not (1 <= len(value) <= 50):
            raise ValueError(f"'{op}' needs a list with 1 to 50 values")
        cleaned: list[Any] = []
        for item in value:
            if item is None or isinstance(item, (list, dict)):
                raise ValueError(f"'{op}' values must be strings, numbers, or booleans")
            if isinstance(item, float) and not math.isfinite(item):
                raise ValueError(f"'{op}' values must be finite numbers")
            cleaned.append(item)
        value = cleaned
    elif op in ("gt", "gte", "lt", "lte"):
        value = _numeric_value(value, f"Condition '{field}' value")
    elif op == "starts_with":
        if not isinstance(value, str) or not value:
            raise ValueError("'starts_with' needs a non-empty string")
        value = value.strip()
        if not value:
            raise ValueError("'starts_with' needs a non-empty string")
    else:
        value = _validate_scalar(value, f"Condition '{field}' value")
    return {"field": field, "op": op, "value": value}


def normalize_conditions(raw: Any, *, limit: int = 12) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("conditions must be a list")
    if len(raw) > limit:
        raise ValueError(f"A policy may have at most {limit} conditions")
    return [validate_condition(item) for item in raw]


# ---------------------------------------------------------------------------
# Condition evaluation (three-valued logic)
# ---------------------------------------------------------------------------


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            number = float(value)
        except (OverflowError, ValueError):
            return None
    elif isinstance(value, str):
        try:
            number = float(value.strip())
        except ValueError:
            return None
    else:
        return None
    return number if math.isfinite(number) else None


def _equal(actual: Any, expected: Any) -> bool:
    if isinstance(actual, bool) or isinstance(expected, bool):
        return isinstance(actual, bool) and isinstance(expected, bool) and actual == expected
    a_num, e_num = _as_number(actual), _as_number(expected)
    if a_num is not None and e_num is not None:
        return a_num == e_num
    if isinstance(actual, (list, tuple)) and isinstance(expected, (list, tuple)):
        return list(actual) == list(expected)
    return str(actual).strip().lower() == str(expected).strip().lower()


def eval_condition(condition: dict[str, Any], context: dict[str, Any]) -> tuple[str, str]:
    """Return ``(state, note)`` where state is true, false, or unknown."""
    field = condition.get("field")
    op = condition.get("op")
    expected = condition.get("value")
    if not field or field not in context or context[field] is None:
        return TRI_UNKNOWN, f"Context field '{field}' is missing"
    actual = context[field]

    if op == "eq":
        return (TRI_TRUE if _equal(actual, expected) else TRI_FALSE), ""
    if op == "neq":
        return (TRI_TRUE if not _equal(actual, expected) else TRI_FALSE), ""
    if op in ("in", "not_in"):
        if not isinstance(expected, list):
            return TRI_UNKNOWN, "Invalid list value"
        found = any(_equal(actual, item) for item in expected)
        if op == "not_in":
            found = not found
        return (TRI_TRUE if found else TRI_FALSE), ""
    if op in ("gt", "gte", "lt", "lte"):
        actual_num = _as_number(actual)
        expected_num = _as_number(expected)
        if actual_num is None or expected_num is None:
            return TRI_UNKNOWN, f"Context field '{field}' is not numeric"
        if op == "gt":
            result = actual_num > expected_num
        elif op == "gte":
            result = actual_num >= expected_num
        elif op == "lt":
            result = actual_num < expected_num
        else:
            result = actual_num <= expected_num
        return (TRI_TRUE if result else TRI_FALSE), ""
    if op == "contains":
        if isinstance(actual, str):
            if not isinstance(expected, str):
                return TRI_UNKNOWN, f"Context field '{field}' cannot contain that value"
            result = expected.lower() in actual.lower()
        elif isinstance(actual, (list, tuple)):
            result = any(_equal(item, expected) for item in actual)
        elif isinstance(actual, dict):
            result = str(expected) in actual
        else:
            return TRI_UNKNOWN, f"Context field '{field}' cannot be searched"
        return (TRI_TRUE if result else TRI_FALSE), ""
    if op == "starts_with":
        if not isinstance(actual, str):
            return TRI_UNKNOWN, f"Context field '{field}' is not a string"
        result = actual.lower().startswith(str(expected).lower())
        return (TRI_TRUE if result else TRI_FALSE), ""
    return TRI_UNKNOWN, f"Unsupported operator '{op}'"


def eval_conditions(conditions: list[dict[str, Any]], context: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    """Evaluate an AND-list of conditions with fail-safe unknown handling."""
    if not conditions:
        return TRI_TRUE, []
    details: list[dict[str, Any]] = []
    saw_false = False
    saw_unknown = False
    for condition in conditions:
        state, note = eval_condition(condition, context)
        if state == TRI_FALSE:
            saw_false = True
        elif state == TRI_UNKNOWN:
            saw_unknown = True
        detail: dict[str, Any] = {
            "field": condition.get("field"),
            "op": condition.get("op"),
            "value": condition.get("value"),
            "result": state,
        }
        if note:
            detail["note"] = note
        details.append(detail)
    if saw_false:
        return TRI_FALSE, details
    if saw_unknown:
        return TRI_UNKNOWN, details
    return TRI_TRUE, details


# ---------------------------------------------------------------------------
# Entitlements
# ---------------------------------------------------------------------------


def roles_map(roles: dict[str, dict[str, Any]] | list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    if isinstance(roles, dict):
        return roles
    return {role["id"]: role for role in roles}


def static_grant_sources(
    agent: dict[str, Any],
    roles: dict[str, dict[str, Any]] | list[dict[str, Any]],
) -> tuple[dict[str, list[str]], list[str]]:
    """Return active permission patterns with their sources, plus denied patterns."""
    by_id = roles_map(roles)
    sources: dict[str, list[str]] = {}
    for role_id in agent.get("role_ids", []):
        role = by_id.get(role_id)
        if not role:
            continue
        for permission in role.get("permissions", []):
            pattern = normalize_action(permission)
            if pattern:
                sources.setdefault(pattern, []).append(role.get("name") or role_id)
    for permission in agent.get("extra_permissions", []):
        pattern = normalize_action(permission)
        if pattern:
            sources.setdefault(pattern, []).append("Direct grant")
    denied = [normalize_action(pattern) for pattern in agent.get("denied_permissions", [])]
    active = {
        pattern: labels
        for pattern, labels in sources.items()
        if not any(match_pattern(deny, pattern) for deny in denied)
    }
    return active, denied


def static_permissions(agent: dict[str, Any], roles: dict[str, dict[str, Any]] | list[dict[str, Any]]) -> list[str]:
    active, _ = static_grant_sources(agent, roles)
    return sorted(active)


def potential_scopes(
    agent: dict[str, Any],
    roles: dict[str, dict[str, Any]] | list[dict[str, Any]],
    policies: list[dict[str, Any]],
) -> list[str]:
    """All action patterns this agent could ever hold a token for.

    Includes static grants and action patterns of enabled allow policies that
    target the agent. Static ``allow`` policies therefore work with token
    exchange without weakening live authorization.
    """
    active, denied = static_grant_sources(agent, roles)
    scopes: set[str] = set(active.keys())
    role_ids = agent.get("role_ids", [])
    for policy in policies:
        if not policy.get("enabled", True) or policy.get("effect") != "allow":
            continue
        if not subject_matches(policy, agent, role_ids):
            continue
        for action in policy.get("actions", []):
            pattern = normalize_action(action)
            if pattern and not any(match_pattern(deny, pattern) for deny in denied):
                scopes.add(pattern)
    return sorted(scopes)


def scope_covered_by(requested_scope: str, potential_scopes_list: list[str]) -> bool:
    requested = normalize_action(requested_scope)
    if not requested:
        return False
    if "*" in requested:
        return any(pattern == requested or pattern == "*" for pattern in potential_scopes_list)
    return matches_any(potential_scopes_list, requested)


# ---------------------------------------------------------------------------
# Policy evaluation
# ---------------------------------------------------------------------------


def subject_matches(policy: dict[str, Any], agent: dict[str, Any], role_ids: list[str] | None = None) -> bool:
    subject_type = policy.get("subject_type") or "any"
    subject_ids = policy.get("subject_ids") or []
    if subject_type == "any":
        return True
    if not subject_ids:
        return False
    if subject_type == "agent":
        return agent.get("id") in subject_ids
    if subject_type == "team":
        return agent.get("team_id") in subject_ids
    if subject_type == "role":
        agent_roles = role_ids if role_ids is not None else agent.get("role_ids", [])
        return any(role_id in subject_ids for role_id in agent_roles)
    if subject_type == "environment":
        return agent.get("environment") in subject_ids
    return False


def _step(step: str, status: str, detail: str, **extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "step": step,
        "label": _ACTION_LABELS.get(step, step.replace("_", " ").title()),
        "status": status,
        "detail": detail,
    }
    data.update(extra)
    return data


def set_trace_step(trace: dict[str, Any], step_name: str, **updates: Any) -> None:
    for step in trace.get("steps", []):
        if step.get("step") == step_name:
            step.update(updates)
            return


def _policy_sort_key(policy: dict[str, Any]) -> tuple[int, str]:
    try:
        priority = int(policy.get("priority", 100))
    except (TypeError, ValueError):
        priority = 100
    return priority, str(policy.get("id", ""))


def evaluate_access(
    agent: dict[str, Any],
    roles: dict[str, dict[str, Any]] | list[dict[str, Any]],
    policies: list[dict[str, Any]],
    token_scopes: list[str],
    action: str,
    resource: str,
    context: dict[str, Any],
) -> dict[str, Any]:
    """Pure policy decision for one request. Does not touch storage."""
    action = normalize_action(action)
    resource = str(resource or "*").strip() or "*"
    scopes = [normalize_action(scope) for scope in token_scopes]

    active_grants, denied = static_grant_sources(agent, roles)
    direct_deny_active = matches_any(denied, action)
    explicit_grants = [] if direct_deny_active else sorted(p for p in active_grants if match_pattern(p, action))

    evaluations: list[dict[str, Any]] = []
    matched_policies: list[dict[str, Any]] = []
    matched_deny: list[dict[str, Any]] = []
    matched_approval: list[dict[str, Any]] = []
    matched_allow: list[dict[str, Any]] = []

    for policy in sorted(policies, key=_policy_sort_key):
        if not policy.get("enabled", True):
            continue
        effect = policy.get("effect")
        act_match = matches_any(policy.get("actions", []), action)
        res_match = matches_any(policy.get("resources", []), resource)
        subj_match = subject_matches(policy, agent)
        entry: dict[str, Any] = {
            "policy_id": policy.get("id"),
            "policy_name": policy.get("name"),
            "effect": effect,
            "action_match": act_match,
            "resource_match": res_match,
            "subject_match": subj_match,
            "condition_state": None,
            "conditions": [],
            "matched": False,
            "fail_safe": False,
        }
        if not (act_match and res_match and subj_match):
            evaluations.append(entry)
            continue
        cond_state, cond_details = eval_conditions(policy.get("conditions", []), context)
        entry["condition_state"] = cond_state
        entry["conditions"] = cond_details
        if effect in ("deny", "require_approval"):
            fail_safe = cond_state == TRI_UNKNOWN
            matched = cond_state in (TRI_TRUE, TRI_UNKNOWN)
        else:
            fail_safe = False
            matched = cond_state == TRI_TRUE
        entry["matched"] = matched
        entry["fail_safe"] = fail_safe
        evaluations.append(entry)
        if matched:
            matched_policies.append(
                {
                    "id": policy.get("id"),
                    "name": policy.get("name"),
                    "effect": effect,
                    "fail_safe": fail_safe,
                }
            )
            if effect == "deny":
                matched_deny.append(policy)
            elif effect == "require_approval":
                matched_approval.append(policy)
            elif effect == "allow":
                matched_allow.append(policy)

    # Entitlement = matching static grants OR matching allow policies.
    allow_policy_names = [p.get("name") or p.get("id") for p in matched_allow]
    entitlement_ok = bool(explicit_grants or matched_allow)
    grant_details: list[dict[str, Any]] = [
        {"pattern": pattern, "sources": active_grants.get(pattern, [])} for pattern in explicit_grants
    ]
    for policy in matched_allow:
        grant_details.append({"pattern": policy.get("name") or policy.get("id"), "sources": ["Allow policy"]})

    reasons_for_allow: list[str] = []
    for pattern in explicit_grants[:2]:
        labels = active_grants.get(pattern, [])
        if labels:
            reasons_for_allow.append(labels[0] if labels[0] == "Direct grant" else f"role {labels[0]}")
    for name in allow_policy_names[:2]:
        reasons_for_allow.append(f"allow policy '{name}'")
    # Include additional grants beyond the first two in a compact form.
    if explicit_grants and len(explicit_grants) > 2:
        reasons_for_allow.append(f"{len(explicit_grants) - 2} more grant(s)")

    scope_ok = matches_any(scopes, action)
    status_ok = agent.get("status") == "active"

    names_deny = ", ".join(f"'{p.get('name')}'" for p in matched_deny)
    names_approval = ", ".join(f"'{p.get('name')}'" for p in matched_approval)
    fail_safe_names = [p.get("name") for p in matched_deny + matched_approval if any(
        e["policy_id"] == p.get("id") and e["fail_safe"] for e in evaluations
    )]

    # Token scope step
    if scope_ok:
        scope_detail = f"Token includes scope '{action}'."
        scope_status = "pass"
    else:
        scope_detail = f"Token scope does not include '{action}'."
        scope_status = "fail"

    # Agent status step
    if status_ok:
        status_detail = "Agent is active."
        status_status = "pass"
    else:
        status_detail = f"Agent is {agent.get('status')}."
        if agent.get("status_reason"):
            status_detail += f" Reason: {agent['status_reason']}"
        status_status = "fail"

    # Entitlement step
    if entitlement_ok:
        parts = []
        if explicit_grants:
            labels = sorted({label for pattern in explicit_grants for label in active_grants.get(pattern, [])})
            parts.append("role/direct grant (" + ", ".join(labels[:3]) + ")")
        if allow_policy_names:
            parts.append("allow policy " + ", ".join(f"'{n}'" for n in allow_policy_names[:3]))
        entitlement_status = "pass"
        entitlement_detail = f"Granted by {' and '.join(parts)}."
    else:
        entitlement_status = "fail"
        if direct_deny_active:
            entitlement_detail = f"Action '{action}' is removed by a direct deny."
        else:
            entitlement_detail = f"No role, direct grant, or allow policy entitles this agent to '{action}'."

    # Guardrails step
    if matched_deny:
        guardrail_status = "blocked"
        guardrail_detail = f"Blocked by policy: {names_deny}."
        if any(name in fail_safe_names for name in [p.get("name") for p in matched_deny]):
            guardrail_detail += " Context required by a guardrail was missing, so the guardrail failed safe."
    elif matched_approval:
        guardrail_status = "approval_required"
        guardrail_detail = f"Human approval required by: {names_approval}."
    else:
        guardrail_status = "clear"
        guardrail_detail = "No deny or approval guardrails triggered."

    # Final decision (precedence applied here)
    if not scope_ok:
        decision, allowed, code, reason = "deny", False, "token_scope", scope_detail
    elif not status_ok:
        decision, allowed, code, reason = "deny", False, "agent_inactive", status_detail
    elif matched_deny:
        decision, allowed, code = "deny", False, "policy_denied"
        reason = f"Blocked by policy: {names_deny}."
        if any(p.get("name") in fail_safe_names for p in matched_deny):
            reason += " A guardrail condition could not be evaluated from the supplied context (failed safe)."
    elif not entitlement_ok:
        decision, allowed, code = "deny", False, "no_entitlement"
        reason = f"Default deny: no entitlement for '{action}' on '{resource}'."
        if direct_deny_active:
            reason = f"Default deny: direct deny removes '{action}' for this agent."
    elif matched_approval:
        decision, allowed, code = "require_approval", False, "approval_required"
        reason = f"Human approval required by: {names_approval}."
        if any(p.get("name") in fail_safe_names for p in matched_approval):
            reason += " A guardrail condition could not be evaluated from the supplied context (failed safe)."
    else:
        decision, allowed, code = "allow", True, "allowed"
        if reasons_for_allow:
            reason = "Allowed by " + " and ".join(reasons_for_allow) + "."
        else:
            reason = "Allowed."

    if decision == "require_approval":
        approval_status = "required"
        approval_detail = f"Waiting for a human reviewer to approve '{action}' on '{resource}'."
    else:
        approval_status = "not_required"
        approval_detail = "No human approval required."

    steps = [
        _step("token_scope", scope_status, scope_detail),
        _step("agent_status", status_status, status_detail),
        _step(
            "entitlement",
            entitlement_status,
            entitlement_detail,
            matched_grants=grant_details,
        ),
        _step(
            "guardrails",
            guardrail_status,
            guardrail_detail,
            evaluations=evaluations,
        ),
        _step("approval", approval_status, approval_detail),
        _step("decision", decision, reason),
    ]
    trace = {
        "steps": steps,
        "matched_policies": matched_policies,
        "effective_grants": sorted(active_grants.keys()),
        "required_approval_policy_ids": [p.get("id") for p in matched_approval],
    }
    return {
        "decision": decision,
        "allowed": allowed,
        "code": code,
        "reason": reason,
        "trace": trace,
    }


# ---------------------------------------------------------------------------
# Context construction
# ---------------------------------------------------------------------------


def validate_client_context(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("context must be a JSON object")
    if not ok_json_safe(raw):
        raise ValueError("context must contain only JSON-serializable values")
    if len(canonical_json(raw)) > 16_384:
        raise ValueError("context must be 16 KB or smaller")
    return dict(raw)


def build_context(
    agent: dict[str, Any],
    client_context: dict[str, Any] | None = None,
    *,
    team_name: str | None = None,
    now: datetime | None = None,
    source: str = "api",
) -> dict[str, Any]:
    """Merge caller context with server-authoritative canonical fields.

    Canonical fields always win, so an agent cannot spoof its environment,
    risk tier, weekday, or time of day.
    """
    now = now or utcnow()
    weekday = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")[now.weekday()]
    hour_utc = now.hour
    canonical = {
        "agent_id": agent["id"],
        "agent_name": agent["name"],
        "env": agent["environment"],
        "environment": agent["environment"],
        "team_id": agent.get("team_id"),
        "team": team_name or agent.get("team_name") or agent.get("team_id"),
        "risk_tier": agent["risk_tier"],
        "weekday": weekday,
        "hour_utc": hour_utc,
        "after_hours": hour_utc < 8 or hour_utc >= 18,
        "source": source,
        "evaluated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    merged = dict(client_context or {})
    merged.update(canonical)
    return merged


def context_binding_hash(
    agent_id: str,
    action: str,
    resource: str,
    client_context: dict[str, Any] | None,
    delegation_chain: list[dict[str, Any]] | None = None,
) -> str:
    """Bind an approval to stable request facts (excludes clock-derived fields)."""
    payload: dict[str, Any] = {
        "agent_id": agent_id,
        "action": normalize_action(action),
        "resource": str(resource),
        "context": client_context or {},
    }
    if delegation_chain:
        payload["delegated_by"] = [actor.get("sub") for actor in delegation_chain if isinstance(actor, dict)]
    return sha256_hex(canonical_json(payload))
