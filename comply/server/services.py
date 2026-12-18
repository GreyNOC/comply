"""Core data operations for identities, roles, policies, tokens, and settings."""

from __future__ import annotations

import json
import math
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any

from .audit import log_event, serialize_event
from .authz import (
    VALID_EFFECTS,
    VALID_ENVIRONMENTS,
    VALID_RISK_TIERS,
    VALID_SUBJECT_TYPES,
    normalize_action_list,
    normalize_action,
    normalize_conditions,
    normalize_resource_list,
    potential_scopes,
    static_permissions,
    validate_action_pattern,
)
from .catalog import (
    CONDITION_FIELDS,
    CONDITION_OPS,
    ENVIRONMENT_OPTIONS,
    PERMISSION_CATALOG,
    RISK_OPTIONS,
    SUBJECT_TYPE_OPTIONS,
)
from .db import get_meta, get_setting, set_setting
from .security import (
    api_key_prefix_from,
    display_key_prefix,
    generate_api_key,
    hash_password,
    secret_matches,
)
from .util import (
    clean_text,
    coerce_bool,
    coerce_int,
    iso,
    new_id,
    now_iso,
    slugify,
    string_list,
)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USER_ROLES = ("admin", "approver", "viewer")


class ApiError(Exception):
    """Structured error converted to a JSON response by the Flask app."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 400,
        code: str = "bad_request",
        details: Any = None,
        extra: dict[str, Any] | None = None,
    ):
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code
        self.details = details
        self.extra = extra or {}

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"error": self.message, "code": self.code}
        if self.details is not None:
            data["details"] = self.details
        data.update(self.extra)
        return data


def require_dict(payload: Any, *, what: str = "Request body") -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ApiError(f"{what} must be a JSON object", status=400, code="invalid_json")
    return payload


def _validation_error(exc: Exception) -> ApiError:
    return ApiError(str(exc), status=400, code="validation_error")


def _loads_json(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, (list, dict, bool, int, float)):
        return value
    try:
        loaded = json.loads(value)
        return loaded if loaded is not None else default
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Row parsing & loading
# ---------------------------------------------------------------------------


def agent_from_row(row: sqlite3.Row | dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    data["role_ids"] = _loads_json(data.get("role_ids"), [])
    data["extra_permissions"] = _loads_json(data.get("extra_permissions"), [])
    data["denied_permissions"] = _loads_json(data.get("denied_permissions"), [])
    data["max_token_ttl_seconds"] = int(data.get("max_token_ttl_seconds") or 900)
    data["rate_limit_per_min"] = int(data.get("rate_limit_per_min") or 60)
    data["token_version"] = int(data.get("token_version") or 1)
    return data


def role_from_row(row: sqlite3.Row | dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    data["permissions"] = _loads_json(data.get("permissions"), [])
    data["builtin"] = bool(data.get("builtin"))
    return data


def policy_from_row(row: sqlite3.Row | dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    data["actions"] = _loads_json(data.get("actions"), [])
    data["resources"] = _loads_json(data.get("resources"), ["*"])
    data["subject_ids"] = _loads_json(data.get("subject_ids"), [])
    data["conditions"] = _loads_json(data.get("conditions"), [])
    data["enabled"] = bool(data.get("enabled"))
    data["builtin"] = bool(data.get("builtin"))
    try:
        data["priority"] = int(data.get("priority", 100))
    except (TypeError, ValueError):
        data["priority"] = 100
    return data


def load_agent(conn: sqlite3.Connection, agent_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT a.*, t.name AS team_name
        FROM agents a LEFT JOIN teams t ON t.id = a.team_id
        WHERE a.id = ?
        """,
        (agent_id,),
    ).fetchone()
    return agent_from_row(row)


def load_agent_by_api_prefix(conn: sqlite3.Connection, prefix: str) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT a.*, t.name AS team_name
        FROM agents a LEFT JOIN teams t ON t.id = a.team_id
        WHERE a.api_key_prefix = ?
        """,
        (prefix,),
    ).fetchone()
    return agent_from_row(row)


def load_roles(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM roles ORDER BY builtin DESC, name COLLATE NOCASE ASC").fetchall()
    return [role_from_row(row) for row in rows]  # type: ignore[misc]


def load_roles_map(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    return {role["id"]: role for role in load_roles(conn)}


def load_policies(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM policies ORDER BY priority ASC, created_at ASC, id ASC").fetchall()
    return [policy_from_row(row) for row in rows]  # type: ignore[misc]


def load_teams(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT t.*, (SELECT COUNT(*) FROM agents a WHERE a.team_id = t.id) AS agent_count
        FROM teams t ORDER BY t.name COLLATE NOCASE ASC
        """
    ).fetchall()
    out = []
    for row in rows:
        data = dict(row)
        data["agent_count"] = int(data.get("agent_count") or 0)
        out.append(data)
    return out


def load_settings(conn: sqlite3.Connection) -> dict[str, Any]:
    return {
        "workspace_name": get_setting(conn, "workspace_name", "Acme Labs") or "Acme Labs",
        "approval_ttl_minutes": int(get_setting(conn, "approval_ttl_minutes", "15") or 15),
        "default_token_ttl_minutes": int(get_setting(conn, "default_token_ttl_minutes", "15") or 15),
        "max_token_ttl_minutes": int(get_setting(conn, "max_token_ttl_minutes", "60") or 60),
        "lockdown": get_setting(conn, "lockdown", "0") == "1",
        "lockdown_reason": get_setting(conn, "lockdown_reason", "") or "",
        "lockdown_at": get_setting(conn, "lockdown_at", "") or "",
        "lockdown_by": get_setting(conn, "lockdown_by", "") or "",
    }


def workspace_public(settings: dict[str, Any]) -> dict[str, Any]:
    """Public workspace status included in session and login payloads."""
    return {
        "name": settings["workspace_name"],
        "lockdown": bool(settings.get("lockdown")),
        "lockdown_reason": settings.get("lockdown_reason") or "",
        "lockdown_at": settings.get("lockdown_at") or "",
    }


def is_demo_mode(conn: sqlite3.Connection) -> bool:
    return get_meta(conn, "demo_seeded", "0") == "1"


def load_user_by_id(conn: sqlite3.Connection, user_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return dict(row) if row else None


def load_user_by_email(conn: sqlite3.Connection, email: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
    return dict(row) if row else None


def load_approval_row(conn: sqlite3.Connection, approval_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT ap.*, a.name AS agent_name, a.environment AS agent_environment,
               a.risk_tier AS agent_risk_tier, a.owner_name AS agent_owner_name,
               a.owner_email AS agent_owner_email, a.purpose AS agent_purpose,
               t.name AS team_name, t.id AS team_id
        FROM approvals ap
        JOIN agents a ON a.id = ap.agent_id
        LEFT JOIN teams t ON t.id = a.team_id
        WHERE ap.id = ?
        """,
        (approval_id,),
    ).fetchone()
    return dict(row) if row else None


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------


def serialize_user(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": user.get("id"),
        "email": user.get("email"),
        "name": user.get("name"),
        "role": user.get("role"),
        "title": user.get("title"),
        "created_at": user.get("created_at"),
        "last_login_at": user.get("last_login_at"),
    }


def serialize_role(role: dict[str, Any], agent_count: int | None = None) -> dict[str, Any]:
    data = {
        "id": role["id"],
        "name": role["name"],
        "description": role.get("description") or "",
        "permissions": list(role.get("permissions") or []),
        "builtin": bool(role.get("builtin")),
        "created_at": role.get("created_at"),
        "updated_at": role.get("updated_at"),
        "agent_count": int(agent_count or 0) if agent_count is not None else None,
    }
    return data


def serialize_policy(policy: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": policy["id"],
        "name": policy["name"],
        "description": policy.get("description") or "",
        "effect": policy["effect"],
        "actions": list(policy.get("actions") or []),
        "resources": list(policy.get("resources") or ["*"]),
        "subject_type": policy.get("subject_type") or "any",
        "subject_ids": list(policy.get("subject_ids") or []),
        "conditions": list(policy.get("conditions") or []),
        "enabled": bool(policy.get("enabled")),
        "priority": int(policy.get("priority", 100)),
        "builtin": bool(policy.get("builtin")),
        "created_at": policy.get("created_at"),
        "updated_at": policy.get("updated_at"),
    }


def serialize_agent(
    agent: dict[str, Any],
    roles_map: dict[str, dict[str, Any]] | None = None,
    policies: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    public = {
        "id": agent["id"],
        "name": agent["name"],
        "purpose": agent.get("purpose") or "",
        "owner_name": agent.get("owner_name") or "",
        "owner_email": agent.get("owner_email") or "",
        "team_id": agent.get("team_id"),
        "team_name": agent.get("team_name"),
        "environment": agent["environment"],
        "model": agent.get("model") or "",
        "risk_tier": agent["risk_tier"],
        "status": agent["status"],
        "status_reason": agent.get("status_reason"),
        "role_ids": list(agent.get("role_ids") or []),
        "extra_permissions": list(agent.get("extra_permissions") or []),
        "denied_permissions": list(agent.get("denied_permissions") or []),
        "max_token_ttl_seconds": int(agent.get("max_token_ttl_seconds") or 900),
        "rate_limit_per_min": int(agent.get("rate_limit_per_min") or 60),
        "api_key_prefix": agent.get("api_key_prefix"),
        "api_key_hint": display_key_prefix(agent.get("api_key_prefix")),
        "api_key_rotated_at": agent.get("api_key_rotated_at"),
        "token_version": int(agent.get("token_version") or 1),
        "created_at": agent.get("created_at"),
        "updated_at": agent.get("updated_at"),
        "last_seen_at": agent.get("last_seen_at"),
        "created_by": agent.get("created_by"),
    }
    if roles_map is not None:
        roles = [roles_map[role_id] for role_id in public["role_ids"] if role_id in roles_map]
        public["role_names"] = [role["name"] for role in roles]
        public["roles"] = [
            {
                "id": role["id"],
                "name": role["name"],
                "description": role.get("description") or "",
                "permissions": list(role.get("permissions") or []),
                "builtin": bool(role.get("builtin")),
            }
            for role in roles
        ]
        public["effective_permissions"] = static_permissions(agent, roles_map)
        if policies is not None:
            public["potential_scopes"] = potential_scopes(agent, roles_map, policies)
    return public


def serialize_approval(row: dict[str, Any]) -> dict[str, Any]:
    data = {
        "id": row["id"],
        "agent_id": row["agent_id"],
        "action": row["action"],
        "resource": row["resource"],
        "context": _loads_json(row.get("context"), {}),
        "reason": row.get("reason") or "",
        "policy_ids": _loads_json(row.get("policy_ids"), []),
        "status": row["status"],
        "requested_at": row.get("requested_at"),
        "expires_at": row.get("expires_at"),
        "decided_at": row.get("decided_at"),
        "decided_by": row.get("decided_by"),
        "decision_note": row.get("decision_note"),
        "consumed_at": row.get("consumed_at"),
        "consumed_request_id": row.get("consumed_request_id"),
        "agent": {
            "id": row["agent_id"],
            "name": row.get("agent_name") or row["agent_id"],
            "environment": row.get("agent_environment"),
            "risk_tier": row.get("agent_risk_tier"),
            "owner_name": row.get("agent_owner_name"),
            "owner_email": row.get("agent_owner_email"),
            "purpose": row.get("agent_purpose") or "",
            "team_name": row.get("team_name"),
            "team_id": row.get("team_id"),
        },
    }
    return data


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def normalize_email(value: Any, *, field: str = "email", required: bool = True) -> str | None:
    cleaned = clean_text(value, field=field, max_len=160, required=required)
    if not cleaned:
        return None
    cleaned = cleaned.lower()
    if not EMAIL_RE.match(cleaned):
        raise ValueError(f"{field} must be a valid email address")
    return cleaned


def validate_permissions_list(values: Any, *, field: str, limit: int = 60) -> list[str]:
    items = string_list(values, field=field, max_items=limit)
    out: list[str] = []
    for item in items:
        normalized = validate_action_pattern(item)
        if normalized not in out:
            out.append(normalized)
    return out


def _ensure_team_exists(conn: sqlite3.Connection, team_id: str) -> None:
    row = conn.execute("SELECT id FROM teams WHERE id = ?", (team_id,)).fetchone()
    if not row:
        raise ValueError(f"Unknown team '{team_id}'")


def _ensure_roles_exist(conn: sqlite3.Connection, role_ids: list[str]) -> None:
    if not role_ids:
        return
    placeholders = ",".join("?" for _ in role_ids)
    rows = conn.execute(f"SELECT id FROM roles WHERE id IN ({placeholders})", tuple(role_ids)).fetchall()
    found = {row["id"] for row in rows}
    missing = [role_id for role_id in role_ids if role_id not in found]
    if missing:
        raise ValueError(f"Unknown role: {', '.join(missing)}")


def _unique_id(conn: sqlite3.Connection, table: str, prefix: str, *, nbytes: int = 5) -> str:
    if table not in {"agents", "policies", "roles", "teams", "approvals", "users"}:
        raise ValueError("Unsupported table")
    for _ in range(10):
        candidate = new_id(prefix, nbytes)
        row = conn.execute(f"SELECT 1 FROM {table} WHERE id = ?", (candidate,)).fetchone()
        if not row:
            return candidate
    raise ApiError("Could not allocate an identifier", status=500, code="id_allocation_failed")


def _slug_id(conn: sqlite3.Connection, table: str, prefix: str, name: str) -> str:
    if table not in {"roles", "teams"}:
        raise ValueError("Unsupported table")
    base = f"{prefix}_{slugify(name)}"
    candidate = base
    for index in range(2, 100):
        row = conn.execute(f"SELECT 1 FROM {table} WHERE id = ?", (candidate,)).fetchone()
        if not row:
            return candidate
        candidate = f"{base}_{index}"
    return f"{base}_{secrets.token_hex(3)}"


def _human_audit(
    conn: sqlite3.Connection,
    actor: dict[str, Any] | None,
    *,
    event_type: str,
    action: str,
    resource: str | None,
    decision: str,
    reason: str,
    agent_id: str | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if actor:
        actor_type = "human"
        actor_id = actor.get("id")
        actor_name = actor.get("name") or actor.get("email")
    else:
        actor_type = "system"
        actor_id = "system"
        actor_name = "Comply"
    return log_event(
        conn,
        event_type=event_type,
        actor_type=actor_type,
        actor_id=actor_id,
        actor_name=actor_name,
        agent_id=agent_id,
        action=action,
        resource=resource,
        decision=decision,
        reason=reason,
        context=context,
        trace=None,
        request_id=None,
    )


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------


def list_agents(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    roles_map = load_roles_map(conn)
    policies = load_policies(conn)
    rows = conn.execute(
        """
        SELECT a.*, t.name AS team_name
        FROM agents a LEFT JOIN teams t ON t.id = a.team_id
        ORDER BY CASE a.status WHEN 'active' THEN 0 WHEN 'suspended' THEN 1 ELSE 2 END,
                 a.name COLLATE NOCASE ASC
        """
    ).fetchall()
    return [serialize_agent(agent_from_row(row), roles_map, policies) for row in rows]  # type: ignore[arg-type]


def get_agent_detail(conn: sqlite3.Connection, agent_id: str) -> dict[str, Any]:
    agent = load_agent(conn, agent_id)
    if not agent:
        raise ApiError("Agent not found", status=404, code="agent_not_found")
    roles_map = load_roles_map(conn)
    policies = load_policies(conn)
    data = serialize_agent(agent, roles_map, policies)
    data["roles"] = [
        serialize_role(roles_map[role_id])
        for role_id in agent["role_ids"]
        if role_id in roles_map
    ]
    recent_rows = conn.execute(
        "SELECT * FROM audit_events WHERE agent_id = ? ORDER BY id DESC LIMIT 15",
        (agent_id,),
    ).fetchall()
    data["recent_events"] = [serialize_event(row) for row in recent_rows]
    return data


def _validate_agent_fields(
    conn: sqlite3.Connection,
    payload: dict[str, Any],
    *,
    existing: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate and return the normalized agent fields present in payload."""
    allowed = {
        "name",
        "purpose",
        "description",
        "owner_name",
        "owner_email",
        "team_id",
        "environment",
        "model",
        "risk_tier",
        "role_ids",
        "extra_permissions",
        "denied_permissions",
        "max_token_ttl_seconds",
        "rate_limit_per_min",
    }
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise ValueError(f"Unknown agent field(s): {', '.join(unknown)}")

    out: dict[str, Any] = {}
    if "name" in payload or existing is None:
        out["name"] = clean_text(payload.get("name"), field="name", max_len=80, required=True)
    if "purpose" in payload or "description" in payload:
        purpose_value = payload.get("purpose") if "purpose" in payload else payload.get("description")
        out["purpose"] = clean_text(purpose_value, field="purpose", max_len=600, required=False) or ""
    elif existing is None:
        out["purpose"] = ""
    if "owner_name" in payload or existing is None:
        out["owner_name"] = clean_text(payload.get("owner_name"), field="owner_name", max_len=80, required=True)
    if "owner_email" in payload or existing is None:
        out["owner_email"] = normalize_email(payload.get("owner_email"), field="owner_email")
    if "team_id" in payload or existing is None:
        team_id = clean_text(payload.get("team_id"), field="team_id", max_len=80, required=False)
        if team_id:
            _ensure_team_exists(conn, team_id)
        out["team_id"] = team_id
    if "environment" in payload or existing is None:
        environment = str(payload.get("environment") or "production").strip().lower()
        if environment not in VALID_ENVIRONMENTS:
            raise ValueError(f"environment must be one of: {', '.join(VALID_ENVIRONMENTS)}")
        out["environment"] = environment
    if "model" in payload or existing is None:
        out["model"] = clean_text(payload.get("model"), field="model", max_len=80, required=False) or ""
    if "risk_tier" in payload or existing is None:
        risk_tier = str(payload.get("risk_tier") or "medium").strip().lower()
        if risk_tier not in VALID_RISK_TIERS:
            raise ValueError(f"risk_tier must be one of: {', '.join(VALID_RISK_TIERS)}")
        out["risk_tier"] = risk_tier
    if "role_ids" in payload or existing is None:
        role_ids = string_list(payload.get("role_ids"), field="role_ids", max_items=20)
        _ensure_roles_exist(conn, role_ids)
        out["role_ids"] = role_ids
    if "extra_permissions" in payload or existing is None:
        out["extra_permissions"] = validate_permissions_list(
            payload.get("extra_permissions"), field="extra_permissions"
        )
    if "denied_permissions" in payload or existing is None:
        out["denied_permissions"] = validate_permissions_list(
            payload.get("denied_permissions"), field="denied_permissions"
        )
    if "max_token_ttl_seconds" in payload or existing is None:
        out["max_token_ttl_seconds"] = coerce_int(
            payload.get("max_token_ttl_seconds"),
            field="max_token_ttl_seconds",
            minimum=60,
            maximum=86400,
            default=900,
        )
    if "rate_limit_per_min" in payload or existing is None:
        out["rate_limit_per_min"] = coerce_int(
            payload.get("rate_limit_per_min"),
            field="rate_limit_per_min",
            minimum=1,
            maximum=100000,
            default=60,
        )
    return out


def create_agent(conn: sqlite3.Connection, payload: dict[str, Any], actor: dict[str, Any]) -> tuple[dict[str, Any], str]:
    payload = require_dict(payload)
    try:
        fields = _validate_agent_fields(conn, payload, existing=None)
    except ValueError as exc:
        raise _validation_error(exc) from None

    agent_id = _unique_id(conn, "agents", "agt", nbytes=5)
    full_key, prefix, key_hash = generate_api_key()
    now = now_iso()
    conn.execute(
        """
        INSERT INTO agents (
            id, name, purpose, owner_name, owner_email, team_id, environment, model,
            risk_tier, status, status_reason, role_ids, extra_permissions, denied_permissions,
            max_token_ttl_seconds, rate_limit_per_min, api_key_prefix, api_key_hash,
            api_key_rotated_at, token_version, created_at, updated_at, last_seen_at, created_by
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', NULL, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL, ?)
        """,
        (
            agent_id,
            fields["name"],
            fields["purpose"],
            fields["owner_name"],
            fields["owner_email"],
            fields["team_id"],
            fields["environment"],
            fields["model"],
            fields["risk_tier"],
            json.dumps(fields["role_ids"]),
            json.dumps(fields["extra_permissions"]),
            json.dumps(fields["denied_permissions"]),
            fields["max_token_ttl_seconds"],
            fields["rate_limit_per_min"],
            prefix,
            key_hash,
            now,
            now,
            now,
            actor.get("id"),
        ),
    )
    _human_audit(
        conn,
        actor,
        event_type="agent.created",
        action="agent:create",
        resource=agent_id,
        decision="created",
        reason=f"Registered agent '{fields['name']}'",
        agent_id=agent_id,
        context={
            "name": fields["name"],
            "team_id": fields["team_id"],
            "environment": fields["environment"],
            "risk_tier": fields["risk_tier"],
            "role_ids": fields["role_ids"],
            "extra_permissions": fields["extra_permissions"],
            "denied_permissions": fields["denied_permissions"],
            "max_token_ttl_seconds": fields["max_token_ttl_seconds"],
            "rate_limit_per_min": fields["rate_limit_per_min"],
        },
    )
    agent = load_agent(conn, agent_id)
    roles_map = load_roles_map(conn)
    policies = load_policies(conn)
    return serialize_agent(agent, roles_map, policies), full_key  # type: ignore[arg-type]


def update_agent(
    conn: sqlite3.Connection,
    agent_id: str,
    payload: dict[str, Any],
    actor: dict[str, Any],
) -> dict[str, Any]:
    payload = require_dict(payload)
    agent = load_agent(conn, agent_id)
    if not agent:
        raise ApiError("Agent not found", status=404, code="agent_not_found")
    if agent["status"] == "revoked":
        raise ApiError("Revoked agents cannot be modified", status=409, code="agent_revoked")
    try:
        fields = _validate_agent_fields(conn, payload, existing=agent)
    except ValueError as exc:
        raise _validation_error(exc) from None
    if not fields:
        return get_agent_detail(conn, agent_id)

    json_columns = {"role_ids", "extra_permissions", "denied_permissions"}
    assignments: list[str] = []
    values: list[Any] = []
    for key, value in fields.items():
        assignments.append(f"{key} = ?")
        values.append(json.dumps(value) if key in json_columns else value)
    now = now_iso()
    assignments.append("updated_at = ?")
    values.append(now)
    values.append(agent_id)
    conn.execute(f"UPDATE agents SET {', '.join(assignments)} WHERE id = ?", tuple(values))
    _human_audit(
        conn,
        actor,
        event_type="agent.updated",
        action="agent:update",
        resource=agent_id,
        decision="updated",
        reason=f"Updated {', '.join(sorted(fields))} for {agent['name']}",
        agent_id=agent_id,
        context={"changed_fields": sorted(fields), "changes": fields},
    )
    return get_agent_detail(conn, agent_id)


def rotate_agent_key(conn: sqlite3.Connection, agent_id: str, actor: dict[str, Any]) -> tuple[dict[str, Any], str]:
    agent = load_agent(conn, agent_id)
    if not agent:
        raise ApiError("Agent not found", status=404, code="agent_not_found")
    if agent["status"] != "active":
        raise ApiError(
            f"Only active agents can rotate credentials (agent is {agent['status']})",
            status=409,
            code="agent_inactive",
            extra={"agent_status": agent["status"]},
        )
    full_key, prefix, key_hash = generate_api_key()
    now = now_iso()
    conn.execute(
        """
        UPDATE agents
        SET api_key_prefix = ?, api_key_hash = ?, api_key_rotated_at = ?,
            token_version = token_version + 1, updated_at = ?
        WHERE id = ?
        """,
        (prefix, key_hash, now, now, agent_id),
    )
    _human_audit(
        conn,
        actor,
        event_type="agent.key_rotated",
        action="agent:rotate_key",
        resource=agent_id,
        decision="rotated",
        reason=f"Rotated API key for {agent['name']}; all previously issued tokens were revoked",
        agent_id=agent_id,
        context={"new_key_prefix": prefix, "token_version": agent["token_version"] + 1},
    )
    updated = load_agent(conn, agent_id)
    roles_map = load_roles_map(conn)
    policies = load_policies(conn)
    return serialize_agent(updated, roles_map, policies), full_key  # type: ignore[arg-type]


def set_agent_status(
    conn: sqlite3.Connection,
    agent_id: str,
    action: str,
    payload: dict[str, Any] | None,
    actor: dict[str, Any],
) -> dict[str, Any]:
    payload = payload or {}
    agent = load_agent(conn, agent_id)
    if not agent:
        raise ApiError("Agent not found", status=404, code="agent_not_found")
    try:
        reason = clean_text(payload.get("reason"), field="reason", max_len=300, required=False)
    except ValueError as exc:
        raise _validation_error(exc) from None
    now = now_iso()
    previous = agent["status"]

    if action == "suspend":
        if previous == "revoked":
            raise ApiError("Revoked agents cannot be suspended", status=409, code="agent_revoked")
        if previous == "suspended":
            raise ApiError("Agent is already suspended", status=409, code="agent_already_suspended")
        reason_value = reason or f"Suspended by {actor.get('name') or 'an administrator'}"
        conn.execute(
            """
            UPDATE agents SET status = 'suspended', status_reason = ?,
                token_version = token_version + 1, updated_at = ? WHERE id = ?
            """,
            (reason_value, now, agent_id),
        )
        event_type, past, human_action = "agent.suspended", "suspended", "agent:suspend"
    elif action == "resume":
        if previous == "revoked":
            raise ApiError("Revoked agents cannot be resumed", status=409, code="agent_revoked")
        if previous == "active":
            raise ApiError("Agent is already active", status=409, code="agent_already_active")
        reason_value = reason or f"Resumed by {actor.get('name') or 'an administrator'}"
        conn.execute(
            "UPDATE agents SET status = 'active', status_reason = NULL, updated_at = ? WHERE id = ?",
            (now, agent_id),
        )
        event_type, past, human_action = "agent.resumed", "resumed", "agent:resume"
    elif action == "revoke":
        if previous == "revoked":
            raise ApiError("Agent is already revoked", status=409, code="agent_already_revoked")
        reason_value = reason or f"Revoked by {actor.get('name') or 'an administrator'}"
        conn.execute(
            """
            UPDATE agents SET status = 'revoked', status_reason = ?, token_version = token_version + 1,
                api_key_prefix = NULL, api_key_hash = NULL, updated_at = ? WHERE id = ?
            """,
            (reason_value, now, agent_id),
        )
        event_type, past, human_action = "agent.revoked", "revoked", "agent:revoke"
    else:
        raise ApiError("Unknown agent status action", status=400, code="invalid_action")

    _human_audit(
        conn,
        actor,
        event_type=event_type,
        action=human_action,
        resource=agent_id,
        decision=past,
        reason=reason_value,
        agent_id=agent_id,
        context={"previous_status": previous, "new_status": past if action != "resume" else "active", "reason": reason_value},
    )
    detail = get_agent_detail(conn, agent_id)
    return detail


# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------


def list_roles(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    roles = load_roles(conn)
    counts: dict[str, int] = {role["id"]: 0 for role in roles}
    rows = conn.execute("SELECT role_ids FROM agents").fetchall()
    for row in rows:
        for role_id in _loads_json(row["role_ids"], []):
            if role_id in counts:
                counts[role_id] += 1
    return [serialize_role(role, counts.get(role["id"], 0)) for role in roles]


def _get_role(conn: sqlite3.Connection, role_id: str) -> dict[str, Any] | None:
    return role_from_row(conn.execute("SELECT * FROM roles WHERE id = ?", (role_id,)).fetchone())


def _role_agent_count(conn: sqlite3.Connection, role_id: str) -> int:
    count = 0
    for row in conn.execute("SELECT role_ids FROM agents").fetchall():
        if role_id in _loads_json(row["role_ids"], []):
            count += 1
    return count


def create_role(conn: sqlite3.Connection, payload: dict[str, Any], actor: dict[str, Any]) -> dict[str, Any]:
    payload = require_dict(payload)
    try:
        name = clean_text(payload.get("name"), field="name", max_len=60, required=True)
        description = clean_text(payload.get("description"), field="description", max_len=300, required=False) or ""
        permissions = validate_permissions_list(payload.get("permissions"), field="permissions")
    except ValueError as exc:
        raise _validation_error(exc) from None
    if not permissions:
        raise ApiError("A role needs at least one permission", status=400, code="validation_error")
    existing = conn.execute("SELECT id FROM roles WHERE name = ? COLLATE NOCASE", (name,)).fetchone()
    if existing:
        raise ApiError(f"A role named '{name}' already exists", status=409, code="role_name_conflict")
    role_id = _slug_id(conn, "roles", "role", name)
    now = now_iso()
    conn.execute(
        "INSERT INTO roles(id, name, description, permissions, builtin, created_at, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?)",
        (role_id, name, description, json.dumps(permissions), now, now),
    )
    _human_audit(
        conn,
        actor,
        event_type="role.created",
        action="role:create",
        resource=role_id,
        decision="created",
        reason=f"Created role '{name}' with {len(permissions)} permission(s)",
        context={"name": name, "permissions": permissions},
    )
    role = _get_role(conn, role_id)
    return serialize_role(role, 0)  # type: ignore[arg-type]


def update_role(conn: sqlite3.Connection, role_id: str, payload: dict[str, Any], actor: dict[str, Any]) -> dict[str, Any]:
    payload = require_dict(payload)
    role = _get_role(conn, role_id)
    if not role:
        raise ApiError("Role not found", status=404, code="role_not_found")
    allowed = {"name", "description", "permissions"}
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise ApiError(f"Unknown role field(s): {', '.join(unknown)}", status=400, code="validation_error")
    try:
        name = (
            clean_text(payload.get("name"), field="name", max_len=60, required=True)
            if "name" in payload
            else role["name"]
        )
        description = (
            clean_text(payload.get("description"), field="description", max_len=300, required=False) or ""
            if "description" in payload
            else role.get("description") or ""
        )
        permissions = (
            validate_permissions_list(payload.get("permissions"), field="permissions")
            if "permissions" in payload
            else role["permissions"]
        )
    except ValueError as exc:
        raise _validation_error(exc) from None
    if not permissions:
        raise ApiError("A role needs at least one permission", status=400, code="validation_error")
    if name != role["name"]:
        if role["builtin"]:
            raise ApiError("Built-in roles cannot be renamed", status=409, code="builtin_role")
        conflict = conn.execute(
            "SELECT id FROM roles WHERE name = ? COLLATE NOCASE AND id != ?", (name, role_id)
        ).fetchone()
        if conflict:
            raise ApiError(f"A role named '{name}' already exists", status=409, code="role_name_conflict")
    changed = sorted(
        key
        for key, value in {"name": name, "description": description, "permissions": permissions}.items()
        if value != (role["name"] if key == "name" else role.get(key) or ("" if key == "description" else []))
    )
    conn.execute(
        "UPDATE roles SET name = ?, description = ?, permissions = ?, updated_at = ? WHERE id = ?",
        (name, description, json.dumps(permissions), now_iso(), role_id),
    )
    _human_audit(
        conn,
        actor,
        event_type="role.updated",
        action="role:update",
        resource=role_id,
        decision="updated",
        reason=f"Updated role '{name}' ({', '.join(changed) or 'no changes'})",
        context={"changed_fields": changed, "name": name, "permissions": permissions},
    )
    updated = _get_role(conn, role_id)
    return serialize_role(updated, _role_agent_count(conn, role_id))  # type: ignore[arg-type]


def delete_role(conn: sqlite3.Connection, role_id: str, actor: dict[str, Any]) -> dict[str, Any]:
    role = _get_role(conn, role_id)
    if not role:
        raise ApiError("Role not found", status=404, code="role_not_found")
    if role["builtin"]:
        raise ApiError(
            "Built-in roles cannot be deleted. Edit their permissions or disable them instead.",
            status=409,
            code="builtin_role",
        )
    count = _role_agent_count(conn, role_id)
    if count:
        raise ApiError(
            f"Role is assigned to {count} agent(s). Remove it from those agents first.",
            status=409,
            code="role_in_use",
            details={"agent_count": count},
        )
    conn.execute("DELETE FROM roles WHERE id = ?", (role_id,))
    _human_audit(
        conn,
        actor,
        event_type="role.deleted",
        action="role:delete",
        resource=role_id,
        decision="deleted",
        reason=f"Deleted role '{role['name']}'",
        context={"name": role["name"], "permissions": role["permissions"]},
    )
    return {"deleted": True, "id": role_id}


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------


def list_policies(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    return [serialize_policy(policy) for policy in load_policies(conn)]


def _get_policy(conn: sqlite3.Connection, policy_id: str) -> dict[str, Any] | None:
    return policy_from_row(conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone())


def _validate_subject_ids(conn: sqlite3.Connection, subject_type: str, raw_ids: Any) -> list[str]:
    ids = string_list(raw_ids, field="subject_ids", max_items=50)
    if subject_type == "any":
        return []
    if not ids:
        raise ValueError("Select at least one subject for this policy scope")
    if subject_type == "environment":
        valid = set(VALID_ENVIRONMENTS)
        unknown = [item for item in ids if item not in valid]
        if unknown:
            raise ValueError(f"Unknown environment: {', '.join(unknown)}")
        return ids
    table = {"team": "teams", "role": "roles", "agent": "agents"}.get(subject_type)
    if not table:
        raise ValueError("Invalid subject_type")
    placeholders = ",".join("?" for _ in ids)
    rows = conn.execute(f"SELECT id FROM {table} WHERE id IN ({placeholders})", tuple(ids)).fetchall()
    found = {row["id"] for row in rows}
    missing = [item for item in ids if item not in found]
    if missing:
        raise ValueError(f"Unknown {subject_type}: {', '.join(missing)}")
    return ids


def _prepare_policy(
    conn: sqlite3.Connection,
    payload: dict[str, Any],
    existing: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload = require_dict(payload)
    allowed = {
        "name",
        "description",
        "effect",
        "actions",
        "resources",
        "subject_type",
        "subject_ids",
        "conditions",
        "enabled",
        "priority",
    }
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise ValueError(f"Unknown policy field(s): {', '.join(unknown)}")
    base = existing or {}

    def choose(key: str, default: Any = None) -> Any:
        if key in payload:
            return payload[key]
        if key in base:
            return base[key]
        return default

    name = clean_text(choose("name"), field="name", max_len=120, required=True)
    description = clean_text(choose("description", ""), field="description", max_len=600, required=False) or ""
    effect = str(choose("effect", "")).strip().lower()
    if effect not in VALID_EFFECTS:
        raise ValueError(f"effect must be one of: {', '.join(VALID_EFFECTS)}")
    actions = normalize_action_list(choose("actions"), field="actions")
    resources = normalize_resource_list(choose("resources", ["*"]), field="resources")
    subject_type = str(choose("subject_type", "any")).strip().lower()
    if subject_type not in VALID_SUBJECT_TYPES:
        raise ValueError(f"subject_type must be one of: {', '.join(VALID_SUBJECT_TYPES)}")
    subject_ids = _validate_subject_ids(conn, subject_type, choose("subject_ids", []))
    conditions = normalize_conditions(choose("conditions", []))
    enabled = coerce_bool(choose("enabled", True), default=True)
    priority = coerce_int(choose("priority", 100), field="priority", minimum=1, maximum=1000, default=100)

    conflict = conn.execute(
        "SELECT id FROM policies WHERE lower(name) = lower(?) AND id != ?",
        (name, (existing or {}).get("id", "")),
    ).fetchone()
    if conflict:
        raise ValueError(f"A policy named '{name}' already exists")
    return {
        "name": name,
        "description": description,
        "effect": effect,
        "actions": actions,
        "resources": resources,
        "subject_type": subject_type,
        "subject_ids": subject_ids,
        "conditions": conditions,
        "enabled": enabled,
        "priority": priority,
    }


def create_policy(conn: sqlite3.Connection, payload: dict[str, Any], actor: dict[str, Any]) -> dict[str, Any]:
    try:
        data = _prepare_policy(conn, payload, existing=None)
    except ValueError as exc:
        raise _validation_error(exc) from None
    policy_id = _unique_id(conn, "policies", "pol", nbytes=5)
    now = now_iso()
    conn.execute(
        """
        INSERT INTO policies (
            id, name, description, effect, actions, resources, subject_type, subject_ids,
            conditions, enabled, priority, builtin, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
        """,
        (
            policy_id,
            data["name"],
            data["description"],
            data["effect"],
            json.dumps(data["actions"]),
            json.dumps(data["resources"]),
            data["subject_type"],
            json.dumps(data["subject_ids"]),
            json.dumps(data["conditions"]),
            1 if data["enabled"] else 0,
            data["priority"],
            now,
            now,
        ),
    )
    _human_audit(
        conn,
        actor,
        event_type="policy.created",
        action="policy:create",
        resource=policy_id,
        decision="created",
        reason=f"Created {data['effect'].replace('_', ' ')} policy '{data['name']}'",
        context=data,
    )
    return serialize_policy(_get_policy(conn, policy_id))  # type: ignore[arg-type]


def update_policy(conn: sqlite3.Connection, policy_id: str, payload: dict[str, Any], actor: dict[str, Any]) -> dict[str, Any]:
    policy = _get_policy(conn, policy_id)
    if not policy:
        raise ApiError("Policy not found", status=404, code="policy_not_found")
    try:
        data = _prepare_policy(conn, payload, existing=policy)
    except ValueError as exc:
        raise _validation_error(exc) from None
    changed = sorted(
        key
        for key in data
        if data[key] != (policy.get(key) if key != "description" else policy.get("description") or "")
    )
    conn.execute(
        """
        UPDATE policies SET name = ?, description = ?, effect = ?, actions = ?, resources = ?,
            subject_type = ?, subject_ids = ?, conditions = ?, enabled = ?, priority = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            data["name"],
            data["description"],
            data["effect"],
            json.dumps(data["actions"]),
            json.dumps(data["resources"]),
            data["subject_type"],
            json.dumps(data["subject_ids"]),
            json.dumps(data["conditions"]),
            1 if data["enabled"] else 0,
            data["priority"],
            now_iso(),
            policy_id,
        ),
    )
    _human_audit(
        conn,
        actor,
        event_type="policy.updated",
        action="policy:update",
        resource=policy_id,
        decision="updated",
        reason=f"Updated policy '{data['name']}' ({', '.join(changed) or 'no changes'})",
        context={"changed_fields": changed, "policy": data},
    )
    return serialize_policy(_get_policy(conn, policy_id))  # type: ignore[arg-type]


def delete_policy(conn: sqlite3.Connection, policy_id: str, actor: dict[str, Any]) -> dict[str, Any]:
    policy = _get_policy(conn, policy_id)
    if not policy:
        raise ApiError("Policy not found", status=404, code="policy_not_found")
    if policy["builtin"]:
        raise ApiError(
            "Built-in policies can be disabled but not deleted. Disable it with the toggle instead.",
            status=409,
            code="builtin_policy",
        )
    conn.execute("DELETE FROM policies WHERE id = ?", (policy_id,))
    _human_audit(
        conn,
        actor,
        event_type="policy.deleted",
        action="policy:delete",
        resource=policy_id,
        decision="deleted",
        reason=f"Deleted policy '{policy['name']}'",
        context={"policy": serialize_policy(policy)},
    )
    return {"deleted": True, "id": policy_id}


# ---------------------------------------------------------------------------
# Teams, settings, users, meta
# ---------------------------------------------------------------------------


def create_team(conn: sqlite3.Connection, payload: dict[str, Any], actor: dict[str, Any]) -> dict[str, Any]:
    payload = require_dict(payload)
    try:
        name = clean_text(payload.get("name"), field="name", max_len=60, required=True)
        description = clean_text(payload.get("description"), field="description", max_len=300, required=False) or ""
    except ValueError as exc:
        raise _validation_error(exc) from None
    existing = conn.execute("SELECT id FROM teams WHERE name = ? COLLATE NOCASE", (name,)).fetchone()
    if existing:
        raise ApiError(f"A team named '{name}' already exists", status=409, code="team_name_conflict")
    team_id = _slug_id(conn, "teams", "team", name)
    conn.execute("INSERT INTO teams(id, name, description) VALUES (?, ?, ?)", (team_id, name, description))
    _human_audit(
        conn,
        actor,
        event_type="team.created",
        action="team:create",
        resource=team_id,
        decision="created",
        reason=f"Created team '{name}'",
        context={"name": name, "description": description},
    )
    return {"id": team_id, "name": name, "description": description, "agent_count": 0}


def update_settings(conn: sqlite3.Connection, payload: dict[str, Any], actor: dict[str, Any]) -> dict[str, Any]:
    payload = require_dict(payload)
    allowed = {"workspace_name", "approval_ttl_minutes", "default_token_ttl_minutes", "max_token_ttl_minutes"}
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise ApiError(f"Unknown setting(s): {', '.join(unknown)}", status=400, code="validation_error")
    current = load_settings(conn)
    updates: dict[str, Any] = {}
    try:
        if "workspace_name" in payload:
            updates["workspace_name"] = clean_text(
                payload.get("workspace_name"), field="workspace_name", max_len=60, required=True
            )
        for key, minimum, maximum in (
            ("approval_ttl_minutes", 1, 1440),
            ("default_token_ttl_minutes", 1, 1440),
            ("max_token_ttl_minutes", 1, 1440),
        ):
            if key in payload:
                updates[key] = coerce_int(payload.get(key), field=key, minimum=minimum, maximum=maximum)
    except ValueError as exc:
        raise _validation_error(exc) from None
    merged = {**current, **updates}
    if merged["default_token_ttl_minutes"] > merged["max_token_ttl_minutes"]:
        raise ApiError(
            "Default token TTL cannot exceed the maximum token TTL",
            status=400,
            code="validation_error",
        )
    for key, value in updates.items():
        set_setting(conn, key, str(value))
    if updates:
        _human_audit(
            conn,
            actor,
            event_type="settings.updated",
            action="settings:update",
            resource="workspace",
            decision="updated",
            reason=f"Updated workspace settings: {', '.join(sorted(updates))}",
            context={"changes": updates},
        )
    return load_settings(conn)


def set_workspace_lockdown(conn: sqlite3.Connection, payload: dict[str, Any], actor: dict[str, Any]) -> dict[str, Any]:
    """Engage or lift the workspace-wide emergency lockdown.

    While locked, token issuance and delegation return 423 and every
    authorization request is denied with ``workspace_locked_down``. Operators
    can still sign in, review the audit trail, and lift the lockdown.
    """
    payload = require_dict(payload)
    unknown = sorted(set(payload) - {"locked", "reason"})
    if unknown:
        raise ApiError(f"Unknown field(s): {', '.join(unknown)}", status=400, code="validation_error")
    locked = payload.get("locked")
    if not isinstance(locked, bool):
        raise ApiError("locked must be a boolean", status=400, code="validation_error")
    try:
        reason = clean_text(payload.get("reason"), field="reason", max_len=240, required=False) or ""
    except ValueError as exc:
        raise _validation_error(exc) from None
    current = load_settings(conn)
    if locked and len(reason) < 3:
        raise ApiError(
            "A reason of at least 3 characters is required to enable emergency lockdown",
            status=400,
            code="validation_error",
        )
    if bool(current.get("lockdown")) == locked:
        return current
    now = now_iso()
    actor_name = (actor or {}).get("name") or (actor or {}).get("email") or "operator"
    set_setting(conn, "lockdown", "1" if locked else "0")
    set_setting(conn, "lockdown_reason", reason if locked else "")
    set_setting(conn, "lockdown_at", now if locked else "")
    set_setting(conn, "lockdown_by", actor_name if locked else "")
    if locked:
        event_type = "workspace.lockdown_enabled"
        decision = "locked"
        audit_reason = f"Emergency workspace lockdown enabled: {reason}"
    else:
        event_type = "workspace.lockdown_disabled"
        decision = "unlocked"
        audit_reason = "Emergency workspace lockdown lifted; agent traffic resumed"
        if reason:
            audit_reason += f" ({reason})"
    _human_audit(
        conn,
        actor,
        event_type=event_type,
        action="workspace:lockdown",
        resource="workspace",
        decision=decision,
        reason=audit_reason,
        context={
            "locked": locked,
            "reason": reason,
            "previous_reason": current.get("lockdown_reason") or "",
        },
    )
    return load_settings(conn)


def create_user(
    conn: sqlite3.Connection,
    *,
    email: str,
    name: str,
    role: str,
    password: str,
    title: str | None = None,
    actor: dict[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        clean_email = normalize_email(email, field="email")
        clean_name = clean_text(name, field="name", max_len=80, required=True)
        clean_title = clean_text(title, field="title", max_len=80, required=False) or ""
    except ValueError as exc:
        raise _validation_error(exc) from None
    if role not in USER_ROLES:
        raise ApiError(f"role must be one of: {', '.join(USER_ROLES)}", status=400, code="validation_error")
    if not isinstance(password, str) or len(password) < 8:
        raise ApiError("password must be at least 8 characters", status=400, code="validation_error")
    if load_user_by_email(conn, clean_email):
        raise ApiError(f"A user with email '{clean_email}' already exists", status=409, code="email_conflict")
    user_id = _unique_id(conn, "users", "usr", nbytes=5)
    now = now_iso()
    conn.execute(
        "INSERT INTO users(id, email, name, role, title, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (user_id, clean_email, clean_name, role, clean_title, hash_password(password), now),
    )
    _human_audit(
        conn,
        actor,
        event_type="user.created",
        action="user:create",
        resource=user_id,
        decision="created",
        reason=f"Created {role} account for {clean_email}",
        context={"email": clean_email, "name": clean_name, "role": role},
    )
    user = load_user_by_id(conn, user_id)
    return serialize_user(user)  # type: ignore[arg-type]


def list_users(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM users ORDER BY created_at ASC").fetchall()
    return [serialize_user(dict(row)) for row in rows]


def meta_bundle(conn: sqlite3.Connection) -> dict[str, Any]:
    roles = load_roles(conn)
    agents = conn.execute("SELECT id, name, status, environment, team_id FROM agents ORDER BY name COLLATE NOCASE").fetchall()
    return {
        "teams": load_teams(conn),
        "roles": [
            {
                "id": role["id"],
                "name": role["name"],
                "description": role.get("description") or "",
                "permissions": role["permissions"],
                "builtin": role["builtin"],
            }
            for role in roles
        ],
        "agents": [dict(row) for row in agents],
        "permission_catalog": PERMISSION_CATALOG,
        "condition_fields": CONDITION_FIELDS,
        "condition_ops": CONDITION_OPS,
        "environments": ENVIRONMENT_OPTIONS,
        "risk_tiers": RISK_OPTIONS,
        "subject_types": SUBJECT_TYPE_OPTIONS,
        "settings": load_settings(conn),
    }


# ---------------------------------------------------------------------------
# Agent authentication & token exchange
# ---------------------------------------------------------------------------


def authenticate_api_key(conn: sqlite3.Connection, full_key: str) -> dict[str, Any] | None:
    if not full_key:
        return None
    prefix = api_key_prefix_from(full_key)
    if not prefix:
        return None
    agent = load_agent_by_api_prefix(conn, prefix)
    if not agent:
        return None
    if not secret_matches(full_key, agent.get("api_key_hash")):
        return None
    return agent


def issue_token_response(
    conn: sqlite3.Connection,
    keys: Any,
    agent: dict[str, Any],
    roles_map: dict[str, dict[str, Any]],
    policies: list[dict[str, Any]],
    settings: dict[str, Any],
    *,
    requested_scopes: Any = None,
    ttl_seconds: Any = None,
    purpose: str | None = None,
    amr: str = "api_key",
    delegation_chain: list[dict[str, Any]] | None = None,
    max_parent_remaining: int | None = None,
    actor_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if settings.get("lockdown"):
        reason = (settings.get("lockdown_reason") or "").strip()
        message = (
            f"Workspace is in emergency lockdown: {reason}. Token issuance is paused."
            if reason
            else "Workspace is in emergency lockdown. Token issuance is paused."
        )
        raise ApiError(
            message,
            status=423,
            code="workspace_locked_down",
            extra={"lockdown_reason": reason},
        )
    global_max = int(settings["max_token_ttl_minutes"]) * 60
    cap = min(int(agent["max_token_ttl_seconds"]), global_max)
    if max_parent_remaining is not None:
        cap = min(cap, int(max_parent_remaining))
    if cap < 1:
        raise ApiError("Token lifetime is exhausted", status=400, code="ttl_invalid")
    if ttl_seconds is None:
        ttl = min(int(settings["default_token_ttl_minutes"]) * 60, cap)
    else:
        if isinstance(ttl_seconds, bool):
            raise ApiError("ttl_seconds must be an integer", status=400, code="ttl_invalid")
        if isinstance(ttl_seconds, float):
            if not math.isfinite(ttl_seconds) or not ttl_seconds.is_integer():
                raise ApiError("ttl_seconds must be an integer", status=400, code="ttl_invalid")
            ttl = int(ttl_seconds)
        else:
            try:
                ttl = int(ttl_seconds)
            except (TypeError, ValueError, OverflowError):
                raise ApiError("ttl_seconds must be an integer", status=400, code="ttl_invalid") from None
        if ttl < 1 or ttl > cap:
            raise ApiError(
                f"ttl_seconds must be between 1 and {cap} for this agent",
                status=400,
                code="ttl_exceeds_max",
                details={"max_ttl_seconds": cap},
                extra={"max_ttl_seconds": cap},
            )

    potential = potential_scopes(agent, roles_map, policies)
    if requested_scopes is None:
        scopes = potential
    else:
        if isinstance(requested_scopes, str):
            raw_scopes = [part for part in re.split(r"[\s,]+", requested_scopes) if part]
        elif isinstance(requested_scopes, list):
            raw_scopes = requested_scopes
        else:
            raise ApiError("scopes must be a list of strings", status=400, code="scope_invalid")
        scopes = []
        for raw_scope in raw_scopes:
            if not isinstance(raw_scope, str) or not raw_scope.strip():
                raise ApiError("scopes must be non-empty strings", status=400, code="scope_invalid")
            normalized = raw_scope.strip().lower()
            try:
                normalized = validate_action_pattern(normalized)
            except ValueError as exc:
                raise ApiError(str(exc), status=400, code="scope_invalid") from None
            if normalized not in scopes:
                scopes.append(normalized)
        if len(scopes) > 60:
            raise ApiError("Too many scopes requested (maximum 60)", status=400, code="scope_invalid")
        for scope in scopes:
            if not any(_scope_allowed(scope, pattern) for pattern in potential):
                raise ApiError(
                    f"Requested scope '{scope}' is not granted to this agent",
                    status=403,
                    code="scope_not_granted",
                    details={"scope": scope, "granted_scopes": potential},
                    extra={"scope": scope, "granted_scopes": potential},
                )
    if not scopes:
        raise ApiError(
            "Agent has no granted scopes. Assign a role or direct permission first.",
            status=403,
            code="no_scopes",
            details={"granted_scopes": []},
        )

    clean_purpose = ""
    if purpose is not None:
        try:
            clean_purpose = clean_text(purpose, field="purpose", max_len=200, required=False) or ""
        except ValueError as exc:
            raise _validation_error(exc) from None

    token, claims = keys.sign_agent_token(
        agent,
        scopes,
        ttl,
        purpose=clean_purpose,
        amr=amr,
        delegation_chain=delegation_chain,
    )
    now = now_iso()
    conn.execute("UPDATE agents SET last_seen_at = ? WHERE id = ?", (now, agent["id"]))

    expires_at = iso(datetime.fromtimestamp(claims["exp"], timezone.utc))
    if delegation_chain:
        actor = actor_override or {"id": agent["id"], "name": agent["name"]}
        log_event(
            conn,
            event_type="token.delegated",
            actor_type="agent",
            actor_id=actor.get("id"),
            actor_name=actor.get("name"),
            agent_id=agent["id"],
            action="auth:delegate",
            resource=agent["id"],
            decision="allow",
            reason=f"Issued delegated token for {agent['name']} ({len(scopes)} scope(s), {ttl}s)",
            context={
                "scopes": scopes,
                "ttl_seconds": ttl,
                "purpose": clean_purpose,
                "jti": claims["jti"],
                "act": delegation_chain,
            },
        )
    else:
        log_event(
            conn,
            event_type="token.issued",
            actor_type="agent",
            actor_id=agent["id"],
            actor_name=agent["name"],
            agent_id=agent["id"],
            action="auth:token",
            resource=agent["id"],
            decision="allow",
            reason=f"Issued short-lived token ({len(scopes)} scope(s), {ttl}s)",
            context={"scopes": scopes, "ttl_seconds": ttl, "purpose": clean_purpose, "jti": claims["jti"]},
        )

    response: dict[str, Any] = {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": ttl,
        "expires_at": expires_at,
        "scope": " ".join(scopes),
        "scopes": scopes,
        "jti": claims["jti"],
        "purpose": clean_purpose,
        "agent": {
            "id": agent["id"],
            "name": agent["name"],
            "owner_name": agent.get("owner_name"),
            "team_id": agent.get("team_id"),
            "team_name": agent.get("team_name"),
            "environment": agent["environment"],
            "risk_tier": agent["risk_tier"],
            "status": agent["status"],
        },
    }
    if delegation_chain:
        response["act"] = delegation_chain
    return response


def _scope_allowed(requested: str, pattern: str) -> bool:
    requested_norm = normalize_action(requested)
    pattern_norm = normalize_action(pattern)
    if "*" in requested_norm:
        return pattern_norm == requested_norm or pattern_norm == "*"
    from .authz import match_pattern

    return match_pattern(pattern_norm, requested_norm)
