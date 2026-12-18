"""Authorization runtime, approvals, executions, overview analytics, and audit queries."""

from __future__ import annotations

import json
import math
import sqlite3
from datetime import datetime, timedelta
from typing import Any

from .audit import log_event, serialize_event, verify_chain
from .authz import (
    ACTION_PATTERN_RE,
    CONTROL_CHARS_RE,
    build_context,
    context_binding_hash,
    evaluate_access,
    normalize_action,
    potential_scopes,
    set_trace_step,
    validate_client_context,
)
from .services import (
    ApiError,
    _human_audit,
    _loads_json,
    _unique_id,
    load_agent,
    load_approval_row,
    load_policies,
    load_roles_map,
    load_settings,
    require_dict,
    serialize_approval,
)
from .util import canonical_json, clean_text, coerce_int, iso, new_id, now_iso, parse_iso, utcnow

AUTHZ_EVENTS = ("authz.allow", "authz.deny", "authz.require_approval")
WEEKDAY_ABBR = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
APPROVAL_STATUSES = ("all", "pending", "approved", "denied", "expired")


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def validate_request_action(value: Any) -> str:
    if not isinstance(value, str):
        raise ApiError("action must be a string such as 'payments:charge'", status=400, code="validation_error")
    action = value.strip().lower()
    if not action or len(action) > 100 or "*" in action or not ACTION_PATTERN_RE.match(action):
        raise ApiError(
            "action must be a concrete resource:action value (for example payments:charge); wildcards are not allowed",
            status=400,
            code="validation_error",
        )
    return action


def validate_request_resource(value: Any) -> str:
    if value is None:
        return "*"
    if not isinstance(value, str):
        raise ApiError("resource must be a string", status=400, code="validation_error")
    resource = value.strip()
    if not resource:
        return "*"
    if len(resource) > 240 or CONTROL_CHARS_RE.search(resource):
        raise ApiError("resource must be at most 240 printable characters", status=400, code="validation_error")
    return resource


def _parse_client_context(value: Any) -> dict[str, Any]:
    try:
        return validate_client_context(value)
    except ValueError as exc:
        raise ApiError(str(exc), status=400, code="validation_error") from None


def _approval_url(public_url: str, approval_id: str) -> str:
    return f"{public_url.rstrip('/')}/#/approvals?focus={approval_id}"


def _log_agent_decision(
    conn: sqlite3.Connection,
    agent: dict[str, Any],
    *,
    action: str,
    resource: str,
    decision: str,
    reason: str,
    context: dict[str, Any],
    trace: dict[str, Any],
    request_id: str,
    event_type: str | None = None,
) -> None:
    event = event_type or {
        "allow": "authz.allow",
        "deny": "authz.deny",
        "require_approval": "authz.require_approval",
    }.get(decision, "authz.deny")
    log_event(
        conn,
        event_type=event,
        actor_type="agent",
        actor_id=agent["id"],
        actor_name=agent["name"],
        agent_id=agent["id"],
        action=action,
        resource=resource,
        decision=decision,
        reason=reason,
        context=context,
        trace=trace,
        request_id=request_id,
    )


def _decision_response(
    *,
    action: str,
    resource: str,
    request_id: str,
    decision: str,
    allowed: bool,
    code: str,
    reason: str,
    trace: dict[str, Any],
    approval_id: str | None = None,
    approval_url: str | None = None,
    approval_status: str | None = None,
    expires_at: str | None = None,
    approved_by: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "decision": decision,
        "allowed": allowed,
        "code": code,
        "reason": reason,
        "action": action,
        "resource": resource,
        "request_id": request_id,
        "trace": trace,
    }
    if approval_id is not None:
        data["approval_id"] = approval_id
    if approval_url is not None:
        data["approval_url"] = approval_url
    if approval_status is not None:
        data["approval_status"] = approval_status
    if expires_at is not None:
        data["expires_at"] = expires_at
    if approved_by is not None:
        data["approved_by"] = approved_by
    if extra:
        data.update(extra)
    return data


# ---------------------------------------------------------------------------
# Authorization runtime
# ---------------------------------------------------------------------------


def authorize_agent(
    conn: sqlite3.Connection,
    *,
    agent_id: str,
    claims: dict[str, Any],
    payload: Any,
    public_url: str,
) -> dict[str, Any]:
    """Evaluate and audit one authorization request inside the caller's transaction."""
    payload = require_dict(payload)
    action = validate_request_action(payload.get("action"))
    resource = validate_request_resource(payload.get("resource", "*"))
    client_context = _parse_client_context(payload.get("context"))
    approval_id_value = payload.get("approval_id")
    if approval_id_value is not None:
        if not isinstance(approval_id_value, str) or not approval_id_value.strip() or len(approval_id_value) > 80:
            raise ApiError("approval_id must be a non-empty string", status=400, code="validation_error")
        approval_id_value = approval_id_value.strip()

    agent = load_agent(conn, agent_id)
    if not agent:
        raise ApiError("Agent not found", status=401, code="invalid_token")
    if int(agent["token_version"]) != int(claims.get("ver", -1)):
        raise ApiError("Token has been revoked; request a new token with the agent key", status=401, code="token_revoked")

    settings = load_settings(conn)
    roles_map = load_roles_map(conn)
    policies = load_policies(conn)
    now = utcnow()
    request_id = new_id("req", 8)
    delegation_chain = claims.get("act") if isinstance(claims.get("act"), list) else None

    context = build_context(
        agent,
        client_context,
        team_name=agent.get("team_name"),
        now=now,
        source="api",
    )
    if delegation_chain:
        chain_ids = [actor.get("sub") for actor in delegation_chain if isinstance(actor, dict)]
        context["delegation_chain"] = chain_ids
        if chain_ids:
            context["delegated_by"] = chain_ids[-1]

    token_scopes = claims.get("scopes")
    if not isinstance(token_scopes, list):
        token_scopes = str(claims.get("scope") or "").split()
    token_scopes = [str(scope) for scope in token_scopes if str(scope).strip()]

    result = evaluate_access(agent, roles_map, policies, token_scopes, action, resource, context)
    trace = result["trace"]
    if delegation_chain:
        trace["delegation"] = delegation_chain
    trace["request"] = {"action": action, "resource": resource}
    decision = result["decision"]
    allowed = result["allowed"]
    code = result["code"]
    reason = result["reason"]

    # Workspace-wide emergency lockdown overrides every policy outcome.
    if settings.get("lockdown"):
        lock_reason = (settings.get("lockdown_reason") or "").strip() or "engaged by an administrator"
        reason = f"Workspace is in emergency lockdown: {lock_reason}."
        decision, allowed = "deny", False
        code = "workspace_locked_down"
        trace["steps"].insert(
            0,
            {
                "step": "workspace_lockdown",
                "label": "Workspace lockdown",
                "status": "fail",
                "detail": reason,
                "locked_at": settings.get("lockdown_at") or "",
                "locked_by": settings.get("lockdown_by") or "",
            },
        )
        set_trace_step(
            trace,
            "approval",
            status="not_required",
            detail="Skipped because workspace lockdown is active.",
        )
        set_trace_step(trace, "decision", status="deny", detail=reason)
        _log_agent_decision(
            conn,
            agent,
            action=action,
            resource=resource,
            decision="deny",
            reason=reason,
            context=context,
            trace=trace,
            request_id=request_id,
        )
        conn.execute("UPDATE agents SET last_seen_at = ? WHERE id = ?", (iso(now), agent["id"]))
        return _decision_response(
            action=action,
            resource=resource,
            request_id=request_id,
            decision="deny",
            allowed=False,
            code="workspace_locked_down",
            reason=reason,
            trace=trace,
            extra={"lockdown_reason": settings.get("lockdown_reason") or ""},
        )

    # Per-agent rate limit (sliding one-minute window over authorization attempts).
    cutoff = iso(now - timedelta(seconds=60))
    recent_count = int(
        conn.execute(
            """
            SELECT COUNT(*) AS c FROM audit_events
            WHERE agent_id = ? AND event_type IN ('authz.allow','authz.deny','authz.require_approval')
              AND ts >= ?
            """,
            (agent_id, cutoff),
        ).fetchone()["c"]
    )
    if recent_count >= int(agent["rate_limit_per_min"]):
        decision, allowed = "deny", False
        code = "rate_limited"
        reason = (
            f"Rate limit exceeded: this agent may make {agent['rate_limit_per_min']} "
            "authorization requests per minute."
        )
        trace["steps"].insert(
            0,
            {
                "step": "rate_limit",
                "label": "Rate limit",
                "status": "fail",
                "detail": reason,
            },
        )
        set_trace_step(trace, "approval", status="not_required", detail="Skipped because the rate limit was exceeded.")
        set_trace_step(trace, "decision", status="deny", detail=reason)
        _log_agent_decision(
            conn,
            agent,
            action=action,
            resource=resource,
            decision="deny",
            reason=reason,
            context=context,
            trace=trace,
            request_id=request_id,
        )
        conn.execute("UPDATE agents SET last_seen_at = ? WHERE id = ?", (iso(now), agent["id"]))
        return _decision_response(
            action=action,
            resource=resource,
            request_id=request_id,
            decision="deny",
            allowed=False,
            code="rate_limited",
            reason=reason,
            trace=trace,
            extra={"retry_after_seconds": 60},
        )

    binding_hash = context_binding_hash(agent_id, action, resource, client_context, delegation_chain)
    approval_id: str | None = None
    approval_url: str | None = None
    approval_status: str | None = None
    expires_at: str | None = None
    approved_by: str | None = None

    if decision == "require_approval":
        required_policy_ids = trace.get("required_approval_policy_ids") or []
        if approval_id_value:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id_value,)).fetchone()
            row_dict = dict(row) if row else None
            expires_dt = parse_iso(row_dict.get("expires_at")) if row_dict else None
            is_expired = bool(expires_dt and expires_dt <= now)
            if row_dict and is_expired and row_dict["status"] in ("pending", "approved") and not row_dict.get("consumed_at"):
                conn.execute("UPDATE approvals SET status = 'expired' WHERE id = ?", (row_dict["id"],))
                row_dict["status"] = "expired"

            invalid_reason: str | None = None
            valid_pending = False
            valid_approved = False
            if not row_dict:
                invalid_reason = "Approval not found."
            elif row_dict["agent_id"] != agent_id:
                invalid_reason = "Approval was issued to a different agent."
            elif (
                normalize_action(row_dict["action"]) != action
                or row_dict["resource"] != resource
                or row_dict["context_hash"] != binding_hash
            ):
                invalid_reason = "Approval does not match this action, resource, or request context."
            elif row_dict["status"] == "pending" and not is_expired:
                valid_pending = True
            elif row_dict["status"] == "approved":
                if is_expired:
                    invalid_reason = "Approval has expired."
                elif row_dict.get("consumed_at"):
                    invalid_reason = "Approval has already been used."
                else:
                    valid_approved = True
            elif row_dict["status"] == "denied":
                invalid_reason = "Approval was denied by a reviewer."
            elif row_dict["status"] == "expired" or is_expired:
                invalid_reason = "Approval has expired."
            else:
                invalid_reason = "Approval is not valid for this request."

            if valid_pending:
                approval_id = row_dict["id"]
                expires_at = row_dict["expires_at"]
                approval_url = _approval_url(public_url, approval_id)
                approval_status = "pending"
                set_trace_step(
                    trace,
                    "approval",
                    status="required",
                    detail=f"Approval {approval_id} is still awaiting a human reviewer.",
                    approval_id=approval_id,
                    expires_at=expires_at,
                )
                set_trace_step(trace, "decision", status="require_approval", detail=reason)
                decision, allowed, code = "require_approval", False, "approval_required"
            elif valid_approved:
                if row_dict.get("consumed_at"):
                    invalid_reason = "Approval has already been used."
                else:
                    cursor = conn.execute(
                        """
                        UPDATE approvals SET consumed_at = ?, consumed_request_id = ?
                        WHERE id = ? AND status = 'approved' AND consumed_at IS NULL
                        """,
                        (iso(now), request_id, row_dict["id"]),
                    )
                    if cursor.rowcount != 1:
                        invalid_reason = "Approval has already been used."
                    else:
                        approval_id = row_dict["id"]
                        expires_at = row_dict["expires_at"]
                        approval_url = _approval_url(public_url, approval_id)
                        approval_status = "approved"
                        approved_by = row_dict.get("decided_by") or "a reviewer"
                        note = row_dict.get("decision_note")
                        detail = f"Approved by {approved_by}."
                        if note:
                            detail += f" Note: {note}"
                        trace["approval_record"] = {
                            "id": approval_id,
                            "decided_by": approved_by,
                            "decided_at": row_dict.get("decided_at"),
                            "decision_note": note,
                        }
                        set_trace_step(trace, "approval", status="pass", detail=detail, approval_id=approval_id)
                        decision, allowed, code = "allow", True, "allowed"
                        reason = f"Approved by {approved_by} and authorized for {agent['name']}."
                        set_trace_step(trace, "decision", status="allow", detail=reason)

            if invalid_reason is not None:
                set_trace_step(
                    trace,
                    "approval",
                    status="fail",
                    detail=invalid_reason,
                )
                set_trace_step(trace, "decision", status="deny", detail=invalid_reason)
                decision, allowed, code, reason = "deny", False, "approval_invalid", invalid_reason
                approval_id = approval_id_value
                approval_status = row_dict["status"] if row_dict else None
        else:
            expire_approvals(conn, now=now)
            existing = conn.execute(
                """
                SELECT * FROM approvals
                WHERE agent_id = ? AND action = ? AND resource = ? AND context_hash = ?
                  AND status = 'pending' AND expires_at > ?
                ORDER BY requested_at DESC LIMIT 1
                """,
                (agent_id, action, resource, binding_hash, iso(now)),
            ).fetchone()
            if existing:
                approval = dict(existing)
            else:
                approval_id_new = _unique_id(conn, "approvals", "apr", nbytes=5)
                ttl_seconds = int(settings["approval_ttl_minutes"]) * 60
                expires_dt = now + timedelta(seconds=ttl_seconds)
                conn.execute(
                    """
                    INSERT INTO approvals (
                        id, agent_id, action, resource, context, context_hash, reason, policy_ids,
                        status, requested_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                    """,
                    (
                        approval_id_new,
                        agent_id,
                        action,
                        resource,
                        canonical_json(context),
                        binding_hash,
                        reason,
                        json.dumps(required_policy_ids),
                        iso(now),
                        iso(expires_dt),
                    ),
                )
                approval = {
                    "id": approval_id_new,
                    "expires_at": iso(expires_dt),
                    "status": "pending",
                }
            approval_id = approval["id"]
            expires_at = approval["expires_at"]
            approval_url = _approval_url(public_url, approval_id)
            approval_status = "pending"
            set_trace_step(
                trace,
                "approval",
                status="required",
                detail=f"Waiting for human approval ({approval_id}).",
                approval_id=approval_id,
                expires_at=expires_at,
            )
            set_trace_step(trace, "decision", status="require_approval", detail=reason)
            decision, allowed, code = "require_approval", False, "approval_required"

    elif decision == "allow":
        set_trace_step(trace, "approval", status="not_required", detail="No human approval required.")
        set_trace_step(trace, "decision", status="allow", detail=reason)
    else:
        set_trace_step(trace, "approval", status="not_required", detail="No human approval required.")
        set_trace_step(trace, "decision", status="deny", detail=reason)

    _log_agent_decision(
        conn,
        agent,
        action=action,
        resource=resource,
        decision=decision,
        reason=reason,
        context=context,
        trace=trace,
        request_id=request_id,
    )
    conn.execute("UPDATE agents SET last_seen_at = ? WHERE id = ?", (iso(now), agent["id"]))

    return _decision_response(
        action=action,
        resource=resource,
        request_id=request_id,
        decision=decision,
        allowed=allowed,
        code=code,
        reason=reason,
        trace=trace,
        approval_id=approval_id,
        approval_url=approval_url,
        approval_status=approval_status,
        expires_at=expires_at,
        approved_by=approved_by,
    )


def simulate_decision(conn: sqlite3.Connection, payload: Any) -> dict[str, Any]:
    """Run the policy engine without writing audit events or creating approvals."""
    payload = require_dict(payload)
    agent_id = payload.get("agent_id")
    if not isinstance(agent_id, str) or not agent_id.strip():
        raise ApiError("agent_id is required", status=400, code="validation_error")
    agent = load_agent(conn, agent_id.strip())
    if not agent:
        raise ApiError("Agent not found", status=404, code="agent_not_found")
    action = validate_request_action(payload.get("action"))
    resource = validate_request_resource(payload.get("resource", "*"))
    client_context = _parse_client_context(payload.get("context"))
    roles_map = load_roles_map(conn)
    policies = load_policies(conn)
    settings = load_settings(conn)
    now = utcnow()
    context = build_context(agent, client_context, team_name=agent.get("team_name"), now=now, source="simulator")
    scopes = potential_scopes(agent, roles_map, policies)
    result = evaluate_access(agent, roles_map, policies, scopes, action, resource, context)
    trace = result["trace"]
    trace["simulation"] = True
    if settings.get("lockdown"):
        lock_reason = (settings.get("lockdown_reason") or "").strip() or "engaged by an administrator"
        reason = f"Workspace is in emergency lockdown: {lock_reason}."
        trace["steps"].insert(
            0,
            {
                "step": "workspace_lockdown",
                "label": "Workspace lockdown",
                "status": "fail",
                "detail": reason,
                "locked_at": settings.get("lockdown_at") or "",
                "locked_by": settings.get("lockdown_by") or "",
            },
        )
        set_trace_step(
            trace,
            "approval",
            status="not_required",
            detail="Skipped because workspace lockdown is active.",
        )
        set_trace_step(trace, "decision", status="deny", detail=reason)
        result = {
            **result,
            "decision": "deny",
            "allowed": False,
            "code": "workspace_locked_down",
            "reason": reason,
            "trace": trace,
        }
    return {
        "simulated": True,
        "agent": {
            "id": agent["id"],
            "name": agent["name"],
            "status": agent["status"],
            "environment": agent["environment"],
            "risk_tier": agent["risk_tier"],
        },
        "action": action,
        "resource": resource,
        "context": context,
        "token_scopes": scopes,
        "evaluated_at": context["evaluated_at"],
        **result,
    }


# ---------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------


def expire_approvals(conn: sqlite3.Connection, now: datetime | None = None) -> None:
    now_ts = iso(now or utcnow())
    conn.execute(
        """
        UPDATE approvals SET status = 'expired'
        WHERE status IN ('pending', 'approved') AND consumed_at IS NULL AND expires_at <= ?
        """,
        (now_ts,),
    )


def list_approvals(conn: sqlite3.Connection, status: str = "all") -> list[dict[str, Any]]:
    status = (status or "all").strip().lower()
    if status not in APPROVAL_STATUSES:
        raise ApiError(
            f"status must be one of: {', '.join(APPROVAL_STATUSES)}", status=400, code="validation_error"
        )
    expire_approvals(conn)
    base = """
        SELECT ap.*, a.name AS agent_name, a.environment AS agent_environment,
               a.risk_tier AS agent_risk_tier, a.owner_name AS agent_owner_name,
               a.owner_email AS agent_owner_email, a.purpose AS agent_purpose,
               t.name AS team_name, t.id AS team_id
        FROM approvals ap
        JOIN agents a ON a.id = ap.agent_id
        LEFT JOIN teams t ON t.id = a.team_id
    """
    params: tuple[Any, ...] = ()
    if status == "all":
        query = base + " ORDER BY CASE WHEN ap.status = 'pending' THEN 0 ELSE 1 END, ap.requested_at DESC"
    elif status == "pending":
        query = base + " WHERE ap.status = 'pending' ORDER BY ap.requested_at ASC"
    else:
        query = base + " WHERE ap.status = ? ORDER BY COALESCE(ap.decided_at, ap.requested_at) DESC"
        params = (status,)
    rows = conn.execute(query, params).fetchall()
    return [serialize_approval(dict(row)) for row in rows]


def agent_get_approval(
    conn: sqlite3.Connection,
    approval_id: str,
    agent_id: str,
    public_url: str,
) -> dict[str, Any]:
    expire_approvals(conn)
    row = load_approval_row(conn, approval_id)
    if not row or row["agent_id"] != agent_id:
        raise ApiError("Approval not found", status=404, code="approval_not_found")
    data = serialize_approval(row)
    data["approval_url"] = _approval_url(public_url, approval_id)
    return data


def decide_approval(
    conn: sqlite3.Connection,
    approval_id: str,
    decision: str,
    user: dict[str, Any],
    note: Any = None,
) -> dict[str, Any]:
    if decision not in ("approve", "deny"):
        raise ApiError("decision must be approve or deny", status=400, code="validation_error")
    try:
        clean_note = clean_text(note, field="note", max_len=500, required=False) or ""
    except ValueError as exc:
        raise ApiError(str(exc), status=400, code="validation_error") from None
    expire_approvals(conn)
    row = load_approval_row(conn, approval_id)
    if not row:
        raise ApiError("Approval not found", status=404, code="approval_not_found")
    if row["status"] != "pending":
        raise ApiError(
            f"Approval is already {row['status']} and cannot be changed.",
            status=409,
            code="approval_not_pending",
            details={"status": row["status"]},
        )
    now = now_iso()
    new_status = "approved" if decision == "approve" else "denied"
    past = "approved" if decision == "approve" else "denied"
    conn.execute(
        """
        UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?, decision_note = ?
        WHERE id = ? AND status = 'pending'
        """,
        (new_status, now, user["name"], clean_note, approval_id),
    )
    reason = f"{past.capitalize()} by {user['name']}"
    if clean_note:
        reason += f": {clean_note}"
    context = _loads_json(row.get("context"), {})
    _human_audit(
        conn,
        user,
        event_type=f"approval.{past}",
        action="approval:approve" if decision == "approve" else "approval:deny",
        resource=row["resource"],
        decision=past,
        reason=reason,
        agent_id=row["agent_id"],
        context={
            "approval_id": approval_id,
            "action": row["action"],
            "request_context": context,
            "note": clean_note,
            "expires_at": row["expires_at"],
        },
    )
    updated = load_approval_row(conn, approval_id)
    return serialize_approval(updated)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Execution reporting
# ---------------------------------------------------------------------------


def report_execution(conn: sqlite3.Connection, agent: dict[str, Any], payload: Any) -> dict[str, Any]:
    payload = require_dict(payload)
    request_id = payload.get("request_id")
    if not isinstance(request_id, str) or not request_id.strip():
        raise ApiError("request_id is required", status=400, code="validation_error")
    request_id = request_id.strip()
    status = str(payload.get("status") or "").strip().lower()
    if status not in ("success", "error"):
        raise ApiError("status must be 'success' or 'error'", status=400, code="validation_error")
    duration_raw = payload.get("duration_ms")
    if isinstance(duration_raw, bool) or not isinstance(duration_raw, (int, float)):
        raise ApiError("duration_ms must be a number between 0 and 3600000", status=400, code="validation_error")
    try:
        duration_value = float(duration_raw)
    except (OverflowError, ValueError):
        raise ApiError("duration_ms must be a number between 0 and 3600000", status=400, code="validation_error") from None
    if not math.isfinite(duration_value) or duration_value < 0 or duration_value > 3_600_000:
        raise ApiError("duration_ms must be a number between 0 and 3600000", status=400, code="validation_error")
    duration_ms = round(duration_value, 2)
    error_text = payload.get("error")
    if error_text is not None and not isinstance(error_text, str):
        raise ApiError("error must be a string", status=400, code="validation_error")
    error_text = (error_text or "")[:500]

    original = conn.execute(
        """
        SELECT * FROM audit_events
        WHERE request_id = ? AND agent_id = ? AND event_type = 'authz.allow'
        ORDER BY id DESC LIMIT 1
        """,
        (request_id, agent["id"]),
    ).fetchone()
    if not original:
        raise ApiError(
            "No allowed authorization matches that request_id for this agent",
            status=404,
            code="unknown_request",
        )
    duplicate = conn.execute(
        """
        SELECT id FROM audit_events
        WHERE request_id = ? AND agent_id = ? AND event_type IN ('execution.completed', 'execution.failed')
        LIMIT 1
        """,
        (request_id, agent["id"]),
    ).fetchone()
    if duplicate:
        return {"ok": True, "duplicate": True, "event_id": int(duplicate["id"])}

    event_type = "execution.completed" if status == "success" else "execution.failed"
    if status == "success":
        reason = f"Tool executed in {duration_ms:.1f} ms"
    else:
        reason = f"Tool failed: {error_text}" if error_text else "Tool failed"
    event = log_event(
        conn,
        event_type=event_type,
        actor_type="agent",
        actor_id=agent["id"],
        actor_name=agent["name"],
        agent_id=agent["id"],
        action=original["action"],
        resource=original["resource"],
        decision=status,
        reason=reason,
        context={
            "duration_ms": duration_ms,
            "error": error_text or None,
            "authorization_request_id": request_id,
            "authorization_event_id": int(original["id"]),
        },
        trace=None,
        request_id=request_id,
    )
    return {"ok": True, "duplicate": False, "event_id": event["id"], "event_type": event_type}


# ---------------------------------------------------------------------------
# Audit queries & exports
# ---------------------------------------------------------------------------


def _range_cutoff(range_value: str) -> str | None:
    range_value = (range_value or "all").strip().lower()
    now = utcnow()
    if range_value in ("", "all"):
        return None
    if range_value == "24h":
        return iso(now - timedelta(hours=24))
    if range_value == "7d":
        return iso(now - timedelta(days=7))
    if range_value == "30d":
        return iso(now - timedelta(days=30))
    raise ApiError("range must be one of: all, 24h, 7d, 30d", status=400, code="validation_error")


def _build_audit_filters(filters: dict[str, Any]) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    q = str(filters.get("q") or "").strip()
    if q:
        escaped_q = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{escaped_q}%"
        like_expr = "LIKE ? ESCAPE '\\'"
        clauses.append(
            "("
            f"COALESCE(actor_name,'') {like_expr} OR COALESCE(action,'') {like_expr} OR COALESCE(resource,'') {like_expr} "
            f"OR COALESCE(reason,'') {like_expr} OR event_type {like_expr} OR COALESCE(agent_id,'') {like_expr} "
            f"OR COALESCE(request_id,'') {like_expr} OR COALESCE(decision,'') {like_expr}"
            ")"
        )
        params.extend([like] * 8)
    decision = str(filters.get("decision") or "").strip().lower()
    if decision in ("allow", "deny", "require_approval"):
        clauses.append("event_type LIKE 'authz.%' AND decision = ?")
        params.append(decision)
    elif decision in ("system", "other"):
        clauses.append("event_type NOT LIKE 'authz.%'")
    elif decision not in ("", "all"):
        raise ApiError("decision filter must be allow, deny, require_approval, system, or all", status=400, code="validation_error")
    event_type = str(filters.get("event") or "").strip()
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    agent_id = str(filters.get("agent_id") or "").strip()
    if agent_id:
        clauses.append("agent_id = ?")
        params.append(agent_id)
    cutoff = _range_cutoff(str(filters.get("range") or "all"))
    if cutoff:
        clauses.append("ts >= ?")
        params.append(cutoff)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    return where, params


def query_audit(conn: sqlite3.Connection, filters: dict[str, Any] | None = None) -> dict[str, Any]:
    filters = filters or {}
    limit = coerce_int(filters.get("limit"), field="limit", minimum=1, maximum=200, default=50)
    offset = coerce_int(filters.get("offset"), field="offset", minimum=0, maximum=1_000_000, default=0)
    where, params = _build_audit_filters(filters)
    total = int(conn.execute(f"SELECT COUNT(*) AS c FROM audit_events{where}", tuple(params)).fetchone()["c"])
    rows = conn.execute(
        f"SELECT * FROM audit_events{where} ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(params) + (limit, offset),
    ).fetchall()
    return {
        "events": [serialize_event(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def export_audit(conn: sqlite3.Connection, filters: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    where, params = _build_audit_filters(filters or {})
    rows = conn.execute(f"SELECT * FROM audit_events{where} ORDER BY id ASC", tuple(params)).fetchall()
    return [serialize_event(row) for row in rows]


def verify_audit(conn: sqlite3.Connection) -> dict[str, Any]:
    return verify_chain(conn)


# ---------------------------------------------------------------------------
# Overview analytics
# ---------------------------------------------------------------------------


def overview_data(conn: sqlite3.Connection) -> dict[str, Any]:
    now = utcnow()
    now_ts = iso(now)
    expire_approvals(conn, now=now)
    settings = load_settings(conn)
    start_day = (now - timedelta(days=6)).replace(hour=0, minute=0, second=0, microsecond=0)
    since_7d = iso(start_day)
    since_24h = iso(now - timedelta(hours=24))
    since_48h = iso(now - timedelta(hours=48))

    status_rows = conn.execute("SELECT status, COUNT(*) AS c FROM agents GROUP BY status").fetchall()
    status_counts = {row["status"]: int(row["c"]) for row in status_rows}
    total_agents = sum(status_counts.values())
    pending_count = int(conn.execute("SELECT COUNT(*) AS c FROM approvals WHERE status = 'pending'").fetchone()["c"])

    decision_rows = conn.execute(
        """
        SELECT * FROM audit_events
        WHERE event_type IN ('authz.allow','authz.deny','authz.require_approval') AND ts >= ?
        ORDER BY id ASC
        """,
        (since_7d,),
    ).fetchall()
    decision_events = [serialize_event(row) for row in decision_rows]

    stats = {
        "active_agents": status_counts.get("active", 0),
        "suspended_agents": status_counts.get("suspended", 0),
        "revoked_agents": status_counts.get("revoked", 0),
        "total_agents": total_agents,
        "decisions_24h": 0,
        "decisions_prev_24h": 0,
        "allowed_24h": 0,
        "denied_24h": 0,
        "approval_required_24h": 0,
        "denied_prev_24h": 0,
        "pending_approvals": pending_count,
    }

    day_buckets: dict[str, dict[str, Any]] = {}
    for offset in range(6, -1, -1):
        day = (now - timedelta(days=offset)).date()
        key = day.isoformat()
        day_buckets[key] = {
            "date": key,
            "label": WEEKDAY_ABBR[day.weekday()],
            "display": day.strftime("%b %d").replace(" 0", " "),
            "allowed": 0,
            "require_approval": 0,
            "denied": 0,
            "total": 0,
        }

    policy_hits: dict[str, dict[str, Any]] = {}
    agent_activity: dict[str, dict[str, Any]] = {}
    for event in decision_events:
        ts = event.get("ts") or ""
        decision = event.get("decision")
        if ts >= since_24h:
            stats["decisions_24h"] += 1
            if decision == "allow":
                stats["allowed_24h"] += 1
            elif decision == "deny":
                stats["denied_24h"] += 1
            elif decision == "require_approval":
                stats["approval_required_24h"] += 1
        elif ts >= since_48h:
            stats["decisions_prev_24h"] += 1
            if decision == "deny":
                stats["denied_prev_24h"] += 1

        day_key = ts[:10]
        bucket = day_buckets.get(day_key)
        bucket_field = {"allow": "allowed", "deny": "denied", "require_approval": "require_approval"}.get(decision)
        if bucket and bucket_field:
            bucket[bucket_field] += 1
            bucket["total"] += 1

        agent_id = event.get("agent_id")
        if agent_id:
            activity = agent_activity.setdefault(
                agent_id,
                {"agent_id": agent_id, "agent_name": event.get("actor_name"), "decisions": 0, "denied": 0, "allowed": 0},
            )
            activity["decisions"] += 1
            if decision == "deny":
                activity["denied"] += 1
            elif decision == "allow":
                activity["allowed"] += 1

        trace = event.get("trace") or {}
        if isinstance(trace, dict):
            for matched in trace.get("matched_policies") or []:
                if not isinstance(matched, dict):
                    continue
                if matched.get("effect") not in ("deny", "require_approval"):
                    continue
                policy_id = matched.get("id") or matched.get("name")
                if not policy_id:
                    continue
                hit = policy_hits.setdefault(
                    str(policy_id),
                    {
                        "policy_id": policy_id,
                        "policy_name": matched.get("name") or policy_id,
                        "effect": matched.get("effect"),
                        "count": 0,
                    },
                )
                hit["count"] += 1

    pending_rows = conn.execute(
        """
        SELECT ap.*, a.name AS agent_name, a.environment AS agent_environment,
               a.risk_tier AS agent_risk_tier, a.owner_name AS agent_owner_name,
               a.owner_email AS agent_owner_email, a.purpose AS agent_purpose,
               t.name AS team_name, t.id AS team_id
        FROM approvals ap
        JOIN agents a ON a.id = ap.agent_id
        LEFT JOIN teams t ON t.id = a.team_id
        WHERE ap.status = 'pending'
        ORDER BY ap.requested_at ASC
        LIMIT 5
        """
    ).fetchall()
    recent_rows = conn.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT 8").fetchall()
    integrity = verify_chain(conn)

    top_agents = sorted(agent_activity.values(), key=lambda item: (-item["decisions"], item["agent_name"] or ""))[:5]
    return {
        "generated_at": now_ts,
        "workspace": {"name": settings["workspace_name"]},
        "stats": stats,
        "decision_series": list(day_buckets.values()),
        "pending_approvals": [serialize_approval(dict(row)) for row in pending_rows],
        "recent_events": [serialize_event(row) for row in recent_rows],
        "policy_hits": sorted(policy_hits.values(), key=lambda item: (-item["count"], item["policy_name"]))[:6],
        "top_agents": top_agents,
        "integrity": integrity,
    }
