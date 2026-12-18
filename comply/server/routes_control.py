"""Control-plane API used by the Comply web console."""

from __future__ import annotations

import csv
import hmac
import io
import json
import secrets
import threading
import time
from functools import wraps
from typing import Any

from flask import Blueprint, current_app, g, jsonify, make_response, request, session

from .. import __version__
from .audit import log_event
from .catalog import PERMISSION_CATALOG
from .db import count_rows
from .decisions import (
    decide_approval,
    export_audit,
    list_approvals,
    overview_data,
    query_audit,
    simulate_decision,
    verify_audit,
)
from .security import AUDIENCE, SIGNING_ALGORITHM, verify_password
from .seed import demo_accounts_public
from .services import (
    ApiError,
    create_agent,
    create_policy,
    create_role,
    create_team,
    delete_policy,
    delete_role,
    get_agent_detail,
    is_demo_mode,
    list_agents,
    list_policies,
    list_roles,
    load_settings,
    load_user_by_email,
    load_user_by_id,
    meta_bundle,
    rotate_agent_key,
    serialize_user,
    set_agent_status,
    set_workspace_lockdown,
    update_agent,
    update_policy,
    update_role,
    update_settings,
    workspace_public,
)
from .util import now_iso

control_bp = Blueprint("control_api", __name__, url_prefix="/api")


class LoginLimiter:
    """In-memory sliding-window limiter for failed console sign-ins."""

    def __init__(self, max_attempts: int = 8, window_seconds: int = 300, max_keys: int = 4096):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max(1, int(max_keys))
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> list[float]:
        entries = [ts for ts in self._failures.get(key, []) if now - ts < self.window_seconds]
        if entries:
            self._failures[key] = entries
        else:
            self._failures.pop(key, None)
        return entries

    def _prune_all(self, now: float) -> None:
        for key in list(self._failures):
            self._prune(key, now)

    def is_blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._prune(key, time.monotonic())) >= self.max_attempts

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = time.monotonic()
            entries = self._prune(key, now)
            if key not in self._failures and len(self._failures) >= self.max_keys:
                self._prune_all(now)
                while len(self._failures) >= self.max_keys:
                    # Dicts preserve insertion order; evict the oldest tracked key.
                    self._failures.pop(next(iter(self._failures)), None)
            entries.append(now)
            self._failures[key] = entries

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


def _db():
    return current_app.extensions["comply_db"]


def _keys():
    return current_app.extensions["comply_keys"]


def _public_url() -> str:
    return str(current_app.config["PUBLIC_URL"]).rstrip("/")


def _permissions(role: str | None) -> dict[str, Any] | None:
    if not role:
        return None
    return {
        "role": role,
        "manage": role == "admin",
        "approve": role in ("admin", "approver"),
    }


def _current_user() -> dict[str, Any] | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    with _db().read() as conn:
        user = load_user_by_id(conn, str(user_id))
    if not user:
        session.clear()
        return None
    return user


def _verify_csrf() -> None:
    expected = session.get("csrf")
    provided = request.headers.get("X-CSRF-Token", "")
    if not expected or not provided or not hmac.compare_digest(str(expected), str(provided)):
        raise ApiError("Invalid or missing CSRF token", status=403, code="csrf_failed")


def control_api(*, roles: tuple[str, ...] | None = None, csrf: bool = True):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = _current_user()
            if not user:
                raise ApiError("Authentication required", status=401, code="unauthenticated")
            if csrf and request.method in ("POST", "PUT", "PATCH", "DELETE"):
                _verify_csrf()
            if roles and user["role"] not in roles:
                raise ApiError(
                    f"Your role ({user['role']}) cannot perform this action.",
                    status=403,
                    code="forbidden",
                )
            g.user = user
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def _json_body(*, required: bool = True) -> dict[str, Any]:
    raw = request.get_data(cache=True)
    if not raw or not raw.strip():
        if required:
            raise ApiError("Request body must be a JSON object", status=400, code="invalid_json")
        return {}
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError("Request body must be a valid JSON object", status=400, code="invalid_json")
    return data


# ---------------------------------------------------------------------------
# Authentication & session
# ---------------------------------------------------------------------------


@control_bp.get("/auth/session")
def auth_session():
    csrf = session.get("csrf")
    if not csrf:
        csrf = secrets.token_urlsafe(24)
        session["csrf"] = csrf
    user = _current_user()
    with _db().read() as conn:
        settings = load_settings(conn)
        demo = is_demo_mode(conn)
    response = jsonify(
        {
            "authenticated": bool(user),
            "user": serialize_user(user) if user else None,
            "csrf_token": csrf,
            "workspace": workspace_public(settings),
            "permissions": _permissions(user["role"]) if user else None,
            "demo_mode": demo,
            "demo_accounts": demo_accounts_public() if demo else [],
        }
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@control_bp.post("/auth/login")
def auth_login():
    _verify_csrf()
    body = _json_body(required=True)
    email = body.get("email")
    password = body.get("password")
    if not isinstance(email, str) or not isinstance(password, str) or not email.strip() or not password:
        raise ApiError("Email and password are required", status=400, code="validation_error")
    email = email.strip().lower()
    if len(email) > 254 or len(password) > 1024:
        raise ApiError("Email or password is too long", status=400, code="validation_error")
    limiter: LoginLimiter = current_app.extensions["login_limiter"]
    limiter_key = f"{request.remote_addr or 'unknown'}:{email}"
    if limiter.is_blocked(limiter_key):
        raise ApiError(
            "Too many failed sign-in attempts. Try again in a few minutes.",
            status=429,
            code="rate_limited",
            extra={"retry_after_seconds": limiter.window_seconds},
        )
    # Verify the scrypt password hash outside any SQLite write transaction so
    # slow password checks never hold the database write lock.
    with _db().read() as conn:
        lookup = load_user_by_email(conn, email)
        password_hash = lookup["password_hash"] if lookup else None
    if not verify_password(password_hash, password):
        limiter.record_failure(limiter_key)
        raise ApiError("Invalid email or password", status=401, code="invalid_credentials")
    limiter.reset(limiter_key)
    user = lookup
    if not user:
        raise ApiError("Invalid email or password", status=401, code="invalid_credentials")
    with _db().tx() as conn:
        updated = load_user_by_id(conn, user["id"])
        if not updated:
            limiter.record_failure(limiter_key)
            raise ApiError("Invalid email or password", status=401, code="invalid_credentials")
        now = now_iso()
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, user["id"]))
        updated = load_user_by_id(conn, user["id"])
        log_event(
            conn,
            event_type="user.login",
            actor_type="human",
            actor_id=user["id"],
            actor_name=user["name"],
            action="user:login",
            resource=user["id"],
            decision="success",
            reason=f"{user['name']} signed in to the control plane",
            context={"email": user["email"], "role": user["role"]},
        )
        workspace = workspace_public(load_settings(conn))

    session.clear()
    session["user_id"] = updated["id"]
    session["csrf"] = secrets.token_urlsafe(24)
    session.permanent = True
    response = jsonify(
        {
            "user": serialize_user(updated),
            "csrf_token": session["csrf"],
            "workspace": workspace,
            "permissions": _permissions(updated["role"]),
        }
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@control_bp.post("/auth/logout")
@control_api()
def auth_logout():
    user = g.user
    with _db().tx() as conn:
        log_event(
            conn,
            event_type="user.logout",
            actor_type="human",
            actor_id=user["id"],
            actor_name=user["name"],
            action="user:logout",
            resource=user["id"],
            decision="success",
            reason=f"{user['name']} signed out",
        )
    session.clear()
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Metadata & overview
# ---------------------------------------------------------------------------


@control_bp.get("/meta")
@control_api()
def meta():
    with _db().read() as conn:
        data = meta_bundle(conn)
        data["demo_mode"] = is_demo_mode(conn)
    return jsonify(data)


@control_bp.get("/overview")
@control_api()
def overview():
    with _db().tx() as conn:
        data = overview_data(conn)
    response = jsonify(data)
    response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------


@control_bp.get("/agents")
@control_api()
def agents_list():
    with _db().read() as conn:
        agents = list_agents(conn)
    return jsonify({"agents": agents})


@control_bp.post("/agents")
@control_api(roles=("admin",))
def agents_create():
    body = _json_body(required=True)
    with _db().tx() as conn:
        agent, api_key = create_agent(conn, body, g.user)
    return (
        jsonify(
            {
                "agent": agent,
                "api_key": api_key,
                "warning": "Store this API key now. It will not be shown again.",
            }
        ),
        201,
    )


@control_bp.get("/agents/<agent_id>")
@control_api()
def agent_detail(agent_id: str):
    with _db().read() as conn:
        agent = get_agent_detail(conn, agent_id)
    return jsonify({"agent": agent})


@control_bp.patch("/agents/<agent_id>")
@control_api(roles=("admin",))
def agent_update(agent_id: str):
    body = _json_body(required=True)
    with _db().tx() as conn:
        agent = update_agent(conn, agent_id, body, g.user)
    return jsonify({"agent": agent})


@control_bp.post("/agents/<agent_id>/suspend")
@control_api(roles=("admin",))
def agent_suspend(agent_id: str):
    body = _json_body(required=False)
    with _db().tx() as conn:
        agent = set_agent_status(conn, agent_id, "suspend", body, g.user)
    return jsonify({"agent": agent})


@control_bp.post("/agents/<agent_id>/resume")
@control_api(roles=("admin",))
def agent_resume(agent_id: str):
    body = _json_body(required=False)
    with _db().tx() as conn:
        agent = set_agent_status(conn, agent_id, "resume", body, g.user)
    return jsonify({"agent": agent})


@control_bp.post("/agents/<agent_id>/revoke")
@control_api(roles=("admin",))
def agent_revoke(agent_id: str):
    body = _json_body(required=False)
    with _db().tx() as conn:
        agent = set_agent_status(conn, agent_id, "revoke", body, g.user)
    return jsonify({"agent": agent})


@control_bp.post("/agents/<agent_id>/rotate-key")
@control_api(roles=("admin",))
def agent_rotate_key(agent_id: str):
    with _db().tx() as conn:
        agent, api_key = rotate_agent_key(conn, agent_id, g.user)
    return jsonify(
        {
            "agent": agent,
            "api_key": api_key,
            "warning": "Store this API key now. It will not be shown again. Existing tokens were revoked.",
        }
    )


@control_bp.post("/simulate")
@control_api()
def simulate():
    body = _json_body(required=True)
    with _db().read() as conn:
        result = simulate_decision(conn, body)
    return jsonify(result)


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------


@control_bp.get("/policies")
@control_api()
def policies_list():
    with _db().read() as conn:
        policies = list_policies(conn)
    return jsonify({"policies": policies})


@control_bp.post("/policies")
@control_api(roles=("admin",))
def policies_create():
    body = _json_body(required=True)
    with _db().tx() as conn:
        policy = create_policy(conn, body, g.user)
    return jsonify({"policy": policy}), 201


@control_bp.patch("/policies/<policy_id>")
@control_api(roles=("admin",))
def policies_update(policy_id: str):
    body = _json_body(required=True)
    with _db().tx() as conn:
        policy = update_policy(conn, policy_id, body, g.user)
    return jsonify({"policy": policy})


@control_bp.delete("/policies/<policy_id>")
@control_api(roles=("admin",))
def policies_delete(policy_id: str):
    with _db().tx() as conn:
        result = delete_policy(conn, policy_id, g.user)
    return jsonify(result)


# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------


@control_bp.get("/roles")
@control_api()
def roles_list():
    with _db().read() as conn:
        roles = list_roles(conn)
    return jsonify({"roles": roles})


@control_bp.post("/roles")
@control_api(roles=("admin",))
def roles_create():
    body = _json_body(required=True)
    with _db().tx() as conn:
        role = create_role(conn, body, g.user)
    return jsonify({"role": role}), 201


@control_bp.patch("/roles/<role_id>")
@control_api(roles=("admin",))
def roles_update(role_id: str):
    body = _json_body(required=True)
    with _db().tx() as conn:
        role = update_role(conn, role_id, body, g.user)
    return jsonify({"role": role})


@control_bp.delete("/roles/<role_id>")
@control_api(roles=("admin",))
def roles_delete(role_id: str):
    with _db().tx() as conn:
        result = delete_role(conn, role_id, g.user)
    return jsonify(result)


# ---------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------


@control_bp.get("/approvals")
@control_api()
def approvals_list():
    status = request.args.get("status", "all")
    with _db().tx() as conn:
        approvals = list_approvals(conn, status)
    return jsonify({"approvals": approvals})


@control_bp.post("/approvals/<approval_id>/approve")
@control_api(roles=("admin", "approver"))
def approvals_approve(approval_id: str):
    body = _json_body(required=False)
    with _db().tx() as conn:
        approval = decide_approval(conn, approval_id, "approve", g.user, body.get("note"))
    return jsonify({"approval": approval})


@control_bp.post("/approvals/<approval_id>/deny")
@control_api(roles=("admin", "approver"))
def approvals_deny(approval_id: str):
    body = _json_body(required=False)
    with _db().tx() as conn:
        approval = decide_approval(conn, approval_id, "deny", g.user, body.get("note"))
    return jsonify({"approval": approval})


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------


def _audit_filter_args() -> dict[str, Any]:
    return {
        "q": request.args.get("q", ""),
        "decision": request.args.get("decision", ""),
        "event": request.args.get("event", ""),
        "agent_id": request.args.get("agent_id", ""),
        "range": request.args.get("range", "all"),
    }


@control_bp.get("/audit")
@control_api()
def audit_list():
    filters = _audit_filter_args()
    filters["limit"] = request.args.get("limit", "50")
    filters["offset"] = request.args.get("offset", "0")
    try:
        with _db().read() as conn:
            data = query_audit(conn, filters)
    except ValueError as exc:
        raise ApiError(str(exc), status=400, code="validation_error") from None
    response = jsonify(data)
    response.headers["Cache-Control"] = "no-store"
    return response


@control_bp.get("/audit/verify")
@control_api()
def audit_verify():
    with _db().read() as conn:
        result = verify_audit(conn)
    return jsonify(result)


def _csv_safe_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula prefixes to prevent CSV injection."""
    if isinstance(value, str) and value:
        stripped = value.lstrip()
        if stripped[:1] in ("=", "+", "-", "@") or value[:1] in ("\t", "\r"):
            return "'" + value
    return value


@control_bp.get("/audit/export")
@control_api()
def audit_export():
    export_format = (request.args.get("format") or "csv").strip().lower()
    if export_format not in ("csv", "json"):
        raise ApiError("format must be csv or json", status=400, code="validation_error")
    filters = _audit_filter_args()
    with _db().read() as conn:
        events = export_audit(conn, filters)
        chain = verify_audit(conn)
        workspace_name = load_settings(conn)["workspace_name"]
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    if export_format == "json":
        document = {
            "exported_at": now_iso(),
            "workspace": workspace_name,
            "chain": chain,
            "event_count": len(events),
            "events": events,
        }
        payload = json.dumps(document, indent=2, ensure_ascii=False)
        mimetype = "application/json; charset=utf-8"
        filename = f"comply-audit-{stamp}.json"
    else:
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            [
                "id",
                "timestamp",
                "event_type",
                "decision",
                "actor_type",
                "actor_id",
                "actor_name",
                "agent_id",
                "action",
                "resource",
                "reason",
                "request_id",
                "context",
                "trace",
                "hash",
                "previous_hash",
            ]
        )
        for event in events:
            row = [
                event.get("id"),
                event.get("ts"),
                event.get("event_type"),
                event.get("decision") or "",
                event.get("actor_type") or "",
                event.get("actor_id") or "",
                event.get("actor_name") or "",
                event.get("agent_id") or "",
                event.get("action") or "",
                event.get("resource") or "",
                event.get("reason") or "",
                event.get("request_id") or "",
                json.dumps(event.get("context"), sort_keys=True) if event.get("context") is not None else "",
                json.dumps(event.get("trace"), sort_keys=True) if event.get("trace") is not None else "",
                event.get("hash") or "",
                event.get("previous_hash") or "",
            ]
            writer.writerow([_csv_safe_cell(cell) for cell in row])
        payload = output.getvalue()
        mimetype = "text/csv; charset=utf-8"
        filename = f"comply-audit-{stamp}.csv"
    response = make_response(payload)
    response.headers["Content-Type"] = mimetype
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------------------
# Settings & teams
# ---------------------------------------------------------------------------


def _settings_response(conn) -> dict[str, Any]:
    settings = load_settings(conn)
    base = _public_url()
    system = {
        "public_url": base,
        "issuer": _keys().issuer,
        "audience": AUDIENCE,
        "jwks_url": f"{base}/.well-known/jwks.json",
        "key_id": _keys().kid,
        "algorithm": SIGNING_ALGORITHM,
        "version": __version__,
        "demo_mode": is_demo_mode(conn),
        "counts": {
            "agents": count_rows(conn, "agents"),
            "policies": count_rows(conn, "policies"),
            "approvals": count_rows(conn, "approvals"),
            "audit_events": count_rows(conn, "audit_events"),
        },
        "endpoints": {
            "token": f"{base}/v1/auth/token",
            "delegate": f"{base}/v1/auth/delegate",
            "authorize": f"{base}/v1/authorize",
            "approvals": f"{base}/v1/approvals/{{approval_id}}",
            "executions": f"{base}/v1/executions",
            "me": f"{base}/v1/me",
            "jwks": f"{base}/.well-known/jwks.json",
            "discovery": f"{base}/.well-known/openid-configuration",
            "readyz": f"{base}/readyz",
        },
        "permission_catalog": PERMISSION_CATALOG,
    }
    return {"settings": settings, "system": system}


@control_bp.get("/settings")
@control_api()
def settings_get():
    with _db().read() as conn:
        data = _settings_response(conn)
    return jsonify(data)


@control_bp.put("/settings")
@control_api(roles=("admin",))
def settings_update():
    body = _json_body(required=True)
    with _db().tx() as conn:
        update_settings(conn, body, g.user)
        data = _settings_response(conn)
    return jsonify(data)


@control_bp.post("/settings/lockdown")
@control_api(roles=("admin",))
def settings_lockdown():
    body = _json_body(required=True)
    with _db().tx() as conn:
        set_workspace_lockdown(conn, body, g.user)
        data = _settings_response(conn)
    return jsonify(data)


@control_bp.post("/teams")
@control_api(roles=("admin",))
def teams_create():
    body = _json_body(required=True)
    with _db().tx() as conn:
        team = create_team(conn, body, g.user)
    return jsonify({"team": team}), 201
