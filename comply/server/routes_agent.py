"""Agent-facing HTTP API: token exchange, delegation, authorization, approvals, executions."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from .authz import (
    match_pattern,
    normalize_action,
    potential_scopes,
    static_permissions,
    validate_action_pattern,
)
from .decisions import agent_get_approval, authorize_agent, report_execution
from .security import API_KEY_PREFIX, TokenError
from .services import (
    ApiError,
    authenticate_api_key,
    issue_token_response,
    load_agent,
    load_policies,
    load_roles_map,
    load_settings,
    serialize_agent,
)
from .util import clean_text, iso, utcnow

agent_api = Blueprint("agent_api", __name__)


def _db():
    return current_app.extensions["comply_db"]


def _keys():
    return current_app.extensions["comply_keys"]


def _public_url() -> str:
    return str(current_app.config["PUBLIC_URL"]).rstrip("/")


def _read_json(*, required: bool = True) -> dict[str, Any]:
    raw = request.get_data(cache=True)
    if not raw or not raw.strip():
        if required:
            raise ApiError("Request body must be a JSON object", status=400, code="invalid_json")
        return {}
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError("Request body must be a valid JSON object", status=400, code="invalid_json")
    return data


def _bearer_token() -> str | None:
    header = request.headers.get("Authorization", "")
    if not header:
        return None
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return None
    return parts[1].strip()


def _claims() -> dict[str, Any]:
    token = _bearer_token()
    if not token:
        raise ApiError("Missing bearer token", status=401, code="missing_token")
    try:
        return _keys().verify_agent_token(token)
    except TokenError as exc:
        raise ApiError(str(exc), status=401, code=exc.code) from None


def _resolve_agent(conn, claims: dict[str, Any], *, allow_inactive: bool = False) -> dict[str, Any]:
    agent = load_agent(conn, str(claims.get("sub") or ""))
    if not agent:
        raise ApiError("Agent not found", status=401, code="invalid_token")
    if int(agent["token_version"]) != int(claims.get("ver", -1)):
        raise ApiError(
            "Token has been revoked. Request a new token with the agent key.",
            status=401,
            code="token_revoked",
        )
    if not allow_inactive and agent["status"] != "active":
        message = f"Agent is {agent['status']}."
        if agent.get("status_reason"):
            message += f" {agent['status_reason']}"
        raise ApiError(message, status=403, code="agent_inactive", extra={"agent_status": agent["status"]})
    return agent


def _scopes_from_raw(raw: Any, *, field: str = "scopes") -> list[str]:
    if isinstance(raw, str):
        parts = raw.replace(",", " ").split()
    elif isinstance(raw, list):
        parts = raw
    else:
        raise ApiError(f"{field} must be a list of scope strings", status=400, code="scope_invalid")
    scopes: list[str] = []
    for item in parts:
        if not isinstance(item, str) or not item.strip():
            raise ApiError(f"{field} must contain non-empty strings", status=400, code="scope_invalid")
        normalized = item.strip().lower()
        try:
            normalized = validate_action_pattern(normalized)
        except ValueError as exc:
            raise ApiError(str(exc), status=400, code="scope_invalid") from None
        if normalized not in scopes:
            scopes.append(normalized)
    return scopes


def _scope_not_covered(requested: list[str], available_patterns: list[str]) -> str | None:
    for scope in requested:
        norm = normalize_action(scope)
        if "*" in norm:
            if not any(normalize_action(pattern) in (norm, "*") for pattern in available_patterns):
                return scope
        elif not any(match_pattern(pattern, norm) for pattern in available_patterns):
            return scope
    return None


@agent_api.post("/v1/auth/token")
def token_exchange():
    body = _read_json(required=False)
    header_key = request.headers.get("X-Comply-Key")
    body_key = body.get("api_key")
    if body_key is not None and not isinstance(body_key, str):
        raise ApiError("api_key must be a string", status=400, code="validation_error")
    key = (header_key or body_key or "").strip()
    if not key:
        bearer = _bearer_token()
        if bearer and bearer.startswith(API_KEY_PREFIX):
            key = bearer
    if not key:
        raise ApiError(
            "Provide an agent API key in the X-Comply-Key header",
            status=401,
            code="missing_api_key",
        )
    with _db().tx() as conn:
        agent = authenticate_api_key(conn, key)
        if not agent:
            raise ApiError("Invalid agent API key", status=401, code="invalid_api_key")
        if agent["status"] != "active":
            message = f"Agent is {agent['status']} and cannot obtain tokens."
            if agent.get("status_reason"):
                message += f" {agent['status_reason']}"
            raise ApiError(
                message,
                status=403,
                code="agent_inactive",
                extra={"agent_status": agent["status"]},
            )
        roles_map = load_roles_map(conn)
        policies = load_policies(conn)
        settings = load_settings(conn)
        raw_scopes = body.get("scopes", body.get("scope"))
        result = issue_token_response(
            conn,
            _keys(),
            agent,
            roles_map,
            policies,
            settings,
            requested_scopes=raw_scopes,
            ttl_seconds=body.get("ttl_seconds"),
            purpose=body.get("purpose"),
            amr="api_key",
        )
    return jsonify(result)


@agent_api.post("/v1/auth/delegate")
def token_delegate():
    claims = _claims()
    body = _read_json(required=True)
    if "scopes" not in body:
        raise ApiError("scopes is required when delegating", status=400, code="scope_invalid")
    requested = _scopes_from_raw(body.get("scopes"))
    if not requested:
        raise ApiError("At least one scope is required", status=400, code="scope_invalid")
    if len(requested) > 60:
        raise ApiError("Too many scopes requested (maximum 60)", status=400, code="scope_invalid")

    parent_scopes = claims.get("scopes")
    if not isinstance(parent_scopes, list):
        parent_scopes = str(claims.get("scope") or "").split()
    parent_scopes = [str(scope) for scope in parent_scopes if str(scope).strip()]
    if not any(match_pattern(pattern, "iam:delegate") for pattern in parent_scopes):
        raise ApiError(
            "The parent token does not include the 'iam:delegate' scope",
            status=403,
            code="delegation_not_allowed",
        )
    uncovered = _scope_not_covered(requested, parent_scopes)
    if uncovered:
        raise ApiError(
            f"Delegated scope '{uncovered}' exceeds the parent token's scopes",
            status=403,
            code="scope_exceeds_parent",
            details={"scope": uncovered, "parent_scopes": parent_scopes},
        )

    with _db().tx() as conn:
        parent = _resolve_agent(conn, claims, allow_inactive=False)
        target_id = body.get("agent_id") or parent["id"]
        if not isinstance(target_id, str) or not target_id.strip():
            raise ApiError("agent_id must be a non-empty string", status=400, code="validation_error")
        target_id = target_id.strip()
        target = load_agent(conn, target_id)
        if not target:
            raise ApiError("Target agent not found", status=404, code="agent_not_found")
        if target["status"] != "active":
            raise ApiError(
                f"Target agent is {target['status']} and cannot receive delegated tokens.",
                status=403,
                code="agent_inactive",
                extra={"agent_status": target["status"]},
            )
        roles_map = load_roles_map(conn)
        policies = load_policies(conn)
        settings = load_settings(conn)
        target_potential = potential_scopes(target, roles_map, policies)
        uncovered_target = _scope_not_covered(requested, target_potential)
        if uncovered_target:
            raise ApiError(
                f"Target agent does not hold delegated scope '{uncovered_target}'",
                status=403,
                code="scope_not_granted",
                details={"scope": uncovered_target, "target_scopes": target_potential},
            )

        now_ts = int(utcnow().timestamp())
        parent_exp = int(claims.get("exp") or 0)
        remaining = parent_exp - now_ts
        if remaining < 1:
            raise ApiError("Parent token has expired", status=401, code="token_expired")
        cap = min(
            remaining,
            int(target["max_token_ttl_seconds"]),
            int(settings["max_token_ttl_minutes"]) * 60,
        )
        requested_ttl = body.get("ttl_seconds")
        if requested_ttl is None:
            ttl = min(300, cap)
            if ttl < 1:
                raise ApiError("Parent token has insufficient lifetime left", status=400, code="ttl_invalid")
            requested_ttl = ttl
        try:
            purpose = clean_text(body.get("purpose") or "Delegated task", field="purpose", max_len=200, required=False) or ""
        except ValueError as exc:
            raise ApiError(str(exc), status=400, code="validation_error") from None

        existing_chain = claims.get("act") if isinstance(claims.get("act"), list) else []
        chain = list(existing_chain) + [{"sub": parent["id"], "agent_name": parent["name"]}]
        result = issue_token_response(
            conn,
            _keys(),
            target,
            roles_map,
            policies,
            settings,
            requested_scopes=requested,
            ttl_seconds=requested_ttl,
            purpose=purpose,
            amr="token_exchange",
            delegation_chain=chain,
            max_parent_remaining=remaining,
            actor_override={"id": parent["id"], "name": parent["name"]},
        )
    return jsonify(result)


@agent_api.post("/v1/authorize")
def authorize():
    claims = _claims()
    body = _read_json(required=True)
    with _db().tx() as conn:
        agent = _resolve_agent(conn, claims, allow_inactive=True)
        result = authorize_agent(
            conn,
            agent_id=agent["id"],
            claims=claims,
            payload=body,
            public_url=_public_url(),
        )
    return jsonify(result)


@agent_api.get("/v1/me")
def me():
    claims = _claims()
    with _db().read() as conn:
        agent = _resolve_agent(conn, claims, allow_inactive=False)
        roles_map = load_roles_map(conn)
        policies = load_policies(conn)
        identity = serialize_agent(agent, roles_map, policies)
        payload = {
            "agent": identity,
            "entitlements": {
                "effective_permissions": static_permissions(agent, roles_map),
                "potential_scopes": potential_scopes(agent, roles_map, policies),
                "roles": [{"id": r["id"], "name": r["name"]} for r in identity.get("roles", [])],
            },
            "token": {
                "jti": claims.get("jti"),
                "scopes": claims.get("scopes") or str(claims.get("scope") or "").split(),
                "purpose": claims.get("purpose") or "",
                "amr": claims.get("amr") or [],
                "issued_at": iso(datetime.fromtimestamp(int(claims["iat"]), timezone.utc)),
                "expires_at": iso(datetime.fromtimestamp(int(claims["exp"]), timezone.utc)),
                "delegation_chain": claims.get("act") or [],
                "issuer": claims.get("iss"),
                "audience": claims.get("aud"),
            },
        }
    return jsonify(payload)


@agent_api.get("/v1/approvals/<approval_id>")
def approval_status(approval_id: str):
    claims = _claims()
    with _db().tx() as conn:
        agent = _resolve_agent(conn, claims, allow_inactive=False)
        data = agent_get_approval(conn, approval_id, agent["id"], _public_url())
    return jsonify(data)


@agent_api.post("/v1/executions")
def execution_report():
    claims = _claims()
    body = _read_json(required=True)
    with _db().tx() as conn:
        agent = _resolve_agent(conn, claims, allow_inactive=True)
        result = report_execution(conn, agent, body)
    return jsonify(result)


@agent_api.get("/.well-known/jwks.json")
@agent_api.get("/v1/jwks.json")
def jwks():
    response = jsonify(_keys().jwks())
    response.headers["Cache-Control"] = "public, max-age=300"
    return response


@agent_api.get("/.well-known/openid-configuration")
def openid_configuration():
    response = jsonify(_keys().openid_configuration(_public_url()))
    response.headers["Cache-Control"] = "public, max-age=300"
    return response
