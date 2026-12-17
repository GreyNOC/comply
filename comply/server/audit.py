"""Append-only, hash-chained audit log.

Every audit row includes the hash of the previous row, so modifying or removing
any historical event breaks verification of the chain from that point forward.
For stronger tamper evidence, anchor the head hash (`/api/audit/verify`) in an
external append-only system or transparency log.
"""

from __future__ import annotations

import hmac
import json
import sqlite3
from typing import Any

from .util import canonical_json, now_iso, sha256_hex

GENESIS_HASH = "0" * 64
_HASHED_FIELDS = (
    "ts",
    "event_type",
    "actor_type",
    "actor_id",
    "actor_name",
    "agent_id",
    "action",
    "resource",
    "decision",
    "reason",
    "context",
    "trace",
    "request_id",
)


def compute_event_hash(previous_hash: str, fields: dict[str, Any]) -> str:
    payload = {key: fields.get(key) for key in _HASHED_FIELDS}
    return sha256_hex(previous_hash + canonical_json(payload))


def _encode_optional_json(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return canonical_json(value)


def _decode_optional_json(value: str | None) -> Any:
    if value is None or value == "":
        return None
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return value


def log_event(
    conn: sqlite3.Connection,
    *,
    event_type: str,
    actor_type: str,
    actor_id: str | None = None,
    actor_name: str | None = None,
    agent_id: str | None = None,
    action: str | None = None,
    resource: str | None = None,
    decision: str | None = None,
    reason: str | None = None,
    context: Any = None,
    trace: Any = None,
    request_id: str | None = None,
    ts: str | None = None,
) -> dict[str, Any]:
    """Append one event inside the caller's write transaction and return it."""
    ts_value = ts or now_iso()
    context_value = _encode_optional_json(context)
    trace_value = _encode_optional_json(trace)
    previous = conn.execute("SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
    previous_hash = previous["hash"] if previous else GENESIS_HASH
    fields: dict[str, Any] = {
        "ts": ts_value,
        "event_type": event_type,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "actor_name": actor_name,
        "agent_id": agent_id,
        "action": action,
        "resource": resource,
        "decision": decision,
        "reason": reason,
        "context": context_value,
        "trace": trace_value,
        "request_id": request_id,
    }
    event_hash = compute_event_hash(previous_hash, fields)
    cursor = conn.execute(
        """
        INSERT INTO audit_events (
            ts, event_type, actor_type, actor_id, actor_name, agent_id, action,
            resource, decision, reason, context, trace, request_id,
            previous_hash, hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            fields["ts"],
            fields["event_type"],
            fields["actor_type"],
            fields["actor_id"],
            fields["actor_name"],
            fields["agent_id"],
            fields["action"],
            fields["resource"],
            fields["decision"],
            fields["reason"],
            fields["context"],
            fields["trace"],
            fields["request_id"],
            previous_hash,
            event_hash,
        ),
    )
    return {
        "id": int(cursor.lastrowid),
        **fields,
        "previous_hash": previous_hash,
        "hash": event_hash,
    }


def serialize_event(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    data["context"] = _decode_optional_json(data.get("context"))
    data["trace"] = _decode_optional_json(data.get("trace"))
    if "id" in data:
        data["id"] = int(data["id"])
    return data


def verify_chain(conn: sqlite3.Connection) -> dict[str, Any]:
    """Recompute every hash and verify each link in the chain."""
    rows = conn.execute("SELECT * FROM audit_events ORDER BY id ASC").fetchall()
    expected_previous = GENESIS_HASH
    head = GENESIS_HASH
    count = 0
    for row in rows:
        count += 1
        data = dict(row)
        if data["previous_hash"] != expected_previous:
            return {
                "valid": False,
                "count": count,
                "head": head,
                "checked": count,
                "broken_at": int(data["id"]),
                "reason": "Previous-hash link does not match the prior event.",
            }
        expected_hash = compute_event_hash(expected_previous, data)
        if not hmac.compare_digest(str(data["hash"]), expected_hash):
            return {
                "valid": False,
                "count": count,
                "head": head,
                "checked": count,
                "broken_at": int(data["id"]),
                "reason": "Event contents do not match the recorded hash.",
            }
        expected_previous = data["hash"]
        head = data["hash"]
    return {
        "valid": True,
        "count": count,
        "head": head,
        "checked": count,
        "broken_at": None,
        "reason": None,
    }
