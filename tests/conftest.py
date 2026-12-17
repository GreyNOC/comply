"""Shared pytest fixtures for Comply tests."""

from __future__ import annotations

import socket
import sys
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from comply.server.app import create_app  # noqa: E402
from comply.server.seed import DEMO_AGENT_KEYS  # noqa: E402

ADMIN = {"email": "admin@northstar.ai", "password": "comply-admin-demo"}
APPROVER = {"email": "approver@northstar.ai", "password": "comply-approver-demo"}
VIEWER = {"email": "viewer@northstar.ai", "password": "comply-viewer-demo"}


@pytest.fixture
def app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "DATA_DIR": str(tmp_path / "data"),
            "PUBLIC_URL": "http://localhost:8420",
            "SEED_DEMO": True,
        }
    )


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, account=ADMIN):
    session = client.get("/api/auth/session").get_json()
    response = client.post(
        "/api/auth/login",
        json={"email": account["email"], "password": account["password"]},
        headers={"X-CSRF-Token": session["csrf_token"]},
    )
    assert response.status_code == 200, response.get_json()
    return {"X-CSRF-Token": response.get_json()["csrf_token"]}


@pytest.fixture
def admin(client):
    headers = login(client, ADMIN)
    return client, headers


@pytest.fixture
def approver(client):
    headers = login(client, APPROVER)
    return client, headers


@pytest.fixture
def viewer(client):
    headers = login(client, VIEWER)
    return client, headers


def get_token(client, agent_id: str, *, key: str | None = None, scopes=None, ttl_seconds=None) -> dict:
    api_key = key or DEMO_AGENT_KEYS[agent_id]
    body = {}
    if scopes is not None:
        body["scopes"] = scopes
    if ttl_seconds is not None:
        body["ttl_seconds"] = ttl_seconds
    response = client.post("/v1/auth/token", json=body, headers={"X-Comply-Key": api_key})
    assert response.status_code == 200, response.get_json()
    return response.get_json()


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def live_server(app):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = make_server("127.0.0.1", port, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        thread.join(timeout=5)
