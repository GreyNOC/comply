"""CLI tests: init, doctor, user management, reset, and serve + demo end-to-end."""

from __future__ import annotations

import os
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def cli_env(extra: dict | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    env["NO_COLOR"] = "1"
    for key in ("COMPLY_DATA_DIR", "COMPLY_DB_PATH", "COMPLY_PUBLIC_URL", "COMPLY_SECRET_KEY", "COMPLY_SEED_DEMO"):
        env.pop(key, None)
    if extra:
        env.update(extra)
    return env


def run_cli(*args: str, env: dict | None = None, timeout: float = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "comply", *args],
        cwd=ROOT,
        env=env or cli_env(),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_health(url: str, proc: subprocess.Popen, timeout: float = 15) -> dict:
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f"Server exited early with code {proc.returncode}")
        try:
            with urllib.request.urlopen(url + "/healthz", timeout=1) as response:
                return __import__("json").loads(response.read().decode())
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = exc
            time.sleep(0.2)
    raise AssertionError(f"Server did not become healthy: {last_error}")


def test_version():
    result = run_cli("--version")
    assert result.returncode == 0
    assert result.stdout.strip().startswith("comply 0.1.0")


def test_init_creates_clean_workspace_and_materializes_keys(tmp_path):
    data_dir = tmp_path / "data"
    result = run_cli(
        "init",
        "--email",
        "ada@acme.test",
        "--password",
        "supersecret123",
        "--name",
        "Ada Admin",
        "--workspace",
        "Acme AI",
        "--data-dir",
        str(data_dir),
    )
    assert result.returncode == 0, result.stderr
    assert "Initialized workspace 'Acme AI'" in result.stdout
    assert "supersecret123" not in result.stdout
    assert "supersecret123" not in result.stderr
    assert (data_dir / "comply.db").exists()
    assert (data_dir / "signing_key.pem").exists()
    assert (data_dir / "session_secret.key").exists()
    assert stat.S_IMODE((data_dir / "signing_key.pem").stat().st_mode) == 0o600
    assert stat.S_IMODE((data_dir / "session_secret.key").stat().st_mode) == 0o600

    conn = sqlite3.connect(data_dir / "comply.db")
    conn.row_factory = sqlite3.Row
    try:
        users = conn.execute("SELECT email, name, role, title FROM users").fetchall()
        assert [dict(u) for u in users] == [
            {"email": "ada@acme.test", "name": "Ada Admin", "role": "admin", "title": "Workspace Admin"}
        ]
        assert conn.execute("SELECT value FROM settings WHERE key='workspace_name'").fetchone()["value"] == "Acme AI"
        assert conn.execute("SELECT value FROM meta WHERE key='demo_seeded'").fetchone()["value"] == "0"
        assert conn.execute("SELECT COUNT(*) AS c FROM roles").fetchone()["c"] == 6
        teams = conn.execute("SELECT id, name FROM teams").fetchall()
        assert [(t["id"], t["name"]) for t in teams] == [("team_core", "Core")]
        assert conn.execute("SELECT COUNT(*) AS c FROM agents").fetchone()["c"] == 0
        initialized = conn.execute("SELECT event_type FROM audit_events").fetchone()["event_type"]
        assert initialized == "workspace.initialized"
    finally:
        conn.close()

    # Cannot initialize the same database twice.
    second = run_cli(
        "init",
        "--email",
        "other@acme.test",
        "--password",
        "supersecret123",
        "--data-dir",
        str(data_dir),
    )
    assert second.returncode == 1
    assert "already has users" in second.stderr


def test_init_validation_errors(tmp_path):
    data_dir = tmp_path / "data"
    missing_email = run_cli("init", "--password", "supersecret123", "--data-dir", str(data_dir))
    assert missing_email.returncode == 2
    short_password = run_cli("init", "--email", "a@b.test", "--password", "short", "--data-dir", str(tmp_path / "other"))
    assert short_password.returncode == 2
    assert "at least 8 characters" in short_password.stderr


def test_doctor_user_add_and_list_after_init(tmp_path):
    data_dir = tmp_path / "data"
    init = run_cli(
        "init",
        "--email",
        "ada@acme.test",
        "--password",
        "supersecret123",
        "--workspace",
        "Acme AI",
        "--data-dir",
        str(data_dir),
    )
    assert init.returncode == 0, init.stderr

    doctor = run_cli("doctor", "--data-dir", str(data_dir))
    assert doctor.returncode == 0, doctor.stdout + doctor.stderr
    assert "audit hash chain intact" in doctor.stdout
    assert "Ed25519 signing key present" in doctor.stdout
    assert "standard workspace" in doctor.stdout
    assert "All checks passed." in doctor.stdout

    added = run_cli(
        "user",
        "add",
        "--email",
        "grace@acme.test",
        "--name",
        "Grace Approver",
        "--role",
        "approver",
        "--password",
        "another-secret-9",
        "--title",
        "Security Reviewer",
        "--data-dir",
        str(data_dir),
    )
    assert added.returncode == 0, added.stderr
    assert "grace@acme.test" in added.stdout
    assert "another-secret-9" not in added.stdout

    listed = run_cli("user", "list", "--data-dir", str(data_dir))
    assert listed.returncode == 0
    assert "ada@acme.test" in listed.stdout
    assert "grace@acme.test" in listed.stdout
    assert "approver" in listed.stdout

    # Duplicate email is rejected cleanly.
    duplicate = run_cli(
        "user",
        "add",
        "--email",
        "grace@acme.test",
        "--name",
        "Duplicate",
        "--role",
        "viewer",
        "--password",
        "another-secret-9",
        "--data-dir",
        str(data_dir),
    )
    assert duplicate.returncode == 1
    assert "already exists" in duplicate.stderr

    # Doctor still passes and counts two operators.
    doctor2 = run_cli("doctor", "--data-dir", str(data_dir))
    assert doctor2.returncode == 0
    assert "2 operator account(s)" in doctor2.stdout


def test_doctor_fails_for_missing_database(tmp_path):
    result = run_cli("doctor", "--data-dir", str(tmp_path / "missing"))
    assert result.returncode == 1
    assert "database file not found" in result.stdout


def test_reset_demo_and_doctor_detects_demo(tmp_path):
    data_dir = tmp_path / "data"
    init = run_cli(
        "init",
        "--email",
        "ada@acme.test",
        "--password",
        "supersecret123",
        "--data-dir",
        str(data_dir),
    )
    assert init.returncode == 0, init.stderr

    # Non-interactive reset without --yes refuses.
    refused = run_cli("reset", "--demo", "--data-dir", str(data_dir))
    assert refused.returncode == 2
    assert "without --yes" in refused.stderr

    reset = run_cli("reset", "--demo", "--yes", "--data-dir", str(data_dir))
    assert reset.returncode == 0, reset.stderr
    assert "Demo workspace reset complete" in reset.stdout

    doctor = run_cli("doctor", "--data-dir", str(data_dir))
    assert doctor.returncode == 0, doctor.stdout
    assert "demo workspace" in doctor.stdout
    assert "9 agent(s)" in doctor.stdout
    assert "8 policy(ies)" in doctor.stdout

    conn = sqlite3.connect(data_dir / "comply.db")
    try:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 3
        assert conn.execute("SELECT COUNT(*) FROM agents").fetchone()[0] == 9
    finally:
        conn.close()


def test_serve_no_demo_on_empty_database_exits_with_instruction(tmp_path):
    result = run_cli("serve", "--no-demo", "--data-dir", str(tmp_path / "empty"), "--port", str(free_port()), timeout=10)
    assert result.returncode == 2
    assert "No workspace exists" in result.stderr
    assert "comply init" in result.stderr


def test_cli_serve_and_demo_end_to_end(tmp_path):
    data_dir = tmp_path / "data"
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    env = cli_env({"COMPLY_DATA_DIR": str(data_dir)})
    log_path = tmp_path / "serve.log"
    with open(log_path, "w", encoding="utf-8") as log:
        proc = subprocess.Popen(
            [sys.executable, "-m", "comply", "serve", "--port", str(port)],
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            health = wait_health(url, proc, timeout=20)
            assert health["status"] == "ok"
            assert health["service"] == "Comply"

            demo = run_cli("demo", "--url", url, timeout=40)
            assert demo.returncode == 0, demo.stdout + demo.stderr
            assert "All 9 scenarios behaved as expected." in demo.stdout
            assert "Research Scout searched the web" in demo.stdout
            assert "denied — Token scope does not include 'crm:read'." in demo.stdout
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    output = log_path.read_text(encoding="utf-8")
    assert "Northstar Labs control plane" in output
    assert "Demo workspace created." in output
    assert "admin@northstar.ai" in output
    assert (data_dir / "comply.db").exists()
    assert (data_dir / "signing_key.pem").exists()

    doctor = run_cli("doctor", "--data-dir", str(data_dir))
    assert doctor.returncode == 0
    assert "demo workspace" in doctor.stdout
    # Demo calls created audit events and pending approvals; the chain must still be intact.
    assert "audit hash chain intact" in doctor.stdout
