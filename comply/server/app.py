"""Flask application factory for the Comply control plane."""

from __future__ import annotations

import logging
import os
from datetime import timedelta
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

from .. import __version__
from .db import Database
from .routes_agent import agent_api
from .routes_control import LoginLimiter, control_bp
from .routes_web import web_bp
from .security import KeyManager, load_or_create_session_secret
from .seed import seed_demo
from .services import ApiError
from .util import now_iso

CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "manifest-src 'self'; "
    "worker-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

_HTTP_CODES = {
    400: "bad_request",
    401: "unauthenticated",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    423: "locked",
    503: "service_unavailable",
    413: "payload_too_large",
    429: "rate_limited",
}


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def create_app(config: dict[str, Any] | None = None) -> Flask:
    """Create a configured Comply Flask app.

    Config keys (all optional):
        DATA_DIR, DB_PATH, PUBLIC_URL, SECRET_KEY, SEED_DEMO, WORKSPACE_NAME,
        SESSION_COOKIE_SECURE, MAX_CONTENT_LENGTH, TESTING
    """
    app = Flask(__name__, static_folder=None, template_folder=None)
    project_root = Path(__file__).resolve().parents[2]
    defaults: dict[str, Any] = {
        "DATA_DIR": os.environ.get("COMPLY_DATA_DIR") or str(project_root / "data"),
        "DB_PATH": os.environ.get("COMPLY_DB_PATH") or None,
        "PUBLIC_URL": os.environ.get("COMPLY_PUBLIC_URL") or "http://localhost:8420",
        "SECRET_KEY": os.environ.get("COMPLY_SECRET_KEY") or None,
        "SESSION_COOKIE_SECURE": _env_bool("COMPLY_SECURE_COOKIES", False),
        "MAX_CONTENT_LENGTH": 1024 * 1024,
        "SEED_DEMO": _env_bool("COMPLY_SEED_DEMO", False),
        "WORKSPACE_NAME": "Northstar Labs",
        "TESTING": False,
    }
    app.config.from_mapping(defaults)
    if config:
        app.config.update(config)

    data_dir = Path(str(app.config["DATA_DIR"])).expanduser().resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        # Owner-only (0700) is intentional: this directory holds signing keys and the database.
        os.chmod(data_dir, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    except OSError:
        pass
    db_path = app.config.get("DB_PATH") or str(data_dir / "comply.db")
    db = Database(db_path)
    db.initialize()

    public_url = str(app.config["PUBLIC_URL"]).rstrip("/")
    app.config["PUBLIC_URL"] = public_url
    keys = KeyManager(data_dir, issuer=public_url)
    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = load_or_create_session_secret(data_dir)

    app.config.update(
        SESSION_COOKIE_NAME="comply_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=bool(app.config.get("SESSION_COOKIE_SECURE", False)),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    )
    app.json.sort_keys = False

    app.extensions["comply_db"] = db
    app.extensions["comply_keys"] = keys
    app.extensions["login_limiter"] = LoginLimiter()

    if app.config.get("SEED_DEMO"):
        seed_demo(db, workspace_name=str(app.config.get("WORKSPACE_NAME") or "Northstar Labs"))

    app.register_blueprint(agent_api)
    app.register_blueprint(control_bp)
    app.register_blueprint(web_bp)

    @app.get("/healthz")
    def healthz():
        response = jsonify(
            {
                "status": "ok",
                "service": "Comply",
                "version": __version__,
                "time": now_iso(),
            }
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/readyz")
    def readyz():
        checks: dict[str, Any] = {}
        ready = True
        try:
            with db.read() as conn:
                conn.execute("SELECT 1").fetchone()
                row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
                checks["database"] = "ok"
                checks["schema_version"] = str(row["value"]) if row else None
                if not row:
                    ready = False
        except Exception:  # noqa: BLE001
            logging.getLogger("comply").exception("Readiness database check failed")
            checks["database"] = "error"
            ready = False
        key_file = data_dir / "signing_key.pem"
        checks["signing_key"] = "ok" if key_file.is_file() else "missing"
        if not key_file.is_file():
            ready = False
        payload = {
            "status": "ready" if ready else "not_ready",
            "service": "Comply",
            "version": __version__,
            "checks": checks,
            "time": now_iso(),
        }
        response = jsonify(payload)
        response.status_code = 200 if ready else 503
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        csp = CSP
        if app.config.get("SESSION_COOKIE_SECURE"):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            csp = CSP + "; upgrade-insecure-requests"
        response.headers.setdefault("Content-Security-Policy", csp)
        path = request.path or ""
        if (path.startswith("/api/") or path.startswith("/v1/")) and "Cache-Control" not in response.headers:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(ApiError)
    def handle_api_error(error: ApiError):
        response = jsonify(error.to_dict())
        response.status_code = error.status
        if error.status == 401:
            response.headers["WWW-Authenticate"] = 'Bearer realm="comply"'
        if error.status == 429 and error.extra.get("retry_after_seconds") is not None:
            response.headers["Retry-After"] = str(int(error.extra["retry_after_seconds"]))
        return response

    @app.errorhandler(HTTPException)
    def handle_http_error(error: HTTPException):
        status = error.code or 500
        code = _HTTP_CODES.get(status, "http_error")
        response = jsonify({"error": error.description or error.name, "code": code})
        response.status_code = status
        if status == 401:
            response.headers["WWW-Authenticate"] = 'Bearer realm="comply"'
        return response

    @app.errorhandler(Exception)
    def handle_unexpected_error(error: Exception):
        if app.config.get("TESTING"):
            raise error
        logging.getLogger("comply").exception("Unhandled server error", exc_info=error)
        return jsonify({"error": "Internal server error", "code": "internal_error"}), 500

    return app
