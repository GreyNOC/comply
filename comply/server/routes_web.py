"""Static file serving for the Comply single-page web console."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, make_response, send_from_directory

STATIC_DIR = Path(__file__).resolve().parent / "static"

web_bp = Blueprint("web", __name__)


@web_bp.get("/")
def index():
    response = make_response(send_from_directory(STATIC_DIR, "index.html"))
    response.headers["Cache-Control"] = "no-cache"
    return response


@web_bp.get("/static/<path:filename>")
def static_files(filename: str):
    response = make_response(send_from_directory(STATIC_DIR, filename))
    if filename.startswith("fonts/"):
        response.headers["Cache-Control"] = "public, max-age=86400"
    else:
        response.headers["Cache-Control"] = "no-cache"
    return response


@web_bp.get("/favicon.ico")
def favicon():
    response = make_response(send_from_directory(STATIC_DIR, "favicon.svg", mimetype="image/svg+xml"))
    response.headers["Cache-Control"] = "public, max-age=86400"
    return response
