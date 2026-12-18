"""Static file serving for the Comply single-page web console."""

from __future__ import annotations

import mimetypes
from pathlib import Path

from flask import Blueprint, make_response, send_from_directory

STATIC_DIR = Path(__file__).resolve().parent / "static"

# Some slim containers lack /etc/mime.types entries for WOFF2; register it so
# bundled IBM Plex fonts are always served with the correct Content-Type.
mimetypes.add_type("font/woff2", ".woff2")

web_bp = Blueprint("web", __name__)


@web_bp.get("/")
def index():
    response = make_response(send_from_directory(STATIC_DIR, "index.html"))
    response.headers["Cache-Control"] = "no-cache"
    return response


@web_bp.get("/static/<path:filename>")
def static_files(filename: str):
    response = make_response(send_from_directory(STATIC_DIR, filename))
    if filename.startswith(("fonts/", "icons/", "owl-")):
        response.headers["Cache-Control"] = "public, max-age=86400"
    else:
        response.headers["Cache-Control"] = "no-cache"
    return response


@web_bp.get("/manifest.webmanifest")
def manifest():
    response = make_response(
        send_from_directory(STATIC_DIR, "site.webmanifest", mimetype="application/manifest+json")
    )
    response.headers["Cache-Control"] = "public, max-age=3600"
    return response


@web_bp.get("/apple-touch-icon.png")
def apple_touch_icon():
    response = make_response(
        send_from_directory(str(STATIC_DIR / "icons"), "apple-touch-icon.png", mimetype="image/png")
    )
    response.headers["Cache-Control"] = "public, max-age=86400"
    return response


@web_bp.get("/favicon.ico")
def favicon():
    response = make_response(send_from_directory(STATIC_DIR, "favicon.ico", mimetype="image/x-icon"))
    response.headers["Cache-Control"] = "public, max-age=86400"
    return response
