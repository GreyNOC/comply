"""Command-line interface for Comply."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from . import __version__
from .errors import (
    ApprovalDenied,
    ApprovalRequired,
    ApprovalTimeout,
    AuthenticationError,
    ComplyError,
    ControlPlaneUnavailable,
    PolicyDenied,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def _use_color() -> bool:
    return bool(getattr(sys.stdout, "isatty", lambda: False)()) and not os.environ.get("NO_COLOR")


def _c(text: str, code: str) -> str:
    if not _use_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def _bold(text: str) -> str:
    return _c(text, "1")


def _dim(text: str) -> str:
    return _c(text, "2")


def _green(text: str) -> str:
    return _c(text, "32")


def _red(text: str) -> str:
    return _c(text, "31")


def _amber(text: str) -> str:
    return _c(text, "33")


def _cyan(text: str) -> str:
    return _c(text, "36")


def _print_banner(title: str, subtitle: str = "") -> None:
    print()
    print(_bold("  Comply") + _dim(f"  v{__version__}"))
    print("  " + _bold(title))
    if subtitle:
        print("  " + _dim(subtitle))
    print()


# ---------------------------------------------------------------------------
# Argument helpers
# ---------------------------------------------------------------------------


def _add_data_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Directory for the database, signing key, and session secret (default: ./data or $COMPLY_DATA_DIR)",
    )
    parser.add_argument("--db", default=None, help="SQLite database path (default: <data-dir>/comply.db)")


def _resolve_paths(args: argparse.Namespace) -> tuple[Path, Path]:
    data_dir = Path(args.data_dir or os.environ.get("COMPLY_DATA_DIR") or (PROJECT_ROOT / "data")).expanduser().resolve()
    db_env = os.environ.get("COMPLY_DB_PATH")
    db_path = Path(args.db or db_env or (data_dir / "comply.db")).expanduser().resolve()
    return data_dir, db_path


def _print_demo_accounts(url: str) -> None:
    print("  Console       " + _bold(url))
    print("  Demo admin    " + _cyan("admin@northstar.ai") + " / " + _cyan("comply-admin-demo"))
    print("  Demo approver " + _cyan("approver@northstar.ai") + " / " + _cyan("comply-approver-demo"))
    print("  Demo viewer   " + _cyan("viewer@northstar.ai") + " / " + _cyan("comply-viewer-demo"))
    print()
    print("  Run " + _bold("comply demo") + " in another terminal to exercise the agent SDK.")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="comply",
        description="Comply — identity and access management for AI agents.",
    )
    parser.add_argument("--version", action="version", version=f"comply {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    # serve
    serve = sub.add_parser("serve", help="Run the control plane and web console")
    _add_data_args(serve)
    serve.add_argument("--host", default=os.environ.get("COMPLY_HOST", "127.0.0.1"), help="Bind address (default: 127.0.0.1)")
    serve.add_argument("--port", type=int, default=int(os.environ.get("COMPLY_PORT", "8420")), help="Port (default: 8420)")
    serve.add_argument("--public-url", default=None, help="Public URL used in tokens and approval links")
    serve.add_argument("--no-demo", action="store_true", help="Do not auto-seed demo data on an empty database")
    serve.add_argument("--workspace", default="Northstar Labs", help="Workspace name used if demo data is seeded")
    serve.add_argument("--debug", action="store_true", help="Enable Flask debug mode (local development only)")
    serve.set_defaults(func=cmd_serve)

    # init
    init = sub.add_parser("init", help="Initialize a clean workspace with an admin account")
    _add_data_args(init)
    init.add_argument("--email", default=os.environ.get("COMPLY_ADMIN_EMAIL"), help="Admin email")
    init.add_argument("--password", default=os.environ.get("COMPLY_ADMIN_PASSWORD"), help="Admin password (min 8 chars)")
    init.add_argument("--name", default="Workspace Admin", help="Admin display name")
    init.add_argument("--workspace", default=os.environ.get("COMPLY_WORKSPACE", "Acme Labs"), help="Workspace name")
    init.set_defaults(func=cmd_init)

    # demo
    demo = sub.add_parser("demo", help="Run the scripted agent SDK demo against a running server")
    demo.add_argument("--url", default=os.environ.get("COMPLY_URL", "http://localhost:8420"), help="Running Comply URL")
    demo.add_argument(
        "--wait",
        action="store_true",
        help="Wait for a human to approve the high-value payment in the console, then execute it",
    )
    demo.add_argument("--approval-timeout", type=float, default=300.0, help="Seconds to wait when --wait is used")
    demo.set_defaults(func=cmd_demo)

    # reset
    reset = sub.add_parser("reset", help="Reset the local database (demo reset)")
    _add_data_args(reset)
    reset.add_argument("--demo", action="store_true", help="Recreate the Northstar Labs demo workspace")
    reset.add_argument("--yes", action="store_true", help="Skip the confirmation prompt")
    reset.set_defaults(func=cmd_reset)

    # backup
    backup = sub.add_parser("backup", help="Create a portable backup archive of the database and keys")
    _add_data_args(backup)
    backup.add_argument("--out", "-o", default=None, help="Output archive path (default: comply-backup-<UTC>.tar.gz)")
    backup.set_defaults(func=cmd_backup)

    # restore
    restore = sub.add_parser("restore", help="Restore a backup archive into a data directory")
    _add_data_args(restore)
    restore.add_argument("--from", dest="source", required=True, help="Backup archive (.tar.gz) to restore")
    restore.add_argument("--yes", action="store_true", help="Skip the confirmation prompt (required non-interactively)")
    restore.add_argument("--force", action="store_true", help="Overwrite existing Comply data in the target dir")
    restore.set_defaults(func=cmd_restore)

    # doctor
    doctor = sub.add_parser("doctor", help="Check database, users, signing key, and audit-chain integrity")
    _add_data_args(doctor)
    doctor.set_defaults(func=cmd_doctor)

    # user management
    user = sub.add_parser("user", help="Manage console operator accounts")
    user_sub = user.add_subparsers(dest="user_command", required=True, metavar="action")

    user_add = user_sub.add_parser("add", help="Add an operator account")
    _add_data_args(user_add)
    user_add.add_argument("--email", required=True, help="Operator email")
    user_add.add_argument("--name", required=True, help="Operator display name")
    user_add.add_argument("--role", choices=("admin", "approver", "viewer"), required=True, help="Console role")
    user_add.add_argument("--password", default=None, help="Password (prompted if omitted)")
    user_add.add_argument("--title", default="", help="Job title")
    user_add.set_defaults(func=cmd_user_add)

    user_list = user_sub.add_parser("list", help="List operator accounts")
    _add_data_args(user_list)
    user_list.set_defaults(func=cmd_user_list)

    return parser


# ---------------------------------------------------------------------------
# serve
# ---------------------------------------------------------------------------


def cmd_serve(args: argparse.Namespace) -> int:
    from .server.app import create_app
    from .server.db import Database
    from .server.seed import DEMO_ACCOUNTS, seed_demo
    from .server.services import is_demo_mode, load_settings

    data_dir, db_path = _resolve_paths(args)
    data_dir.mkdir(parents=True, exist_ok=True)
    db = Database(db_path)
    db.initialize()
    with db.read() as conn:
        users_count = int(conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"])

    seeded_now = False
    if users_count == 0:
        if args.no_demo:
            print(
                "No workspace exists in this database. Run `comply init --email ... --password ...` first, "
                "or start without --no-demo to load the demo workspace.",
                file=sys.stderr,
            )
            return 2
        seeded_now = seed_demo(db, workspace_name=args.workspace)
    with db.read() as conn:
        demo = is_demo_mode(conn)
        workspace_name = load_settings(conn)["workspace_name"]

    bind_host = args.host
    display_host = "localhost" if bind_host in ("127.0.0.1", "0.0.0.0", "::1", "::") else bind_host
    public_url = (args.public_url or os.environ.get("COMPLY_PUBLIC_URL") or f"http://{display_host}:{args.port}").rstrip("/")

    app = create_app(
        {
            "DATA_DIR": str(data_dir),
            "DB_PATH": str(db_path),
            "PUBLIC_URL": public_url,
            "SEED_DEMO": False,
            "WORKSPACE_NAME": workspace_name,
            "TESTING": False,
        }
    )

    _print_banner(
        f"{workspace_name} control plane",
        "Secure agent actions with short-lived credentials, policy guardrails, and human approvals.",
    )
    print("  Console       " + _bold(public_url))
    print("  API           " + _dim(public_url + "/v1"))
    print("  JWKS          " + _dim(public_url + "/.well-known/jwks.json"))
    print("  Database      " + _dim(str(db_path)))
    print("  Data dir      " + _dim(str(data_dir)))
    print()
    if demo:
        if seeded_now:
            print("  " + _green("Demo workspace created.") + " Sign in with one of these accounts:")
        else:
            print("  " + _green("Demo workspace loaded.") + " Sign in with one of these accounts:")
        for account in DEMO_ACCOUNTS:
            role = account["role"].ljust(8)
            print(f"    {role}  {_cyan(account['email'])}  /  {_cyan(account['password'])}")
        print()
        print("  Run " + _bold("comply demo") + " in another terminal to see the SDK in action.")
        print("  Demo agent keys are local-only; run `comply init` for a clean workspace before real use.")
    else:
        print("  " + _green("Workspace ready.") + " Sign in with your admin account.")
    print()
    sys.stdout.flush()

    app.run(host=args.host, port=args.port, debug=bool(args.debug), use_reloader=False, threaded=True)
    return 0


# ---------------------------------------------------------------------------
# init
# ---------------------------------------------------------------------------


def _prompt_password(prompt: str = "Admin password (min 8 chars): ") -> str:
    if not sys.stdin.isatty():
        return ""
    first = getpass.getpass(prompt)
    second = getpass.getpass("Confirm password: ")
    if first != second:
        return ""
    return first


def cmd_init(args: argparse.Namespace) -> int:
    from .server.db import Database
    from .server.security import KeyManager, load_or_create_session_secret
    from .server.seed import init_workspace
    from .server.services import ApiError, normalize_email
    from .server.util import clean_text

    data_dir, db_path = _resolve_paths(args)
    data_dir.mkdir(parents=True, exist_ok=True)
    db = Database(db_path)
    db.initialize()
    with db.read() as conn:
        if int(conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]) > 0:
            print(
                "This database already has users. Use a new --data-dir/--db, run `comply reset --demo --yes` "
                "for a fresh demo, or add operators with `comply user add`.",
                file=sys.stderr,
            )
            return 1

    email = args.email or ""
    password = args.password or ""
    if not email:
        print("--email (or COMPLY_ADMIN_EMAIL) is required", file=sys.stderr)
        return 2
    if not password:
        password = _prompt_password()
    try:
        email = normalize_email(email, field="email") or ""
        name = clean_text(args.name, field="name", max_len=80, required=True) or "Workspace Admin"
        workspace = clean_text(args.workspace, field="workspace", max_len=60, required=True) or "Acme Labs"
    except ValueError as exc:
        print(f"Invalid input: {exc}", file=sys.stderr)
        return 2
    if len(password) < 8:
        print("Admin password must be at least 8 characters (pass --password or set COMPLY_ADMIN_PASSWORD)", file=sys.stderr)
        return 2

    try:
        with db.tx() as conn:
            init_workspace(
                conn,
                admin_email=email,
                admin_name=name,
                admin_password=password,
                workspace_name=workspace,
            )
    except ApiError as exc:
        print(f"Initialization failed: {exc.message}", file=sys.stderr)
        return 1

    # Materialize signing key and session secret up front so `doctor` sees a ready data dir.
    public_url = os.environ.get("COMPLY_PUBLIC_URL") or "http://localhost:8420"
    KeyManager(data_dir, issuer=public_url)
    load_or_create_session_secret(data_dir)

    _print_banner(f"Initialized workspace '{workspace}'", "A clean, non-demo workspace is ready.")
    print("  Admin         " + _cyan(email))
    print("  Default team  Core (add more in Settings)")
    print("  Database      " + _dim(str(db_path)))
    print("  Data dir      " + _dim(str(data_dir)))
    print()
    print("  Next steps:")
    print("    1. Start the control plane:  " + _bold("comply serve"))
    print("    2. Sign in at " + _bold("http://localhost:8420") + " and register your first agent.")
    print("    3. Add teammates:            " + _bold("comply user add --email ... --name ... --role approver"))
    print()
    return 0


# ---------------------------------------------------------------------------
# reset
# ---------------------------------------------------------------------------


def cmd_reset(args: argparse.Namespace) -> int:
    from .server.db import Database
    from .server.security import KeyManager, load_or_create_session_secret
    from .server.seed import seed_demo

    if not args.demo:
        print(
            "Only `comply reset --demo` is supported. To start an empty workspace, point --data-dir at a new directory.",
            file=sys.stderr,
        )
        return 2
    data_dir, db_path = _resolve_paths(args)
    if not args.yes:
        if not sys.stdin.isatty():
            print("Refusing to reset without --yes in a non-interactive shell.", file=sys.stderr)
            return 2
        print(f"This will permanently delete all Comply data in:\n  {db_path}\nand create a fresh Northstar Labs demo workspace.")
        answer = input("Type 'reset' to continue: ").strip().lower()
        if answer != "reset":
            print("Aborted.")
            return 1
    db = Database(db_path)
    db.remove_files()
    db.initialize()
    seed_demo(db)
    # Materialize keys immediately so backup/doctor work even before the next serve.
    public_url = os.environ.get("COMPLY_PUBLIC_URL") or "http://localhost:8420"
    KeyManager(data_dir, issuer=public_url)
    load_or_create_session_secret(data_dir)
    print(_green("Demo workspace reset complete."))
    print(f"  Database: {db_path}")
    print("  Start with `comply serve` (or restart your running server).")
    return 0


# ---------------------------------------------------------------------------
# backup / restore
# ---------------------------------------------------------------------------

BACKUP_FORMAT = "comply-backup"
BACKUP_FORMAT_VERSION = 1
_BACKUP_ENTRIES = ("comply.db", "signing_key.pem", "session_secret.key", "backup-manifest.json")
_BACKUP_COUNT_TABLES = ("users", "teams", "agents", "policies", "roles", "approvals", "audit_events")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _db_counts(conn: sqlite3.Connection) -> dict[str, int]:
    counts: dict[str, int] = {}
    for table in _BACKUP_COUNT_TABLES:
        counts[table] = int(conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()[0])
    return counts


def _tar_add_file(tf: tarfile.TarFile, path: Path, arcname: str, mode: int) -> None:
    info = tf.gettarinfo(str(path), arcname=arcname)
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    with open(path, "rb") as fh:
        tf.addfile(info, fh)


def cmd_backup(args: argparse.Namespace) -> int:
    from .server.audit import verify_chain
    from .server.util import now_iso

    data_dir, db_path = _resolve_paths(args)
    if not db_path.is_file():
        print(_red("[FAIL]") + " database file not found. Run `comply init` or `comply serve` first.")
        return 1
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out_path = Path(args.out).expanduser().resolve() if args.out else (Path.cwd() / f"comply-backup-{stamp}.tar.gz")
    if out_path.exists():
        print(_red("[FAIL]") + f" output path already exists: {out_path}")
        return 1
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="comply-backup-") as tmp:
        tmpdir = Path(tmp)
        snapshot = tmpdir / "comply.db"
        src = sqlite3.connect(str(db_path), timeout=15.0)
        dst = sqlite3.connect(str(snapshot))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()

        conn = sqlite3.connect(str(snapshot))
        conn.row_factory = sqlite3.Row
        try:
            integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
            if integrity != "ok":
                print(_red("[FAIL]") + f" database integrity check failed: {integrity}")
                return 1
            counts = _db_counts(conn)
            row = conn.execute("SELECT value FROM settings WHERE key = 'workspace_name'").fetchone()
            workspace_name = str(row["value"]) if row else ""
            schema_row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
            schema_version = str(schema_row["value"]) if schema_row else None
            chain = verify_chain(conn)
        finally:
            conn.close()

        extras: list[tuple[str, Path, int]] = [("comply.db", snapshot, 0o600)]
        for filename in ("signing_key.pem", "session_secret.key"):
            candidate = data_dir / filename
            if candidate.is_file():
                extras.append((filename, candidate, 0o600))
        files_meta = {
            name: {"size": path.stat().st_size, "sha256": _sha256_file(path)} for name, path, _mode in extras
        }
        manifest = {
            "format": BACKUP_FORMAT,
            "format_version": BACKUP_FORMAT_VERSION,
            "app_version": __version__,
            "created_at": now_iso(),
            "workspace_name": workspace_name,
            "schema_version": schema_version,
            "counts": counts,
            "audit_chain": {
                "valid": bool(chain["valid"]),
                "count": int(chain["count"]),
                "head": chain["head"],
                "broken_at": chain.get("broken_at"),
                "reason": chain.get("reason"),
            },
            "files": files_meta,
        }
        manifest_path = tmpdir / "backup-manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        try:
            with tarfile.open(out_path, "w:gz") as tf:
                for name, path, mode in extras:
                    _tar_add_file(tf, path, name, mode)
                _tar_add_file(tf, manifest_path, "backup-manifest.json", 0o644)
        except OSError as exc:
            print(_red("[FAIL]") + f" could not write backup archive: {exc}")
            return 1
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass

    archive_sha = _sha256_file(out_path)
    size_kb = max(1, out_path.stat().st_size // 1024)
    _print_banner(f"Backup created  v{__version__}", "Portable copy of the database, signing key, and session secret.")
    print("  Archive       " + _bold(str(out_path)))
    print("  SHA-256       " + _dim(archive_sha))
    print("  Workspace     " + (workspace_name or "—"))
    print("  Contents      " + ", ".join(name for name, _path, _mode in extras) + ", backup-manifest.json")
    print(f"  Size          {size_kb} KB")
    if chain["valid"]:
        print("  Audit chain   " + _green("intact") + f" · {chain['count']} events · head {str(chain['head'])[:16]}…")
    else:
        print("  Audit chain   " + _amber(f"BROKEN at event {chain.get('broken_at')}: {chain.get('reason')}"))
        print("  " + _amber("Restore will refuse this archive until the audit chain is repaired."))
    print()
    print(_dim("  The archive contains the signing key and session secret; store it encrypted and restricted."))
    print()
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    from .server.audit import verify_chain

    source = Path(args.source).expanduser().resolve()
    if not source.is_file():
        print(_red("[FAIL]") + f" backup archive not found: {source}")
        return 1
    data_dir, db_path = _resolve_paths(args)
    existing = [
        path
        for path in (
            db_path,
            Path(str(db_path) + "-wal"),
            Path(str(db_path) + "-shm"),
            data_dir / "signing_key.pem",
            data_dir / "session_secret.key",
        )
        if path.exists()
    ]
    if existing and not args.force:
        print(_red("[FAIL]") + f" target already contains Comply data ({existing[0]}). Use --force to overwrite it.")
        return 1
    if not args.yes:
        if not sys.stdin.isatty():
            print("Refusing to restore without --yes in a non-interactive shell.", file=sys.stderr)
            return 2
        print(f"This will restore {source} into:\n  data dir: {data_dir}\n  database: {db_path}")
        if existing:
            print(_amber(f"Existing files will be overwritten: {', '.join(str(p) for p in existing)}"))
        answer = input("Type 'restore' to continue: ").strip().lower()
        if answer != "restore":
            print("Aborted.")
            return 1

    try:
        with tempfile.TemporaryDirectory(prefix="comply-restore-") as tmp:
            tmpdir = Path(tmp)
            extracted: dict[str, Path] = {}
            total_size = 0
            with tarfile.open(source, "r:gz") as tf:
                members = tf.getmembers()
                if len(members) > len(_BACKUP_ENTRIES):
                    raise ValueError("Archive contains too many entries")
                for member in members:
                    posix = PurePosixPath(member.name)
                    if (
                        not member.isfile()
                        or posix.is_absolute()
                        or ".." in posix.parts
                        or len(posix.parts) != 1
                        or member.name not in _BACKUP_ENTRIES
                    ):
                        raise ValueError(f"Archive contains an unsafe or unexpected entry: {member.name!r}")
                    if member.name in extracted:
                        raise ValueError(f"Archive contains a duplicate entry: {member.name!r}")
                    if member.size < 0 or member.size > 512 * 1024 * 1024:
                        raise ValueError(f"Archive entry is too large: {member.name!r}")
                    total_size += member.size
                    if total_size > 1024 * 1024 * 1024:
                        raise ValueError("Archive exceeds the 1 GB restore limit")
                    stream = tf.extractfile(member)
                    if stream is None:
                        raise ValueError(f"Could not read archive entry: {member.name!r}")
                    dest = tmpdir / member.name
                    with open(dest, "wb") as out:
                        shutil.copyfileobj(stream, out)
                    os.chmod(dest, 0o644 if member.name == "backup-manifest.json" else 0o600)
                    extracted[member.name] = dest
            if "comply.db" not in extracted or "backup-manifest.json" not in extracted:
                raise ValueError("Backup archive is missing comply.db or backup-manifest.json")

            try:
                manifest = json.loads(extracted["backup-manifest.json"].read_text(encoding="utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError("Backup manifest is not valid JSON") from exc
            if not isinstance(manifest, dict) or manifest.get("format") != BACKUP_FORMAT:
                raise ValueError("Unrecognized backup format")
            if manifest.get("format_version") != BACKUP_FORMAT_VERSION:
                raise ValueError(f"Unsupported backup format version: {manifest.get('format_version')!r}")
            files_manifest = manifest.get("files")
            if not isinstance(files_manifest, dict):
                raise ValueError("Backup manifest is missing file checksums")
            for name, path in extracted.items():
                if name == "backup-manifest.json":
                    continue
                expected_hash = (files_manifest.get(name) or {}).get("sha256")
                if not expected_hash or _sha256_file(path) != expected_hash:
                    raise ValueError(f"Checksum mismatch for {name}")

            conn = sqlite3.connect(str(extracted["comply.db"]))
            conn.row_factory = sqlite3.Row
            try:
                integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
                if integrity != "ok":
                    raise ValueError(f"Restored database failed integrity_check: {integrity}")
                counts = _db_counts(conn)
                if counts["users"] < 1:
                    raise ValueError("Backup database contains no operator accounts")
                chain = verify_chain(conn)
                expected_chain = manifest.get("audit_chain") or {}
                if not chain["valid"]:
                    raise ValueError(
                        f"Audit chain verification failed at event {chain.get('broken_at')}: {chain.get('reason')}"
                    )
                if (
                    expected_chain.get("valid") is not True
                    or expected_chain.get("count") != chain["count"]
                    or expected_chain.get("head") != chain["head"]
                ):
                    raise ValueError("Backup manifest audit-chain proof does not match the database")
            finally:
                conn.close()

            data_dir.mkdir(parents=True, exist_ok=True)
            try:
                # Owner-only (0700) is intentional: restored data includes signing keys and the database.
                os.chmod(data_dir, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
            except OSError:
                pass
            for stale in (
                db_path,
                Path(str(db_path) + "-wal"),
                Path(str(db_path) + "-shm"),
                data_dir / "signing_key.pem",
                data_dir / "session_secret.key",
            ):
                if stale.exists():
                    stale.unlink()
            db_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(extracted["comply.db"], db_path)
            os.chmod(db_path, 0o600)
            restored_extras = []
            for filename in ("signing_key.pem", "session_secret.key"):
                if filename in extracted:
                    target = data_dir / filename
                    shutil.copyfile(extracted[filename], target)
                    os.chmod(target, 0o600)
                    restored_extras.append(filename)
    except (tarfile.TarError, OSError, sqlite3.Error, ValueError) as exc:
        print(_red("[FAIL]") + f" restore failed: {exc}")
        return 1

    _print_banner("Backup restored", "Database validated and restored. Signing keys are in place.")
    print("  Database      " + _bold(str(db_path)))
    print("  Data dir      " + _dim(str(data_dir)))
    print("  Workspace     " + str(manifest.get("workspace_name") or "—"))
    print(
        "  Contents      "
        + f"{counts['users']} operators, {counts['agents']} agents, "
        + f"{counts['policies']} policies, {counts['audit_events']} audit events"
    )
    print("  Audit chain   " + _green("intact") + f" · head {str(chain['head'])[:16]}…")
    print("  Keys          " + (", ".join(restored_extras) if restored_extras else _amber("none in archive; will regenerate")))
    print()
    print(_dim("  Run `comply doctor` and restart the control plane before use."))
    print()
    return 0


# ---------------------------------------------------------------------------
# doctor
# ---------------------------------------------------------------------------


def cmd_doctor(args: argparse.Namespace) -> int:
    from .server.audit import verify_chain
    from .server.db import Database
    from .server.services import is_demo_mode

    data_dir, db_path = _resolve_paths(args)
    print(_bold(f"Comply doctor  v{__version__}"))
    print(f"  data dir : {data_dir}")
    print(f"  database : {db_path}")
    ok = True
    if not db_path.exists():
        print("  " + _red("[FAIL]") + " database file not found. Run `comply init` or `comply serve`.")
        return 1
    try:
        db = Database(db_path)
        with db.read() as conn:
            users = int(conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"])
            agents = int(conn.execute("SELECT COUNT(*) AS c FROM agents").fetchone()["c"])
            policies = int(conn.execute("SELECT COUNT(*) AS c FROM policies").fetchone()["c"])
            audit_count = int(conn.execute("SELECT COUNT(*) AS c FROM audit_events").fetchone()["c"])
            chain = verify_chain(conn)
            demo = is_demo_mode(conn)
            schema_row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
            schema_version = str(schema_row["value"]) if schema_row else "unknown"
            settings_rows = {
                row["key"]: row["value"]
                for row in conn.execute("SELECT key, value FROM settings WHERE key IN ('lockdown','lockdown_reason')")
            }
            lockdown = settings_rows.get("lockdown", "0") == "1"
            lockdown_reason = settings_rows.get("lockdown_reason", "")
    except Exception as exc:  # noqa: BLE001
        print("  " + _red("[FAIL]") + f" could not read database: {exc}")
        return 1
    if users == 0:
        print("  " + _red("[FAIL]") + " no operator accounts found. Run `comply init`.")
        ok = False
    else:
        print("  " + _green("[ OK ]") + f" {users} operator account(s), {agents} agent(s), {policies} policy(ies)")
    if chain["valid"]:
        print("  " + _green("[ OK ]") + f" audit hash chain intact ({audit_count} events, head {chain['head'][:16]}…)")
    else:
        print(
            "  "
            + _red("[FAIL]")
            + f" audit chain broken at event {chain.get('broken_at')}: {chain.get('reason')}"
        )
        ok = False
    key_path = data_dir / "signing_key.pem"
    if key_path.exists():
        print("  " + _green("[ OK ]") + f" Ed25519 signing key present ({key_path})")
    else:
        print("  " + _amber("[WARN]") + " signing key not found; it will be generated on next start")
    print("  " + _green("[ OK ]") + f" schema version {schema_version}")
    if lockdown:
        print("  " + _amber("[WARN]") + f" workspace lockdown is ACTIVE: {lockdown_reason or 'no reason recorded'}")
    else:
        print("  " + _green("[ OK ]") + " workspace is unlocked")
    print("  " + _dim(f"mode: {'demo workspace' if demo else 'standard workspace'}"))
    print()
    print(_green("All checks passed.") if ok else _red("Some checks failed."))
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# demo
# ---------------------------------------------------------------------------


def cmd_demo(args: argparse.Namespace) -> int:
    from .sdk import Comply
    from .server.seed import DEMO_AGENT_KEYS

    url = (args.url or "http://localhost:8420").rstrip("/")
    _print_banner("Agent SDK demo", f"Exercising real authorization decisions against {url}")
    results: list[tuple[str, bool]] = []

    def report(label: str, passed: bool, detail: str) -> None:
        badge = _green(" PASS ") if passed else _red(" FAIL ")
        print(f"  [{badge}] {label}")
        print(f"           {detail}")
        results.append((label, passed))

    try:
        research = Comply(base_url=url, api_key=DEMO_AGENT_KEYS["agt_research_scout"], purpose="comply-demo")
        support = Comply(base_url=url, api_key=DEMO_AGENT_KEYS["agt_support_triage"], purpose="comply-demo")
        finance = Comply(base_url=url, api_key=DEMO_AGENT_KEYS["agt_finance_ops"], purpose="comply-demo")
        release = Comply(base_url=url, api_key=DEMO_AGENT_KEYS["agt_release_captain"], purpose="comply-demo")
        atlas = Comply(base_url=url, api_key=DEMO_AGENT_KEYS["agt_atlas_analyst"], purpose="comply-demo")
    except AuthenticationError as exc:
        print(_red("Demo keys are unavailable: ") + str(exc))
        return 1

    try:
        research.me()
    except ControlPlaneUnavailable as exc:
        print(_red("Cannot reach Comply. ") + f"Start the server first with `comply serve`.\n  {exc}")
        return 1
    except AuthenticationError:
        print(
            _red("The demo agent key was rejected. ")
            + "Start `comply serve` without --no-demo, or run `comply reset --demo --yes` to recreate the demo workspace."
        )
        return 1
    except ComplyError as exc:
        print(_red("Demo preflight failed: ") + str(exc))
        return 1

    # 1 — Allowed tool call
    print(_bold("1. Least-privilege allow"))
    @research.tool("web:search", resource="web/search")
    def search_web(query: str) -> dict[str, Any]:
        return {"query": query, "results": 3}

    try:
        output = search_web("enterprise AI agent governance")
        report("Research Scout searched the web", True, f"allowed; tool executed → {output}")
    except ComplyError as exc:
        report("Research Scout searched the web", False, f"unexpected {type(exc).__name__}: {exc}")

    # 2 — Allow policy grants an action outside the role
    print()
    print(_bold("2. Allow policy adds a scoped capability"))
    @research.tool("reports:publish", resource="reports/q4-competitor-brief")
    def publish_report(title: str) -> str:
        return f"published '{title}'"

    try:
        output = publish_report("Q4 competitor brief")
        report("Research Scout published a report", True, f"allowed by team allow policy → {output}")
    except ComplyError as exc:
        report("Research Scout published a report", False, f"unexpected {type(exc).__name__}: {exc}")

    # 3 — Deny guardrail
    print()
    print(_bold("3. Data guardrail blocks restricted export"))
    @atlas.tool("data:export", resource="exports/customer-pii")
    def export_dataset(dataset_id: str, data_classification: str) -> str:
        return f"exported {dataset_id}"

    try:
        export_dataset("customer-pii", "restricted")
        report("Atlas Analyst exported restricted data", False, "action was unexpectedly allowed")
    except PolicyDenied as exc:
        report("Atlas Analyst exported restricted data", True, f"denied — {exc.reason}")
    except ComplyError as exc:
        report("Atlas Analyst exported restricted data", False, f"unexpected {type(exc).__name__}: {exc}")

    # 4 — Hard-stop deny guardrail
    print()
    print(_bold("4. Hard stop on production deletes"))
    @release.tool("deploy:delete", resource="prod/legacy-db")
    def delete_deployment(target: str) -> str:
        return f"deleted {target}"

    try:
        delete_deployment("legacy-db")
        report("Release Captain deleted a production database", False, "action was unexpectedly allowed")
    except PolicyDenied as exc:
        report("Release Captain deleted a production database", True, f"denied — {exc.reason}")
    except ComplyError as exc:
        report("Release Captain deleted a production database", False, f"unexpected {type(exc).__name__}: {exc}")

    # 5 — Approval gate (returns immediately)
    print()
    print(_bold("5. Human approval gate (refund over $250)"))
    approval_links: list[str] = []

    @support.tool(
        "refunds:issue",
        resource="refunds/order/ORD-88213",
        context={
            "amount_usd": 420,
            "currency": "USD",
            "order_id": "ORD-88213",
            "customer": "Halcyon Retail",
            "reason": "Duplicate shipment",
        },
    )
    def issue_refund(order_id: str, amount_usd: float) -> str:
        return f"refunded {amount_usd} for {order_id}"

    try:
        issue_refund("ORD-88213", 420)
        report("Support Triage issued a $420 refund", False, "action was unexpectedly allowed without approval")
    except ApprovalRequired as exc:
        approval_links.append(exc.approval_url or "")
        report(
            "Support Triage issued a $420 refund",
            True,
            f"waiting for human approval — {exc.approval_id}\n           {_cyan(exc.approval_url or '')}",
        )
    except ComplyError as exc:
        report("Support Triage issued a $420 refund", False, f"unexpected {type(exc).__name__}: {exc}")

    # 6 — Small payment allowed under the threshold
    print()
    print(_bold("6. Below-threshold payment is allowed"))
    @finance.tool("payments:charge", resource="payments/vendor/cloudsmith")
    def charge_small(vendor_id: str, amount_usd: float, currency: str = "USD") -> dict[str, Any]:
        return {"charged": amount_usd, "currency": currency, "vendor": vendor_id}

    try:
        output = charge_small("cloudsmith", 85, "USD")
        report("Finance Ops charged $85", True, f"allowed under the $500 threshold → {output}")
    except ComplyError as exc:
        report("Finance Ops charged $85", False, f"unexpected {type(exc).__name__}: {exc}")

    # 7 — High-value payment requiring approval, optionally waited on
    print()
    print(_bold("7. High-value payment pauses for a reviewer"))
    payment_approval: dict[str, Any] = {}

    def notify_approval(error: ApprovalRequired) -> None:
        payment_approval["error"] = error
        approval_links.append(error.approval_url or "")
        print(f"    {_amber('Approval required')}  {error.approval_id}")
        print(f"    Review at: {_cyan(error.approval_url or '')}")

    @finance.tool(
        "payments:charge",
        resource="payments/vendor/northwind-cloud",
        context={
            "amount_usd": 1250,
            "currency": "USD",
            "vendor": "Northwind Cloud",
            "invoice_id": "INV-2041",
        },
        wait_for_approval=bool(args.wait),
        approval_timeout=args.approval_timeout,
        on_approval_required=notify_approval,
    )
    def charge_vendor(vendor_id: str, amount_usd: float, currency: str = "USD") -> dict[str, Any]:
        return {"charged": amount_usd, "currency": currency, "vendor": vendor_id}

    try:
        if args.wait:
            print(f"    {_dim(f'Waiting up to {args.approval_timeout:.0f}s for a reviewer in the console…')}")
        output = charge_vendor("northwind-cloud", 1250, "USD")
        if args.wait:
            report("Finance Ops charged $1,250", True, f"approved by a reviewer and executed → {output}")
        else:
            report("Finance Ops charged $1,250", False, "action was unexpectedly allowed without approval")
    except ApprovalRequired as exc:
        if args.wait:
            report("Finance Ops charged $1,250", False, f"still awaiting approval after the timeout — {exc.approval_id}")
        else:
            report(
                "Finance Ops charged $1,250",
                True,
                f"approval required — {exc.approval_id}\n           {_cyan(exc.approval_url or '')}",
            )
    except ApprovalDenied as exc:
        report("Finance Ops charged $1,250", False, f"a reviewer denied the payment — {exc}")
    except ApprovalTimeout as exc:
        report("Finance Ops charged $1,250", False, f"approval timed out — {exc}")
    except ComplyError as exc:
        report("Finance Ops charged $1,250", False, f"unexpected {type(exc).__name__}: {exc}")

    # 8 — Delegation narrows scopes for a sub-agent
    print()
    print(_bold("8. Delegation to a narrow worker agent"))
    try:
        worker = research.delegate(
            ["web:search", "docs:read"],
            agent_id="agt_web_worker",
            ttl_seconds=300,
            purpose="Fetch competitor pricing pages",
        )

        @worker.tool("web:search", resource="web/page/competitor-pricing")
        def fetch_page(url: str) -> dict[str, Any]:
            return {"url": url, "status": 200}

        try:
            output = fetch_page("https://example.com/pricing")
            report("Web Fetch Worker used delegated web:search", True, f"allowed; tool executed → {output}")
        except ComplyError as exc:
            report("Web Fetch Worker used delegated web:search", False, f"unexpected {type(exc).__name__}: {exc}")

        @worker.tool("crm:read", resource="crm/accounts")
        def read_crm(account: str) -> str:
            return f"crm {account}"

        try:
            read_crm("acme")
            report("Web Fetch Worker tried crm:read", False, "delegated token unexpectedly allowed crm:read")
        except PolicyDenied as exc:
            report(
                "Web Fetch Worker tried crm:read",
                True,
                f"denied — {exc.reason} (delegation stayed narrow)",
            )
        except ComplyError as exc:
            report("Web Fetch Worker tried crm:read", False, f"unexpected {type(exc).__name__}: {exc}")
    except ComplyError as exc:
        report("Research Scout delegated to Web Fetch Worker", False, f"unexpected {type(exc).__name__}: {exc}")

    # Summary
    passed = sum(1 for _, ok in results if ok)
    total = len(results)
    print()
    if passed == total:
        print(_green(_bold(f"All {total} scenarios behaved as expected.")))
        if approval_links:
            print(_dim("Pending approval links:"))
            for link in dict.fromkeys(link for link in approval_links if link):
                print("  " + _cyan(link))
        if not args.wait:
            print(_dim("Approve them in the console, then run `comply demo --wait` to watch an approval complete end-to-end."))
        return 0
    print(_red(_bold(f"{total - passed} of {total} scenarios failed.")))
    return 1


# ---------------------------------------------------------------------------
# user
# ---------------------------------------------------------------------------


def cmd_user_add(args: argparse.Namespace) -> int:
    from .server.db import Database
    from .server.services import ApiError, create_user

    _data_dir, db_path = _resolve_paths(args)
    password = args.password or ""
    if not password:
        password = _prompt_password("Operator password (min 8 chars): ")
        if not password:
            print("A password of at least 8 characters is required.", file=sys.stderr)
            return 2
    db = Database(db_path)
    db.initialize()
    try:
        with db.tx() as conn:
            user = create_user(
                conn,
                email=args.email,
                name=args.name,
                role=args.role,
                password=password,
                title=args.title,
                actor=None,
            )
    except ApiError as exc:
        print(f"Could not add user: {exc.message}", file=sys.stderr)
        return 1
    print(_green("Operator account created."))
    print(f"  {user['name']} <{user['email']}>  role={user['role']}")
    return 0


def cmd_user_list(args: argparse.Namespace) -> int:
    from .server.db import Database
    from .server.services import list_users

    _data_dir, db_path = _resolve_paths(args)
    if not db_path.exists():
        print("No database found. Run `comply init` or `comply serve` first.", file=sys.stderr)
        return 1
    db = Database(db_path)
    db.initialize()
    with db.read() as conn:
        users = list_users(conn)
    if not users:
        print("No operator accounts found.")
        return 0
    print(_bold(f"{'EMAIL':32} {'NAME':20} {'ROLE':9} TITLE"))
    for user in users:
        print(f"{user['email']:32} {user['name'][:20]:20} {user['role']:9} {user.get('title') or ''}")
    return 0


# ---------------------------------------------------------------------------
# entrypoint
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return 2
    try:
        return int(func(args) or 0)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
