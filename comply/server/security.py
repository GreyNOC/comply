"""Cryptographic primitives for Comply.

- Agent tokens are short-lived Ed25519-signed JWTs (EdDSA), verifiable by any
  downstream service via JWKS without calling the control plane.
- Agent API keys are high-entropy secrets stored only as SHA-256 hashes.
- Human operator passwords are hashed with Werkzeug's scrypt implementation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from werkzeug.security import check_password_hash, generate_password_hash

from .util import utcnow

AUDIENCE = "comply-api"
SIGNING_ALGORITHM = "EdDSA"
API_KEY_PREFIX = "cmp_sk_"


class TokenError(Exception):
    def __init__(self, message: str, code: str = "invalid_token"):
        super().__init__(message)
        self.code = code


class KeyManager:
    """Loads (or creates) the control plane's Ed25519 signing keypair."""

    def __init__(self, data_dir: str | os.PathLike[str], issuer: str = "comply"):
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            # Owner-only (0700) is intentional: this directory holds signing keys and the database.
            os.chmod(self.data_dir, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        except OSError:
            pass
        self.issuer = issuer.rstrip("/") or "comply"
        self.signing_key_path = self.data_dir / "signing_key.pem"
        self.private_key = self._load_or_create_private_key()
        self.public_key: Ed25519PublicKey = self.private_key.public_key()
        raw_public = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.kid = "k_" + hashlib.sha256(raw_public).hexdigest()[:12]
        self._raw_public = raw_public

    def _load_or_create_private_key(self) -> Ed25519PrivateKey:
        if self.signing_key_path.exists():
            data = self.signing_key_path.read_bytes()
            key = serialization.load_pem_private_key(data, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise RuntimeError("Comply signing key is not an Ed25519 private key")
            return key
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fd = os.open(self.signing_key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, pem)
        finally:
            os.close(fd)
        return key

    def sign_agent_token(
        self,
        agent: dict[str, Any],
        scopes: list[str],
        ttl_seconds: int,
        *,
        purpose: str = "",
        amr: str = "api_key",
        delegation_chain: list[dict[str, Any]] | None = None,
    ) -> tuple[str, dict[str, Any]]:
        now = int(utcnow().timestamp())
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "aud": AUDIENCE,
            "sub": agent["id"],
            "iat": now,
            "nbf": now,
            "exp": now + int(ttl_seconds),
            "jti": "tok_" + secrets.token_hex(10),
            "scope": " ".join(scopes),
            "scopes": list(scopes),
            "agent_name": agent["name"],
            "env": agent["environment"],
            "team_id": agent["team_id"],
            "risk_tier": agent["risk_tier"],
            "ver": int(agent["token_version"]),
            "purpose": purpose or "",
            "amr": [amr],
        }
        if delegation_chain:
            claims["act"] = delegation_chain
        token = jwt.encode(
            claims,
            self.private_key,
            algorithm=SIGNING_ALGORITHM,
            headers={"kid": self.kid},
        )
        return token, claims

    def verify_agent_token(self, token: str) -> dict[str, Any]:
        if not token:
            raise TokenError("Missing bearer token", "missing_token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise TokenError("Invalid token", "invalid_token") from exc
        if header.get("kid") != self.kid or header.get("alg") != SIGNING_ALGORITHM:
            raise TokenError("Unknown signing key", "invalid_token")
        try:
            return jwt.decode(
                token,
                self.public_key,
                algorithms=[SIGNING_ALGORITHM],
                audience=AUDIENCE,
                issuer=self.issuer,
                options={
                    "require": ["exp", "iat", "nbf", "sub", "jti", "aud", "iss"],
                    "verify_aud": True,
                    "verify_iss": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                },
            )
        except jwt.ExpiredSignatureError as exc:
            raise TokenError("Token expired", "token_expired") from exc
        except jwt.InvalidTokenError as exc:
            raise TokenError("Invalid token", "invalid_token") from exc

    def jwks(self) -> dict[str, Any]:
        x = base64.urlsafe_b64encode(self._raw_public).rstrip(b"=").decode("ascii")
        return {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": x,
                    "kid": self.kid,
                    "use": "sig",
                    "alg": SIGNING_ALGORITHM,
                }
            ]
        }

    def openid_configuration(self, public_url: str) -> dict[str, Any]:
        base = public_url.rstrip("/")
        return {
            "issuer": self.issuer,
            "jwks_uri": f"{base}/.well-known/jwks.json",
            "token_endpoint": f"{base}/v1/auth/token",
            "authorization_endpoint": f"{base}/v1/authorize",
            "id_token_signing_alg_values_supported": [SIGNING_ALGORITHM],
            "token_endpoint_auth_methods_supported": ["api_key"],
            "claims_supported": [
                "iss",
                "aud",
                "sub",
                "iat",
                "nbf",
                "exp",
                "jti",
                "scope",
                "scopes",
                "agent_name",
                "env",
                "team_id",
                "risk_tier",
                "ver",
                "purpose",
                "amr",
                "act",
            ],
        }


def generate_api_key() -> tuple[str, str, str]:
    """Return ``(full_key, prefix, hash)``. Only the hash and prefix are stored."""
    prefix = API_KEY_PREFIX + secrets.token_hex(4)
    secret = secrets.token_urlsafe(32)
    full_key = f"{prefix}_{secret}"
    return full_key, prefix, hash_api_key(full_key)


def hash_api_key(full_key: str) -> str:
    return hashlib.sha256(full_key.encode("utf-8")).hexdigest()


def api_key_prefix_from(full_key: str) -> str | None:
    parts = full_key.split("_")
    if len(parts) >= 4 and parts[0] == "cmp" and parts[1] == "sk" and parts[2]:
        return "_".join(parts[:3])
    return None


def display_key_prefix(prefix: str | None) -> str | None:
    if not prefix:
        return None
    return prefix + "_••••••••"


def secret_matches(full_key: str, stored_hash: str | None) -> bool:
    if not stored_hash:
        return False
    return hmac.compare_digest(hash_api_key(full_key), stored_hash)


def hash_password(password: str) -> str:
    return generate_password_hash(password, method="scrypt")


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return generate_password_hash("comply-dummy-password-for-timing", method="scrypt")


def verify_password(password_hash: str | None, password: str) -> bool:
    # Always run a hash check so unknown emails and wrong passwords take similar time.
    if not password_hash:
        check_password_hash(_dummy_hash(), password)
        return False
    return check_password_hash(password_hash, password)


def load_or_create_session_secret(data_dir: str | os.PathLike[str]) -> str:
    path = Path(data_dir).expanduser().resolve() / "session_secret.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    secret = secrets.token_urlsafe(48)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, secret.encode("utf-8"))
    finally:
        os.close(fd)
    return secret
