"""Small HMAC session-token implementation; not a general JWT implementation."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from .errors import AuthenticationError


def random_secret() -> str:
    return secrets.token_urlsafe(32)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def issue_token(signing_key: str, subject: str, role: str, ttl: int = 900, scopes: list[str] | None = None) -> str:
    if not isinstance(subject, str) or not subject or len(subject) > 128:
        raise ValueError("token subject must be a non-empty string of at most 128 characters")
    if role not in {"agent", "admin"} or not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= 3600:
        raise ValueError("invalid token role or lifetime")
    if scopes is not None and (not isinstance(scopes, list) or len(scopes) > 32
                               or any(not isinstance(scope, str) or not scope or len(scope) > 64 for scope in scopes)):
        raise ValueError("token scopes must be a list of short strings")
    now = int(time.time())
    payload = {"sub": subject, "role": role, "iat": now, "exp": now + ttl, "jti": secrets.token_hex(8), "scopes": scopes or []}
    encoded = _b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    signature = hmac.new(signing_key.encode(), encoded.encode(), hashlib.sha256).digest()
    return f"{encoded}.{_b64(signature)}"


def verify_token(signing_key: str, token: str, *, allow_expired: bool = False) -> dict[str, Any]:
    try:
        encoded, supplied = token.split(".", 1)
        expected = _b64(hmac.new(signing_key.encode(), encoded.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(supplied, expected):
            raise ValueError("signature")
        payload = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
        if (not isinstance(payload, dict) or not isinstance(payload.get("sub"), str) or not payload["sub"]
                or len(payload["sub"]) > 128 or payload.get("role") not in {"agent", "admin"}):
            raise ValueError("claims")
        issued_at, expires_at = payload.get("iat"), payload.get("exp")
        scopes = payload.get("scopes")
        now = int(time.time())
        if (not isinstance(issued_at, int) or isinstance(issued_at, bool)
                or not isinstance(expires_at, int) or isinstance(expires_at, bool)
                or expires_at <= issued_at or expires_at - issued_at > 3600 or issued_at > now + 60):
            raise ValueError("lifetime")
        if not isinstance(scopes, list) or len(scopes) > 32 or any(not isinstance(scope, str) or not scope or len(scope) > 64 for scope in scopes):
            raise ValueError("scopes")
        if not allow_expired and expires_at <= now:
            raise ValueError("expired")
        return payload
    except Exception as exc:
        raise AuthenticationError("invalid or expired bearer token") from exc


def constant_time_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode(), right.encode())
