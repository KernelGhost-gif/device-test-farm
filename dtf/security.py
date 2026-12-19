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
        if not isinstance(payload, dict) or not payload.get("sub") or payload.get("role") not in {"agent", "admin"}:
            raise ValueError("claims")
        if not allow_expired and int(payload.get("exp", 0)) <= int(time.time()):
            raise ValueError("expired")
        return payload
    except Exception as exc:
        raise AuthenticationError("invalid or expired bearer token") from exc


def constant_time_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode(), right.encode())
