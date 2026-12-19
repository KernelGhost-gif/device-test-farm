import time

import pytest

from dtf.errors import AuthenticationError
from dtf.security import issue_token, verify_token


def test_scoped_short_lived_token_round_trip():
    token = issue_token("signing-key", "agent-12345678", "agent", ttl=30, scopes=["lease"])
    claims = verify_token("signing-key", token)
    assert claims["sub"] == "agent-12345678"
    assert claims["role"] == "agent"
    assert claims["scopes"] == ["lease"]


def test_tamper_and_expiry_fail_closed():
    token = issue_token("key", "agent-12345678", "agent", ttl=1)
    with pytest.raises(AuthenticationError):
        verify_token("wrong-key", token)
    time.sleep(1.05)
    with pytest.raises(AuthenticationError):
        verify_token("key", token)



def test_token_lifetime_and_claims_are_strict():
    from dtf.errors import AuthenticationError

    with pytest.raises(ValueError):
        issue_token("key", "agent-12345678", "agent", ttl=7200)
    token = issue_token("key", "agent-12345678", "agent", ttl=60, scopes=["lease"])
    encoded, signature = token.split(".", 1)
    import base64
    import hashlib
    import hmac
    import json
    payload = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    payload["scopes"] = "lease"
    bad_encoded = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()).rstrip(b"=").decode()
    bad_signature = base64.urlsafe_b64encode(hmac.new(b"key", bad_encoded.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    with pytest.raises(AuthenticationError):
        verify_token("key", f"{bad_encoded}.{bad_signature}")


def test_controller_rejects_weak_credentials(tmp_path):
    from dtf.controller import ControllerConfig
    from dtf.store import Store

    store = Store(str(tmp_path / "weak.db"), str(tmp_path / "artifacts"))
    with pytest.raises(ValueError, match="at least 24 bytes"):
        ControllerConfig(store, "weak-admin", "weak-enrollment", "s" * 40)
    with pytest.raises(ValueError, match="at least 32 bytes"):
        ControllerConfig(store, "a" * 32, "e" * 32, "short")
