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
