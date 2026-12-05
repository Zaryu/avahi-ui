"""Tests for log redaction filter, dictionary scrubbing, and security headers."""

from __future__ import annotations

import logging

from httpx import AsyncClient

from app.security.redaction import REDACTED, SecretRedactionFilter, redact_dict, redact_string
from tests.conftest import make_test_secret


def test_redact_dict_and_string() -> None:
    fake_pw = make_test_secret("Pwd")
    fake_secret = make_test_secret("Sec")
    fake_tok = make_test_secret("Tok")

    nested = {
        "username": "admin",
        "password": fake_pw,
        "oidc": {
            "client_id": "abc",
            "client_secret": fake_secret,
            "url": f"https://bot:{fake_tok}@example.org/repo.git",
        },
        "items": [{"access_token": fake_tok}],
    }
    cleaned = redact_dict(nested)
    assert cleaned["username"] == "admin"
    assert cleaned["password"] == REDACTED
    assert cleaned["oidc"]["client_secret"] == REDACTED
    assert fake_tok not in cleaned["oidc"]["url"]
    assert cleaned["items"][0]["access_token"] == REDACTED

    line = redact_string(f"Authorization: Bearer {fake_tok} client_secret={fake_secret}")
    assert fake_tok not in line
    assert fake_secret not in line


def test_logging_filter_scrubs_secrets() -> None:
    fake_tok = make_test_secret("BearerTok")
    flt = SecretRedactionFilter()
    rec = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Failed auth header Bearer %s",
        args=(fake_tok,),
        exc_info=None,
    )
    assert flt.filter(rec) is True
    formatted = rec.getMessage()
    assert fake_tok not in formatted
    assert REDACTED in formatted


async def test_security_headers_present(client: AsyncClient) -> None:
    resp = await client.get("/healthz")
    assert resp.status_code == 200
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert "content-security-policy" in resp.headers
