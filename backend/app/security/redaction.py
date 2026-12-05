"""Log redaction, dictionary scrubbing, and HTTP security headers middleware."""

from __future__ import annotations

import logging
import re
from typing import Any

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

REDACTED = "[REDACTED]"

SENSITIVE_KEY_NAMES = frozenset(
    {
        "password",
        "current_password",
        "new_password",
        "password_hash",
        "client_secret",
        "client_secret_enc",
        "oidc_client_secret",
        "secret",
        "token",
        "bootstrap_token",
        "id_token",
        "access_token",
        "refresh_token",
        "master_key",
        "fernet_key",
        "session_secret",
        "authorization",
        "cookie",
        "set-cookie",
        "x-csrf-token",
        "code_verifier",
    }
)

_URL_CRED_RE = re.compile(r"(https?://)([^/\s:@]+):([^/\s@]+)@([a-zA-Z0-9.-]+)")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|client_secret|access_token|refresh_token|id_token|bootstrap_token|master_key)"
    r"\s*([:=])\s*([^\s,;\"']+)"
)


def redact_string(value: str) -> str:
    """Scrub embedded credentials, bearer tokens, and secret assignments from text."""
    text = _URL_CRED_RE.sub(r"\1" + REDACTED + ":" + REDACTED + r"@\4", value)
    text = _BEARER_RE.sub(r"\1" + REDACTED, text)
    text = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    return text


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in SENSITIVE_KEY_NAMES:
        return True
    return any(
        suffix in lowered
        for suffix in ("_secret", "_password", "_token", "_hash", "client_secret")
    )


def redact_dict(data: Any) -> Any:
    """Recursively redact sensitive keys and credential strings from nested data."""
    if isinstance(data, dict):
        cleaned: dict[Any, Any] = {}
        for key, value in data.items():
            if isinstance(key, str) and _is_sensitive_key(key):
                cleaned[key] = REDACTED
            else:
                cleaned[key] = redact_dict(value)
        return cleaned
    if isinstance(data, list):
        return [redact_dict(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_dict(item) for item in data)
    if isinstance(data, str):
        return redact_string(data)
    return data


class SecretRedactionFilter(logging.Filter):
    """Logging filter that scrubs credentials and tokens before records are formatted."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            record.msg = redact_string(rendered)
            record.args = None
        except Exception:
            if isinstance(record.msg, str):
                record.msg = redact_string(record.msg)
            if isinstance(record.args, dict):
                record.args = redact_dict(record.args)
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    redact_string(arg) if isinstance(arg, str) else arg for arg in record.args
                )
        return True


def install_log_redaction() -> None:
    """Attach SecretRedactionFilter to root and uvicorn loggers idempotently."""
    redactor = SecretRedactionFilter()
    for logger_name in ("", "uvicorn", "uvicorn.access", "uvicorn.error", "httpx"):
        logger = logging.getLogger(logger_name)
        if not any(isinstance(flt, SecretRedactionFilter) for flt in logger.filters):
            logger.addFilter(redactor)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply baseline security headers to all HTTP responses."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'",
        )
        return response
