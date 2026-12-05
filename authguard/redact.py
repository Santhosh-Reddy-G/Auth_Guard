"""Redact credentials and incidental PII from logs, reports, and snapshots."""

from __future__ import annotations

import re
from typing import Any

_BEARER = re.compile(r"Bearer\s+[A-Za-z0-9._\-+/=]+", re.IGNORECASE)
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_SECRET_KEYS = {
    "password",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "secret",
    "api_key",
    "apikey",
    "cookie",
    "set-cookie",
}


def redact_text(text: str, keep: set[str] | None = None) -> str:
    keep = keep or set()

    def bearer(match: re.Match[str]) -> str:
        return "Bearer [redacted]"

    cleaned = _BEARER.sub(bearer, text)

    def email(match: re.Match[str]) -> str:
        value = match.group(0)
        if value in keep:
            return value
        return "[redacted-email]"

    return _EMAIL.sub(email, cleaned)


def scrub(node: Any, keep: set[str] | None = None) -> Any:
    """Drop secret fields. Keep identifying values that are the evidence."""
    keep = {str(value) for value in (keep or set())}

    if isinstance(node, dict):
        cleaned: dict[str, Any] = {}
        for key, value in node.items():
            if str(key).lower() in _SECRET_KEYS:
                cleaned[key] = "[redacted]"
            else:
                cleaned[key] = scrub(value, keep)
        return cleaned
    if isinstance(node, list):
        return [scrub(item, keep) for item in node]
    if isinstance(node, str):
        if node in keep:
            return node
        return redact_text(node, keep)
    return node
