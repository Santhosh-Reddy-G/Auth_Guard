"""Shared helpers for turning responses into comparable object records."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
ID_KEY_RE = re.compile(
    r"(id|uuid|guid|email|username|user|account|order|invoice|receipt|message|"
    r"file|secret|phone|vin|ref|pid|slug|owner|name|body|content|title)$",
    re.IGNORECASE,
)
GENERIC_VALUES = {
    "",
    "ok",
    "success",
    "fail",
    "true",
    "false",
    "null",
    "user",
    "admin",
    "object",
    "string",
    "none",
    "n/a",
}
DISTINCTIVE_RE = re.compile(
    r"(email|order_no|invoice_no|receipt_no|phone|secret|message|body|content|"
    r"file_name|filename|vin|address|display_name|owner|passphrase)",
    re.IGNORECASE,
)


def flatten(node: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(node, dict):
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            out.update(flatten(value, path))
    elif isinstance(node, list):
        for index, value in enumerate(node[:30]):
            out.update(flatten(value, f"{prefix}[{index}]"))
    else:
        if prefix:
            out[prefix] = node
    return out


def leaf(path: str) -> str:
    name = path.split(".")[-1]
    return re.sub(r"\[\d+\]", "", name)


def looks_like_identifier(key: str, value: Any) -> bool:
    if isinstance(value, bool) or value is None:
        return False
    text = str(value).strip()
    if text.lower() in GENERIC_VALUES or len(text) < 2:
        return False
    if EMAIL_RE.match(text):
        return True
    if ID_KEY_RE.search(leaf(key)):
        return True
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{13,}", text):
        return True
    return False


def identifying_fields(owner: Any, other: Any | None) -> dict[str, str]:
    """Fields that differ between two owners and look like stable identifiers."""
    owner_flat = flatten(owner)
    other_flat = flatten(other) if other is not None else {}
    chosen: dict[str, str] = {}
    for key, value in owner_flat.items():
        if not looks_like_identifier(key, value):
            continue
        if key in other_flat and other_flat[key] == value:
            continue
        name = leaf(key)
        text = str(value)
        if name in chosen and chosen[name] != text:
            name = key
        chosen[name] = text
    # Prefer distinctive fields, then cap the list so evidence stays readable.
    ranked = sorted(
        chosen.items(),
        key=lambda item: (0 if DISTINCTIVE_RE.search(item[0]) or EMAIL_RE.match(item[1]) else 1, item[0]),
    )
    return dict(ranked[:8])


def value_present(body: Any, value: str) -> bool:
    if value is None:
        return False
    needle = str(value)
    if len(needle) < 3:
        return False
    return _contains(body, needle)


def _contains(node: Any, needle: str) -> bool:
    if isinstance(node, dict):
        return any(_contains(value, needle) for value in node.values())
    if isinstance(node, list):
        return any(_contains(value, needle) for value in node)
    if node is None or isinstance(node, bool):
        return False
    text = str(node)
    if text == needle:
        return True
    if len(needle) >= 6 and needle in text:
        return True
    return False


def extract_records(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        lists = [
            value
            for value in payload.values()
            if isinstance(value, list) and value and all(isinstance(item, dict) for item in value)
        ]
        if lists:
            return list(lists[0])
        if any(key in payload for key in ("id", "email", "username", "order_id", "user_id")):
            return [payload]
    return []


def shape_of(status: int, body: Any) -> str:
    if isinstance(body, dict):
        keys = ",".join(sorted(str(key) for key in body.keys()))
    elif isinstance(body, list):
        keys = "list"
    else:
        keys = "scalar"
    digest = hashlib.sha256(keys.encode()).hexdigest()[:8]
    return f"{status}:{digest}:{keys[:80]}"


def is_soft_error(status: int, body: Any, text: str) -> bool:
    if not (200 <= status < 300):
        return False
    if not isinstance(body, dict):
        return False
    keys = {str(key).lower() for key in body.keys()}
    if not keys & {"error", "err", "message", "detail", "code", "status"}:
        return False
    lowered = text.lower()
    phrases = (
        "not found",
        "forbidden",
        "unauthorized",
        "unavailable",
        "access denied",
        "soft_deny",
        "denied",
        "does not exist",
    )
    return any(phrase in lowered for phrase in phrases) and len(text) < 800


def parse_body(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None


def bounded_text(text: str, limit: int = 4000) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "…[truncated]"
