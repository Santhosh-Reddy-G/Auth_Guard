"""Phase 1. HAR 1.2 (and a mitmproxy JSON export of the same shape) to operations."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from authguard.mapper.openapi import is_identifier_name, is_noise
from authguard.models import Operation, Param

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F-]{13,}$")
_NUMERIC = re.compile(r"^\d{1,12}$")
_PREFIXED = re.compile(r"^[A-Za-z]{1,8}_[A-Za-z0-9_\-]{3,}$")


def load_har(path: str | Path) -> list[Operation]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = _entries(raw)
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in entries:
        request = entry.get("request") or {}
        method = str(request.get("method") or "GET").upper()
        url = str(request.get("url") or "")
        parsed = urlparse(url)
        if is_noise(parsed.path):
            continue
        template, params = templatize(parsed.path, parsed.query)
        key = (method, template)
        bucket = grouped.setdefault(
            key,
            {"method": method, "path": template, "params": {}, "count": 0},
        )
        bucket["count"] += 1
        for param in params:
            bucket["params"][param.name] = param
        for name, values in parse_qs(parsed.query).items():
            if name not in bucket["params"]:
                bucket["params"][name] = Param(
                    name=name,
                    location="query",
                    is_identifier=is_identifier_name(name) or _value_looks_like_id(values[0] if values else ""),
                )
    operations: list[Operation] = []
    for bucket in grouped.values():
        params = list(bucket["params"].values())
        id_params = [param.name for param in params if param.is_identifier]
        operations.append(
            Operation(
                id=f"{bucket['method']} {bucket['path']}",
                method=bucket["method"],
                path_template=bucket["path"],
                params=params,
                id_params=id_params,
                expects_object=bool(id_params),
                source="har",
            )
        )
    return operations


def _entries(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, dict) and isinstance(raw.get("log"), dict):
        entries = raw["log"].get("entries") or []
        return [entry for entry in entries if isinstance(entry, dict)]
    if isinstance(raw, list):
        return [entry for entry in raw if isinstance(entry, dict)]
    if isinstance(raw, dict) and isinstance(raw.get("flows"), list):
        converted = []
        for flow in raw["flows"]:
            if not isinstance(flow, dict):
                continue
            request = flow.get("request") or {}
            converted.append({"request": request})
        return converted
    return []


def templatize(path: str, query: str = "") -> tuple[str, list[Param]]:
    params: list[Param] = []
    parts: list[str] = []
    for part in path.split("/"):
        if not part:
            parts.append(part)
            continue
        if _UUID.match(part) or _NUMERIC.match(part) or _PREFIXED.match(part):
            name = "id"
            parts.append("{id}")
            params.append(Param(name=name, location="path", is_identifier=True))
        else:
            parts.append(part)
    # Keep a stable template when several segments were ids.
    seen = 0
    normalised: list[str] = []
    id_params: list[Param] = []
    for part in parts:
        if part == "{id}":
            seen += 1
            name = "id" if seen == 1 else f"id{seen}"
            normalised.append("{" + name + "}")
            id_params.append(Param(name=name, location="path", is_identifier=True))
        else:
            normalised.append(part)
    del query
    return "/".join(normalised) or "/", id_params


def _value_looks_like_id(value: str) -> bool:
    return bool(_UUID.match(value) or _PREFIXED.match(value))


def cluster_counts(operations: list[Operation]) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for operation in operations:
        counts[operation.method] += 1
    return dict(counts)
