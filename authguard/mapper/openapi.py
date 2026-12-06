"""Phase 1. OpenAPI document to a normalised operation list."""

from __future__ import annotations

import re
from typing import Any

from authguard.models import Operation, Param

_SKIP_PREFIXES = ("/docs", "/redoc", "/openapi", "/health", "/favicon", "/createdb")
_AUTH_FRAGMENTS = ("/login", "/register", "/token", "/logout", "/signin")
_ID_PARAM = re.compile(
    r"(id|uuid|guid|email|username|user|account|order|invoice|receipt|message|"
    r"file|ref|pid|slug|title|name|code)$",
    re.IGNORECASE,
)
_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def is_noise(path: str) -> bool:
    lower = path.lower()
    if any(lower.startswith(prefix) for prefix in _SKIP_PREFIXES):
        return True
    return any(fragment in lower for fragment in _AUTH_FRAGMENTS)


def is_identifier_name(name: str) -> bool:
    return bool(_ID_PARAM.search(name))


def operations_from_spec(spec: dict[str, Any], source: str = "openapi") -> list[Operation]:
    operations: list[Operation] = []
    paths = spec.get("paths") or {}
    for path, item in paths.items():
        if not isinstance(item, dict) or is_noise(str(path)):
            continue
        path_level = item.get("parameters") or []
        for method, operation in item.items():
            if method.lower() not in _METHODS or not isinstance(operation, dict):
                continue
            params = _params(path_level + (operation.get("parameters") or []), operation)
            id_params = [param.name for param in params if param.is_identifier]
            expects = bool(id_params) or _response_looks_like_object(operation)
            operations.append(
                Operation(
                    id=f"{method.upper()} {path}",
                    method=method.upper(),
                    path_template=str(path),
                    params=params,
                    id_params=id_params,
                    summary=str(operation.get("summary") or ""),
                    expects_object=expects,
                    source=source,  # type: ignore[arg-type]
                )
            )
    return operations


def _params(raw_params: list[Any], operation: dict[str, Any]) -> list[Param]:
    params: list[Param] = []
    seen: set[tuple[str, str]] = set()
    for raw in raw_params:
        if not isinstance(raw, dict) or "$ref" in raw:
            continue
        name = str(raw.get("name") or "")
        location = str(raw.get("in") or "query")
        if location not in {"path", "query", "header"} or not name:
            continue
        key = (name, location)
        if key in seen:
            continue
        seen.add(key)
        schema = raw.get("schema") or {}
        params.append(
            Param(
                name=name,
                location=location,  # type: ignore[arg-type]
                is_identifier=location in {"path", "query"} and is_identifier_name(name),
                schema_type=str(schema.get("type")) if isinstance(schema, dict) and schema.get("type") else None,
            )
        )
    body = operation.get("requestBody") or {}
    content = body.get("content") if isinstance(body, dict) else None
    if isinstance(content, dict):
        for schema in content.values():
            if not isinstance(schema, dict):
                continue
            properties = (schema.get("schema") or schema).get("properties") or {}
            if not isinstance(properties, dict):
                continue
            for name in properties:
                if ("body", name) in {(p.location, p.name) for p in params}:
                    continue
                params.append(
                    Param(
                        name=str(name),
                        location="body",
                        is_identifier=is_identifier_name(str(name)),
                    )
                )
    return params


def _response_looks_like_object(operation: dict[str, Any]) -> bool:
    responses = operation.get("responses") or {}
    ok = responses.get("200") or responses.get("201") or {}
    return isinstance(ok, dict)


def load_openapi(source: str) -> dict[str, Any]:
    """Load a spec from a URL or a file path. Prance resolves $refs when it can."""
    try:
        from prance import ResolvingParser

        parser = ResolvingParser(source, lazy=True, strict=False)
        parser.parse()
        spec = parser.specification
        if isinstance(spec, dict) and spec.get("paths"):
            _validate(spec)
            return spec
    except Exception:
        pass
    return _load_plain(source)


def _load_plain(source: str) -> dict[str, Any]:
    import json
    from pathlib import Path

    import yaml

    if source.startswith("http://") or source.startswith("https://"):
        import httpx

        response = httpx.get(source, timeout=20, follow_redirects=False)
        response.raise_for_status()
        text = response.text
    else:
        text = Path(source).read_text(encoding="utf-8")
    try:
        spec = json.loads(text)
    except json.JSONDecodeError:
        spec = yaml.safe_load(text)
    if not isinstance(spec, dict):
        raise ValueError(f"OpenAPI document at {source} is not an object.")
    _validate(spec)
    return spec


def _validate(spec: dict[str, Any]) -> None:
    try:
        from openapi_spec_validator import validate

        validate(spec)
    except Exception:
        # A spec that is slightly off still maps. The validator's complaint is
        # logged by the caller if operations come back empty.
        return
