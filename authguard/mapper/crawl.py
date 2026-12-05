"""Phase 1 fallback. Lightweight same-host crawler when no spec or HAR is provided."""

from __future__ import annotations

import re
from collections import deque
from urllib.parse import parse_qs, urljoin, urlparse

import httpx

from authguard.mapper.har import templatize
from authguard.mapper.openapi import is_identifier_name, is_noise
from authguard.models import Operation, Param
from authguard.safety import Gate

_HREF_RE = re.compile(r"""(?:href|action|src)=["']([^"'#]+)["']""", re.IGNORECASE)
_API_RE = re.compile(r"""["'](/api/[a-zA-Z0-9_/\-{}.?=&]+)["']""")


async def crawl(
    gate: Gate,
    client: httpx.AsyncClient,
    base_url: str,
    *,
    max_pages: int = 25,
) -> list[Operation]:
    """Discover same-host GET operations through the safety gate."""
    origin = urlparse(base_url)
    visited: set[str] = set()
    queue: deque[str] = deque([base_url.rstrip("/") + "/"])
    discovered: dict[str, Operation] = {}

    while queue and len(visited) < max_pages:
        url = queue.popleft()
        if url in visited:
            continue
        visited.add(url)
        try:
            response = await gate.send(client, "GET", url)
        except Exception:
            continue

        parsed = urlparse(url)
        if not is_noise(parsed.path):
            op = _operation_from_url(parsed.path, parsed.query)
            if op.id not in discovered:
                discovered[op.id] = op

        content_type = response.headers.get("content-type", "").lower()
        if "html" not in content_type and "javascript" not in content_type:
            continue

        text = response.text or ""
        candidates = _HREF_RE.findall(text) + _API_RE.findall(text)
        for raw in candidates:
            target = urljoin(url, raw)
            target_parsed = urlparse(target)
            if target_parsed.scheme not in {"http", "https"}:
                continue
            if target_parsed.netloc.lower() != origin.netloc.lower():
                continue
            clean = f"{target_parsed.scheme}://{target_parsed.netloc}{target_parsed.path}"
            if target_parsed.query:
                clean = f"{clean}?{target_parsed.query}"
            if clean not in visited:
                queue.append(clean)

    return list(discovered.values())


def _operation_from_url(path: str, query: str) -> Operation:
    template, path_params = templatize(path, query)
    params: dict[str, Param] = {p.name: p for p in path_params}
    for name in parse_qs(query):
        if name not in params:
            params[name] = Param(
                name=name,
                location="query",
                is_identifier=is_identifier_name(name),
            )
    param_list = list(params.values())
    id_params = [p.name for p in param_list if p.is_identifier]
    return Operation(
        id=f"GET {template}",
        method="GET",
        path_template=template,
        params=param_list,
        id_params=id_params,
        expects_object=bool(id_params),
        source="crawl",
    )
