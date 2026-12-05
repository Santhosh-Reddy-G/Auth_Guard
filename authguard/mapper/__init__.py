"""Phase 1 fallback. A same-host crawl, depth-limited, GET only."""

from __future__ import annotations

import re
from collections import deque
from urllib.parse import urljoin, urlparse

import httpx

from authguard.mapper.har import templatize
from authguard.models import Operation
from authguard.safety import Gate

_HREF = re.compile(r"""href=["']([^"'#]+)["']""", re.IGNORECASE)


async def crawl(gate: Gate, client: httpx.AsyncClient, base_url: str, *, depth: int = 1, limit: int = 30) -> list[Operation]:
    origin = urlparse(base_url)
    queue: deque[tuple[str, int]] = deque([(base_url, 0)])
    seen: set[str] = set()
    operations: list[Operation] = []
    while queue and len(seen) < limit:
        url, level = queue.popleft()
        parsed = urlparse(url)
        if parsed.scheme != origin.scheme or parsed.hostname != origin.hostname:
            continue
        if parsed.path in seen:
            continue
        seen.add(parsed.path)
        try:
            response = await gate.send(client, "GET", url, follow_redirects=False)
        except Exception:
            continue
        content_type = response.headers.get("content-type", "")
        template, params = templatize(parsed.path)
        operations.append(
            Operation(
                id=f"GET {template}",
                method="GET",
                path_template=template,
                params=params,
                id_params=[param.name for param in params if param.is_identifier],
                expects_object=bool(params),
                source="crawl",
            )
        )
        if level >= depth or "html" not in content_type:
            continue
        for match in _HREF.findall(response.text):
            nxt = urljoin(url, match)
            queue.append((nxt, level + 1))
    unique: dict[str, Operation] = {}
    for operation in operations:
        unique[operation.id] = operation
    return list(unique.values())
