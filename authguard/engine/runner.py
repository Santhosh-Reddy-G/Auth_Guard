"""Execute one cross-test and summarise the response. Bodies are bounded, never stored whole."""

from __future__ import annotations

import time
from typing import Any

import httpx

from authguard.auth.session import PersonaSession
from authguard.engine.fields import bounded_text, parse_body, shape_of
from authguard.models import ResponseSummary, TestCase
from authguard.redact import scrub


def summarise(response: httpx.Response, elapsed_ms: float, *, keep: set[str] | None = None) -> ResponseSummary:
    raw = bounded_text(response.text or "")
    parsed = parse_body(raw)
    stored: Any
    if parsed is not None:
        stored = scrub(parsed, keep)
    else:
        stored = scrub(raw, keep)
    interesting = {}
    for key in ("content-type", "www-authenticate", "retry-after"):
        if key in response.headers:
            interesting[key] = response.headers[key]
    return ResponseSummary(
        status=response.status_code,
        duration_ms=round(elapsed_ms, 2),
        shape=shape_of(response.status_code, parsed if parsed is not None else raw),
        body=stored,
        body_text=bounded_text(raw if isinstance(stored, str) else _flat(stored), 2000),
        content_type=response.headers.get("content-type", ""),
        headers=interesting,
    )


def _flat(node: Any) -> str:
    return bounded_text(str(node), 2000)


async def perform(
    session: PersonaSession,
    base_url: str,
    case: TestCase,
    *,
    keep: set[str] | None = None,
) -> tuple[httpx.Response, ResponseSummary]:
    url = base_url.rstrip("/") + "/" + case.url_path.lstrip("/")
    kwargs: dict[str, Any] = {}
    if case.query:
        kwargs["params"] = case.query
    if case.json_body is not None:
        kwargs["json"] = case.json_body
    started = time.perf_counter()
    response = await session.request(case.method, url, **kwargs)
    elapsed = (time.perf_counter() - started) * 1000
    # Judge against the raw body. The summary is what gets stored.
    return response, summarise(response, elapsed, keep=keep)
