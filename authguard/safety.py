"""The safety gate. Every outbound request passes through here, or it does not leave."""

from __future__ import annotations

import asyncio
import random
import time
from urllib.parse import urlparse

import httpx

from authguard.models import Target
from authguard.observe import log_event

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH"}
# DELETE is never sent. A missing ownership check on DELETE can be reasoned about
# from the read finding; destroying a record is not required to prove it.


class PolicyError(RuntimeError):
    pass


class BudgetExceeded(RuntimeError):
    pass


def host_key(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise PolicyError(f"Refusing URL without an http(s) host: {url}")
    if parsed.username or parsed.password:
        raise PolicyError("Refusing a URL that embeds credentials.")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return f"{parsed.scheme}://{parsed.hostname.lower()}:{port}"


def assert_allowlisted(target: Target, url: str) -> None:
    if not target.owned:
        raise PolicyError(
            f"Target {target.name} is not marked owned in targets.yaml. Refusing."
        )
    try:
        target_host = host_key(target.base_url)
        request_host = host_key(url)
    except PolicyError:
        raise
    if request_host != target_host:
        raise PolicyError(
            f"Refusing {url}. {request_host} is not the allowlisted host {target_host} "
            f"for target '{target.name}'. Add it to targets.yaml if you own it. "
            "There is no one-time bypass."
        )


class RateLimiter:
    """Spaces request start times so the run cannot exceed the configured rate."""

    def __init__(self, rps: float) -> None:
        self.rps = max(float(rps), 0.1)
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            scheduled = max(now, self._next)
            self._next = scheduled + (1.0 / self.rps)
            delay = scheduled - now
        jitter = random.uniform(0, min(0.15, 0.25 / self.rps))
        if delay + jitter > 0:
            await asyncio.sleep(delay + jitter)


class Gate:
    def __init__(
        self,
        target: Target,
        *,
        state_changing: bool,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if state_changing and not target.allow_state_changing:
            raise PolicyError(
                f"Target '{target.name}' does not allow state-changing probes "
                "(allow_state_changing: false)."
            )
        self.target = target
        self.state_changing = state_changing
        self.limiter = RateLimiter(target.rate_limit_rps)
        self.sent = 0
        self.budget = target.request_budget
        self._client = client

    def method_allowed(self, method: str, *, setup: bool = False) -> bool:
        method = method.upper()
        if method in SAFE_METHODS:
            return True
        # DELETE is never sent, including against objects this run created.
        if method == "DELETE":
            return False
        # Login (and the explicit setup create) may POST. That is not a probe.
        if method in STATE_CHANGING_METHODS and setup:
            return True
        if method in STATE_CHANGING_METHODS and self.state_changing:
            return True
        return False

    async def send(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        *,
        setup: bool = False,
        **kwargs: object,
    ) -> httpx.Response:
        method = method.upper()
        assert_allowlisted(self.target, url)
        if not self.method_allowed(method, setup=setup):
            raise PolicyError(
                f"Refusing {method} {url}. State-changing probes are off for this run. "
                "Safe methods only: GET, HEAD, OPTIONS."
            )
        if self.sent >= self.budget:
            raise BudgetExceeded(
                f"Request budget of {self.budget} for target '{self.target.name}' is exhausted."
            )
        await self.limiter.wait()
        self.sent += 1
        started = time.perf_counter()
        try:
            response = await client.request(method, url, **kwargs)  # type: ignore[arg-type]
        except httpx.TransportError:
            log_event(
                "request",
                method=method,
                url=_safe_url(url),
                error="transport",
                n=self.sent,
            )
            raise
        elapsed = round((time.perf_counter() - started) * 1000, 2)
        log_event(
            "request",
            method=method,
            url=_safe_url(url),
            status=response.status_code,
            duration_ms=elapsed,
            n=self.sent,
        )
        if response.status_code == 429:
            retry_after = response.headers.get("Retry-After")
            if retry_after and retry_after.isdigit():
                await asyncio.sleep(min(int(retry_after), 30))
        return response


def _safe_url(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.hostname}{parsed.path}"
