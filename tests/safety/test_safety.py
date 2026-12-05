"""Safety guardrail tests: allowlist, state-changing opt-in, DELETE ban, rate limit, redaction."""

from __future__ import annotations

import asyncio
import time

import httpx
import pytest

from authguard.config import public_snapshot
from authguard.models import LoginRecipe, Persona, Target
from authguard.redact import redact_text, scrub
from authguard.safety import BudgetExceeded, Gate, PolicyError, RateLimiter, assert_allowlisted


def _target(*, owned: bool = True, allow_state_changing: bool = False) -> Target:
    return Target(
        name="local-test",
        base_url="http://127.0.0.1:8090",
        owned=owned,
        rate_limit_rps=10,
        request_budget=2,
        allow_state_changing=allow_state_changing,
        personas=[
            Persona(
                id="alice",
                label="Alice",
                login=LoginRecipe(type="token", token="super-secret-token"),
            )
        ],
    )


def test_off_allowlist_host_is_refused() -> None:
    target = _target()
    with pytest.raises(PolicyError):
        assert_allowlisted(target, "https://example.com/api/orders/1")


def test_unowned_target_is_refused() -> None:
    target = _target(owned=False)
    with pytest.raises(PolicyError):
        assert_allowlisted(target, "http://127.0.0.1:8090/api/orders/1")


def test_state_changing_is_off_by_default_and_delete_is_never_sent() -> None:
    target = _target(allow_state_changing=False)
    gate = Gate(target, state_changing=False)
    assert gate.method_allowed("GET") is True
    assert gate.method_allowed("PATCH") is False
    assert gate.method_allowed("DELETE") is False

    target_sc = _target(allow_state_changing=True)
    gate_sc = Gate(target_sc, state_changing=True)
    assert gate_sc.method_allowed("PATCH") is True
    assert gate_sc.method_allowed("DELETE") is False


def test_budget_is_enforced() -> None:
    target = _target()
    gate = Gate(target, state_changing=False)

    async def _run() -> None:
        transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True}))
        async with httpx.AsyncClient(transport=transport) as client:
            await gate.send(client, "GET", "http://127.0.0.1:8090/api/me")
            await gate.send(client, "GET", "http://127.0.0.1:8090/api/me")
            with pytest.raises(BudgetExceeded):
                await gate.send(client, "GET", "http://127.0.0.1:8090/api/me")

    asyncio.run(_run())


def test_rate_limiter_spaces_requests() -> None:
    async def _run() -> float:
        limiter = RateLimiter(10.0)  # 0.1s between requests
        start = time.monotonic()
        await limiter.wait()
        await limiter.wait()
        await limiter.wait()
        return time.monotonic() - start

    elapsed = asyncio.run(_run())
    assert elapsed >= 0.18


def test_secrets_are_redacted_from_snapshots_and_text() -> None:
    target = _target()
    snap = public_snapshot(target)
    assert snap["personas"][0]["login"]["token"] == "[redacted]"
    assert "super-secret-token" not in str(snap)

    cleaned = redact_text("Authorization: Bearer abc.def.ghi email=other@example.com", keep={"alice@vulnshop.test"})
    assert "abc.def.ghi" not in cleaned
    assert "other@example.com" not in cleaned

    scrubbed = scrub({"token": "secret123", "email": "alice@vulnshop.test"}, keep={"alice@vulnshop.test"})
    assert scrubbed["token"] == "[redacted]"
    assert scrubbed["email"] == "alice@vulnshop.test"
