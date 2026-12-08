"""FastAPI service for the AuthGuard dashboard. Never exposes secrets or un-allowlisted targets."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from authguard.config import ConfigError, load_env, load_targets, public_snapshot
from authguard.engine.pipeline import preview_plan, run_scan
from authguard.live import EventBus
from authguard.models import ATTESTATION_STATEMENT, Attestation, RunRecord, utcnow
from authguard.redact import redact_text
from authguard.safety import PolicyError
from authguard.store.db import (
    fail_interrupted_runs,
    get_finding,
    get_latest_benchmark,
    get_run,
    init_db,
    list_runs,
    save_run,
)

load_env()
init_db()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    recovered = fail_interrupted_runs()
    if recovered:
        logging.getLogger(__name__).warning(
            "Marked %d interrupted scan(s) as failed after API restart", recovered
        )
    yield


app = FastAPI(
    title="AuthGuard API",
    version="0.1.0",
    description="Internal API for the AuthGuard access-control testing dashboard.",
    lifespan=lifespan,
)

_DASHBOARD_ORIGIN = os.environ.get("DASHBOARD_ORIGIN", "http://127.0.0.1:3000")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[_DASHBOARD_ORIGIN, "http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

_ACTIVE_BUSES: dict[str, EventBus] = {}
_COOKIE_NAME = "authguard_session"


def _dashboard_password() -> str:
    return os.environ.get("DASHBOARD_PASSWORD", "changeme")


def _dashboard_secret() -> bytes:
    return os.environ.get("DASHBOARD_SECRET", "dev-authguard-dashboard-secret").encode("utf-8")


def _sign_session(exp: int) -> str:
    msg = f"admin:{exp}".encode("utf-8")
    sig = hmac.new(_dashboard_secret(), msg, hashlib.sha256).hexdigest()
    return f"admin.{exp}.{sig}"


def _verify_session(token: str | None) -> bool:
    if not token:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    user, exp_str, sig = parts
    if user != "admin" or not exp_str.isdigit():
        return False
    if int(exp_str) < int(time.time()):
        return False
    expected = hmac.new(_dashboard_secret(), f"{user}:{exp_str}".encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def require_dashboard_auth(
    authorization: str | None = Header(default=None),
    authguard_session: str | None = Cookie(default=None),
) -> str:
    token = authguard_session
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    if not _verify_session(token):
        raise HTTPException(status_code=401, detail="Dashboard authentication required")
    return "admin"


class LoginRequest(BaseModel):
    password: str


class StartScanRequest(BaseModel):
    target: str
    attestation_confirmed: bool = False
    state_changing: bool = False
    confirm_scope: bool = False
    use_agent: bool = True


class PreviewRequest(BaseModel):
    target: str
    state_changing: bool = False


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/auth/login")
def login(body: LoginRequest, response: Response) -> dict[str, Any]:
    if not hmac.compare_digest(body.password, _dashboard_password()):
        raise HTTPException(status_code=401, detail="Invalid dashboard password")
    exp = int(time.time()) + 60 * 60 * 12
    token = _sign_session(exp)
    response.set_cookie(
        key=_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 12,
    )
    return {"authenticated": True, "token": token}


@app.post("/auth/logout")
def logout(response: Response) -> dict[str, bool]:
    response.delete_cookie(_COOKIE_NAME)
    return {"authenticated": False}


@app.get("/auth/me")
def auth_me(user: str = Depends(require_dashboard_auth)) -> dict[str, Any]:
    return {"authenticated": True, "user": user}


@app.get("/targets")
def get_targets(_: str = Depends(require_dashboard_auth)) -> dict[str, Any]:
    try:
        _defaults, targets = load_targets()
    except ConfigError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {
        "attestation_statement": ATTESTATION_STATEMENT,
        "targets": [
            {
                "name": t.name,
                "base_url": t.base_url,
                "owned": t.owned,
                "rate_limit_rps": t.rate_limit_rps,
                "request_budget": t.request_budget,
                "allow_state_changing": t.allow_state_changing,
                "personas": [p.id for p in t.personas],
            }
            for t in targets.values()
        ],
    }


@app.post("/scans/preview")
async def preview_scan_plan(
    body: PreviewRequest,
    _: str = Depends(require_dashboard_auth),
) -> dict[str, Any]:
    _defaults, targets = load_targets()
    if body.target not in targets:
        raise HTTPException(status_code=400, detail=f"Target '{body.target}' is not in targets.yaml.")
    try:
        return await preview_plan(targets[body.target], state_changing=body.state_changing)
    except PolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/scans")
async def start_scan(
    body: StartScanRequest,
    _: str = Depends(require_dashboard_auth),
) -> dict[str, str]:
    # Server-side allowlist enforcement: never trust the client to send a URL.
    try:
        _defaults, targets = load_targets()
    except ConfigError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    if body.target not in targets:
        raise HTTPException(
            status_code=400,
            detail=f"Target '{body.target}' is not in targets.yaml. Refusing.",
        )
    target_cfg = targets[body.target]
    if not target_cfg.owned:
        raise HTTPException(status_code=400, detail=f"Target '{body.target}' is not marked owned.")
    if not body.attestation_confirmed:
        raise HTTPException(status_code=400, detail="Explicit ownership attestation is required.")
    if body.state_changing and not target_cfg.allow_state_changing:
        raise HTTPException(
            status_code=400,
            detail=f"Target '{body.target}' does not allow state-changing probes.",
        )
    if body.state_changing and not body.confirm_scope:
        raise HTTPException(
            status_code=400,
            detail="State-changing mode requires explicit scope confirmation.",
        )

    run_id = uuid.uuid4().hex[:12]
    attestation = Attestation(
        statement=ATTESTATION_STATEMENT,
        attested_at=utcnow(),
        source="dashboard",
        target=target_cfg.name,
    )
    initial = RunRecord(
        id=run_id,
        target=target_cfg.name,
        base_url=target_cfg.base_url,
        status="running",
        started_at=utcnow(),
        attestation=attestation,
        config_snapshot=public_snapshot(target_cfg),
    )
    save_run(initial)
    bus = EventBus()
    _ACTIVE_BUSES[run_id] = bus

    async def _runner() -> None:
        try:
            finished = await run_scan(
                target_cfg,
                attestation=attestation,
                state_changing=body.state_changing,
                confirm_scope=body.confirm_scope,
                bus=bus,
                run_id=run_id,
                use_agent=body.use_agent,
            )
            finished.config_snapshot = public_snapshot(target_cfg)
            save_run(finished)
        except httpx.HTTPError as exc:
            initial.status = "failed"
            initial.finished_at = utcnow()
            initial.error = f"Target request failed: {exc}"
            initial.summary = "The target could not be reached during the scan."
            save_run(initial)
            bus.emit("failed", message=initial.error)
            logging.getLogger(__name__).exception(
                "Scan %s failed while requesting target %s", run_id, target_cfg.name
            )
        finally:
            await asyncio.sleep(5)
            _ACTIVE_BUSES.pop(run_id, None)

    asyncio.create_task(_runner())
    return {"run_id": run_id, "status": "running"}


@app.get("/scans")
def get_scans(_: str = Depends(require_dashboard_auth)) -> dict[str, Any]:
    return {"runs": list_runs(limit=50)}


@app.get("/scans/{run_id}")
def get_scan(run_id: str, _: str = Depends(require_dashboard_auth)) -> dict[str, Any]:
    run = get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    return json.loads(redact_text(run.model_dump_json()))


@app.get("/scans/{run_id}/findings/{finding_id}")
def get_scan_finding(
    run_id: str,
    finding_id: str,
    _: str = Depends(require_dashboard_auth),
) -> dict[str, Any]:
    finding = get_finding(run_id, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return json.loads(redact_text(finding.model_dump_json()))


@app.get("/scans/{run_id}/stream")
async def stream_scan(
    run_id: str,
    request: Request,
    _: str = Depends(require_dashboard_auth),
) -> StreamingResponse:
    bus = _ACTIVE_BUSES.get(run_id)
    run = get_run(run_id)
    if bus is None and run is None:
        raise HTTPException(status_code=404, detail="Run not found")

    async def event_stream():
        if bus is None:
            payload = {"type": run.status if run else "finished", "run_id": run_id}
            yield f"data: {json.dumps(payload)}\n\n"
            return
        queue = bus.subscribe()
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {json.dumps(event, default=str)}\n\n"
                    if event.get("type") in {"finished", "failed"}:
                        break
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            bus.unsubscribe(queue)

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@app.get("/bench")
def get_benchmark() -> dict[str, Any]:
    """Public benchmark scorecard endpoint."""
    scorecard_file = Path("bench/scorecard.json")
    baseline = (
        json.loads(scorecard_file.read_text(encoding="utf-8"))
        if scorecard_file.exists()
        else {"id": "none", "generated_at": None, "targets": []}
    )
    latest = get_latest_benchmark()
    if latest is None:
        return baseline

    targets = {row["target"]: row for row in baseline.get("targets", [])}
    targets.update({row["target"]: row for row in latest.get("targets", [])})
    return {**baseline, **latest, "targets": list(targets.values())}
