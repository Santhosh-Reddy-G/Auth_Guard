"""Benchmark harness: runs AuthGuard against lab targets and computes Recall, Precision, FP, Time."""

from __future__ import annotations

import os
import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import uvicorn
import yaml

from authguard.config import load_targets, public_snapshot
from authguard.engine.pipeline import run_scan
from authguard.models import ATTESTATION_STATEMENT, Attestation, RunRecord, Verdict, utcnow


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _LocalVulnShop:
    """Runs lab.vulnshop.app in a background thread on 127.0.0.1 for zero-setup benchmarking."""

    def __init__(self) -> None:
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "_LocalVulnShop":
        from lab.vulnshop.app import app as vulnshop_app

        config = uvicorn.Config(vulnshop_app, host="127.0.0.1", port=self.port, log_level="warning")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self._server.started:
                break
            time.sleep(0.05)
        return self

    def __exit__(self, *args: object) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=3.0)


def load_expected(target_name: str, root: Path | None = None) -> dict[str, Any]:
    if root is None:
        path = Path(__file__).resolve().parent / "expected" / f"{target_name}.yaml"
    else:
        path = root / "bench" / "expected" / f"{target_name}.yaml"
    if not path.exists():
        return {"target": target_name, "expected_findings": [], "non_bugs": []}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def score_run(run: RunRecord, expected: dict[str, Any], *, state_changing: bool) -> dict[str, Any]:
    expected_items = [
        item
        for item in expected.get("expected_findings") or []
        if state_changing or not item.get("requires_state_changing", False)
    ]
    expected_keys = {(item["method"].upper(), item["path_template"]) for item in expected_items}

    vulnerable_findings = [f for f in run.findings if f.verdict == Verdict.vulnerable]
    found_keys = {(f.method.upper(), f.path_template) for f in vulnerable_findings}

    matched = expected_keys & found_keys
    false_positives = found_keys - expected_keys

    known_count = len(expected_keys)
    found_count = len(matched)
    fp_count = len(false_positives)
    recall = round(found_count / known_count, 4) if known_count else 1.0
    total_flagged = found_count + fp_count
    precision = round(found_count / total_flagged, 4) if total_flagged else 1.0

    card = run.scorecard
    if card is not None:
        card.known_bugs = known_count
        card.known_found = found_count
        card.false_positives = fp_count
        card.recall = recall
        card.precision = precision

    return {
        "target": run.target,
        "run_id": run.id,
        "known_bugs": known_count,
        "found": found_count,
        "false_positives": fp_count,
        "recall": recall,
        "precision": precision,
        "operations_discovered": card.operations_discovered if card else 0,
        "operations_tested": card.operations_tested if card else 0,
        "requests_sent": card.requests_sent if card else 0,
        "duration_s": card.duration_s if card else 0.0,
        "missed": sorted(f"{m} {p}" for m, p in (expected_keys - found_keys)),
        "fp_endpoints": sorted(f"{m} {p}" for m, p in false_positives),
    }


async def run_benchmark(
    *,
    target_filter: str = "vulnshop",
    live_url: str | None = None,
    state_changing: bool = True,
    targets_file: Path | None = None,
) -> tuple[dict[str, Any], list[RunRecord]]:
    os.environ.setdefault("ALICE_PASSWORD", "alice-pass")
    os.environ.setdefault("BOB_PASSWORD", "bob-pass")
    _, targets = load_targets(targets_file)
    expected_root = targets_file.resolve().parent if targets_file else None

    results: list[dict[str, Any]] = []
    runs: list[RunRecord] = []

    if target_filter in {"vulnshop", "all"} and "vulnshop" in targets:
        target_cfg = targets["vulnshop"].model_copy(deep=True)
        if live_url:
            target_cfg.base_url = live_url.rstrip("/")
            target_cfg.spec_url = f"{target_cfg.base_url}/openapi.json"
            run = await _exec_target(target_cfg, state_changing=state_changing)
        else:
            with _LocalVulnShop() as lab:
                target_cfg.base_url = lab.base_url
                target_cfg.spec_url = f"{lab.base_url}/openapi.json"
                run = await _exec_target(target_cfg, state_changing=state_changing)
        expected = load_expected("vulnshop", root=expected_root)
        results.append(score_run(run, expected, state_changing=state_changing))
        runs.append(run)

    for name in ("vampi", "crapi", "juiceshop"):
        if target_filter in {name, "all"} and name in targets:
            target_cfg = targets[name]
            if target_filter == "all" and not _is_reachable(target_cfg.base_url):
                continue
            run = await _exec_target(target_cfg, state_changing=target_cfg.allow_state_changing)
            expected = load_expected(name, root=expected_root)
            results.append(score_run(run, expected, state_changing=target_cfg.allow_state_changing))
            runs.append(run)

    payload = {
        "id": uuid.uuid4().hex[:12],
        "generated_at": utcnow().isoformat(),
        "targets": results,
    }
    return payload, runs


def _is_reachable(base_url: str) -> bool:
    import httpx

    try:
        httpx.get(base_url, timeout=2.0, follow_redirects=False)
        return True
    except Exception:
        return False


async def _exec_target(target_cfg, *, state_changing: bool) -> RunRecord:
    attestation = Attestation(
        statement=ATTESTATION_STATEMENT,
        attested_at=utcnow(),
        source="cli",
        target=target_cfg.name,
    )
    run = await run_scan(
        target_cfg,
        attestation=attestation,
        state_changing=state_changing and target_cfg.allow_state_changing,
        confirm_scope=state_changing and target_cfg.allow_state_changing,
        use_agent=False,
    )
    run.config_snapshot = public_snapshot(target_cfg)
    return run
