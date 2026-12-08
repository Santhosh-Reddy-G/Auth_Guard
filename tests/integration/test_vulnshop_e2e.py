"""End-to-end integration tests against VulnShop, SQLite store, and FastAPI service."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

import api.main as api_module
from api.main import app as api_app
from authguard.report.export import render_html, render_markdown
from authguard.store.db import get_finding, get_run, list_runs, save_run
from bench.runner import run_benchmark


def test_e2e_benchmark_against_vulnshop(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "test_authguard.db"
    monkeypatch.setenv("AUTHGUARD_DB", str(db_file))

    result, runs = asyncio.run(run_benchmark(target_filter="vulnshop", state_changing=True))
    assert len(runs) == 1
    row = result["targets"][0]
    run = runs[0]

    assert run.status == "finished"
    assert row["known_bugs"] == 9
    assert row["found"] == 9
    assert row["false_positives"] == 0
    assert row["recall"] == 1.0
    assert row["precision"] == 1.0

    # Verify persistence round-trip
    save_run(run, db_path=str(db_file))
    loaded = get_run(run.id, db_path=str(db_file))
    assert loaded is not None
    assert loaded.id == run.id
    assert len(loaded.findings) == len(run.findings)

    summaries = list_runs(db_path=str(db_file))
    assert any(s["id"] == run.id for s in summaries)

    vuln_finding = next(f for f in run.findings if f.verdict.value == "vulnerable")
    fetched_finding = get_finding(run.id, vuln_finding.id, db_path=str(db_file))
    assert fetched_finding is not None
    assert fetched_finding.id == vuln_finding.id

    # Verify report exporters
    md = render_markdown(run)
    html_out = render_html(run)
    assert "AuthGuard Report" in md
    assert "AuthGuard Report" in html_out


def test_api_auth_and_allowlist_enforcement(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "api_test.db"
    monkeypatch.setenv("AUTHGUARD_DB", str(db_file))
    monkeypatch.setenv("ALICE_PASSWORD", "alice-pass")
    monkeypatch.setenv("BOB_PASSWORD", "bob-pass")
    monkeypatch.setenv("DASHBOARD_PASSWORD", "test-pass")
    monkeypatch.setenv("DASHBOARD_SECRET", "test-secret")

    client = TestClient(api_app)

    # Unauthenticated /scans is rejected
    assert client.get("/scans").status_code == 401

    # Public /bench is accessible
    assert client.get("/bench").status_code == 200

    # Login succeeds
    login_resp = client.post("/auth/login", json={"password": "test-pass"})
    assert login_resp.status_code == 200
    token = login_resp.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Off-allowlist target refused server-side
    bad_scan = client.post(
        "/scans",
        headers=headers,
        json={"target": "evil-external-site", "attestation_confirmed": True},
    )
    assert bad_scan.status_code == 400
    assert "targets.yaml" in bad_scan.json()["detail"]

    # Missing attestation refused server-side
    no_attest = client.post(
        "/scans",
        headers=headers,
        json={"target": "vulnshop", "attestation_confirmed": False},
    )
    assert no_attest.status_code == 400


def test_benchmark_endpoint_merges_partial_results_with_static_scorecard(monkeypatch) -> None:
    latest = {
        "id": "latest-benchmark",
        "generated_at": "2026-12-08T00:00:00+00:00",
        "targets": [
            {
                "target": "crapi",
                "run_id": "crapi-run",
                "known_bugs": 4,
                "found": 1,
                "false_positives": 0,
                "recall": 0.25,
                "precision": 1.0,
                "operations_discovered": 2,
                "operations_tested": 1,
                "requests_sent": 20,
                "duration_s": 9.87,
                "missed": [],
                "fp_endpoints": [],
            }
        ],
    }
    monkeypatch.setattr(api_module, "get_latest_benchmark", lambda: latest)

    response = TestClient(api_app).get("/bench")

    assert response.status_code == 200, response.text
    scorecard = response.json()
    assert [row["target"] for row in scorecard["targets"]] == [
        "vulnshop",
        "vampi",
        "juiceshop",
        "crapi",
    ]
    assert scorecard["targets"][-1]["run_id"] == "crapi-run"


def test_scan_transport_error_is_saved_as_failed(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "transport_error.db"
    monkeypatch.setenv("AUTHGUARD_DB", str(db_file))
    monkeypatch.setenv("ALICE_PASSWORD", "alice-pass")
    monkeypatch.setenv("BOB_PASSWORD", "bob-pass")
    monkeypatch.setenv("DASHBOARD_PASSWORD", "test-pass")
    monkeypatch.setenv("DASHBOARD_SECRET", "test-secret")

    async def fail_to_connect(*args, **kwargs):
        raise httpx.ConnectError("service name not found")

    monkeypatch.setattr(api_module, "run_scan", fail_to_connect)

    with TestClient(api_app) as client:
        login = client.post("/auth/login", json={"password": "test-pass"})
        token = login.json()["token"]
        response = client.post(
            "/scans",
            headers={"Authorization": f"Bearer {token}"},
            json={"target": "juiceshop", "attestation_confirmed": True},
        )
        assert response.status_code == 200, response.text
        run_id = response.json()["run_id"]

        deadline = time.monotonic() + 2.0
        run = get_run(run_id, db_path=str(db_file))
        while run is not None and run.status == "running" and time.monotonic() < deadline:
            time.sleep(0.05)
            run = get_run(run_id, db_path=str(db_file))

    assert run is not None
    assert run.status == "failed"
    assert run.error == "Target request failed: service name not found"
