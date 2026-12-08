"""SQLModel persistence for immutable scan runs and benchmark scorecards."""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any

from sqlalchemy.engine import Engine
from sqlmodel import Field, Session, SQLModel, create_engine, select

from authguard.models import Finding, RunRecord, Scorecard, utcnow


class RunRow(SQLModel, table=True):
    __tablename__ = "runs"

    id: str = Field(primary_key=True)
    target: str = Field(index=True)
    base_url: str
    status: str = Field(index=True)
    started_at: datetime = Field(index=True)
    finished_at: datetime | None = None
    vulnerable: int = 0
    denied: int = 0
    inconclusive: int = 0
    errors: int = 0
    operations_tested: int = 0
    requests_sent: int = 0
    duration_s: float = 0.0
    summary: str = ""
    summary_source: str = ""
    payload_json: str = "{}"


class BenchmarkRow(SQLModel, table=True):
    __tablename__ = "benchmarks"

    id: str = Field(primary_key=True)
    created_at: datetime = Field(default_factory=utcnow, index=True)
    payload_json: str = "{}"


_ENGINES: dict[str, Engine] = {}


def database_url(db_path: str | None = None) -> str:
    raw = db_path or os.environ.get("AUTHGUARD_DB", "./authguard.db")
    if "://" in raw:
        return raw
    return f"sqlite:///{raw}"


def get_engine(db_path: str | None = None) -> Engine:
    url = database_url(db_path)
    if url not in _ENGINES:
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        _ENGINES[url] = create_engine(url, connect_args=connect_args)
    return _ENGINES[url]


def init_db(db_path: str | None = None) -> Engine:
    engine = get_engine(db_path)
    SQLModel.metadata.create_all(engine)
    return engine


def save_run(run: RunRecord, *, db_path: str | None = None) -> None:
    engine = init_db(db_path)
    card = run.scorecard
    row = RunRow(
        id=run.id,
        target=run.target,
        base_url=run.base_url,
        status=run.status,
        started_at=run.started_at,
        finished_at=run.finished_at,
        vulnerable=card.vulnerable if card else 0,
        denied=card.denied if card else 0,
        inconclusive=card.inconclusive if card else 0,
        errors=card.errors if card else 0,
        operations_tested=card.operations_tested if card else 0,
        requests_sent=card.requests_sent if card else 0,
        duration_s=card.duration_s if card else 0.0,
        summary=run.summary,
        summary_source=run.summary_source,
        payload_json=run.model_dump_json(),
    )
    with Session(engine) as session:
        existing = session.get(RunRow, run.id)
        if existing is not None:
            # Finished runs are immutable artifacts.
            if existing.status in {"finished", "failed"}:
                return
            for key, value in row.model_dump().items():
                setattr(existing, key, value)
        else:
            session.add(row)
        session.commit()


def fail_interrupted_runs(*, db_path: str | None = None) -> int:
    engine = init_db(db_path)
    with Session(engine) as session:
        rows = session.exec(
            select(RunRow).where(
                RunRow.status.in_(["queued", "running"])  # type: ignore[attr-defined]
            )
        ).all()
        if not rows:
            return 0

        finished_at = utcnow()
        message = "Scan interrupted because the AuthGuard API stopped before it finished."
        for row in rows:
            run = RunRecord.model_validate_json(row.payload_json)
            run.status = "failed"
            run.finished_at = finished_at
            run.error = message
            row.status = "failed"
            row.finished_at = finished_at
            row.summary = message
            row.payload_json = run.model_dump_json()
        session.commit()
        return len(rows)


def get_run(run_id: str, *, db_path: str | None = None) -> RunRecord | None:
    engine = init_db(db_path)
    with Session(engine) as session:
        row = session.get(RunRow, run_id)
        if row is None:
            return None
        return RunRecord.model_validate_json(row.payload_json)


def list_runs(*, limit: int = 50, db_path: str | None = None) -> list[dict[str, Any]]:
    engine = init_db(db_path)
    with Session(engine) as session:
        rows = session.exec(
            select(RunRow).order_by(RunRow.started_at.desc()).limit(limit)  # type: ignore[attr-defined]
        ).all()
        summaries: list[dict[str, Any]] = []
        for row in rows:
            run = RunRecord.model_validate_json(row.payload_json)
            card = run.scorecard or Scorecard(target=run.target)
            summaries.append(
                {
                    "id": run.id,
                    "target": run.target,
                    "base_url": run.base_url,
                    "status": run.status,
                    "started_at": run.started_at.isoformat(),
                    "finished_at": run.finished_at.isoformat() if run.finished_at else None,
                    "operations_discovered": card.operations_discovered,
                    "operations_tested": card.operations_tested,
                    "requests_sent": card.requests_sent,
                    "duration_s": card.duration_s,
                    "vulnerable": card.vulnerable,
                    "denied": card.denied,
                    "inconclusive": card.inconclusive,
                    "errors": card.errors,
                    "findings_by_severity": card.findings_by_severity,
                    "summary": run.summary,
                }
            )
        return summaries


def get_finding(run_id: str, finding_id: str, *, db_path: str | None = None) -> Finding | None:
    run = get_run(run_id, db_path=db_path)
    if run is None:
        return None
    for finding in run.findings:
        if finding.id == finding_id:
            return finding
    return None


def save_benchmark(
    benchmark_id: str,
    payload: dict[str, Any],
    *,
    db_path: str | None = None,
) -> None:
    engine = init_db(db_path)
    row = BenchmarkRow(
        id=benchmark_id,
        created_at=utcnow(),
        payload_json=json.dumps(payload, default=str),
    )
    with Session(engine) as session:
        existing = session.get(BenchmarkRow, benchmark_id)
        if existing is not None:
            existing.payload_json = row.payload_json
            existing.created_at = row.created_at
        else:
            session.add(row)
        session.commit()


def get_latest_benchmark(*, db_path: str | None = None) -> dict[str, Any] | None:
    engine = init_db(db_path)
    with Session(engine) as session:
        row = session.exec(
            select(BenchmarkRow).order_by(BenchmarkRow.created_at.desc()).limit(1)  # type: ignore[attr-defined]
        ).first()
        if row is None:
            return None
        return json.loads(row.payload_json)


def list_benchmarks(*, limit: int = 10, db_path: str | None = None) -> list[dict[str, Any]]:
    engine = init_db(db_path)
    with Session(engine) as session:
        rows = session.exec(
            select(BenchmarkRow).order_by(BenchmarkRow.created_at.desc()).limit(limit)  # type: ignore[attr-defined]
        ).all()
        return [json.loads(row.payload_json) for row in rows]
