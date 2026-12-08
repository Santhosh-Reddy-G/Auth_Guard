"""Run and benchmark persistence (SQLite via SQLModel, Postgres-ready)."""

from authguard.store.db import (
    BenchmarkRow,
    RunRow,
    fail_interrupted_runs,
    get_finding,
    get_latest_benchmark,
    get_run,
    init_db,
    list_benchmarks,
    list_runs,
    save_benchmark,
    save_run,
)

__all__ = [
    "BenchmarkRow",
    "RunRow",
    "fail_interrupted_runs",
    "get_finding",
    "get_latest_benchmark",
    "get_run",
    "init_db",
    "list_benchmarks",
    "list_runs",
    "save_benchmark",
    "save_run",
]
