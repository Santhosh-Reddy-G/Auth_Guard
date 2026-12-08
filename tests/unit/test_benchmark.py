import asyncio
from pathlib import Path

from bench.runner import load_expected, run_benchmark


def test_load_expected_uses_explicit_project_root(tmp_path: Path) -> None:
    expected_dir = tmp_path / "bench" / "expected"
    expected_dir.mkdir(parents=True)
    (expected_dir / "crapi.yaml").write_text(
        "target: crapi\nexpected_findings:\n  - method: GET\n    path_template: /vehicle\n",
        encoding="utf-8",
    )

    assert load_expected("crapi", root=tmp_path)["expected_findings"] == [
        {"method": "GET", "path_template": "/vehicle"}
    ]


def test_run_benchmark_uses_explicit_targets_file(tmp_path: Path) -> None:
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text("targets: []\n", encoding="utf-8")

    result, runs = asyncio.run(
        run_benchmark(target_filter="crapi", targets_file=targets_file)
    )

    assert result["targets"] == []
    assert runs == []
