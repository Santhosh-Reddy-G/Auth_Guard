from datetime import datetime, timezone

from authguard.models import RunRecord
from authguard.store.db import fail_interrupted_runs, get_run, save_run


def test_fail_interrupted_runs_marks_only_active_runs(tmp_path) -> None:
    db_file = str(tmp_path / "runs.db")
    started_at = datetime.now(timezone.utc)
    active = RunRecord(
        id="active-run",
        target="vampi",
        base_url="http://vampi:5000",
        status="running",
        started_at=started_at,
    )
    finished = RunRecord(
        id="finished-run",
        target="vulnshop",
        base_url="http://vulnshop:8090",
        status="finished",
        started_at=started_at,
        finished_at=started_at,
    )
    save_run(active, db_path=db_file)
    save_run(finished, db_path=db_file)

    assert fail_interrupted_runs(db_path=db_file) == 1

    recovered = get_run("active-run", db_path=db_file)
    assert recovered is not None
    assert recovered.status == "failed"
    assert recovered.finished_at is not None
    assert recovered.error == "Scan interrupted because the AuthGuard API stopped before it finished."
    preserved = get_run("finished-run", db_path=db_file)
    assert preserved is not None
    assert preserved.status == "finished"
