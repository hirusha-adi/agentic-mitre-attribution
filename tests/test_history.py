import os
import stat
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

import pytest

from mitre_attribution.history import History


def test_private_storage_is_lazy_and_survives_restart(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    store = History()
    path = tmp_path / "mitre-attribution" / "history.sqlite3"
    assert not path.exists()
    alerts = [
        {"event_id": 2**63 + 1, "signature": "  Alert\nname ", "message": "nested"},
        {"event": {"message": "café"}},
        {"id": "still queued"},
    ]
    run_id = store.start(alerts, "model:9b", 8)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700

    result = {**alerts[0], "mitre_attack": {"techniques": [{"id": "T1057"}, {"id": "T1059.001"}]}}
    store.record(run_id, 1, error="Failed")
    store.record(run_id, 0, result=result)
    reopened = History()
    run = reopened.get(run_id)
    assert run["alerts"] == alerts
    assert run["outcomes"] == [
        {"index": 0, "result": result, "error": None},
        {"index": 1, "result": None, "error": "Failed"},
    ]
    assert datetime.fromisoformat(run["started_at"]).utcoffset() == timedelta()
    assert reopened.list() == {
        "runs": [
            {
                "id": run_id,
                "started_at": run["started_at"],
                "model": "model:9b",
                "target": 8,
                "preview": "Alert name",
                "status": "incomplete",
                "total": 3,
                "processed": 2,
                "failed": 1,
                "techniques": 2,
            }
        ],
        "total": 1,
    }
    store.finish(run_id, "stopped", "Disconnected")
    store.record(run_id, 2, error="Late write")
    assert reopened.get(run_id) == {**run, "status": "stopped", "error": "Disconnected"}


def test_pagination_and_literal_search_across_a_batch(tmp_path):
    store = History(tmp_path / "history.db")
    alerts = [{"title": "a" * 300}, {"nested": {"value": "100%_OK", "path": r"C:\café\log"}}]
    first = store.start(alerts, "qwen", 5)
    result = {"mitre_attack": {"techniques": [{"id": "T1057", "name": "Process Discovery"}]}}
    store.record(first, 1, result=result)
    second = store.start([{"value": "1000000ok"}], "other", 5)
    assert (page := store.list(limit=1))["total"] == 2
    assert page["runs"][0]["id"] == second
    assert store.list(limit=1, offset=1)["runs"][0]["id"] == first
    assert store.list(offset=2) == {"runs": [], "total": 2}
    assert len(store.get(first)["preview"]) <= 120
    for query in ("100%_ok", " QWEN ", "t1057", "discovery", r"C:\CAFÉ\log"):
        found = store.list(query=query)
        assert found["total"] == 1 and found["runs"][0]["id"] == first
    assert store.list(query="' OR 1=1 --")["total"] == 0


def test_concurrent_runs_and_delete_while_running(tmp_path):
    store = History(tmp_path / "history.db")

    def save(i):
        run_id = store.start([{"id": i}], "local", 5)
        store.record(run_id, 0, error="Rejected")
        return run_id

    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(save, range(12)))
    assert len(set(ids)) == 12
    assert all(run["failed"] == 1 for run in store.list()["runs"])
    assert store.delete(ids[0])
    assert not store.delete(ids[0])
    assert store.list()["total"] == 11
    store.clear()
    for run_id in ids:
        store.record(run_id, 0, error="Late write")
        store.finish(run_id, "failed")
        assert store.get(run_id) is None
    assert store.list() == {"runs": [], "total": 0}


def test_invalid_writes_leave_run_intact(tmp_path):
    store = History(tmp_path / "history.db")
    run_id = store.start([{"message": "test"}], "local", 5)
    with pytest.raises(ValueError):
        store.record(run_id, 0)
    with pytest.raises(ValueError):
        store.finish(run_id, "bad status")
    assert store.get(run_id)["outcomes"] == []
