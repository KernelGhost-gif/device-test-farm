from dtf.agent import DeviceAgent
from dtf.store import Store


def test_cancel_queued_job_is_terminal(tmp_path):
    store = Store(str(tmp_path / "dtf.db"), str(tmp_path / "art"))
    job = store.submit_job({"name": "cancel", "steps": [], "selector": {}, "max_attempts": 1, "priority": 0})
    result = store.cancel_job(job["job_id"])
    assert result["status"] == "cancelled"
