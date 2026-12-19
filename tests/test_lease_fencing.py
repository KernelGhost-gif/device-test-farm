from __future__ import annotations

import hashlib
import sqlite3

import pytest

from dtf.errors import ConflictError
from dtf.store import Store


def _device(device_id: str) -> dict:
    return {"device_id": device_id, "kind": "linux", "labels": {},
            "capabilities": {"arch": "x86_64", "os": "linux", "features": [], "toolchains": []},
            "metadata": {"model": "fixture"}}


def _spec(name: str = "fencing", attempts: int = 2) -> dict:
    return {"name": name, "selector": {"kind": "linux"},
            "steps": [{"name": "pass", "adapter": "sim", "action": "pass", "timeout": 5,
                       "allow_exit_codes": [0], "env": {}, "cwd": "."}],
            "max_attempts": attempts, "priority": 0, "artifacts": [], "metadata": {}}


def test_expired_attempt_token_cannot_finish_retried_job(tmp_path):
    store = Store(str(tmp_path / "farm.db"), str(tmp_path / "artifacts"), lease_seconds=30)
    store.register_agent("agent-fencing-01", "agent", [_device("device-fencing-01")], {})
    job = store.submit_job(_spec())
    first = store.claim_job("agent-fencing-01")
    assert first and first["lease_token"]

    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE jobs SET lease_expires_at=0 WHERE job_id=?", (job["job_id"],))
    second = store.claim_job("agent-fencing-01")
    assert second and second["attempt"] == 2
    assert second["lease_token"] != first["lease_token"]

    stale_result = {"status": "passed", "device_id": "device-fencing-01", "steps": []}
    with pytest.raises(ConflictError, match="current"):
        store.finish_job("agent-fencing-01", job["job_id"], stale_result, first["lease_token"])

    current_result = {"status": "passed", "device_id": "device-fencing-01", "steps": []}
    assert store.finish_job("agent-fencing-01", job["job_id"], current_result,
                            second["lease_token"])["status"] == "passed"


def test_running_cancellation_keeps_device_leased_until_ack(tmp_path):
    store = Store(str(tmp_path / "farm.db"), str(tmp_path / "artifacts"), lease_seconds=30)
    store.register_agent("agent-cancel-01", "agent", [_device("device-cancel-01")], {})
    running = store.submit_job(_spec("running"))
    pending = store.submit_job(_spec("pending"))
    lease = store.claim_job("agent-cancel-01")
    assert lease and lease["job_id"] == running["job_id"]

    cancellation = store.cancel_job(running["job_id"])
    assert cancellation["status"] == "running"
    assert cancellation["cancel_requested"] is True
    assert store.claim_job("agent-cancel-01") is None

    result = {"status": "cancelled", "device_id": lease["device"]["device_id"], "steps": []}
    completed = store.finish_job("agent-cancel-01", running["job_id"], result, lease["lease_token"])
    assert completed["status"] == "cancelled"
    next_lease = store.claim_job("agent-cancel-01")
    assert next_lease and next_lease["job_id"] == pending["job_id"]


def test_cancel_request_wins_race_with_successful_agent_result(tmp_path):
    store = Store(str(tmp_path / "farm.db"), str(tmp_path / "artifacts"), lease_seconds=30)
    store.register_agent("agent-cancel-02", "agent", [_device("device-cancel-02")], {})
    job = store.submit_job(_spec("cancel-race"))
    lease = store.claim_job("agent-cancel-02")
    store.cancel_job(job["job_id"])

    result = {"status": "passed", "device_id": lease["device"]["device_id"], "steps": []}
    finished = store.finish_job("agent-cancel-02", job["job_id"], result, lease["lease_token"])
    assert finished["status"] == "cancelled"
    assert finished["result"]["status"] == "cancelled"


def test_artifact_names_keep_relative_directories_and_verify_lease(tmp_path):
    store = Store(str(tmp_path / "farm.db"), str(tmp_path / "artifacts"), lease_seconds=30)
    store.register_agent("agent-artifact-01", "agent", [_device("device-artifact-01")], {})
    job = store.submit_job(_spec("artifact-path"))
    lease = store.claim_job("agent-artifact-01")
    content = b"<testsuite/>"
    digest = hashlib.sha256(content).hexdigest()

    artifact = store.add_artifact("agent-artifact-01", job["job_id"], "reports/junit/results.xml",
                                  digest, content, lease["lease_token"])
    assert artifact["name"] == "reports/junit/results.xml"
    assert store.list_artifacts(job["job_id"])[0]["name"] == "reports/junit/results.xml"
    with pytest.raises(ConflictError, match="current, active lease"):
        store.add_artifact("agent-artifact-01", job["job_id"], "reports/another.xml", digest, content,
                           "not-the-current-lease-token")


def test_heartbeat_fencing_token_extends_only_current_lease(tmp_path):
    store = Store(str(tmp_path / "farm.db"), str(tmp_path / "artifacts"), lease_seconds=30)
    store.register_agent("agent-heartbeat-01", "agent", [_device("device-heartbeat-01")], {})
    job = store.submit_job(_spec("heartbeat"))
    lease = store.claim_job("agent-heartbeat-01")
    store.cancel_job(job["job_id"])
    with pytest.raises(ConflictError):
        store.extend_lease("agent-heartbeat-01", job["job_id"], lease["lease_token"])
