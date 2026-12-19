import time

from dtf.store import Store


def device(device_id):
    return {"device_id": device_id, "kind": "linux", "labels": {},
            "capabilities": {"arch": "x86_64", "os": "linux", "features": ["unit-tests"], "toolchains": []}, "metadata": {}}


def spec(name="test", selector=None, attempts=2, priority=0):
    return {"name": name, "selector": selector or {"kind": "linux"},
            "steps": [{"name": "sim", "adapter": "sim", "action": "pass", "timeout": 10, "allow_exit_codes": [0], "env": {}, "cwd": ".", "payload": "ok"}],
            "priority": priority, "max_attempts": attempts, "artifacts": [], "metadata": {}}


def test_exclusive_lease_prevents_double_assignment(tmp_path):
    store = Store(str(tmp_path / "s.db"), str(tmp_path / "art"), lease_seconds=5)
    store.register_agent("agent-00000001", "one", [device("linux-one")], {})
    store.submit_job(spec())
    first = store.claim_job("agent-00000001")
    assert first is not None
    assert store.claim_job("agent-00000001") is None


def test_fair_device_rotation_within_agent(tmp_path):
    store = Store(str(tmp_path / "s.db"), str(tmp_path / "art"), lease_seconds=5)
    store.register_agent("agent-00000002", "two", [device("linux-a"), device("linux-b")], {}, max_parallel=2)
    store.submit_job(spec("first"))
    store.submit_job(spec("second"))
    first = store.claim_job("agent-00000002")
    second = store.claim_job("agent-00000002")
    assert first and second
    assert first["device"]["device_id"] != second["device"]["device_id"]


def test_expired_lease_requeues_then_attempt_budget_times_out(tmp_path):
    store = Store(str(tmp_path / "s.db"), str(tmp_path / "art"), lease_seconds=1)
    store.register_agent("agent-00000003", "three", [device("linux-c")], {})
    job = store.submit_job(spec(attempts=2))
    assert store.claim_job("agent-00000003")
    time.sleep(1.1)
    claim = store.claim_job("agent-00000003")
    assert claim and claim["attempt"] == 2
    time.sleep(1.1)
    assert store.claim_job("agent-00000003") is None
    assert store.get_job(job["job_id"])["status"] == "timed_out"


def test_job_selector_does_not_run_on_wrong_device(tmp_path):
    store = Store(str(tmp_path / "s.db"), str(tmp_path / "art"), lease_seconds=5)
    store.register_agent("agent-00000004", "four", [device("linux-d")], {})
    store.submit_job(spec(selector={"kind": "android"}))
    assert store.claim_job("agent-00000004") is None


def test_global_scheduler_fairness_prevents_fast_agent_monopoly(tmp_path):
    store = Store(str(tmp_path / "s.db"), str(tmp_path / "art"), lease_seconds=5)
    store.register_agent("agent-00000001", "one", [device("linux-one")], {})
    store.register_agent("agent-00000002", "two", [device("linux-two")], {})
    first_job = store.submit_job(spec("first"))
    assert store.claim_job("agent-00000002") is None
    first = store.claim_job("agent-00000001")
    assert first and first["job_id"] == first_job["job_id"]
    second_job = store.submit_job(spec("second"))
    assert store.claim_job("agent-00000001") is None
    second = store.claim_job("agent-00000002")
    assert second and second["job_id"] == second_job["job_id"]
