from __future__ import annotations

import hashlib

import pytest

from dtf.agent import AgentClient, DeviceAgent
from dtf.errors import DTFError


def admin_client(ctx):
    client = AgentClient(ctx["url"])
    client.token = ctx["admin"]
    return client


def test_full_controller_agent_result_and_artifact_path(running_controller, tmp_path):
    ctx = running_controller
    agent = DeviceAgent(ctx["url"], "test-sim-agent", ctx["enroll"], simulate=True,
                        sim_kinds=("linux",), workspace_root=str(tmp_path / "agent"), heartbeat_interval=3)
    agent.enroll()
    assert agent.run_once() is False
    spec = {"name": "end-to-end", "selector": {"kind": "linux"},
            "steps": [{"name": "smoke", "adapter": "sim", "action": "pass", "payload": "all good"},
                      {"name": "evidence", "adapter": "sim", "action": "write_artifact", "payload": "output/check.txt"}],
            "artifacts": ["output/*.txt"]}
    job = admin_client(ctx).request("POST", "/v1/admin/jobs", {"spec": spec})
    assert agent.run_once() is True
    result = admin_client(ctx).request("GET", f"/v1/admin/jobs/{job['job_id']}")
    assert result["status"] == "passed"
    assert result["result"]["steps"][0]["output"] == "all good"
    assert {a["name"] for a in result["artifacts"]} >= {"dtf.log", "dtf-results.json", "dtf-results.junit.xml", "output/check.txt"}


def test_wrong_enrollment_secret_is_rejected(running_controller):
    client = AgentClient(running_controller["url"])
    with pytest.raises(DTFError, match="401"):
        client.request("POST", "/v1/agents/register", {"agent_id": "agent-12345678", "name": "bad",
                       "enrollment_token": "wrong", "devices": [{"device_id": "d", "kind": "linux"}], "inventory": {}}, auth=False)


def test_agent_token_cannot_call_admin_api(running_controller, tmp_path):
    ctx = running_controller
    agent = DeviceAgent(ctx["url"], "auth-test", ctx["enroll"], simulate=True,
                        sim_kinds=("linux",), workspace_root=str(tmp_path / "agent"))
    agent.enroll()
    with pytest.raises(DTFError, match="401"):
        agent.client.request("GET", "/v1/admin/jobs")


def test_artifact_integrity_rejects_modified_payload(running_controller, tmp_path):
    ctx = running_controller
    agent = DeviceAgent(ctx["url"], "integrity-agent", ctx["enroll"], simulate=True,
                        sim_kinds=("linux",), workspace_root=str(tmp_path / "agent"))
    agent.enroll()
    job = admin_client(ctx).request("POST", "/v1/admin/jobs", {"spec": {"name": "artifact", "selector": {"kind": "linux"},
        "steps": [{"adapter": "sim", "action": "pass"}]}})
    lease = agent.client.request("GET", "/v1/agents/next")
    assert lease["job_id"] == job["job_id"]
    payload = b"original"
    with pytest.raises(DTFError, match="409"):
        agent.client.request("PUT", f"/v1/agents/jobs/{job['job_id']}/artifacts/x.txt", body=payload,
                             content_type="application/octet-stream", extra_headers={"X-DTF-SHA256": hashlib.sha256(b"tampered").hexdigest()})


def test_report_groups_hardware_and_software_versions(running_controller, tmp_path):
    ctx = running_controller
    agent = DeviceAgent(ctx["url"], "report-agent", ctx["enroll"], simulate=True,
                        sim_kinds=("linux",), workspace_root=str(tmp_path / "agent"))
    agent.enroll()
    job = admin_client(ctx).request("POST", "/v1/admin/jobs", {"spec": {
        "name": "versioned", "selector": {"kind": "linux"},
        "metadata": {"software_version": "kernel-test-1.2"},
        "steps": [{"adapter": "sim", "action": "pass"}]}})
    assert agent.run_once()
    report = admin_client(ctx).request("GET", "/v1/admin/report")
    comparison = report["hardware_software_comparisons"][0]
    assert comparison["software_version"] == "kernel-test-1.2"
    assert comparison["jobs"] == 1
    assert comparison["passed"] == 1


def test_agent_can_hold_two_distinct_device_leases_concurrently(running_controller, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    ctx = running_controller
    agent = DeviceAgent(ctx["url"], "parallel-agent", ctx["enroll"], simulate=True,
                        sim_kinds=("linux", "qemu"), max_parallel=2,
                        workspace_root=str(tmp_path / "agent"))
    agent.enroll()
    specs = [
        {"name": "parallel-one", "selector": {"kind": "linux"},
         "steps": [{"adapter": "sim", "action": "sleep", "payload": 0.15}]},
        {"name": "parallel-two", "selector": {"kind": "qemu"},
         "steps": [{"adapter": "sim", "action": "sleep", "payload": 0.15}]},
    ]
    jobs = [admin_client(ctx).request("POST", "/v1/admin/jobs", {"spec": spec}) for spec in specs]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: agent.run_once(), range(2)))
    assert results == [True, True]
    assert all(ctx["store"].get_job(job["job_id"])["status"] == "passed" for job in jobs)


def test_agent_token_renewal_and_reconnect_heartbeat(running_controller, tmp_path):
    ctx = running_controller
    agent = DeviceAgent(ctx["url"], "reconnect-agent", ctx["enroll"], simulate=True,
                        sim_kinds=("linux",), workspace_root=str(tmp_path / "agent"))
    agent.enroll()
    old_token = agent.client.token
    renewed = agent.client.request("POST", "/v1/agents/renew", {})
    assert renewed["agent_id"] == agent.agent_id
    assert renewed["token"] != old_token
    agent.client.token = renewed["token"]
    response = agent.client.request("POST", "/v1/agents/heartbeat", {"devices": agent.discover()[0], "inventory": agent.discover()[1]})
    assert response["ok"] is True
    assert ctx["store"].list_devices()[0]["online"] is True


def test_agent_token_scopes_are_enforced(running_controller, tmp_path):
    from dtf.security import issue_token
    ctx = running_controller
    agent = DeviceAgent(ctx["url"], "scope-agent", ctx["enroll"], simulate=True,
                        sim_kinds=("linux",), workspace_root=str(tmp_path / "agent"))
    agent.enroll()
    agent.client.token = issue_token(ctx["signing"], agent.agent_id, "agent", 60, ["heartbeat"])
    with pytest.raises(DTFError, match="401"):
        agent.client.request("GET", "/v1/agents/next")


def test_running_cancellation_is_delivered_by_fenced_heartbeat(running_controller, tmp_path):
    ctx = running_controller
    agent = DeviceAgent(ctx["url"], "cancel-heartbeat-agent", ctx["enroll"], simulate=True,
                        sim_kinds=("linux",), workspace_root=str(tmp_path / "agent"))
    agent.enroll()
    job = admin_client(ctx).request("POST", "/v1/admin/jobs", {"spec": {
        "name": "cancel-through-heartbeat", "selector": {"kind": "linux"},
        "steps": [{"name": "long-enough", "adapter": "sim", "action": "sleep", "payload": 0.05}]}})
    lease = agent.client.request("GET", "/v1/agents/next")
    assert lease["job_id"] == job["job_id"]

    cancelled = admin_client(ctx).request("POST", f"/v1/admin/jobs/{job['job_id']}/cancel", {})
    assert cancelled["status"] == "running"
    assert cancelled["cancel_requested"] is True

    devices, inventory = agent.discover()
    heartbeat = agent.client.request("POST", "/v1/agents/heartbeat", {
        "devices": devices, "inventory": inventory,
        "active_jobs": [{"job_id": job["job_id"], "lease_token": lease["lease_token"]}],
    })
    assert job["job_id"] in heartbeat["cancelled_jobs"]

    result = agent.client.request("POST", f"/v1/agents/jobs/{job['job_id']}/result", {
        "status": "cancelled", "device_id": lease["device"]["device_id"], "steps": [],
    }, extra_headers={"X-DTF-Lease-Token": lease["lease_token"]})
    assert result["status"] == "cancelled"


def test_old_attempt_cannot_upload_artifacts_after_lease_retry(running_controller, tmp_path):
    import sqlite3
    ctx = running_controller
    agent = DeviceAgent(ctx["url"], "artifact-fencing-agent", ctx["enroll"], simulate=True,
                        sim_kinds=("linux",), workspace_root=str(tmp_path / "agent"))
    agent.enroll()
    job = admin_client(ctx).request("POST", "/v1/admin/jobs", {"spec": {
        "name": "artifact-fence", "selector": {"kind": "linux"},
        "max_attempts": 2, "steps": [{"adapter": "sim", "action": "pass"}]}})
    first = agent.client.request("GET", "/v1/agents/next")
    with sqlite3.connect(ctx["store"].path) as db:
        db.execute("UPDATE jobs SET lease_expires_at=0 WHERE job_id=?", (job["job_id"],))
    second = agent.client.request("GET", "/v1/agents/next")
    assert second["attempt"] == 2
    payload = b"stale"
    with pytest.raises(DTFError, match="409"):
        agent.client.request("PUT", f"/v1/agents/jobs/{job['job_id']}/artifacts/stale.txt",
                             body=payload, content_type="application/octet-stream",
                             extra_headers={"X-DTF-SHA256": hashlib.sha256(payload).hexdigest(),
                                            "X-DTF-Lease-Token": first["lease_token"]})


def test_dashboard_is_served_with_restrictive_headers(running_controller):
    import urllib.request

    with urllib.request.urlopen(running_controller["url"] + "/dashboard", timeout=5) as response:
        body = response.read().decode("utf-8")
        assert response.status == 200
        assert response.headers.get_content_type() == "text/html"
        assert response.headers["Cache-Control"] == "no-store"
        assert "default-src 'none'" in response.headers["Content-Security-Policy"]
        assert "Device Test Farm" in body
        assert "localStorage" not in body
