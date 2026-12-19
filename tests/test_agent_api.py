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
    assert {a["name"] for a in result["artifacts"]} >= {"dtf.log", "dtf-results.json", "dtf-results.junit.xml", "check.txt"}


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
