from pathlib import Path

import pytest

from dtf.adapters import ExecutionContext, GitAdapter, LocalAdapter, SimAdapter
from dtf.errors import PolicyError
from dtf.agent import DeviceAgent


def step(argv, timeout=5):
    return {"argv": argv, "timeout": timeout, "allow_exit_codes": [0], "cwd": ".", "env": {}}


def test_local_adapter_requires_explicit_executable_allowlist(tmp_path):
    context = ExecutionContext(workspace=tmp_path, allow_commands=set(), allow_adb_commands=set(),
                               allowed_env=set(), allowed_serial_ports=set())
    with pytest.raises(PolicyError, match="allowlist"):
        LocalAdapter().execute(step(["python3", "--version"]), {"device_id": "linux:local"}, context)


def test_local_adapter_runs_argv_without_a_shell(tmp_path):
    import shutil
    if not shutil.which("python3"):
        pytest.skip("python3 unavailable")
    context = ExecutionContext(workspace=tmp_path, allow_commands={"python3"}, allow_adb_commands=set(),
                               allowed_env=set(), allowed_serial_ports=set())
    result = LocalAdapter().execute(step(["python3", "-c", "print('dtf-ok')"]), {"device_id": "linux:local"}, context)
    assert result["status"] == "passed"
    assert "dtf-ok" in result["output"]


def test_sim_adapter_writes_only_inside_workspace(tmp_path):
    context = ExecutionContext(workspace=tmp_path, allow_commands=set(), allow_adb_commands=set(),
                               allowed_env=set(), allowed_serial_ports=set())
    adapter = SimAdapter(("linux",))
    device = adapter.discover()[0]
    result = adapter.execute({"action": "write_artifact", "payload": "report.txt"}, device, context)
    assert result["status"] == "passed"
    assert (tmp_path / "report.txt").exists()
    with pytest.raises(PolicyError):
        adapter.execute({"action": "write_artifact", "payload": "../outside.txt"}, device, context)


def test_local_adapter_kills_cancelled_process(tmp_path):
    import shutil
    import threading
    import time
    if not shutil.which("python3"):
        pytest.skip("python3 unavailable")
    event = threading.Event()
    context = ExecutionContext(workspace=tmp_path, allow_commands={"python3"}, allow_adb_commands=set(),
                               allowed_env=set(), allowed_serial_ports=set(), cancel_event=event)
    timer = threading.Timer(0.15, event.set)
    timer.start()
    started = time.monotonic()
    result = LocalAdapter().execute(step(["python3", "-c", "import time; time.sleep(5)"], timeout=10),
                                    {"device_id": "linux:local"}, context)
    timer.cancel()
    assert result["status"] == "cancelled"
    assert time.monotonic() - started < 2


def test_git_adapter_requires_pinned_commit_and_local_repository_allowlist(tmp_path):
    context = ExecutionContext(workspace=tmp_path, allow_commands={"git"}, allow_adb_commands=set(),
                               allowed_env=set(), allowed_serial_ports=set())
    device = {"device_id": "linux:local"}
    step = {"action": "checkout", "timeout": 20, "payload": {
        "repository": "https://github.com/example/project.git",
        "commit": "a" * 40,
        "path": "source",
    }}
    with pytest.raises(PolicyError, match="allowlist"):
        GitAdapter().execute(step, device, context)
    context.allowed_git_repositories.add("https://github.com/example/project.git")
    step["payload"]["commit"] = "main"
    with pytest.raises(PolicyError, match="full"):
        GitAdapter().execute(step, device, context)
    step["payload"]["commit"] = "a" * 40
    step["payload"]["path"] = "../outside"
    with pytest.raises(PolicyError, match="relative"):
        GitAdapter().execute(step, device, context)



def test_local_adapter_blocks_adb_device_control_via_generic_adapter(tmp_path):
    context = ExecutionContext(workspace=tmp_path, allow_commands={"adb"}, allow_adb_commands={"getprop"},
                               allowed_env=set(), allowed_serial_ports=set())
    with pytest.raises(PolicyError, match="device-control"):
        LocalAdapter().execute(step(["adb", "-s", "device-123", "reboot"]),
                               {"device_id": "linux:local"}, context)



def test_local_adapter_rejects_executable_path_alias_even_if_basename_is_allowed(tmp_path):
    context = ExecutionContext(workspace=tmp_path, allow_commands={"python3"}, allow_adb_commands=set(),
                               allowed_env=set(), allowed_serial_ports=set())
    with pytest.raises(PolicyError, match="path aliases"):
        LocalAdapter().execute(step(["/usr/bin/python3", "--version"]),
                               {"device_id": "linux:local"}, context)


def test_local_adapter_blocks_systemctl_reboot_without_structured_authorization(tmp_path):
    context = ExecutionContext(workspace=tmp_path, allow_commands={"systemctl"}, allow_adb_commands=set(),
                               allowed_env=set(), allowed_serial_ports=set())
    with pytest.raises(PolicyError, match="system-changing"):
        LocalAdapter().execute(step(["systemctl", "reboot"]), {"device_id": "linux:local"}, context)



def test_activity_manager_is_not_enabled_by_default(tmp_path):
    agent = DeviceAgent("http://127.0.0.1:1", "policy-test", simulate=True,
                        sim_kinds=("android",), workspace_root=str(tmp_path))
    assert agent.allow_adb_commands == {"getprop", "pm", "dumpsys"}
