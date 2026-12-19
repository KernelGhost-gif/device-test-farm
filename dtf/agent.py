"""Device agent: enroll, heartbeat, lease work, execute adapters, and upload evidence."""
from __future__ import annotations

import glob
import hashlib
import json
import os
import platform
import shutil
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .adapters import AdbAdapter, ExecutionContext, GitAdapter, LocalAdapter, QemuAdapter, SerialAdapter, SimAdapter
from .adapters.local import discover_host
from .errors import DTFError


class AgentClient:
    def __init__(self, base_url: str, timeout: int = 15) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.token: str | None = None
        self._token_lock = threading.Lock()
        self.ssl_context = None

    def request(self, method: str, path: str, payload: Any = None, body: bytes | None = None,
                content_type: str = "application/json", extra_headers: dict[str, str] | None = None,
                auth: bool = True) -> Any:
        headers = {"Accept": "application/json"}
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
        if body is not None:
            headers["Content-Type"] = content_type
        if auth and self.token:
            with self._token_lock:
                headers["Authorization"] = f"Bearer {self.token}"
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(self.base_url + path, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ssl_context) as response:
                raw = response.read(50 * 1024 * 1024 + 1)
                if len(raw) > 50 * 1024 * 1024:
                    raise DTFError("controller response exceeded size limit")
                if response.headers.get_content_type() == "application/json":
                    return json.loads(raw.decode("utf-8")) if raw else {}
                return raw
        except urllib.error.HTTPError as exc:
            detail = exc.read(4096).decode("utf-8", "replace")
            try:
                detail = json.loads(detail).get("error", detail)
            except Exception:
                pass
            raise DTFError(f"controller returned HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise DTFError(f"controller unavailable: {exc.reason}") from exc


class DeviceAgent:
    def __init__(self, url: str, name: str | None = None, enrollment_token: str | None = None,
                 agent_token: str | None = None, allow_commands: set[str] | None = None,
                 allow_adb_commands: set[str] | None = None, allowed_env: set[str] | None = None,
                 allowed_serial_ports: set[str] | None = None, allow_adb_install: bool = False,
                 allow_destructive: bool = False, destructive_devices: set[str] | None = None,
                 allow_device_ids: set[str] | None = None, allowed_git_repositories: set[str] | None = None,
                 destructive_actions: set[str] | None = None, max_parallel: int = 1,
                 simulate: bool = False, sim_kinds: tuple[str, ...] = ("linux", "android", "qemu", "serial"),
                 workspace_root: str | None = None, heartbeat_interval: int = 10,
                 agent_id: str | None = None) -> None:
        self.client = AgentClient(url)
        self.name = name or platform.node() or "dtf-agent"
        self.agent_id = agent_id or (self._decode_subject(agent_token) if agent_token else str(uuid.uuid4()))
        self.enrollment_token = enrollment_token
        self.client.token = agent_token
        self.max_parallel = max(1, min(max_parallel, 32))
        self.heartbeat_interval = max(3, min(heartbeat_interval, 300))
        self.workspace_root = Path(workspace_root or Path.home() / ".cache" / "dtf" / "jobs").expanduser()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.allow_commands = allow_commands or set()
        self.allow_adb_commands = allow_adb_commands or {"getprop", "pm", "dumpsys"}
        self.allowed_env = allowed_env or set()
        self.allowed_serial_ports = allowed_serial_ports or set()
        self.allow_adb_install = allow_adb_install
        self.allow_destructive = allow_destructive
        self.destructive_devices = destructive_devices or set()
        self.destructive_actions = destructive_actions or set()
        self.allow_device_ids = allow_device_ids or set()
        self.allowed_git_repositories = allowed_git_repositories or set()
        self.simulate = simulate
        self.adapters: dict[str, Any] = {"local": LocalAdapter(), "linux": LocalAdapter(), "adb": AdbAdapter(),
                                         "serial": SerialAdapter(), "qemu": QemuAdapter(), "git": GitAdapter()}
        if simulate:
            import re
            sim_label = re.sub(r"[^A-Za-z0-9_.-]", "-", f"{self.name}-{self.agent_id[:8]}")[:80]
            sim = SimAdapter(sim_kinds, label=sim_label)
            self.adapters["sim"] = sim
            self._sim_devices = sim.discover()
        else:
            self._sim_devices = []
        # Third-party adapters are loaded through Python package entry points.
        from importlib.metadata import entry_points
        try:
            plugin_points = entry_points(group="dtf.adapters")
        except TypeError:
            # Python 3.10 compatibility for older importlib.metadata APIs.
            plugin_points = entry_points().get("dtf.adapters", [])
        for entry_point in plugin_points:
            adapter = entry_point.load()
            adapter = adapter() if isinstance(adapter, type) else adapter
            adapter_name = getattr(adapter, "name", entry_point.name)
            if adapter_name in self.adapters:
                raise DTFError(f"adapter plugin {entry_point.name!r} attempts to replace a built-in adapter")
            if not callable(getattr(adapter, "discover", None)) or not callable(getattr(adapter, "execute", None)):
                raise DTFError(f"adapter plugin {entry_point.name!r} does not implement the adapter contract")
            self.adapters[adapter_name] = adapter
        self._stop = threading.Event()
        self._active_jobs: dict[str, threading.Event] = {}
        self._active_tokens: dict[str, str] = {}
        self._active_lock = threading.RLock()

    def discover(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        inventory = discover_host()
        if self.simulate:
            devices = self._sim_devices
            inventory["simulation"] = True
        else:
            devices = []
            seen: set[str] = set()
            for adapter_name in ("local", "adb", "serial", "qemu"):
                for device in self.adapters[adapter_name].discover():
                    if device["device_id"] not in seen:
                        seen.add(device["device_id"])
                        devices.append(device)
        if self.allow_device_ids:
            devices = [device for device in devices if device["device_id"] in self.allow_device_ids]
        return devices, inventory

    def enroll(self) -> None:
        devices, inventory = self.discover()
        if not self.client.token:
            if not self.enrollment_token:
                raise DTFError("provide --enroll-token for first registration or --token for an enrolled agent")
            result = self.client.request("POST", "/v1/agents/register", {
                "agent_id": self.agent_id, "name": self.name, "enrollment_token": self.enrollment_token,
                "max_parallel": self.max_parallel, "devices": devices, "inventory": inventory,
            }, auth=False)
            self.agent_id = result["agent_id"]
            self.client.token = result["token"]
        else:
            # An existing agent ID is embedded in the signed token; the controller returns it on renewal.
            claims = self._decode_subject(self.client.token)
            self.agent_id = claims
            self.client.request("POST", "/v1/agents/heartbeat", {"devices": devices, "inventory": inventory})

    @staticmethod
    def _decode_subject(token: str) -> str:
        import base64
        try:
            payload = token.split(".", 1)[0]
            return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["sub"]
        except Exception as exc:
            raise DTFError("--token is not a valid DTF agent token") from exc

    def _heartbeat_loop(self) -> None:
        while not self._stop.wait(self.heartbeat_interval):
            try:
                devices, inventory = self.discover()
                with self._active_lock:
                    active_jobs = [{"job_id": job_id, "lease_token": self._active_tokens[job_id]}
                                   for job_id in self._active_jobs if job_id in self._active_tokens]
                response = self.client.request("POST", "/v1/agents/heartbeat", {
                    "devices": devices, "inventory": inventory, "active_jobs": active_jobs,
                })
                for job_id in response.get("cancelled_jobs", []):
                    with self._active_lock:
                        event = self._active_jobs.get(job_id)
                    if event:
                        event.set()
                renewed = self.client.request("POST", "/v1/agents/renew", {})
                with self.client._token_lock:
                    self.client.token = renewed["token"]
            except Exception:
                # A missed heartbeat is recovered by the lease expiry/retry mechanism.
                continue

    def run_once(self) -> bool:
        lease = self.client.request("GET", "/v1/agents/next")
        if not lease:
            return False
        job_id = lease["job_id"]
        cancel_event = threading.Event()
        lease_token = lease.get("lease_token")
        if not isinstance(lease_token, str) or len(lease_token) < 32:
            raise DTFError("controller returned a lease without a valid fencing token")
        with self._active_lock:
            self._active_jobs[job_id] = cancel_event
            self._active_tokens[job_id] = lease_token
        lease_headers = {"X-DTF-Lease-Token": lease_token}
        try:
            result = self.execute_job(lease, cancel_event)
            artifacts = [] if result["status"] == "cancelled" else self._collect_artifacts(lease)
            for artifact in artifacts:
                self.client.request("PUT", f"/v1/agents/jobs/{job_id}/artifacts/{urllib.parse.quote(artifact['name'], safe='')}",
                                    body=artifact["content"], content_type="application/octet-stream",
                                    extra_headers={"X-DTF-SHA256": artifact["sha256"], **lease_headers})
            result["artifact_count"] = len(artifacts)
            self.client.request("POST", f"/v1/agents/jobs/{job_id}/result", result, extra_headers=lease_headers)
        except Exception as exc:
            try:
                self.client.request("POST", f"/v1/agents/jobs/{job_id}/result", {
                    "status": "cancelled" if cancel_event.is_set() else "failed",
                    "device_id": lease["device"]["device_id"], "error": str(exc)[:4000], "steps": [],
                }, extra_headers=lease_headers)
            except Exception:
                pass
            raise
        finally:
            with self._active_lock:
                self._active_jobs.pop(job_id, None)
                self._active_tokens.pop(job_id, None)
        return True

    def execute_job(self, lease: dict[str, Any], cancel_event: threading.Event | None = None) -> dict[str, Any]:
        spec = lease["spec"]
        device = lease["device"]
        job_dir = self.workspace_root / lease["job_id"]
        job_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        context = ExecutionContext(workspace=job_dir, allow_commands=self.allow_commands,
                                   allow_adb_commands=self.allow_adb_commands, allowed_env=self.allowed_env,
                                   allowed_serial_ports=self.allowed_serial_ports, allowed_git_repositories=self.allowed_git_repositories,
                                   allow_adb_install=self.allow_adb_install,
                                   allow_destructive=self.allow_destructive, destructive_devices=self.destructive_devices,
                                   destructive_actions=self.destructive_actions, cancel_event=cancel_event)
        # Keep aggregate step output below the controller's bounded JSON request limit.
        context.max_output_bytes = min(context.max_output_bytes, 4096)
        step_results: list[dict[str, Any]] = []
        log_lines: list[str] = []
        final_status = "passed"
        job_started = time.time()
        for step in spec["steps"]:
            if cancel_event is not None and cancel_event.is_set():
                final_status = "cancelled"
                break
            started = time.time()
            adapter_name = step["adapter"]
            if adapter_name not in self.adapters:
                outcome = {"status": "failed", "output": f"adapter {adapter_name} is unavailable", "exit_code": 1}
            else:
                try:
                    outcome = self.adapters[adapter_name].execute(step, device, context)
                except Exception as exc:
                    outcome = {"status": "cancelled" if cancel_event is not None and cancel_event.is_set() else "failed",
                               "output": f"{type(exc).__name__}: {exc}"[:4096], "exit_code": 1}
            record = {"name": step["name"], "adapter": adapter_name, "started_at": started, **outcome}
            step_results.append(record)
            log_lines.append(f"[{step['name']}] {outcome.get('status')}: {outcome.get('output', '')}")
            if outcome.get("status") in {"failed", "timed_out", "cancelled"}:
                final_status = outcome["status"]
                break
        (job_dir / "dtf.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
        result = {"job_id": lease["job_id"], "status": final_status, "device_id": device["device_id"],
                  "device": device, "agent_id": self.agent_id, "attempt": lease["attempt"],
                  "started_at": job_started, "job_metadata": spec.get("metadata", {}), "steps": step_results,
                  "duration_seconds": round(sum(x.get("duration_seconds", 0) for x in step_results), 3)}
        (job_dir / "dtf-results.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        self._write_junit(job_dir / "dtf-results.junit.xml", spec["name"], step_results)
        return result

    @staticmethod
    def _write_junit(path: Path, suite_name: str, steps: list[dict[str, Any]]) -> None:
        suite = ET.Element("testsuite", name=suite_name, tests=str(len(steps)),
                           failures=str(sum(1 for s in steps if s.get("status") != "passed")),
                           time=str(sum(float(s.get("duration_seconds", 0)) for s in steps)))
        for step in steps:
            case = ET.SubElement(suite, "testcase", name=step["name"], classname=step["adapter"],
                                 time=str(step.get("duration_seconds", 0)))
            if step.get("status") != "passed":
                failure = ET.SubElement(case, "failure", message=step.get("status", "failed"))
                failure.text = step.get("output", "")
            if step.get("output"):
                ET.SubElement(case, "system-out").text = step["output"]
        ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)

    def _collect_artifacts(self, lease: dict[str, Any]) -> list[dict[str, Any]]:
        job_dir = self.workspace_root / lease["job_id"]
        patterns = ["dtf.log", "dtf-results.json", "dtf-results.junit.xml", *lease["spec"].get("artifacts", [])]
        files: dict[str, Path] = {}
        root = job_dir.resolve()
        for pattern in patterns:
            for candidate in glob.glob(str(job_dir / pattern), recursive=True):
                source = Path(candidate)
                if source.is_symlink():
                    continue
                path = source.resolve()
                if root in path.parents and path.is_file():
                    files[path.relative_to(root).as_posix()] = path
        results = []
        for name, path in sorted(files.items()):
            content = path.read_bytes()
            results.append({"name": name, "content": content, "sha256": hashlib.sha256(content).hexdigest()})
        return results

    def _worker_loop(self) -> None:
        while not self._stop.is_set():
            try:
                if not self.run_once():
                    self._stop.wait(0.8)
            except Exception:
                self._stop.wait(2.0)

    def run_forever(self) -> None:
        self.enroll()
        heartbeat = threading.Thread(target=self._heartbeat_loop, name=f"dtf-heartbeat-{self.agent_id[:8]}", daemon=True)
        workers = [threading.Thread(target=self._worker_loop, name=f"dtf-worker-{i+1}", daemon=True)
                   for i in range(self.max_parallel)]
        heartbeat.start()
        for worker in workers:
            worker.start()
        try:
            while not self._stop.wait(0.5):
                if not any(worker.is_alive() for worker in workers):
                    break
        finally:
            self.stop()
            for worker in workers:
                worker.join(timeout=3)
            heartbeat.join(timeout=2)

    def stop(self) -> None:
        self._stop.set()
        with self._active_lock:
            for event in self._active_jobs.values():
                event.set()
