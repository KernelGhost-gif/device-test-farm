"""Command-line interface for server administration and device agents."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import signal
import ssl
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from . import __version__
from .agent import AgentClient, DeviceAgent
from .controller import ControllerConfig, make_server
from .errors import DTFError
from .models import parse_job_spec
from .security import random_secret
from .store import Store


def _ssl_context(ca: str | None = None, cert: str | None = None, key: str | None = None) -> ssl.SSLContext | None:
    if not any((ca, cert, key)):
        return None
    if not ca or not cert or not key:
        raise SystemExit("TLS clients require all of --tls-ca, --tls-cert, and --tls-key")
    context = ssl.create_default_context(cafile=ca)
    context.load_cert_chain(certfile=cert, keyfile=key)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _admin_request(args: argparse.Namespace, method: str, path: str, payload: Any = None) -> Any:
    client = AgentClient(args.url)
    client.token = args.token or os.environ.get("DTF_ADMIN_TOKEN")
    if not client.token:
        raise DTFError("set DTF_ADMIN_TOKEN or pass --token")
    client.ssl_context = _ssl_context(getattr(args, "tls_ca", None), getattr(args, "tls_cert", None), getattr(args, "tls_key", None))
    return client.request(method, path, payload)


def _pretty(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, default=str))


def server_command(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    data_dir.mkdir(parents=True, exist_ok=True)
    admin = args.admin_token or os.environ.get("DTF_ADMIN_TOKEN")
    enroll = args.enrollment_token or os.environ.get("DTF_ENROLLMENT_TOKEN")
    signing = args.signing_key or os.environ.get("DTF_SIGNING_KEY")
    if not admin or not enroll:
        raise SystemExit("configure DTF_ADMIN_TOKEN and DTF_ENROLLMENT_TOKEN (or the corresponding CLI flags)")
    store = Store(args.db or str(data_dir / "dtf.sqlite3"), args.artifact_dir or str(data_dir / "artifacts"), args.lease_seconds)
    config = ControllerConfig(store, admin, enroll, signing)
    httpd = make_server(args.host, args.port, config, args.tls_cert, args.tls_key, args.tls_ca)
    print(f"DTF {__version__} controller listening on {args.host}:{httpd.server_address[1]}")
    print(f"Database: {store.path}")
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nStopping controller")
    finally:
        httpd.shutdown()
        httpd.server_close()
    return 0


def agent_command(args: argparse.Namespace) -> int:
    token = args.token or os.environ.get("DTF_AGENT_TOKEN")
    token_path = Path(args.token_file).expanduser() if args.token_file else None
    if not token and token_path and token_path.exists():
        token = token_path.read_text(encoding="utf-8").strip()
    enrollment = args.enroll_token or os.environ.get("DTF_ENROLLMENT_TOKEN")
    agent = DeviceAgent(
        args.url, args.name, enrollment, token,
        allow_commands=set(args.allow_command or []), allow_adb_commands=set(args.allow_adb_command or ["getprop", "pm", "am", "dumpsys"]),
        allowed_env=set(args.allow_env or []), allowed_serial_ports=set(args.allow_serial_port or []),
        allow_adb_install=args.allow_adb_install, allow_destructive=args.allow_destructive,
        destructive_devices=set(args.destructive_device or []), destructive_actions=set(args.destructive_action or []),
        allow_device_ids=set(args.allow_device or []), allowed_git_repositories=set(args.allow_git_repository or []),
        max_parallel=args.max_parallel, simulate=args.simulate,
        workspace_root=args.workspace, heartbeat_interval=args.heartbeat, agent_id=args.agent_id,
    )
    agent.client.ssl_context = _ssl_context(args.tls_ca, args.tls_cert, args.tls_key)
    agent.enroll()
    if token_path:
        token_path.parent.mkdir(parents=True, exist_ok=True)
        token_path.write_text(agent.client.token or "", encoding="utf-8")
        try:
            token_path.chmod(0o600)
        except OSError:
            pass
    print(f"Agent {agent.agent_id} enrolled as {agent.name}; devices={len(agent.discover()[0])}")
    print("Agent is polling for jobs. Press Ctrl-C to stop.")
    try:
        agent.run_forever()
    except KeyboardInterrupt:
        agent.stop()
    return 0


def demo_command(args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory(prefix="dtf-demo-") as temp:
        root = Path(temp)
        admin, enroll, signing = random_secret(), random_secret(), random_secret()
        store = Store(str(root / "controller.sqlite3"), str(root / "artifacts"), lease_seconds=15)
        config = ControllerConfig(store, admin, enroll, signing)
        httpd = make_server("127.0.0.1", 0, config)
        server_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        server_thread.start()
        url = f"http://127.0.0.1:{httpd.server_address[1]}"
        agents = []
        threads = []
        try:
            for index in range(max(1, min(args.agents, 8))):
                agent = DeviceAgent(url, f"demo-agent-{index + 1}", enroll, simulate=True,
                                    sim_kinds=("linux", "android", "qemu", "serial"),
                                    workspace_root=str(root / f"agent-{index + 1}"), heartbeat_interval=4)
                agent.enroll()
                agents.append(agent)
                thread = threading.Thread(target=agent.run_forever, daemon=True)
                thread.start()
                threads.append(thread)
            admin_client = AgentClient(url)
            admin_client.token = admin
            deadline = time.time() + 5
            while time.time() < deadline and len(store.list_devices()) < len(agents) * 4:
                time.sleep(0.05)
            specs = [
                {"name": "simulated-linux-smoke", "selector": {"kind": "linux"},
                 "steps": [{"name": "inventory-check", "adapter": "sim", "action": "pass", "payload": "Linux target is reachable"},
                           {"name": "create-evidence", "adapter": "sim", "action": "write_artifact", "payload": "evidence/hello.txt"}],
                 "artifacts": ["evidence/*.txt"], "max_attempts": 2},
                {"name": "simulated-android-smoke", "selector": {"kind": "android"},
                 "steps": [{"name": "android-package-check", "adapter": "sim", "action": "pass", "payload": "Android simulated package check passed"}]},
                {"name": "simulated-qemu-smoke", "selector": {"kind": "qemu"},
                 "steps": [{"name": "boot-health-check", "adapter": "sim", "action": "sleep", "payload": 0.1}]},
            ]
            submitted = [admin_client.request("POST", "/v1/admin/jobs", {"spec": spec}) for spec in specs]
            job_ids = [job["job_id"] for job in submitted]
            deadline = time.time() + 20
            snapshots = []
            while time.time() < deadline:
                snapshots = [store.get_job(job_id) for job_id in job_ids]
                if all(job["status"] in {"passed", "failed", "cancelled", "timed_out"} for job in snapshots):
                    break
                time.sleep(0.1)
            for agent in agents:
                agent.stop()
            print("Demo jobs:")
            for job in snapshots:
                print(f"  {job['name']}: {job['status']} on {job['device_id']} ({job['job_id']})")
            print("Report:")
            _pretty(store.report())
            return 0 if all(job["status"] == "passed" for job in snapshots) else 1
        finally:
            for agent in agents:
                agent.stop()
            httpd.shutdown()
            httpd.server_close()


def doctor_command(args: argparse.Namespace) -> int:
    import importlib.util
    import platform
    import shutil
    checks = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "yaml": bool(importlib.util.find_spec("yaml")),
        "pyserial": bool(importlib.util.find_spec("serial")),
        "adb": shutil.which("adb"),
        "qemu_x86_64": shutil.which("qemu-system-x86_64"),
        "qemu_aarch64": shutil.which("qemu-system-aarch64"),
        "git": shutil.which("git"),
    }
    if args.url:
        try:
            client = AgentClient(args.url)
            _pretty({"environment": checks, "controller": client.request("GET", "/healthz", auth=False)})
            return 0
        except Exception as exc:
            _pretty({"environment": checks, "controller_error": str(exc)})
            return 1
    _pretty(checks)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dtf", description="Self-hosted distributed hardware test farm")
    parser.add_argument("--version", action="version", version=f"dtf {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("server", help="run the controller")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--data-dir", default="~/.local/share/dtf")
    p.add_argument("--db")
    p.add_argument("--artifact-dir")
    p.add_argument("--lease-seconds", type=int, default=45)
    p.add_argument("--admin-token")
    p.add_argument("--enrollment-token")
    p.add_argument("--signing-key")
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--tls-ca")
    p.set_defaults(func=server_command)

    p = sub.add_parser("agent", help="run a device agent")
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--name")
    p.add_argument("--agent-id")
    p.add_argument("--enroll-token")
    p.add_argument("--token")
    p.add_argument("--token-file", default="~/.config/dtf/agent-token")
    p.add_argument("--workspace", default="~/.cache/dtf/jobs")
    p.add_argument("--max-parallel", type=int, default=1)
    p.add_argument("--heartbeat", type=int, default=10)
    p.add_argument("--allow-command", action="append", default=[])
    p.add_argument("--allow-adb-command", action="append")
    p.add_argument("--allow-env", action="append", default=[])
    p.add_argument("--allow-serial-port", action="append", default=[])
    p.add_argument("--allow-device", action="append", default=[], help="expose only this exact discovered device ID; repeat as needed")
    p.add_argument("--allow-git-repository", action="append", default=[], help="allow this exact HTTPS source repository URL for pinned checkout jobs")
    p.add_argument("--allow-adb-install", action="store_true")
    p.add_argument("--allow-destructive", action="store_true", help="enables only separately allowlisted structured destructive actions")
    p.add_argument("--destructive-device", action="append", default=[])
    p.add_argument("--destructive-action", action="append", default=[])
    p.add_argument("--simulate", action="store_true", help="register simulated Linux/Android/QEMU/serial devices")
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--tls-ca")
    p.set_defaults(func=agent_command)

    p = sub.add_parser("devices", help="list registered devices")
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--token")
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--tls-ca")
    p.set_defaults(func=lambda a: (_pretty(_admin_request(a, "GET", "/v1/admin/devices")) or 0))

    p = sub.add_parser("inventory", help="show agents and device inventory")
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--token")
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--tls-ca")
    p.set_defaults(func=lambda a: (_pretty(_admin_request(a, "GET", "/v1/admin/inventory")) or 0))

    p = sub.add_parser("submit", help="submit a declarative job YAML/JSON file")
    p.add_argument("job_file")
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--token")
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--tls-ca")
    def submit(a: argparse.Namespace) -> int:
        raw = Path(a.job_file).read_text(encoding="utf-8")
        _pretty(_admin_request(a, "POST", "/v1/admin/jobs", {"spec": parse_job_spec(raw)}))
        return 0
    p.set_defaults(func=submit)

    p = sub.add_parser("jobs", help="list recent jobs")
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--token")
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--tls-ca")
    p.set_defaults(func=lambda a: (_pretty(_admin_request(a, "GET", "/v1/admin/jobs")) or 0))

    p = sub.add_parser("results", help="show job result")
    p.add_argument("job_id")
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--token")
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--tls-ca")
    p.set_defaults(func=lambda a: (_pretty(_admin_request(a, "GET", f"/v1/admin/jobs/{a.job_id}")) or 0))

    p = sub.add_parser("report", help="summarize fleet and job results")
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--token")
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--tls-ca")
    p.set_defaults(func=lambda a: (_pretty(_admin_request(a, "GET", "/v1/admin/report")) or 0))

    p = sub.add_parser("cancel", help="cancel a queued or running job")
    p.add_argument("job_id")
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--token")
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--tls-ca")
    p.set_defaults(func=lambda a: (_pretty(_admin_request(a, "POST", f"/v1/admin/jobs/{a.job_id}/cancel", {})) or 0))

    p = sub.add_parser("audit", help="view recent controller audit events")
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--token")
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--tls-ca")
    p.set_defaults(func=lambda a: (_pretty(_admin_request(a, "GET", "/v1/admin/audit")) or 0))

    p = sub.add_parser("doctor", help="check local tools and controller connectivity")
    p.add_argument("--url")
    p.add_argument("--version", action="store_true")
    p.set_defaults(func=doctor_command)

    p = sub.add_parser("demo", help="run a complete local controller + simulated-agent demo")
    p.add_argument("--agents", type=int, default=2)
    p.set_defaults(func=demo_command)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (DTFError, OSError, ValueError) as exc:
        print(f"dtf: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
