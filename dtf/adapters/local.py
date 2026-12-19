from __future__ import annotations

import os
import platform
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

from ..errors import PolicyError
from .base import ExecutionContext


HOSTNAME = re.sub(r"[^A-Za-z0-9_.-]", "-", platform.node() or "host")[:60]


def _read_os_release() -> tuple[str, str]:
    values: dict[str, str] = {}
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                values[k] = v.strip().strip('"')
    except OSError:
        pass
    return values.get("ID", platform.system().lower()), values.get("VERSION_ID", platform.release())


def discover_host() -> dict[str, Any]:
    os_id, os_version = _read_os_release()
    ram_mb = None
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                ram_mb = int(line.split()[1]) // 1024
                break
    except (OSError, ValueError, IndexError):
        pass
    storage = shutil.disk_usage(Path.home() if Path.home().exists() else Path.cwd())
    interfaces: list[str] = []
    try:
        import socket
        interfaces = [name for _, name in socket.if_nameindex()]
    except (OSError, AttributeError):
        pass
    tools = [name for name in ("python3", "git", "make", "cmake", "ninja", "adb", "qemu-system-x86_64", "qemu-system-aarch64", "pytest") if shutil.which(name)]
    model = None
    for path in ("/proc/device-tree/model", "/sys/firmware/devicetree/base/model"):
        try:
            model = Path(path).read_bytes().decode("utf-8", "replace").strip("\x00\n")
            if model:
                break
        except OSError:
            continue
    return {
        "hostname": HOSTNAME,
        "arch": platform.machine(),
        "os": os_id,
        "os_version": os_version,
        "kernel": platform.release(),
        "ram_mb": ram_mb,
        "storage_total_gb": round(storage.total / (1024 ** 3), 2),
        "storage_free_gb": round(storage.free / (1024 ** 3), 2),
        "interfaces": interfaces,
        "toolchains": tools,
        "hardware_model": model,
        "python": platform.python_version(),
    }


class LocalAdapter:
    name = "local"

    def discover(self) -> list[dict[str, Any]]:
        info = discover_host()
        kind = "raspberry-pi" if info.get("hardware_model") and ("raspberry pi" in info["hardware_model"].lower() or "compute module" in info["hardware_model"].lower()) else "linux"
        return [{
            "device_id": f"{kind}:{HOSTNAME}",
            "kind": kind,
            "labels": {"hostname": HOSTNAME},
            "capabilities": {"arch": info["arch"], "os": info["os"], "os_version": info["os_version"], "features": ["shell-tests", "unit-tests", "integration-tests"], "toolchains": info["toolchains"]},
            "metadata": info,
        }]

    @staticmethod
    def _limits(timeout: float, memory_mb: int):
        if os.name != "posix":
            return None
        def apply() -> None:
            import resource
            cpu = max(1, min(int(timeout) + 1, 3601))
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
            resource.setrlimit(resource.RLIMIT_FSIZE, (128 * 1024 * 1024, 128 * 1024 * 1024))
            resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            if hasattr(resource, "RLIMIT_AS"):
                memory = max(128, memory_mb) * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
            if hasattr(resource, "RLIMIT_NPROC") and os.getuid() != 0:
                resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
        return apply

    def execute(self, step: dict[str, Any], device: dict[str, Any], context: ExecutionContext) -> dict[str, Any]:
        argv = step.get("argv")
        authorized_reboot = step.get("action") == "reboot"
        if authorized_reboot:
            if not step.get("destructive") or not context.allow_destructive or device.get("device_id") not in (context.destructive_devices or set()) or "reboot" not in (context.destructive_actions or set()):
                raise PolicyError("reboot requires destructive: true and exact local device/action authorization")
            argv = ["systemctl", "reboot"]
        if not argv:
            raise PolicyError("local adapter requires an argv array or an authorized structured action")
        command = str(argv[0])
        if command != Path(command).name or command in {"sudo", "su", "doas", "mkfs", "fdisk", "sfdisk", "parted", "dd", "flashrom", "avrdude", "dfu-util", "fastboot", "fwupdmgr", "shutdown", "poweroff", "halt", "reboot", "mount", "umount", "chroot", "modprobe", "insmod", "rmmod", "iptables", "nft", "useradd", "userdel", "passwd"}:
            raise PolicyError("executable path aliases and privileged/destructive commands are blocked")
        blocked_executables = {"sudo", "su", "doas", "pkexec", "mkfs", "fdisk", "sfdisk", "parted", "dd",
                               "flashrom", "avrdude", "dfu-util", "fastboot", "fwupdmgr", "shutdown", "poweroff",
                               "halt", "reboot", "mount", "umount", "chroot", "modprobe", "insmod", "rmmod",
                               "iptables", "nft", "useradd", "userdel", "passwd", "busybox", "toybox", "systemd-run",
                               "adb", "env", "xargs"}
        if command in blocked_executables:
            raise PolicyError("privileged and device-control executables are blocked in the generic local adapter")
        destructive_subcommands = {
            "systemctl": {"reboot", "poweroff", "halt", "suspend", "hibernate", "kexec", "rescue", "emergency", "start", "stop", "restart", "enable", "disable", "mask", "unmask"},
            "service": {"start", "stop", "restart", "reload"},
            "initctl": {"start", "stop", "restart"},
        }
        if not authorized_reboot and command in destructive_subcommands and any(str(arg).lower() in destructive_subcommands[command] for arg in argv[1:4]):
            raise PolicyError("system-changing service/power operations require an explicitly authorized structured action")
        if command not in context.allow_commands:
            raise PolicyError(f"executable {command!r} is not in the agent's local allowlist")
        executable = shutil.which(command)
        if not executable:
            raise FileNotFoundError(f"executable not found: {argv[0]}")
        cwd = (context.workspace / step.get("cwd", ".")).resolve()
        if context.workspace.resolve() not in (cwd, *cwd.parents):
            raise PolicyError("working directory escapes the job workspace")
        cwd.mkdir(parents=True, exist_ok=True)
        for key in step.get("env", {}):
            if key not in context.allowed_env:
                raise PolicyError(f"environment variable {key!r} is not locally allowed")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(context.workspace), "TMPDIR": str(context.workspace / "tmp"), "LANG": "C.UTF-8"}
        env.update(step.get("env", {}))
        (context.workspace / "tmp").mkdir(exist_ok=True)
        started = time.monotonic()
        import tempfile
        with tempfile.TemporaryFile() as output_file:
            process = subprocess.Popen(
                [executable, *argv[1:]], cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
                stdout=output_file, stderr=subprocess.STDOUT, shell=False, start_new_session=(os.name == "posix"),
                preexec_fn=self._limits(step["timeout"], context.memory_mb),
            )
            deadline = started + step["timeout"]
            terminal = None
            while process.poll() is None:
                if context.cancel_event is not None and context.cancel_event.is_set():
                    try:
                        if os.name == "posix":
                            os.killpg(process.pid, signal.SIGKILL)
                        else:
                            process.kill()
                    except ProcessLookupError:
                        pass
                    terminal = "cancelled"
                    break
                if time.monotonic() >= deadline:
                    try:
                        if os.name == "posix":
                            os.killpg(process.pid, signal.SIGKILL)
                        else:
                            process.kill()
                    except ProcessLookupError:
                        pass
                    terminal = "timed_out"
                    break
                time.sleep(0.05)
            process.wait(timeout=2)
            output_file.seek(0, os.SEEK_END)
            total = output_file.tell()
            output_file.seek(0)
            raw = output_file.read(context.max_output_bytes)
            output = raw.decode("utf-8", "replace")
            if terminal == "cancelled":
                status = "cancelled"
            elif terminal == "timed_out":
                status = "timed_out"
            else:
                status = "passed" if process.returncode in step["allow_exit_codes"] else "failed"
            return {"status": status, "exit_code": process.returncode, "output": output,
                    "duration_seconds": round(time.monotonic() - started, 3),
                    "output_truncated": total > context.max_output_bytes}
