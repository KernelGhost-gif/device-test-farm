from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from typing import Any

from ..errors import PolicyError
from .base import ExecutionContext


class AdbAdapter:
    name = "adb"

    def discover(self) -> list[dict[str, Any]]:
        adb = shutil.which("adb")
        if not adb:
            return []
        try:
            result = subprocess.run([adb, "devices", "-l"], capture_output=True, text=True, timeout=8, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return []
        found = []
        for line in result.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 2 or parts[1] != "device":
                continue
            serial = parts[0]
            details = {k: v for item in parts[2:] if ":" in item for k, v in [item.split(":", 1)]}
            properties: dict[str, str] = {}
            try:
                props = subprocess.run([adb, "-s", serial, "shell", "getprop"], capture_output=True, text=True, timeout=8, check=False)
                for prop_line in props.stdout.splitlines():
                    if prop_line.startswith("[") and "]: [" in prop_line:
                        key, value = prop_line[1:].split("]: [", 1)
                        properties[key] = value.rstrip("]")
            except (OSError, subprocess.TimeoutExpired):
                pass
            abi = properties.get("ro.product.cpu.abi") or properties.get("ro.product.cpu.abi2")
            arch_map = {"arm64-v8a": "aarch64", "armeabi-v7a": "armv7", "x86_64": "x86_64", "x86": "i686"}
            model = properties.get("ro.product.model") or details.get("model")
            found.append({"device_id": f"android:{serial}", "kind": "android", "labels": {"transport": details.get("transport_id", "adb")},
                          "capabilities": {"arch": arch_map.get(abi, abi or "android"), "os": "android",
                                           "os_version": properties.get("ro.build.version.release"),
                                           "features": ["adb", "android-app-tests"]},
                          "metadata": {"serial": serial, "model": model, "product": properties.get("ro.product.name") or details.get("product"),
                                       "android_release": properties.get("ro.build.version.release"),
                                       "sdk": properties.get("ro.build.version.sdk"), "abi": abi, "adb_path": adb}})
        return found

    def execute(self, step: dict[str, Any], device: dict[str, Any], context: ExecutionContext) -> dict[str, Any]:
        adb = shutil.which("adb")
        if not adb:
            raise FileNotFoundError("adb is not installed")
        serial = device.get("metadata", {}).get("serial")
        if not serial:
            raise PolicyError("Android device has no verified ADB serial")
        action = step.get("action")
        if action == "getprop":
            prop = step.get("payload", "ro.product.model")
            if not isinstance(prop, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", prop):
                raise PolicyError("invalid Android property name")
            args = [adb, "-s", serial, "shell", "getprop", prop]
        elif action == "shell":
            argv = step.get("argv")
            if not argv or argv[0] not in context.allow_adb_commands:
                raise PolicyError("Android shell executable is not in the local ADB allowlist")
            if argv[0] in {"su", "reboot", "dd", "rm", "sh", "bash", "ash", "zsh", "cmd", "run-as", "toybox", "busybox"}:
                raise PolicyError("high-risk Android command is blocked")
            if len(argv) > 1 and argv[1] in {"-c", "-s", "--command"}:
                raise PolicyError("nested command interpreters are blocked")
            if argv[0] == "pm" and (len(argv) < 2 or argv[1] not in {"list", "path", "dump", "has-feature", "get-install-location"}):
                raise PolicyError("only read-only Android package-manager commands are allowed")
            if any(any(char in str(arg) for char in ";&|$><`\\\"'(){}") or any(ord(ch) < 32 for ch in str(arg)) for arg in argv):
                raise PolicyError("Android shell arguments cannot contain shell metacharacters or control characters")
            args = [adb, "-s", serial, "shell", *argv]
        elif action == "reboot":
            if not step.get("destructive") or not context.allow_destructive or device.get("device_id") not in (context.destructive_devices or set()) or "reboot" not in (context.destructive_actions or set()):
                raise PolicyError("Android reboot requires destructive: true and exact local device/action authorization")
            args = [adb, "-s", serial, "reboot"]
        elif action == "install":
            if not context.allow_adb_install:
                raise PolicyError("ADB application installation is disabled by local agent policy")
            apk = (context.workspace / str(step.get("payload", ""))).resolve()
            if context.workspace.resolve() not in apk.parents or not apk.is_file() or apk.suffix.lower() != ".apk":
                raise PolicyError("APK must be a file inside the job workspace")
            args = [adb, "-s", serial, "install", "-r", str(apk)]
        else:
            raise PolicyError("ADB action must be getprop, shell, or install")
        started = time.monotonic()
        terminal = None
        try:
            with tempfile.TemporaryFile() as output_file:
                process = subprocess.Popen(args, cwd=context.workspace, stdin=subprocess.DEVNULL, stdout=output_file,
                                           stderr=subprocess.STDOUT, shell=False, start_new_session=(os.name == "posix"),
                                           env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(context.workspace)})
                deadline = started + step["timeout"]
                while process.poll() is None:
                    if context.cancel_event is not None and context.cancel_event.is_set():
                        terminal = "cancelled"
                    elif time.monotonic() >= deadline:
                        terminal = "timed_out"
                    if terminal:
                        try:
                            if os.name == "posix":
                                os.killpg(process.pid, signal.SIGKILL)
                            else:
                                process.kill()
                        except ProcessLookupError:
                            pass
                        break
                    time.sleep(0.05)
                process.wait(timeout=2)
                output_file.seek(0, os.SEEK_END)
                total = output_file.tell()
                output_file.seek(0)
                output = output_file.read(context.max_output_bytes).decode("utf-8", "replace")
            status = terminal or ("passed" if process.returncode in step["allow_exit_codes"] else "failed")
            return {"status": status, "exit_code": process.returncode, "output": output,
                    "duration_seconds": round(time.monotonic() - started, 3), "output_truncated": total > context.max_output_bytes}
        except subprocess.TimeoutExpired:
            return {"status": "timed_out", "exit_code": None, "output": "ADB operation timed out", "duration_seconds": round(time.monotonic() - started, 3)}
