from __future__ import annotations

import shutil
import subprocess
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
        import os
        adb = shutil.which("adb")
        if not adb:
            raise FileNotFoundError("adb is not installed")
        serial = device.get("metadata", {}).get("serial")
        if not serial:
            raise PolicyError("Android device has no verified ADB serial")
        action = step.get("action")
        if action == "getprop":
            prop = step.get("payload", "ro.product.model")
            if not isinstance(prop, str) or len(prop) > 120:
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
            if any(any(char in str(arg) for char in ";&|$><`\"'(){}") for arg in argv):
                raise PolicyError("Android shell arguments cannot contain shell metacharacters")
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
        try:
            result = subprocess.run(args, cwd=context.workspace, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, timeout=step["timeout"], check=False, shell=False,
                                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(context.workspace)})
            output = result.stdout[:context.max_output_bytes].decode("utf-8", "replace")
            return {"status": "passed" if result.returncode in step["allow_exit_codes"] else "failed", "exit_code": result.returncode,
                    "output": output, "duration_seconds": round(time.monotonic() - started, 3)}
        except subprocess.TimeoutExpired:
            return {"status": "timed_out", "exit_code": None, "output": "ADB operation timed out", "duration_seconds": round(time.monotonic() - started, 3)}
