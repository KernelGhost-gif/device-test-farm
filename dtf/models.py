"""Validation and normalization for untrusted job specifications."""
from __future__ import annotations

import json
import re
from typing import Any

from .errors import ValidationError

MAX_SPEC_BYTES = 256 * 1024
MAX_STEPS = 100
MAX_ARG_COUNT = 128
MAX_ARG_LENGTH = 4096
MAX_STEP_TIMEOUT = 3600
DANGEROUS_WORDS = {
    "sudo", "su", "doas", "mkfs", "fdisk", "sfdisk", "parted", "dd",
    "flashrom", "avrdude", "dfu-util", "fastboot", "fwupdmgr", "shutdown",
    "poweroff", "halt", "reboot", "mount", "umount", "chroot", "modprobe",
    "insmod", "rmmod", "iptables", "nft", "useradd", "userdel", "passwd",
}
ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")


def parse_job_spec(raw: str | bytes | dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw, bytes):
        if len(raw) > MAX_SPEC_BYTES:
            raise ValidationError("job specification is too large")
        raw = raw.decode("utf-8")
    if isinstance(raw, str):
        if len(raw.encode("utf-8")) > MAX_SPEC_BYTES:
            raise ValidationError("job specification is too large")
        try:
            import yaml  # type: ignore
            data = yaml.safe_load(raw)
        except ImportError:
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValidationError("PyYAML is required to parse YAML; JSON is also accepted") from exc
        except Exception as exc:
            raise ValidationError(f"invalid YAML/JSON: {exc}") from exc
    else:
        data = raw
    if not isinstance(data, dict):
        raise ValidationError("job specification must be a mapping")

    allowed = {"name", "selector", "steps", "max_attempts", "priority", "timeout", "artifacts", "metadata"}
    extra = set(data) - allowed
    if extra:
        raise ValidationError(f"unknown job fields: {', '.join(sorted(extra))}")
    name = data.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 120:
        raise ValidationError("name must be a non-empty string of at most 120 characters")
    selector = data.get("selector", {})
    if not isinstance(selector, dict):
        raise ValidationError("selector must be a mapping")
    selector_allowed = {"kind", "labels", "arch", "os", "device_ids", "capabilities"}
    if set(selector) - selector_allowed:
        raise ValidationError("selector contains unknown fields")
    for key in ("kind", "arch", "os"):
        if key in selector and (not isinstance(selector[key], str) or len(selector[key]) > 80):
            raise ValidationError(f"selector.{key} must be a short string")
    for key in ("labels", "capabilities"):
        value = selector.get(key, [])
        if isinstance(value, dict) and key == "labels":
            if any(not isinstance(k, str) or not isinstance(v, str) for k, v in value.items()):
                raise ValidationError("selector.labels mapping must contain string keys and values")
        elif not isinstance(value, list) or any(not isinstance(x, str) for x in value):
            raise ValidationError(f"selector.{key} must be a list of strings")
    if "device_ids" in selector and (not isinstance(selector["device_ids"], list) or any(not isinstance(x, str) for x in selector["device_ids"])):
        raise ValidationError("selector.device_ids must be a list of strings")

    steps = data.get("steps")
    if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
        raise ValidationError(f"steps must contain between 1 and {MAX_STEPS} entries")
    default_timeout = data.get("timeout", 120)
    if not isinstance(default_timeout, (int, float)) or isinstance(default_timeout, bool) or not 1 <= default_timeout <= MAX_STEP_TIMEOUT:
        raise ValidationError(f"timeout must be between 1 and {MAX_STEP_TIMEOUT} seconds")
    normalized_steps = []
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            raise ValidationError(f"steps[{index}] must be a mapping")
        if "shell" in step or step.get("shell") is not None:
            raise ValidationError("shell command strings are forbidden; use an argv array")
        step_allowed = {"name", "adapter", "argv", "action", "timeout", "allow_exit_codes", "env", "cwd", "payload", "expect", "baudrate", "serial_timeout", "destructive"}
        if set(step) - step_allowed:
            raise ValidationError(f"steps[{index}] contains unknown fields")
        adapter = step.get("adapter", "local")
        if adapter not in {"local", "linux", "adb", "serial", "qemu", "sim", "git"}:
            raise ValidationError(f"steps[{index}].adapter is unsupported")
        action = step.get("action")
        argv = step.get("argv")
        if argv is not None:
            if not isinstance(argv, list) or not argv or len(argv) > MAX_ARG_COUNT:
                raise ValidationError(f"steps[{index}].argv must be a non-empty argument array")
            if any(not isinstance(arg, (str, int, float)) or len(str(arg)) > MAX_ARG_LENGTH or "\x00" in str(arg) for arg in argv):
                raise ValidationError(f"steps[{index}].argv contains an invalid argument")
            argv = [str(arg) for arg in argv]
            executable = argv[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
            if "/" in argv[0] or "\\" in argv[0]:
                raise ValidationError(f"steps[{index}].argv[0] must be an executable name, not a filesystem path")
            if executable in DANGEROUS_WORDS:
                raise ValidationError(f"steps[{index}] invokes a blocked privileged/destructive command")
        elif not isinstance(action, str) or not action:
            raise ValidationError(f"steps[{index}] requires argv or a structured action")
        timeout = step.get("timeout", default_timeout)
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 1 <= timeout <= MAX_STEP_TIMEOUT:
            raise ValidationError(f"steps[{index}].timeout must be between 1 and {MAX_STEP_TIMEOUT} seconds")
        exits = step.get("allow_exit_codes", [0])
        if not isinstance(exits, list) or not exits or any(not isinstance(x, int) or x < 0 or x > 255 for x in exits):
            raise ValidationError(f"steps[{index}].allow_exit_codes must be a list of exit codes")
        env = step.get("env", {})
        if not isinstance(env, dict) or len(env) > 32:
            raise ValidationError(f"steps[{index}].env must be a small mapping")
        for key, value in env.items():
            if not isinstance(key, str) or not ENV_NAME.fullmatch(key) or not isinstance(value, str) or len(value) > 4096:
                raise ValidationError(f"steps[{index}].env contains an invalid name or value")
        cwd = step.get("cwd", ".")
        if not isinstance(cwd, str) or cwd.startswith(("/", "\\")) or ".." in cwd.replace("\\", "/").split("/"):
            raise ValidationError(f"steps[{index}].cwd must be relative to the job workspace")
        if "destructive" in step and not isinstance(step["destructive"], bool):
            raise ValidationError(f"steps[{index}].destructive must be a boolean")
        if step.get("action") == "reboot" and adapter not in {"linux", "local", "adb"}:
            raise ValidationError("reboot is supported only by Linux/local and ADB adapters")
        normalized = {
            "name": str(step.get("name", f"step-{index + 1}"))[:120],
            "adapter": adapter,
            "timeout": float(timeout),
            "allow_exit_codes": exits,
            "env": env,
            "cwd": cwd,
        }
        if argv is not None:
            normalized["argv"] = argv
        if action is not None:
            normalized["action"] = action
        for field in ("payload", "expect", "baudrate", "serial_timeout", "destructive"):
            if field in step:
                normalized[field] = step[field]
        if adapter == "sim" and action not in {"pass", "fail", "sleep", "write_artifact"}:
            raise ValidationError("sim adapter action must be pass, fail, sleep, or write_artifact")
        if adapter == "git" and action != "checkout":
            raise ValidationError("git adapter action must be checkout")
        if adapter in {"adb", "serial"} and not isinstance(action, str):
            raise ValidationError(f"{adapter} adapter requires a structured action")
        normalized_steps.append(normalized)

    attempts = data.get("max_attempts", 1)
    priority = data.get("priority", 0)
    if not isinstance(attempts, int) or isinstance(attempts, bool) or not 1 <= attempts <= 10:
        raise ValidationError("max_attempts must be between 1 and 10")
    if not isinstance(priority, int) or isinstance(priority, bool) or not -100 <= priority <= 100:
        raise ValidationError("priority must be between -100 and 100")
    artifacts = data.get("artifacts", [])
    if not isinstance(artifacts, list) or len(artifacts) > 100 or any(not isinstance(x, str) or not x or x.startswith(("/", "\\")) or ".." in x.replace("\\", "/").split("/") for x in artifacts):
        raise ValidationError("artifacts must be relative workspace paths/globs")
    metadata = data.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValidationError("metadata must be a mapping")
    normalized = {
        "name": name.strip(),
        "selector": selector,
        "steps": normalized_steps,
        "max_attempts": attempts,
        "priority": priority,
        "artifacts": artifacts,
        "metadata": metadata,
    }
    try:
        encoded = json.dumps(normalized, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValidationError("job specification must contain only JSON-safe values") from exc
    if len(encoded.encode("utf-8")) > MAX_SPEC_BYTES:
        raise ValidationError("normalized job specification is too large")
    return normalized


def device_matches(selector: dict[str, Any], device: dict[str, Any]) -> bool:
    if selector.get("kind") and selector["kind"] != device.get("kind"):
        return False
    if selector.get("device_ids") and device.get("device_id") not in selector["device_ids"]:
        return False
    caps = device.get("capabilities", {})
    for key, wanted in (("arch", selector.get("arch")), ("os", selector.get("os"))):
        if wanted and caps.get(key) != wanted:
            return False
    labels = device.get("labels", {})
    required_labels = selector.get("labels", {})
    if isinstance(required_labels, list):
        if any(label not in labels for label in required_labels):
            return False
    elif any(labels.get(k) != v for k, v in required_labels.items()):
        return False
    available = set(caps.get("features", [])) | set(caps.get("toolchains", []))
    if any(x not in available for x in selector.get("capabilities", [])):
        return False
    return True
