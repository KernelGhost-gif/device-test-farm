from __future__ import annotations

from typing import Any

from .base import ExecutionContext
from .local import LocalAdapter


class QemuAdapter:
    name = "qemu"

    def __init__(self) -> None:
        self.local = LocalAdapter()

    def discover(self) -> list[dict[str, Any]]:
        devices = []
        for host_device in self.local.discover():
            tools = host_device["capabilities"].get("toolchains", [])
            qemu = [tool for tool in tools if tool.startswith("qemu-system-")]
            if qemu:
                devices.append({"device_id": f"qemu-host:{host_device['device_id']}", "kind": "qemu", "labels": {},
                                "capabilities": {"arch": host_device["capabilities"].get("arch"), "os": "virtualization", "features": ["qemu"], "toolchains": qemu},
                                "metadata": {"host_device_id": host_device["device_id"], "binaries": qemu}})
        return devices

    def execute(self, step: dict[str, Any], device: dict[str, Any], context: ExecutionContext) -> dict[str, Any]:
        # QEMU launch is still argv-only and passes through the same local executable allowlist/limits.
        return self.local.execute(step, device, context)
