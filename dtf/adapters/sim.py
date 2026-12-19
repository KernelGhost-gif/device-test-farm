from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from ..errors import PolicyError
from .base import ExecutionContext


class SimAdapter:
    name = "sim"

    def __init__(self, kinds: tuple[str, ...] = ("linux", "android", "qemu", "serial"), label: str = "sim") -> None:
        self.kinds = kinds
        self.label = label

    def discover(self) -> list[dict[str, Any]]:
        entries = []
        for kind in self.kinds:
            entries.append({"device_id": f"sim:{self.label}:{kind}", "kind": kind,
                            "labels": {"simulated": "true", "pool": self.label},
                            "capabilities": {"arch": "simulated", "os": kind, "features": ["simulation", "unit-tests", "integration-tests", "serial-console", "android-app-tests"], "toolchains": []},
                            "metadata": {"simulated": True, "model": f"Virtual {kind.title()}"}})
        return entries

    def execute(self, step: dict[str, Any], device: dict[str, Any], context: ExecutionContext) -> dict[str, Any]:
        action = step.get("action")
        allowed_codes = step.get("allow_exit_codes", [0])
        started = time.monotonic()
        if action == "pass":
            output = str(step.get("payload", "simulated test passed"))
            code = 0
        elif action == "fail":
            output, code = str(step.get("payload", "simulated failure")), 1
        elif action == "sleep":
            delay = float(step.get("payload", 0.05))
            if not 0 <= delay <= min(step["timeout"], 5):
                raise PolicyError("simulated sleep must be <= 5 seconds and within step timeout")
            deadline = time.monotonic() + delay
            while time.monotonic() < deadline:
                if context.cancel_event is not None and context.cancel_event.is_set():
                    return {"status": "cancelled", "exit_code": None, "output": "simulation cancelled",
                            "duration_seconds": round(time.monotonic() - started, 3)}
                time.sleep(min(0.05, max(0, deadline - time.monotonic())))
            output, code = f"slept {delay}s", 0
        elif action == "write_artifact":
            relative = str(step.get("payload", "simulation.txt"))
            path = (context.workspace / relative).resolve()
            if context.workspace.resolve() not in path.parents:
                raise PolicyError("simulated artifact path escapes workspace")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("device-test-farm simulated artifact\n", encoding="utf-8")
            output, code = f"wrote {relative}", 0
        else:
            raise PolicyError("unsupported simulated action")
        return {"status": "passed" if code in allowed_codes else "failed", "exit_code": code,
                "output": output, "duration_seconds": round(time.monotonic() - started, 3)}
