from __future__ import annotations

import time
from typing import Any

from ..errors import PolicyError
from .base import ExecutionContext


class SerialAdapter:
    name = "serial"

    def discover(self) -> list[dict[str, Any]]:
        try:
            from serial.tools import list_ports  # type: ignore
        except ImportError:
            return []
        result = []
        for port in list_ports.comports():
            result.append({"device_id": f"serial:{port.device}", "kind": "serial", "labels": {},
                           "capabilities": {"os": "serial", "features": ["serial-console"]},
                           "metadata": {"port": port.device, "description": port.description, "hwid": port.hwid}})
        return result

    def execute(self, step: dict[str, Any], device: dict[str, Any], context: ExecutionContext) -> dict[str, Any]:
        try:
            import serial  # type: ignore
        except ImportError as exc:
            raise PolicyError("install pyserial to enable serial-console tests") from exc
        port = device.get("metadata", {}).get("port")
        if not port or port not in context.allowed_serial_ports:
            raise PolicyError("serial port is not explicitly allowed by local agent policy")
        if step.get("action") != "write_expect":
            raise PolicyError("serial action must be write_expect")
        payload = step.get("payload", "")
        expect = step.get("expect", "")
        if not isinstance(payload, str) or not isinstance(expect, str) or len(payload) > 4096 or len(expect) > 1024:
            raise PolicyError("serial payload/expect is invalid")
        baudrate = step.get("baudrate", 115200)
        if not isinstance(baudrate, int) or not 300 <= baudrate <= 4_000_000:
            raise PolicyError("serial baudrate must be between 300 and 4,000,000")
        started = time.monotonic()
        timeout = min(float(step.get("serial_timeout", step["timeout"])), step["timeout"])
        try:
            with serial.Serial(port, baudrate=baudrate, timeout=0.2, write_timeout=2) as connection:
                connection.reset_input_buffer()
                connection.write(payload.encode("utf-8"))
                connection.flush()
                output = bytearray()
                deadline = time.monotonic() + timeout
                expected = expect.encode("utf-8")
                cancelled = False
                while time.monotonic() < deadline and len(output) < context.max_output_bytes:
                    if context.cancel_event is not None and context.cancel_event.is_set():
                        cancelled = True
                        break
                    chunk = connection.read(min(256, context.max_output_bytes - len(output)))
                    output.extend(chunk)
                    if expected and expected in output:
                        break
                decoded = output.decode("utf-8", "replace")
                ok = (expected in output) if expected else bool(output)
                status = "cancelled" if cancelled else ("passed" if ok else "failed")
                return {"status": status, "exit_code": None if cancelled else (0 if ok else 1),
                        "output": decoded, "duration_seconds": round(time.monotonic() - started, 3)}
        except Exception as exc:
            return {"status": "failed", "exit_code": 1, "output": f"serial error: {exc}",
                    "duration_seconds": round(time.monotonic() - started, 3)}
