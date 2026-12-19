from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import threading
from typing import Any, Protocol


@dataclass
class ExecutionContext:
    workspace: Path
    allow_commands: set[str]
    allow_adb_commands: set[str]
    allowed_env: set[str]
    allowed_serial_ports: set[str]
    allowed_git_repositories: set[str] = field(default_factory=set)
    allow_adb_install: bool = False
    allow_destructive: bool = False
    destructive_devices: set[str] | None = None
    destructive_actions: set[str] | None = None
    cpu_seconds: int = 120
    memory_mb: int = 1024
    max_output_bytes: int = 2 * 1024 * 1024
    cancel_event: threading.Event | None = None


class Adapter(Protocol):
    name: str

    def discover(self) -> list[dict[str, Any]]: ...

    def execute(self, step: dict[str, Any], device: dict[str, Any], context: ExecutionContext) -> dict[str, Any]: ...
