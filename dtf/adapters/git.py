"""Pinned source checkout adapter; repository URLs are locally allowlisted."""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..errors import PolicyError
from .base import ExecutionContext
from .local import LocalAdapter


class GitAdapter:
    name = "git"
    _COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

    def discover(self) -> list[dict[str, Any]]:
        return []

    @staticmethod
    def _run(argv: list[str], cwd: Path, context: ExecutionContext, deadline: float, env: dict[str, str]) -> tuple[int, str]:
        remaining = max(1, deadline - time.monotonic())
        with tempfile.TemporaryFile() as output_file:
            process = subprocess.Popen(argv, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
                                       stdout=output_file, stderr=subprocess.STDOUT, shell=False, start_new_session=(os.name == "posix"),
                                       preexec_fn=LocalAdapter._limits(remaining, context.memory_mb))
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
            output_file.seek(0)
            output = output_file.read(context.max_output_bytes).decode("utf-8", "replace")
        if terminal:
            raise TimeoutError(f"git checkout {terminal}: {output[-2000:]}")
        if process.returncode != 0:
            raise RuntimeError(f"git command failed ({process.returncode}): {output[-2000:]}")
        return process.returncode, output

    def execute(self, step: dict[str, Any], device: dict[str, Any], context: ExecutionContext) -> dict[str, Any]:
        if step.get("action") != "checkout":
            raise PolicyError("git adapter action must be checkout")
        payload = step.get("payload")
        if not isinstance(payload, dict) or set(payload) != {"repository", "commit", "path"}:
            raise PolicyError("git checkout payload requires exactly repository, commit and path")
        repository = payload["repository"]
        commit = payload["commit"]
        relative = payload["path"]
        if not isinstance(repository, str) or repository not in context.allowed_git_repositories:
            raise PolicyError("repository URL is not in the agent's local Git allowlist")
        parsed = urlsplit(repository)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise PolicyError("Git repository must be a credential-free HTTPS URL")
        if not isinstance(commit, str) or not self._COMMIT.fullmatch(commit):
            raise PolicyError("Git checkout requires a full 40- or 64-character commit hash")
        if not isinstance(relative, str) or not relative or relative.startswith(("/", "\\")) or ".." in relative.replace("\\", "/").split("/"):
            raise PolicyError("Git checkout path must be relative to the job workspace")
        if "git" not in context.allow_commands:
            raise PolicyError("git executable must also be in the local executable allowlist")
        git = shutil.which("git")
        if not git:
            raise FileNotFoundError("git is not installed")
        target = (context.workspace / relative).resolve()
        if context.workspace.resolve() not in target.parents:
            raise PolicyError("Git checkout path escapes the job workspace")
        if target.exists() and any(target.iterdir()):
            raise PolicyError("Git checkout destination must be absent or empty")
        target.mkdir(parents=True, exist_ok=True)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(context.workspace),
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "LC_ALL": "C",
               "GIT_ALLOW_PROTOCOL": "https", "GIT_CONFIG_COUNT": "1",
               "GIT_CONFIG_KEY_0": "http.followRedirects", "GIT_CONFIG_VALUE_0": "false"}
        deadline = time.monotonic() + step["timeout"]
        commands = [
            [git, "init", "--quiet", str(target)],
            [git, "-C", str(target), "-c", "core.hooksPath=/dev/null", "remote", "add", "origin", repository],
            [git, "-C", str(target), "-c", "core.hooksPath=/dev/null", "fetch", "--depth=1", "--no-tags", "origin", commit],
            [git, "-C", str(target), "-c", "core.hooksPath=/dev/null", "checkout", "--detach", "FETCH_HEAD"],
            [git, "-C", str(target), "rev-parse", "HEAD"],
        ]
        started = time.monotonic()
        outputs = []
        try:
            for command in commands:
                _, output = self._run(command, context.workspace, context, deadline, env)
                outputs.append(output)
            actual = outputs[-1].strip().splitlines()[-1]
            if actual.lower() != commit.lower():
                raise PolicyError(f"fetched commit mismatch: expected {commit}, got {actual}")
            return {"status": "passed", "exit_code": 0, "output": f"checked out {repository} at {actual} into {relative}",
                    "duration_seconds": round(time.monotonic() - started, 3), "commit": actual, "path": relative}
        except Exception:
            shutil.rmtree(target, ignore_errors=True)
            raise
