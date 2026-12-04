"""Isolated subprocess execution helper for untrusted repository validation."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass
class SandboxRunResult:
    executed: bool
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    blocked_reason: str | None = None


def build_sanitized_env() -> dict[str, str]:
    """Construct a minimal environment stripping host credentials and sensitive tokens."""
    allow_keys = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "JAVA_HOME")
    env: dict[str, str] = {}
    for key in allow_keys:
        if key in os.environ:
            env[key] = os.environ[key]
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    env["QSHIELD_SANDBOX"] = "1"
    return env


def run_isolated_command(
    cmd: list[str],
    cwd: Path,
    timeout_seconds: int = 15,
) -> SandboxRunResult:
    """Execute a validation command inside a restricted environment with timeout and clean temp isolation."""
    start = time.monotonic()
    env = build_sanitized_env()

    with tempfile.TemporaryDirectory(prefix="qshield_val_") as tmp_dir:
        env["TEMP"] = tmp_dir
        env["TMP"] = tmp_dir
        env["HOME"] = tmp_dir
        try:
            creationflags = 0
            if sys.platform == "win32":
                creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
                    subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0
                )
            proc = subprocess.run(
                cmd,
                cwd=str(cwd),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                creationflags=creationflags,
                check=False,
            )
            elapsed = int((time.monotonic() - start) * 1000)
            return SandboxRunResult(
                executed=True,
                exit_code=proc.returncode,
                stdout=proc.stdout[:8000],
                stderr=proc.stderr[:8000],
                duration_ms=elapsed,
            )
        except subprocess.TimeoutExpired:
            elapsed = int((time.monotonic() - start) * 1000)
            return SandboxRunResult(
                executed=True,
                exit_code=-1,
                stdout="",
                stderr=f"Command timed out after {timeout_seconds}s.",
                duration_ms=elapsed,
                blocked_reason="timeout",
            )
        except OSError as exc:
            elapsed = int((time.monotonic() - start) * 1000)
            return SandboxRunResult(
                executed=False,
                exit_code=None,
                stdout="",
                stderr=str(exc),
                duration_ms=elapsed,
                blocked_reason=f"tool_unavailable: {exc}",
            )
