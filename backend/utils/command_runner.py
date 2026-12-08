"""Run external tools safely: argument lists only (no shell), always with a timeout."""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass

from backend.core.exceptions import AnalysisTimeoutError, ExternalCommandError, MissingDependencyError

MAX_OUTPUT = 5_000_000


@dataclass
class CommandResult:
    args: list[str]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def find_tool(name: str) -> str | None:
    return shutil.which(name)


def run_command(args: list[str], timeout: float = 30, check: bool = False) -> CommandResult:
    """Execute ``args`` without a shell and capture bounded text output."""
    try:
        done = subprocess.run(
            args, capture_output=True, timeout=timeout, check=False, stdin=subprocess.DEVNULL
        )
    except FileNotFoundError as exc:
        raise MissingDependencyError(f"Executable not found: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise AnalysisTimeoutError(f"{args[0]} timed out after {timeout}s") from exc
    except OSError as exc:
        raise ExternalCommandError(f"Could not run {args[0]}: {exc}") from exc
    result = CommandResult(
        args=list(args),
        returncode=done.returncode,
        stdout=done.stdout[:MAX_OUTPUT].decode("utf-8", "replace"),
        stderr=done.stderr[:MAX_OUTPUT].decode("utf-8", "replace"),
    )
    if check and not result.ok:
        raise ExternalCommandError(f"{args[0]} exited {result.returncode}: {result.stderr[:300]}")
    return result
