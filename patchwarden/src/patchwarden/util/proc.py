"""Subprocess execution with timeouts and full capture (for evidence records)."""

from __future__ import annotations

import os
import shlex
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ProcResult:
    argv: list[str]
    cwd: str
    returncode: int | None
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool = False
    env_overrides: dict[str, str] = field(default_factory=dict)
    # Phase 3.1: "cut" = timed out because the active hard budget capped the timeout; "refused" = not
    # started because the budget was exhausted; None = the budget played no role.
    budget_event: str | None = None

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    @property
    def command(self) -> str:
        return shlex.join(self.argv)

    def summary(self, tail: int = 4000) -> dict:
        return {
            "command": self.command,
            "cwd": self.cwd,
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "duration_s": round(self.duration_s, 3),
            "stdout_tail": self.stdout[-tail:],
            "stderr_tail": self.stderr[-tail:],
        }


def run(
    argv: list[str],
    cwd: str | Path | None = None,
    timeout: float | None = None,
    env: dict[str, str] | None = None,
) -> ProcResult:
    """Run a command, capturing output. On timeout the whole process group is killed.

    Under an active hard budget (:mod:`patchwarden.util.budget`) the timeout is capped at the time
    remaining, and nothing is started once the budget is exhausted."""
    from patchwarden.util import budget as _budget

    b = _budget.current()
    binding = False
    if b is not None:
        if b.exhausted(_budget.MIN_START_S):
            b.refused_events += 1
            return ProcResult(argv=[str(a) for a in argv], cwd=str(cwd or os.getcwd()), returncode=None, stdout="",
                              stderr="not started: hard per-run time limit reached", duration_s=0.0,
                              timed_out=True, env_overrides=dict(env or {}), budget_event="refused")
        timeout, binding = b.cap(timeout)
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    start = time.monotonic()
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        env=full_env,
        start_new_session=True,
    )
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        if binding and b is not None:
            b.cut_events += 1
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = proc.communicate()
    return ProcResult(
        argv=[str(a) for a in argv],
        cwd=str(cwd or os.getcwd()),
        returncode=None if timed_out else proc.returncode,
        stdout=stdout or "",
        stderr=stderr or "",
        duration_s=time.monotonic() - start,
        timed_out=timed_out,
        env_overrides=dict(env or {}),
        budget_event="cut" if (timed_out and binding) else None,
    )
