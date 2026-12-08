"""Hard per-run wall-clock budgets (Phase 3.1, task 5).

A :class:`Budget` is activated for the duration of one contract run with :func:`activate`. While it is
active, every subprocess started through :func:`patchwarden.util.proc.run` (Halmos, ``forge build``,
``forge test``, ...) has its timeout capped at the time remaining, and a process is not started at all
once the budget is exhausted. Code that blocks without going through ``proc.run`` (the Anvil node and
its JSON-RPC calls) caps its own waits with :func:`cap`.

The budget is a *hard* limit for everything that runs in a subprocess. In-process work (Slither analysis,
inference, harness generation) cannot be interrupted; it is measured and any overrun is recorded rather
than hidden (``overrun_s`` in the run's budget record).
"""

from __future__ import annotations

import contextlib
import contextvars
import time
from dataclasses import dataclass, field

# Below this many seconds no new subprocess is started: it could not do useful work and its
# timeout would be indistinguishable from the limit itself.
MIN_START_S = 1.0


@dataclass
class Budget:
    limit_s: float | None
    start: float = field(default_factory=time.monotonic)
    cut_events: int = 0  # subprocesses whose timeout was capped by the budget and that hit it
    refused_events: int = 0  # subprocesses not started because the budget was exhausted

    @property
    def deadline(self) -> float | None:
        return None if self.limit_s is None else self.start + self.limit_s

    def elapsed(self) -> float:
        return time.monotonic() - self.start

    def remaining(self) -> float | None:
        return None if self.limit_s is None else self.deadline - time.monotonic()

    def exhausted(self, reserve_s: float = 0.0) -> bool:
        r = self.remaining()
        return r is not None and r <= reserve_s

    def cap(self, timeout: float | None) -> tuple[float | None, bool]:
        """(capped timeout, whether the budget is the binding constraint)."""
        r = self.remaining()
        if r is None:
            return timeout, False
        r = max(r, 0.0)
        if timeout is None or r < timeout:
            return r, True
        return timeout, False


_CURRENT: contextvars.ContextVar[Budget | None] = contextvars.ContextVar("patchwarden_budget", default=None)


def current() -> Budget | None:
    return _CURRENT.get()


@contextlib.contextmanager
def activate(budget: Budget | None):
    """Make ``budget`` the active budget inside the ``with`` block (``None`` = unlimited)."""
    token = _CURRENT.set(budget)
    try:
        yield budget
    finally:
        _CURRENT.reset(token)


def cap(timeout: float | None) -> float | None:
    b = current()
    return timeout if b is None else b.cap(timeout)[0]


def exhausted(reserve_s: float = MIN_START_S) -> bool:
    b = current()
    return b is not None and b.exhausted(reserve_s)


class BudgetExhausted(RuntimeError):
    """Raised by code that cannot start (or continue) because the hard time limit is reached."""
