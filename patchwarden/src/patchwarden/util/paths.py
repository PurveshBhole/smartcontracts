"""Portable result references (Phase 3.1 audit).

Historical result files record absolute paths of the machine that produced them (for example
``/home/user/patchwarden/results/phase3_1/new_runs/<run>/discovery.json``). Those files are execution evidence
and are never rewritten. Instead:

* :func:`resolve` turns any recorded reference into a path that exists in the *current* checkout: a
  relative reference is joined to the repository root; an absolute one is used as is if it exists,
  otherwise re-rooted by stripping the recorded repository root (``ORIGINAL_ROOT``) or, failing that, by
  locating the ``results/`` (or ``data/``, ``bench/``) component;
* :func:`portable` turns a path into a repository-relative POSIX reference;
* :func:`portable_json` returns a copy of a JSON value with every embedded absolute repository path made
  repository-relative (used for the portable export, never on the raw evidence).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

ORIGINAL_ROOT = "/home/user/patchwarden"
ANCHORS = ("results", "data", "bench", "examples", "src", "docs", "vendor")


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent.parent


def _rel_from_anchor(p: str) -> str | None:
    parts = Path(p).parts
    for i, part in enumerate(parts):
        if part in ANCHORS:
            return Path(*parts[i:]).as_posix()
    return None


def portable(path: str | Path | None, original_root: str = ORIGINAL_ROOT) -> str | None:
    """Repository-relative POSIX reference for a recorded path (``None`` stays ``None``)."""
    if path is None:
        return None
    s = str(path)
    for root in (original_root.rstrip("/"), str(repo_root())):
        if s == root:
            return "."
        if s.startswith(root + "/"):
            return s[len(root) + 1:]
    if not Path(s).is_absolute():
        return Path(s).as_posix()
    return _rel_from_anchor(s) or s


def resolve(ref: str | Path | None, root: str | Path | None = None,
            original_root: str = ORIGINAL_ROOT) -> Path | None:
    """A path that exists in the current checkout for a recorded reference (or the best candidate)."""
    if ref is None:
        return None
    import os

    forced = os.environ.get("patchwarden_RESOLVE_ROOT")  # verification: never read outside this checkout
    root = Path(forced) if forced else (Path(root) if root is not None else repo_root())
    p = Path(str(ref))
    if not p.is_absolute():
        return root / p
    if p.exists() and not forced:
        return p
    rel = portable(p, original_root)
    if rel and not Path(rel).is_absolute():
        return root / rel
    return p


def portable_json(value: Any, original_root: str = ORIGINAL_ROOT) -> Any:
    """Copy of a JSON value with every string that is an absolute repository path made relative."""
    roots = tuple(r.rstrip("/") + "/" for r in {original_root, str(repo_root())})
    if isinstance(value, dict):
        return {k: portable_json(v, original_root) for k, v in value.items()}
    if isinstance(value, list):
        return [portable_json(v, original_root) for v in value]
    if isinstance(value, str) and value.startswith(roots):
        return portable(value, original_root)
    return value
