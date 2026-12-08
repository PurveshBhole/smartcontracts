"""Provenance records attached to every result file.

Each record captures tool versions, dataset revisions, vendored-library commits, the
effective configuration and the host platform, so that results can be reproduced.
"""

from __future__ import annotations

import platform
import time
import uuid
from pathlib import Path

from patchwarden import __version__
from patchwarden.config import Config
from patchwarden.toolchain.tools import collect_tool_versions
from patchwarden.util import proc


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def new_run_id(kind: str) -> str:
    return f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{kind}-{uuid.uuid4().hex[:6]}"


def git_revision(path: Path) -> dict:
    if not (path / ".git").exists():
        return {"path": str(path), "revision": None, "dirty": None}
    rev = proc.run(["git", "-C", str(path), "rev-parse", "HEAD"], timeout=30)
    status = proc.run(["git", "-C", str(path), "status", "--porcelain", "--untracked-files=no"], timeout=60)
    return {
        "path": str(path),
        "revision": rev.stdout.strip() if rev.ok else None,
        "dirty": bool(status.stdout.strip()) if status.ok else None,
    }


_TOOL_VERSION_CACHE: dict[int, dict] = {}


def tool_versions(cfg: Config) -> dict:
    """Tool versions are queried once per Config object (subprocess calls are slow)."""
    key = id(cfg)
    if key not in _TOOL_VERSION_CACHE:
        _TOOL_VERSION_CACHE[key] = collect_tool_versions(cfg)
    return _TOOL_VERSION_CACHE[key]


def dataset_revisions(cfg: Config) -> dict:
    out = {}
    for name, section in (cfg.get("datasets") or {}).items():
        if not isinstance(section, dict):
            continue
        try:
            d = cfg.dataset_dir(name)
        except Exception:
            continue
        rec = git_revision(d) if d.exists() else {"path": str(d), "revision": None, "dirty": None}
        rec["pinned_revision"] = section.get("revision")
        rec["url"] = section.get("url")
        if rec.get("revision") and rec.get("pinned_revision"):
            rec["matches_pin"] = rec["revision"] == rec["pinned_revision"]
        out[name] = rec
    return out


def vendor_revisions(cfg: Config) -> dict:
    out = {}
    for name in ("forge-std", "halmos-cheatcodes"):
        d = cfg.vendor_dir / name
        out[name] = git_revision(d) if d.exists() else {"path": str(d), "revision": None}
    return out


def provenance(cfg: Config, extra: dict | None = None) -> dict:
    rec = {
        "patchwarden_version": __version__,
        "created_utc": utc_now(),
        "host": {"platform": platform.platform(), "machine": platform.machine(), "python": platform.python_version()},
        "tool_versions": tool_versions(cfg),
        "dataset_revisions": dataset_revisions(cfg),
        "vendor_revisions": vendor_revisions(cfg),
        "config": cfg.snapshot(),
    }
    if extra:
        rec.update(extra)
    return rec
