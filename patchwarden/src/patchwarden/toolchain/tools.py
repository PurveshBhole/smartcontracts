"""Locate external tools and record their versions."""

from __future__ import annotations

import os
import re
import shutil
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from patchwarden.config import Config
from patchwarden.errors import ToolUnavailableError
from patchwarden.util import proc


@dataclass
class ToolInfo:
    name: str
    path: str | None
    version: str | None
    available: bool
    detail: str = ""

    def as_dict(self) -> dict:
        return {"name": self.name, "path": self.path, "version": self.version, "available": self.available,
                "detail": self.detail}


def _venv_bin() -> Path:
    return Path(sys.executable).parent


def which(name: str, cfg: Config | None = None) -> str | None:
    """Find an executable: configured name -> PATH -> active venv -> Foundry fallback dir."""
    configured = cfg.get(f"tools.{name}", name) if cfg else name
    found = shutil.which(configured)
    if found:
        return found
    candidate = _venv_bin() / configured
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    fallback = os.path.expanduser(cfg.get("tools.foundry_bin_fallback", "~/.foundry/bin")) if cfg else os.path.expanduser("~/.foundry/bin")
    candidate = Path(fallback) / configured
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    return None


def require(name: str, cfg: Config | None = None) -> str:
    path = which(name, cfg)
    if not path:
        raise ToolUnavailableError(name, "not found on PATH, in the active virtualenv or in the Foundry bin directory; "
                                         "see README 'Installation' (scripts/setup_env.sh)")
    return path


def _first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""


@lru_cache(maxsize=None)
def _version_of(path: str, args: tuple[str, ...]) -> str | None:
    try:
        res = proc.run([path, *args], timeout=60)
    except OSError:
        return None
    text = (res.stdout or "") + "\n" + (res.stderr or "")
    return _first_line(text) or None


def tool_info(name: str, cfg: Config | None = None) -> ToolInfo:
    path = which(name, cfg)
    if not path:
        return ToolInfo(name, None, None, False, "not found")
    version_args = {"z3": ("--version",), "node": ("--version",), "npm": ("--version",)}.get(name, ("--version",))
    ver = _version_of(path, version_args)
    return ToolInfo(name, path, ver, ver is not None, "" if ver else "version query failed")


def python_package_version(dist: str) -> str | None:
    try:
        from importlib.metadata import version

        return version(dist)
    except Exception:
        return None


def collect_tool_versions(cfg: Config | None = None) -> dict:
    """Versions of every external component patchwarden may use (for provenance)."""
    tools = {}
    for name in ("forge", "anvil", "cast", "halmos", "z3", "node", "npm", "git"):
        info = tool_info(name, cfg)
        tools[name] = info.as_dict()
    forge = tools.get("forge", {})
    if forge.get("version"):
        m = re.search(r"Version:\s*(\S+)", forge["version"]) or re.search(r"forge\s+(\S+)", forge["version"])
        forge["semver"] = m.group(1) if m else forge["version"]
    packages = {d: python_package_version(d) for d in (
        "slither-analyzer", "crytic-compile", "halmos", "z3-solver", "solc-select", "pydantic", "eth-abi")}
    return {
        "python": sys.version.split()[0],
        "python_executable": sys.executable,
        "tools": tools,
        "python_packages": packages,
    }
