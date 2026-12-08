"""Configuration loading.

The configuration is a TOML file (default: ``patchwarden.toml`` at the repository root).
Values can be overridden with environment variables of the form
``patchwarden__SECTION__KEY=value`` (double underscores separate levels).
"""

from __future__ import annotations

import copy
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from patchwarden.errors import ConfigError

ENV_PREFIX = "patchwarden__"


def find_repo_root(start: Path | None = None) -> Path:
    """Walk upwards from ``start`` (or this file) looking for ``patchwarden.toml``."""
    candidates = []
    if start is not None:
        candidates.append(Path(start).resolve())
    env_root = os.environ.get("patchwarden_ROOT")
    if env_root:
        candidates.insert(0, Path(env_root).resolve())
    candidates.append(Path.cwd().resolve())
    candidates.append(Path(__file__).resolve().parent)
    for base in candidates:
        for p in [base, *base.parents]:
            if (p / "patchwarden.toml").is_file():
                return p
    raise ConfigError("could not locate patchwarden.toml (set patchwarden_ROOT or run from the repository)")


def _coerce(value: str) -> Any:
    low = value.lower()
    if low in ("true", "false"):
        return low == "true"
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def _apply_env_overrides(data: dict[str, Any]) -> dict[str, Any]:
    """``patchwarden__SYMBOLIC__LOOP=5`` sets ``data["symbolic"]["loop"] = 5``."""
    out = copy.deepcopy(data)
    for key, raw in os.environ.items():
        if not key.startswith(ENV_PREFIX):
            continue
        parts = [p.lower() for p in key[len(ENV_PREFIX):].split("__") if p]
        if not parts:
            continue
        cursor = out
        for part in parts[:-1]:
            cursor = cursor.setdefault(part, {})
        cursor[parts[-1]] = _coerce(raw)
    return out


@dataclass
class Config:
    root: Path
    data: dict[str, Any] = field(default_factory=dict)
    source: Path | None = None

    # ---- generic access -------------------------------------------------
    def get(self, dotted: str, default: Any = None) -> Any:
        cursor: Any = self.data
        for part in dotted.split("."):
            if not isinstance(cursor, dict) or part not in cursor:
                return default
            cursor = cursor[part]
        return cursor

    def require(self, dotted: str) -> Any:
        sentinel = object()
        value = self.get(dotted, sentinel)
        if value is sentinel:
            raise ConfigError(f"missing configuration value: {dotted}")
        return value

    def path(self, dotted: str) -> Path:
        value = Path(os.path.expanduser(str(self.require(dotted))))
        return value if value.is_absolute() else (self.root / value)

    # ---- convenience ----------------------------------------------------
    @property
    def datasets_dir(self) -> Path:
        return self.path("paths.datasets_dir")

    @property
    def tasks_dir(self) -> Path:
        return self.path("paths.tasks_dir")

    @property
    def runs_dir(self) -> Path:
        return self.path("paths.runs_dir")

    @property
    def workspaces_dir(self) -> Path:
        return self.path("paths.workspaces_dir")

    @property
    def vendor_dir(self) -> Path:
        return self.path("paths.vendor_dir")

    @property
    def cache_dir(self) -> Path:
        return self.path("paths.cache_dir")

    def dataset_dir(self, name: str) -> Path:
        section = self.get(f"datasets.{name}")
        if not isinstance(section, dict):
            raise ConfigError(f"unknown dataset in configuration: {name}")
        if "path" in section:
            p = Path(os.path.expanduser(section["path"]))
            return p if p.is_absolute() else self.root / p
        return self.datasets_dir / section.get("local_dir", name)

    def snapshot(self) -> dict[str, Any]:
        """A JSON-serialisable copy of the effective configuration (for provenance)."""
        return {"source": str(self.source) if self.source else None, "values": copy.deepcopy(self.data)}


def load_config(path: str | Path | None = None, root: Path | None = None) -> Config:
    if path is not None:
        cfg_path = Path(path).resolve()
        repo_root = root or cfg_path.parent
    else:
        repo_root = root or find_repo_root()
        cfg_path = repo_root / "patchwarden.toml"
    if not cfg_path.is_file():
        raise ConfigError(f"configuration file not found: {cfg_path}")
    with cfg_path.open("rb") as fh:
        try:
            data = tomllib.load(fh)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"invalid TOML in {cfg_path}: {exc}") from exc
    return Config(root=repo_root, data=_apply_env_overrides(data), source=cfg_path)
