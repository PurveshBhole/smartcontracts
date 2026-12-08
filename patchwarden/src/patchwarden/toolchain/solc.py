"""Solidity compiler management via solc-select (official soliditylang.org binaries,
checksum-verified by solc-select)."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path

from patchwarden.errors import ToolUnavailableError
from patchwarden.logging_utils import get_logger
from patchwarden.toolchain.pragma import Version, select_version
from patchwarden.util.hashing import sha256_file

log = get_logger("solc")


@dataclass
class SolcBinary:
    version: str
    path: Path
    sha256: str

    def as_dict(self) -> dict:
        return {"version": self.version, "path": str(self.path), "sha256": self.sha256}


def _solc_select():
    try:
        import solc_select.solc_select as ss  # type: ignore

        return ss
    except Exception as exc:  # pragma: no cover - import failure is environment specific
        raise ToolUnavailableError("solc-select", f"python package not importable: {exc}") from exc


def available_versions(cache_dir: Path | None = None, max_age_s: int = 7 * 24 * 3600) -> list[str]:
    """Versions installable on this platform (cached list from binaries.soliditylang.org)."""
    cache = cache_dir / "solc-available-versions.json" if cache_dir else None
    if cache and cache.is_file() and time.time() - cache.stat().st_mtime < max_age_s:
        try:
            return json.loads(cache.read_text())
        except json.JSONDecodeError:
            pass
    ss = _solc_select()
    try:
        versions = sorted(ss.get_available_versions().keys(), key=Version.parse)
    except Exception as exc:
        installed = installed_versions()
        if installed:
            log.warning("could not fetch the solc release list (%s); falling back to installed versions", exc)
            return installed
        raise ToolUnavailableError("solc", f"cannot list available compiler versions: {exc}") from exc
    if cache:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(versions))
    return versions


def installed_versions() -> list[str]:
    ss = _solc_select()
    try:
        return sorted(ss.installed_versions(), key=Version.parse)
    except Exception:
        return []


def ensure_solc(version: str) -> SolcBinary:
    """Install (if needed) and return the solc binary for an exact version."""
    ss = _solc_select()
    path = Path(ss.artifact_path(version))
    if not path.is_file():
        log.info("installing solc %s via solc-select", version)
        ok = ss.install_artifacts([version], silent=True)
        if not ok or not path.is_file():
            raise ToolUnavailableError("solc", f"failed to install solc {version} via solc-select")
    return SolcBinary(version=version, path=path, sha256=sha256_file(path))


def resolve_version(constraints: list[str], preferred: list[str] | None = None,
                    cache_dir: Path | None = None) -> tuple[Version, str]:
    """Pick a compiler version.

    1. If ``preferred`` (e.g. versions configured in the dataset's own build config) contains
       a version satisfying all constraints, use the highest such version.
    2. Otherwise use the highest released version satisfying all constraints.

    Returns (version, rule-description).
    """
    if not constraints:
        raise ToolUnavailableError("solc", "no pragma constraints available to select a compiler version")
    if preferred:
        v = select_version(constraints, preferred)
        if v is not None:
            return v, f"highest version from dataset build configuration {sorted(preferred, key=Version.parse)} satisfying {constraints}"
    v = select_version(constraints, available_versions(cache_dir))
    if v is None:
        raise ToolUnavailableError("solc", f"no released solc version satisfies {constraints}")
    return v, f"highest released solc version satisfying {constraints}"
