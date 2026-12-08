"""Isolated repair workspaces.

Every analysis of a source text (the original contract, or a patched candidate) runs on a *synthetic task
directory* created inside the repair run directory. It contains the text as the detector-visible source and
as the replay source, the original task's manifest (compiler settings, deployment candidates) with updated
hashes, and nothing else: no ground truth, no guidance, no labels. The dataset's own files are never
written.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from patchwarden.config import Config
from patchwarden.util.jsonio import read_json, write_json


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_synthetic_task(cfg: Config, base: Path, task_id: str, source_file: str, text: str) -> Path:
    """Create ``<base>/task`` holding ``text`` (see module docstring) and return it."""
    from patchwarden.datasets.registry import resolve_task

    src_task = resolve_task(cfg, task_id)
    td = Path(base).resolve() / "task"
    (td / "detector").mkdir(parents=True, exist_ok=True)
    (td / "original").mkdir(parents=True, exist_ok=True)
    (td / "detector" / source_file).write_text(text, encoding="utf-8")
    (td / "original" / source_file).write_text(text, encoding="utf-8")
    manifest = read_json(src_task / "task.json")
    lines = text.count("\n") + (0 if text.endswith("\n") else 1)
    ds = manifest["detector_source"]
    ds["files"] = [{"path": source_file, "sha256": _sha(text), "lines": lines}]
    ds["entry_file"] = source_file
    manifest["has_guidance"] = False
    write_json(td / "task.json", manifest)
    write_json(td / "original.json", {"schema": "patchwarden.original_sources/1", "task_id": manifest["task_id"],
                                      "location": "task_dir", "root": "original",
                                      "files": [{"path": source_file, "sha256": _sha(text), "lines": lines}],
                                      "entry_file": source_file, "detector_path_map": {source_file: source_file}})
    return td


def analyze_text(cfg: Config, base: Path, task_id: str, source_file: str, text: str, contract_name: str | None):
    """(ContractFacts, SDG dict, view, task_dir) for ``text``, analysed exactly like discovery does."""
    from patchwarden.analysis.sdg import build_sdg
    from patchwarden.datasets.manifest import load_detector_view
    from patchwarden.errors import PatchWardenError
    from patchwarden.pipeline import select_target, slither_analyze

    td = write_synthetic_task(cfg, base, task_id, source_file, text)
    view = load_detector_view(td, "blind")
    record, facts = slither_analyze(cfg, view, None)
    if record.get("status") != "OK":
        raise PatchWardenError(f"analysis failed: {record.get('status')}: {str(record.get('error') or '')[:500]}")
    contract, _sel = select_target(facts, view, contract_name)
    return contract, build_sdg(contract), view, td
