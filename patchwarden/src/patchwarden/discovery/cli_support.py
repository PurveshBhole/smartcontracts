"""Thin pipeline helpers for the Phase 2 CLI commands."""

from __future__ import annotations

from pathlib import Path

from patchwarden.analysis.sdg import build_sdg, write_sdg
from patchwarden.config import Config
from patchwarden.datasets.registry import resolve_task
from patchwarden.errors import PatchWardenError


def run_sdg(cfg: Config, task_ref: str, mode: str = "blind", file: str | None = None,
            contract_name: str | None = None, out_dir: Path | None = None) -> dict:
    from patchwarden.pipeline import RunContext, _open_view, _pick_contract, slither_analyze

    rc = RunContext.create(cfg, "sdg", out_dir)
    view = _open_view(cfg, resolve_task(cfg, task_ref), mode)
    record, facts = slither_analyze(cfg, view, file)
    if record.get("status") != "OK":
        raise PatchWardenError(f"analysis failed: {record.get('status')}")
    sdg = build_sdg(_pick_contract(facts, view, contract_name))
    sdg["task_id"] = view.task_id
    write_sdg(sdg, rc.run_dir / "sdg.json")
    sdg["_path"] = str(rc.run_dir / "sdg.json")
    return sdg
