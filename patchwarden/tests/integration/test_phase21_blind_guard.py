"""Phase 2.1, task 7: blind discovery never reads benchmark or author ground truth.

Every file open in the discovery process is intercepted while ``run_discovery`` runs; opening a
``ground_truth.json`` or ``ground_truth_index.json`` (labels, annotations, vulnerable lines) fails
the test. The task is addressed by its opaque id, so not even the alias index is needed. External
tools (slither's compiler, halmos, forge, anvil) only receive the sanitized detector view."""

from __future__ import annotations

import builtins
import io
import pathlib

import pytest

from patchwarden.datasets.registry import resolve_task
from patchwarden.discovery.run import run_discovery
from tests.conftest import have_tools

pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")

FORBIDDEN = ("ground_truth.json", "ground_truth_index.json")


def test_blind_discovery_opens_no_ground_truth(cfg, tmp_path, monkeypatch):
    from patchwarden.datasets.registry import get_adapter

    get_adapter("phase2-examples", cfg).ingest(cfg.tasks_dir)
    task_id = resolve_task(cfg, "phase2-examples:check-in-registry").name  # opaque id, resolved before the guard
    opened: list[str] = []
    real_open, real_io_open, real_path_open = builtins.open, io.open, pathlib.Path.open

    def check(path):
        name = str(path)
        opened.append(name)
        if name.endswith(FORBIDDEN):
            raise AssertionError(f"blind discovery opened {name}")

    def guarded_open(file, *a, **kw):
        if isinstance(file, (str, pathlib.PurePath)):
            check(file)
        return real_open(file, *a, **kw)

    def guarded_io_open(file, *a, **kw):
        if isinstance(file, (str, pathlib.PurePath)):
            check(file)
        return real_io_open(file, *a, **kw)

    def guarded_path_open(self, *a, **kw):
        check(self)
        return real_path_open(self, *a, **kw)

    monkeypatch.setattr(builtins, "open", guarded_open)
    monkeypatch.setattr(io, "open", guarded_io_open)
    monkeypatch.setattr(pathlib.Path, "open", guarded_path_open)
    # the guard is live: an evaluation-side read is refused ...
    from patchwarden.util.jsonio import read_json

    with pytest.raises(AssertionError, match="ground_truth.json"):
        read_json(resolve_task(cfg, task_id) / "ground_truth.json")
    opened.clear()
    # ... and blind discovery never attempts one
    d = run_discovery(cfg, task_id, out_dir=tmp_path)
    monkeypatch.undo()

    assert opened, "the guard intercepted nothing"
    assert not [p for p in opened if p.endswith(FORBIDDEN)]
    assert d["mode"] == "blind" and d["guidance_attached"] is False
    # the run went through verification and replay, so the guard covered the whole pipeline
    assert any(r.get("replay") and r["replay"].get("status") == "CONFIRMED" for r in d["records"])
