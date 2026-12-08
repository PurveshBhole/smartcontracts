"""Phase 3.1 end-to-end (real Slither / Halmos / Foundry / Anvil): hard per-contract budgets, semantic
exploration, and protocol-v2 scoring on a controlled DEV pair."""

from __future__ import annotations

import re

import pytest

from patchwarden.bench.codemap import build_codemap
from patchwarden.bench.findings import from_patchwarden_discovery
from patchwarden.bench.score import automatic_cell_v2
from patchwarden.discovery.run import run_discovery
from tests.conftest import have_tools

pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")


@pytest.fixture(scope="module")
def ingested(cfg):
    from patchwarden.datasets.registry import get_adapter

    get_adapter("phase2-examples", cfg).ingest(cfg.tasks_dir)
    return True


def _task(cfg, ex):
    from patchwarden.datasets.registry import resolve_task

    return resolve_task(cfg, f"phase2-examples:{ex}")


def test_hard_time_limit_is_respected_live(cfg, ingested, tmp_path):
    d = run_discovery(cfg, "phase2-examples:counter-overflow-vulnerable", out_dir=tmp_path, time_limit_s=6,
                      exploration="deterministic")
    b = d["summary"]["budget"]
    assert b["mode"] == "hard" and b["time_limit_s"] == 6
    assert b["wall_s"] <= 6 + 2.0, b  # only in-process analysis may overrun, and only slightly
    c = b["candidates"]
    assert c["completed"] + c["timed_out"] + c["not_run"] == c["checkable"]


def test_semantic_exploration_confirms_the_overflow_and_scores_a_root_cause_tp(cfg, ingested, tmp_path):
    d = run_discovery(cfg, "phase2-examples:counter-overflow-vulnerable", out_dir=tmp_path, time_limit_s=240,
                      exploration="semantic")
    x = d["exploration"]
    assert x["strategy"] == "semantic" and x["first_confirmed_violation_s"] is not None
    nw = next(r for r in d["records"] if r["template"] == "no_wraparound")
    assert nw["conclusion"] == "confirmed_violation_inferred_hypothesis" and nw["replay"]["status"] == "CONFIRMED"
    tdir = _task(cfg, "counter-overflow-vulnerable")
    text = (tdir / "detector" / "Target.sol").read_text().splitlines()
    line = next(i + 1 for i, ln in enumerate(text) if re.search(r"total\s*\+=", ln))
    codemap = build_codemap(cfg, tdir.name)
    f = from_patchwarden_discovery(d, codemap, "cv", tdir.name, "new")
    label = {"case_id": "cv", "task_id": tdir.name, "label": "vulnerable", "category": "arithmetic", "lines": [line]}
    auto = automatic_cell_v2(label, f, codemap, {"arithmetic"})
    assert auto["cell"] == "TP" and auto["reason_code"] == "root_cause_match"


def test_corrected_pair_is_a_negative_verification_not_a_vacuous_tn(cfg, ingested, tmp_path):
    d = run_discovery(cfg, "phase2-examples:counter-overflow-corrected", out_dir=tmp_path, time_limit_s=240,
                      exploration="semantic")
    tdir = _task(cfg, "counter-overflow-corrected")
    f = from_patchwarden_discovery(d, build_codemap(cfg, tdir.name), "cc", tdir.name, "new")
    assert not [x for x in f["findings"] if x["claim"] == "finding"]  # no false alarm
    label = {"case_id": "cc", "task_id": tdir.name, "label": "benign", "category": None, "families": ["arithmetic"],
             "scope_required": False}
    auto = automatic_cell_v2(label, f, None, {"arithmetic"})
    # either every relevant check held (TN with negative verification) or the case is UNKNOWN: never a
    # TN without a held check
    assert (auto["cell"] == "TN" and auto["check_breakdown"]["negative_verifications"] >= 1) or \
        auto["cell"] == "UNKNOWN"
