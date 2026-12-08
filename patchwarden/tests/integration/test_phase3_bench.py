"""Phase 3 end-to-end: the arithmetic template finds and confirms a real overflow, and the
root-cause bench pipeline scores it a true positive; the corrected variant is a clean negative."""

from __future__ import annotations

from pathlib import Path

import pytest

from patchwarden.bench.codemap import build_codemap
from patchwarden.bench.findings import from_patchwarden_discovery
from patchwarden.bench.score import automatic_cell
from patchwarden.discovery.run import run_discovery
from tests.conftest import have_tools

pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")


@pytest.fixture(scope="module")
def ingested(cfg):
    from patchwarden.datasets.registry import get_adapter

    get_adapter("phase2-examples", cfg).ingest(cfg.tasks_dir)
    return True


def _run(cfg, ex, tmp):
    from patchwarden.datasets.registry import resolve_task

    d = run_discovery(cfg, f"phase2-examples:{ex}", out_dir=tmp, time_limit_s=400)
    return d, resolve_task(cfg, f"phase2-examples:{ex}").name


def test_arithmetic_overflow_is_found_confirmed_and_root_cause_matched(cfg, ingested, tmp_path):
    d, task_id = _run(cfg, "counter-overflow-vulnerable", tmp_path / "v")
    nw = [r for r in d["records"] if r["template"] == "no_wraparound"]
    assert nw and nw[0]["conclusion"] == "confirmed_violation_inferred_hypothesis"
    assert nw[0]["verification"]["status"] == "VIOLATED" and nw[0]["replay"]["status"] == "CONFIRMED"
    assert [s["function"] for s in nw[0]["witness"]["steps"]] == ["add(uint256)", "add(uint256)"]
    codemap = build_codemap(cfg, task_id)
    findings = from_patchwarden_discovery(d, codemap, "counter-v", task_id, "new")
    f = next(x for x in findings["findings"] if x["family"] == "arithmetic")
    assert any(s["role"] == "direct" for s in f["sites"])  # the += site is located
    # the labeled line is the unchecked increment (total += x); the finding is a root-cause TP
    import re

    from patchwarden.datasets.registry import resolve_task
    text = (resolve_task(cfg, f"phase2-examples:counter-overflow-vulnerable") / "detector" / "Target.sol").read_text().splitlines()
    inc_line = next(i + 1 for i, ln in enumerate(text) if re.search(r"total\s*\+=", ln))
    label = {"case_id": "counter-v", "task_id": task_id, "label": "vulnerable", "category": "arithmetic",
             "lines": [inc_line]}
    auto = automatic_cell(label, findings, codemap, {"arithmetic"})
    assert auto["cell"] == "TP" and "root cause" in auto["reason"]
    # an arithmetic finding must NOT match an unrelated access_control label on the same function
    ac = automatic_cell({**label, "category": "access_control"}, findings, codemap, {"access_control", "arithmetic"})
    assert ac["cell"] in ("FN", "UNKNOWN") and ac["cell"] != "TP"


def test_corrected_overflow_is_a_clean_negative(cfg, ingested, tmp_path):
    d, task_id = _run(cfg, "counter-overflow-corrected", tmp_path / "c")
    nw = [r for r in d["records"] if r["template"] == "no_wraparound"]
    assert nw and nw[0]["conclusion"] == "holds_within_bounds"
    codemap = build_codemap(cfg, task_id)
    findings = from_patchwarden_discovery(d, codemap, "counter-c", task_id, "new")
    assert not [x for x in findings["findings"] if x["claim"] == "finding"]  # no false alarm
    label = {"case_id": "counter-c", "task_id": task_id, "label": "benign", "families": ["arithmetic"],
             "scope_required": False}
    assert automatic_cell(label, findings, codemap, {"arithmetic"})["cell"] == "TN"
