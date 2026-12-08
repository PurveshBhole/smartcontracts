"""Phase 6.1, Task 7: integrity of the saved pilot rerun, and the gated held-out split of the pilot script.

* every record is filed under its case and names that case (a tool's own result, which only knows the blind input
  id, never overwrites the record's identity; regression for the first repair stage);
* every tool received the blind input only;
* every patch was judged by the case's frozen oracle, with the same obligations for every tool;
* the pilot script refuses the final held-out split while the readiness gate is not met."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from patchwarden.bench.phase61 import oracle as O

ROOT = Path(__file__).resolve().parents[2]
PILOT = ROOT / "results" / "phase6_1" / "pilot"
OR = ROOT / "bench" / "phase6_1" / "oracles"
pytestmark = pytest.mark.skipif(not (PILOT / "pilot_report.json").is_file(), reason="Phase 6.1 pilot not run")
BLIND_FIELDS = {"blind_id", "files", "entry_file", "compiler", "contract_candidates"}


def _records(kind):
    return [(p, json.loads(p.read_text())) for p in sorted((PILOT / kind).glob("*/*.json"))]


def test_every_record_is_filed_under_the_case_it_names_and_received_the_blind_input_only():
    recs = _records("detection") + _records("repair")
    assert len(recs) > 100
    for p, r in recs:
        assert r["case_id"] == p.stem == r.get("case_id"), p
        assert r["tool"] == p.parent.name, p
        assert set(r["inputs_given"]) == BLIND_FIELDS, p
        assert r["inputs_given"]["blind_id"].startswith("in-"), p
        if r.get("tool_case_ref"):  # the tool's own id for the case is the blind id, never the case id
            assert r["tool_case_ref"] == r["inputs_given"]["blind_id"], p
        if r.get("findings_record"):
            assert r["findings_record"]["case_id"] == r["inputs_given"]["blind_id"], p


def test_every_patch_was_judged_by_the_frozen_oracle_of_its_case_with_the_same_obligations():
    frozen = json.loads((OR / "FREEZE.json").read_text())["oracles"]
    judged = 0
    for p, r in _records("repair"):
        if r.get("outcome") != "PATCHED":
            continue
        assert r["patched_file"].endswith(f"/{p.stem}.sol")
        if p.stem not in frozen:
            assert r["oracle_label"] is None and "unavailable" in r["oracle_verification"]
            continue
        v = json.loads((ROOT / r["oracle_verification"]).read_text())
        assert v["case_id"] == p.stem and v["oracle_sha256"] == frozen[p.stem]
        assert v["oracle_sha256"] == O.oracle_sha(O.load_oracle(OR / p.stem))  # still the frozen oracle
        assert v["patched_sha256"] == r["patched_sha256"] and v["provenance"] == f"baseline:{r['tool']}"
        assert set(v["obligations"]) == set(O.OBLIGATIONS)
        assert v["classification"]["label"] == r["oracle_label"]
        assert not v["classification"]["verified_correct_repair"]  # no requirement is independently reviewed yet
        judged += 1
    assert judged >= 1


def test_the_report_rows_use_case_ids():
    rep = json.loads((PILOT / "pilot_report.json").read_text())
    cases = set(rep["pilot_cases"])
    assert {r["case_id"] for r in rep["repair_rows"]} <= cases
    assert {r["case_id"] for r in rep["detection_cells"]} <= cases


@pytest.mark.skipif(not (ROOT / "bench" / "phase6_1" / "evaluation_index.v1.json").is_file(),
                    reason="Phase 6.1 records not present")
def test_the_pilot_script_refuses_the_final_held_out_split_while_the_gate_is_unmet(tmp_path):
    out = ROOT / "results" / "phase6_1" / "final_heldout"
    existed = out.exists()
    env = {**os.environ, "patchwarden_P61_WORK": str(tmp_path / "work")}
    for extra in (["--confirm-final"], []):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "phase61_pilot.py"), "detect", "--split",
                            "final_heldout", "--tools", "slither", *extra], capture_output=True, text=True,
                           timeout=600, env=env)
        assert r.returncode != 0
        assert "refusing to start the final held-out run" in r.stderr, r.stderr[-500:]
    assert out.exists() == existed and not (tmp_path / "work").exists()
