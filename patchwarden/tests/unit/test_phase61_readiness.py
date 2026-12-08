"""Phase 6.1, Task 7: the readiness gate refuses the final held-out run until every protocol and independent
evaluation obligation is met, and fails closed on any missing, unsigned or tampered record."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from patchwarden.bench.phase61 import blind as B
from patchwarden.bench.phase61 import materialize as M
from patchwarden.bench.phase61 import oracle as O
from patchwarden.bench.phase61 import readiness as R
from patchwarden.discovery.run import rules_hash

ROOT = Path(__file__).resolve().parents[2]
ORACLE = ROOT / "bench" / "phase6_1" / "oracles" / "p2x-9fe31be514"
CID = "sbh-0123456789"
SRC = "pragma solidity 0.8.28;\ncontract Vault {\n    uint256 public total;\n    function add(uint256 x) public {\n" \
      "        total += x;\n    }\n}\n"


def _wj(p: Path, d) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(d))


def _rj(p: Path):
    return json.loads(p.read_text())


def _root(tmp_path: Path) -> Path:
    """A complete record set: one held-out, repair-eligible case with a verified blind input and a frozen, clean,
    independently reviewed oracle; confirmed screening; a complete pilot review; the SLM arms left out by a signed
    researcher decision."""
    root = tmp_path / "root"
    rec = {"case_id": CID, "blind_id": M.blind_id(CID), "kind": "single_file",
           "files": [{"path": "Target.sol", "sha256": M.sha256_text(SRC)}], "entry_file": "Target.sol",
           "compiler": {"version": "0.8.28", "optimizer": False, "optimizer_runs": 200, "evm_version": "shanghai"},
           "contract_candidates": ["Vault"], "status": "VERIFIED"}
    mat = root / "data" / "materialized" / "phase6_1"
    mat.mkdir(parents=True)
    M.write_case(mat, rec, {"Target.sol": SRC.encode()})
    b61 = root / "bench" / "phase6_1"
    _wj(b61 / "detector_inputs.v1.json", B.project({"cases": {CID: rec}}))
    _wj(b61 / "evaluation_index.v1.json", {"cases": {CID: {"blind_id": rec["blind_id"], "materialized": True,
                                                            "split": "final_heldout", "subset": "fresh_sbh",
                                                            "repair_eligible": True}}})
    _wj(root / "results" / "phase3_1" / "freeze_record.json", {"new": {"rules_hash": rules_hash()}})
    od = b61 / "oracles" / CID
    shutil.copytree(ORACLE, od)
    o = _rj(od / "oracle.json")
    o["case_id"] = CID
    o["review"]["reviews"] = [{"reviewer": "E1", "decision": "valid"}, {"reviewer": "E2", "decision": "valid"}]
    _wj(od / "oracle.json", o)
    sha = O.oracle_sha(O.load_oracle(od))
    _wj(b61 / "oracles" / "FREEZE.json", {"oracles": {CID: sha}})
    _wj(root / "results" / "phase6_1" / "oracles" / "validation.json",
        {"oracles": {CID: {"oracle_sha256": sha, "clean": True}}})
    _wj(b61 / "screening" / "forge_curated.v1.json",
        {"projects": [{"case_id": "frg-x", "subset": "fresh_forge", "reconstructible": {"source_level": True},
                       "findings": [{"id": "0", "genuine_in_scope_candidate": True},
                                    {"id": "1", "genuine_in_scope_candidate": False}]}]})
    _wj(b61 / "screening" / "evmbench.v1.json", {"projects": []})
    _wj(root / R.CONFIRMATIONS, {"findings": {"frg-x:0": {"reviews": [{"evaluator": "E1", "decision": "genuine"},
                                                                      {"evaluator": "E2", "decision": "genuine"}]}}})
    _wj(root / "results" / "phase6_1" / "adjudication" / "status.json", {"counts": {"root_cause_match": {"agreed": 2}}})
    _wj(root / R.SLM_DECISION, {"decided_by": "the researcher", "decision": "exclude_slm_arms",
                                "reason": "no installed model"})
    return root


def test_a_complete_record_set_is_ready(tmp_path):
    g = R.gate(_root(tmp_path))
    assert g["ready"] and g["unmet"] == [], g["obligations"]
    assert R.require_ready(_root(tmp_path / "again"), confirm=True)["ready"]
    with pytest.raises(SystemExit, match="--confirm-final"):  # never started by accident
        R.require_ready(_root(tmp_path / "third"), confirm=False)


def _edit_json(path, fn):
    d = _rj(path)
    fn(d)
    _wj(path, d)


MUTATIONS = {
    "detector_frozen": lambda r: _wj(r / "results/phase3_1/freeze_record.json", {"new": {"rules_hash": "0" * 16}}),
    "oracles_unchanged": lambda r: (r / "bench/phase6_1/oracles" / CID / "Security.t.sol").write_text(
        (r / "bench/phase6_1/oracles" / CID / "Security.t.sol").read_text() + "\n// adjusted after a patch\n"),
    "blind_projection": lambda r: _edit_json(r / "bench/phase6_1/detector_inputs.v1.json",
                                             lambda d: d["inputs"][next(iter(d["inputs"]))].update(label="vulnerable")),
    "heldout_inputs": lambda r: (r / "data/materialized/phase6_1" / M.blind_id(CID) / "src" / "Target.sol").write_text(
        SRC.replace("total += x", "total += x + 0")),
    "heldout_projects_buildable": lambda r: _edit_json(r / "bench/phase6_1/screening/forge_curated.v1.json",
                                                       lambda d: d["projects"][0]["reconstructible"].update(
                                                           source_level=False)),
    "heldout_repair_oracles": lambda r: _edit_json(r / "results/phase6_1/oracles/validation.json",
                                                   lambda d: d["oracles"][CID].update(clean=False)),
    "oracle_requirements_reviewed": lambda r: _edit_json(r / "bench/phase6_1/oracles" / CID / "oracle.json",
                                                         lambda d: d["review"]["reviews"].pop()),
    "screening_confirmed": lambda r: _edit_json(r / R.CONFIRMATIONS,
                                                lambda d: d["findings"]["frg-x:0"]["reviews"][1].update(
                                                    decision="not_a_vulnerability")),
    "pilot_review_complete": lambda r: _wj(r / "results/phase6_1/adjudication/status.json",
                                           {"counts": {"root_cause_match": {"agreed": 1, "disagreement": 1}}}),
    "slm_arms": lambda r: _edit_json(r / R.SLM_DECISION, lambda d: d.update(decided_by="")),
}


@pytest.mark.parametrize("obligation", sorted(MUTATIONS))
def test_each_unmet_obligation_blocks_the_run(tmp_path, obligation):
    root = _root(tmp_path)
    MUTATIONS[obligation](root)
    g = R.gate(root)
    assert not g["ready"] and g["unmet"] == [obligation], g["unmet"]
    assert next(o for o in g["obligations"] if o["obligation"] == obligation)["needed"]
    with pytest.raises(SystemExit, match=obligation):
        R.require_ready(root, confirm=True)


@pytest.mark.parametrize("record", ["results/phase3_1/freeze_record.json", "bench/phase6_1/oracles/FREEZE.json",
                                    "bench/phase6_1/detector_inputs.v1.json", "bench/phase6_1/screening/evmbench.v1.json",
                                    "results/phase6_1/adjudication/status.json", R.SLM_DECISION, R.CONFIRMATIONS])
def test_a_missing_record_is_an_unmet_obligation(tmp_path, record):
    root = _root(tmp_path)
    (root / record).unlink()
    assert not R.gate(root)["ready"]


def test_only_a_signed_maintainer_decision_excludes_a_case(tmp_path):
    root = _root(tmp_path)
    _edit_json(root / "bench/phase6_1/evaluation_index.v1.json", lambda d: d["cases"][CID].update(materialized=False))
    assert R.gate(root)["unmet"] == ["heldout_inputs"]
    _wj(root / R.EXCLUSIONS, {"decided_by": "", "cases": {CID: "pins no commit"}})  # unsigned: excludes nothing
    assert R.gate(root)["unmet"] == ["heldout_inputs"]
    _wj(root / R.EXCLUSIONS, {"decided_by": "benchmark maintainers", "cases": {CID: ""}})  # no reason: nothing
    assert R.gate(root)["unmet"] == ["heldout_inputs"]
    _wj(root / R.EXCLUSIONS, {"decided_by": "benchmark maintainers", "cases": {CID: "pins no commit"}})
    g = R.gate(root)
    assert g["ready"], g["unmet"]  # excluded, so neither an input nor an oracle is required for it
    assert next(o for o in g["obligations"] if o["obligation"] == "heldout_inputs")["evidence"]["excluded_by_decision"] == 1


def test_the_slm_obligation_needs_a_real_run_with_a_model_digest_or_a_signed_exclusion(tmp_path):
    root = _root(tmp_path)
    (root / R.SLM_DECISION).unlink()
    _wj(root / "results/phase6_1/ollama/summary.json", {"status": "EXECUTED", "model": {"name": "m"}})  # no digest
    assert R.gate(root)["unmet"] == ["slm_arms"]
    _wj(root / "results/phase6_1/ollama/summary.json", {"status": "EXECUTED", "model": {"name": "m", "digest": "abc"}})
    assert R.gate(root)["ready"]


@pytest.mark.skipif(not (ROOT / "bench" / "phase6_1" / "evaluation_index.v1.json").is_file(),
                    reason="Phase 6.1 records not present")
def test_the_repository_is_not_ready_for_the_final_run():
    g = R.gate(ROOT)
    assert not g["ready"]
    met = {o["obligation"] for o in g["obligations"] if o["met"]}
    assert {"detector_frozen", "oracles_unchanged", "blind_projection"} <= met
    assert {"heldout_repair_oracles", "oracle_requirements_reviewed", "screening_confirmed",
            "heldout_projects_buildable"} <= set(g["unmet"])


def test_an_excluded_project_needs_neither_a_build_nor_confirmed_findings(tmp_path):
    root = _root(tmp_path)
    _edit_json(root / "bench/phase6_1/screening/forge_curated.v1.json",
               lambda d: d["projects"][0]["reconstructible"].update(source_level=False))
    (root / R.CONFIRMATIONS).unlink()
    assert R.gate(root)["unmet"] == ["heldout_projects_buildable", "screening_confirmed"]
    _wj(root / R.EXCLUSIONS, {"decided_by": "benchmark maintainers", "cases": {"frg-x": "dependencies unavailable"}})
    assert R.gate(root)["ready"]
