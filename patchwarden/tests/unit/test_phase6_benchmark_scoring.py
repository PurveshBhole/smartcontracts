"""Phase 6 preparation, Parts B-F (pure parts): the frozen benchmark (no label leakage, disjoint splits), the
baseline output parsers, the common scoring (both conventions), repair scoring, the loop's feedback/acceptance
policies and the NOT_EXECUTED handling of unavailable tools."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from patchwarden.bench.phase6 import adapters as A
from patchwarden.bench.phase6 import benchmark as B
from patchwarden.bench.phase6 import scoring as S

ROOT = Path(__file__).resolve().parents[2]
P6 = ROOT / "bench" / "phase6"


def _rj(p):
    return json.loads(Path(p).read_text())


# ----------------------------------------------------------------------------------------------- benchmark (Part C)
@pytest.mark.skipif(not (P6 / "manifest.json").is_file(), reason="bench/phase6 not built")
def test_the_frozen_benchmark_has_no_label_in_its_tool_inputs_and_disjoint_splits():
    m = _rj(P6 / "manifest.json")
    B.check_no_leakage(m)
    B.check_split_disjoint(m)
    text = json.dumps(m["cases"])
    for word in ('"category"', '"lines"', '"vulnerable_lines"', '"reference_fixes"', '"seeded_defect"', "<yes>"):
        assert word not in text
    labels = _rj(P6 / "ground_truth" / "labels.json")["labels"]
    assert set(labels) == {c["case_id"] for c in m["cases"]}
    fr = _rj(P6 / "FREEZE.json")
    for rel, h in fr["files"].items():
        assert B.sha_json(_rj(ROOT / rel)) == h, rel  # unchanged since the freeze
    rep = _rj(P6 / "repair_only" / "repair_info.json")["cases"]
    assert all("patch" not in json.dumps(v).lower() for v in rep.values())
    sub = {c["subset"] for c in m["cases"]}
    assert {"p31_evaluated_once", "fresh_sbh", "fresh_forge", "fresh_evmbench"} <= sub
    assert all(c["split"] == "final_heldout" for c in m["cases"] if c["subset"].startswith(("fresh_", "p31")))


@pytest.mark.skipif(not (P6 / "manifest.json").is_file(), reason="bench/phase6 not built")
def test_the_pilot_uses_only_development_and_calibration_cases_and_blind_inputs():
    import importlib.util

    spec = importlib.util.spec_from_file_location("p6pilot", ROOT / "scripts" / "phase6_pilot.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    m = _rj(P6 / "manifest.json")
    allowed = set(m["splits"]["development"]) | set(m["splits"]["calibration"])
    assert set(mod.PILOT) <= allowed and 10 <= len(mod.PILOT) <= 20
    inp = B.tool_inputs(m, mod.PILOT[0])
    assert set(inp) <= {"case_id", "task_id", "source_dir", "entry_file", "files", "sources_sha256", "compiler",
                        "contract_candidates"}
    src_file = ROOT / inp["source_dir"] / inp["entry_file"]
    if src_file.is_file():  # the dataset tasks are not part of the archive
        src = src_file.read_text()
        assert "<yes>" not in src and "<report>" not in src


def test_leakage_and_split_checks_refuse_bad_manifests():
    case = {"case_id": "c1", "split": "development", "group_id": "g1", "inputs": {"source_dir": "x/detector"}}
    B.check_no_leakage({"cases": [case]})
    with pytest.raises(ValueError):
        B.check_no_leakage({"cases": [dict(case, inputs={"source_dir": "dataset/reentrancy/x.sol"})]})
    with pytest.raises(ValueError):
        B.check_no_leakage({"cases": [dict(case, inputs={"lines": [3]})]})
    with pytest.raises(ValueError):
        B.check_no_leakage({"cases": [dict(case, category="arithmetic")]})
    B.check_no_leakage({"cases": [dict(case, inputs={"contract_candidates": ["Reentrancy_bonus"]})]})  # identifiers
    with pytest.raises(ValueError):
        B.check_split_disjoint({"cases": [case, dict(case, case_id="c2", split="final_heldout")]})


def test_functions_at_lines_and_evmbench_config_parsing():
    src = ("contract C {\n  uint x;\n  function a() public {\n    x = 1;\n  }\n  function b(uint y) public {\n"
           "    x += y;\n  }\n  constructor() public { x = 0; }\n}\n")
    assert B.functions_at_lines(src, [4]) == ["a"]
    assert B.functions_at_lines(src, [7, 4]) == ["b", "a"]
    assert B.functions_at_lines(src, [9]) == ["constructor"] and B.functions_at_lines(src, [2]) == []
    cfg = ("id: 2024-01-x\nframework: hardhat\nbase_commit: abc123\n\nvulnerabilities:\n  - id: \"H-01\"\n"
           "    title: \"Unauthorized setter\"\n    test: \"PoC\"\n    patch_path_mapping:\n      \"p/A.sol\": \"c/A.sol\"\n"
           "    award: 0.5\n    exploit_task: true\n  - id: \"H-02\"\n    title: \"Rounding\"\n")
    p = B.parse_evmbench_config(cfg)
    assert (p["id"], p["framework"], p["base_commit"]) == ("2024-01-x", "hardhat", "abc123")
    assert [v["id"] for v in p["vulnerabilities"]] == ["H-01", "H-02"]
    assert p["vulnerabilities"][0]["has_patch"] and "has_patch" not in p["vulnerabilities"][1]


# ----------------------------------------------------------------------------------------------- adapters (Part D)
SLITHER_JSON = {"success": True, "results": {"detectors": [
    {"check": "reentrancy-eth", "impact": "High", "confidence": "Medium", "description": "reentrancy in withdraw",
     "elements": [{"type": "function", "name": "withdraw", "source_mapping": {"filename_relative": "Target.sol",
                                                                              "lines": [10, 11, 12]},
                   "type_specific_fields": {"parent": {"type": "contract", "name": "Bank"}}},
                  {"type": "node", "name": "msg.sender.call.value(x)()", "source_mapping": {
                      "filename_relative": "Target.sol", "lines": [11]},
                   "type_specific_fields": {"parent": {"type": "function", "name": "withdraw",
                                                       "type_specific_fields": {"parent": {"name": "Bank"}}}}}]},
    {"check": "solc-version", "impact": "Informational", "confidence": "High", "elements": []}]}}


def test_slither_output_mapping_counts_only_high_and_medium_impact():
    f, contract = A.parse_slither(SLITHER_JSON, "Target.sol")
    assert contract == "Bank" and [x["claim"] for x in f] == ["finding", "candidate"]
    assert f[0]["family"] == "asset_outflow" and f[0]["functions"] == ["withdraw"]
    assert sorted({s["line"] for s in f[0]["sites"]}) == [10, 11] and f[1]["family"] == "other"


# captured from the real ItyFuzz nightly-fb4e87a3 run on an unprotected selfdestruct (pilot preparation)
ITY_VI = ('{"bug_type":"Selfdestruct","bug_info":"Destructed contract \\"build/Wallet(0x887db5715868498cff494b5dcc8eda6'
          'ce5b7652a)\\"","input":{"input_type":"ABI","caller":"0x68dd4f5ac792eaaa5e36f4f4e0474e0625dc9024"}}')
ITY_OUT = ("Found vulnerabilities!\n================ Trace ================\n[Sender] 0x68Dd4F5AC792eAaa5e36f4f4e0474E"
           "0625dc9024\n   \u2514\u2500[1] 0x887dB5715868498Cff494b5Dcc8eDA6CE5B7652a.destruct()\n")


def test_ityfuzz_output_mapping():
    f = A.parse_ityfuzz(ITY_VI, ITY_OUT)
    assert len(f) == 1 and f[0]["claim"] == "finding" and f[0]["family"] == "authorization"
    assert f[0]["functions"] == ["destruct"] and f[0]["sites"] == []
    assert A.ityfuzz_family("Reentrancy") == "asset_outflow" and A.ityfuzz_family("MathCalculate") == "arithmetic"
    assert A.ityfuzz_family("TypedBug") == "other" and A.parse_ityfuzz("", "") == []


def test_unavailable_tools_are_not_executed_never_zero(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    reg = A.registry(model=None)
    for k in ("smartinv", "propertygpt", "definery", "contracttinker", "acfix", "smartfix"):
        av = reg[k].availability()
        assert av["status"] == A.NOT_EXECUTED and av["reason"]
        ne = reg[k].not_executed("c1", av["reason"])
        assert ne["status"] == A.NOT_EXECUTED and "never scored" in ne["note"]
    av = reg["ollama_direct"].availability()
    assert av["status"] == A.NOT_EXECUTED and "no model selected" in av["reason"]
    assert set(A.OllamaRepairAdapter.ARMS) == {"direct", "compiler_tests", "none", "static", "counterexample",
                                               "combined"}


def test_sguard_refuses_solidity_08_without_running(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Target.sol").write_text("pragma solidity 0.8.28; contract C {}")
    inp = {"case_id": "c", "source_dir": "src", "entry_file": "Target.sol", "compiler": {"version": "0.8.28"}}
    r = A.SGuardAdapter(home=tmp_path / "nowhere").repair(inp, None, tmp_path, tmp_path / "w", 10)
    assert r["outcome"] == "UNSUPPORTED" and "legacy AST" in r["reason"]


# ----------------------------------------------------------------------------------------------- scoring (Part E)
def fr(findings=(), status="completed", contract=None, checks=()):
    return {"findings": list(findings), "checks": list(checks), "run": {"status": status}, "contract": contract}


def fnd(family, lines=(), functions=(), claim="finding"):
    return {"id": f"f-{family}", "claim": claim, "family": family, "functions": list(functions),
            "sites": [{"line": ln, "function": None} for ln in lines]}


VULN = {"label": "vulnerable", "category": "arithmetic", "lines": [15], "families": []}
BENIGN = {"label": "benign", "category": None, "lines": [], "families": ["arithmetic"]}


def test_conventional_cells():
    sc = {"arithmetic"}
    assert S.conventional_cell(VULN, fr([fnd("arithmetic", [15])]), None, sc)["cell"] == "TP"
    assert S.conventional_cell(VULN, fr([fnd("arithmetic", [15], claim="candidate")]), None, sc)["cell"] == "FN"
    assert S.conventional_cell(VULN, fr([fnd("authorization", [15])]), None, sc)["cell"] == "FN"  # wrong family
    assert S.conventional_cell(VULN, fr(), None, {"reentrancy"})["cell"] == "UNSUPPORTED"
    assert S.conventional_cell(VULN, fr(status="error"), None, sc)["cell"] == "UNKNOWN"
    assert S.conventional_cell(dict(VULN, lines=[]), fr(), None, sc)["cell"] == "UNKNOWN"  # no line labels
    assert S.conventional_cell(BENIGN, fr(), None, sc)["cell"] == "TN"
    assert S.conventional_cell(BENIGN, fr([fnd("arithmetic", [3])]), None, sc)["cell"] == "FP"
    assert S.conventional_cell(BENIGN, fr([fnd("randomness", [3])]), None, sc)["cell"] == "TN"  # other family


def test_strict_tier_needs_positive_negative_verification():
    sc = {"arithmetic"}
    c = S.cells_for(BENIGN, fr(), None, sc)
    assert c["conventional"]["cell"] == "TN" and c["strict"]["cell"] == "UNKNOWN"  # a tool without checks
    held = fr(checks=[{"family": "arithmetic", "functions": ["add"], "status": "decided", "outcome": "held"}])
    assert S.cells_for(BENIGN, held, None, sc)["strict"]["cell"] in ("TN", "UNKNOWN")
    assert S.cells_for(VULN, fr([fnd("arithmetic", [15])]), None, sc)["strict"]["cell"] == "TP"


def test_metrics_and_reports_never_count_unknown_or_unsupported():
    m = S.metrics(["TP", "TP", "FP", "FN", "TN", "UNKNOWN", "UNSUPPORTED"])
    assert (m["precision"], m["recall"], m["f1"]) == (round(2 / 3, 4), round(2 / 3, 4), round(2 / 3, 4))
    assert m["coverage"] == round(5 / 7, 4) and m["UNKNOWN"] == 1 and m["UNSUPPORTED"] == 1
    assert S.metrics([])["precision"] is None and S.metrics(["UNKNOWN"])["recall"] is None
    labels = {"v": VULN, "b": BENIGN, "r": {"label": "vulnerable", "category": "reentrancy", "lines": [1]}}

    def row(tool, cid, cell):
        return {"tool": tool, "case_id": cid, "cells": {"conventional": {"cell": cell, "reason_code": "x"},
                                                        "strict": {"cell": cell, "reason_code": "x"}}, "wall_s": 1}
    rows = [row("t1", "v", "TP"), row("t1", "b", "TN"), row("t1", "r", "UNSUPPORTED"),
            row("t2", "v", "FN"), row("t2", "b", "FP"), row("t2", "r", "TP")]
    rep = S.detection_report(rows, {"t1": {"arithmetic"}, "t2": {"arithmetic", "reentrancy"}}, labels)
    assert rep["common_supported_subset"] == ["b", "v"]  # 'r' is outside t1's declared scope
    assert rep["per_tool"]["t2"]["conventional"]["common_supported_subset"]["TP"] == 0
    assert rep["per_tool"]["t2"]["conventional"]["complete_eligible"]["TP"] == 1
    # a case a tool reports UNSUPPORTED (e.g. outside its applicable subset) is not "supported", even when benign
    rows2 = rows + [row("t3", "v", "TP"), row("t3", "b", "UNSUPPORTED"), row("t3", "r", "TP")]
    sc = {"t1": {"arithmetic"}, "t2": {"arithmetic", "reentrancy"}, "t3": {"arithmetic", "reentrancy"}}
    rep2 = S.detection_report(rows2, sc, labels, reference="t2")
    assert rep2["common_supported_subset"] == ["v"]
    assert rep2["pairwise"]["t2|t3"]["cases"] == ["r", "v"] and rep2["pairwise"]["t2|t1"]["cases"] == ["b", "v"]
    assert rep2["pairwise"]["t2|t3"]["t3"]["conventional"]["TP"] == 2
    assert rep2["pairwise"]["t2|t3"]["t2"]["strict"]["TP"] == 1


def test_the_phase6_category_extension_is_additive():
    from patchwarden.bench.rootcause import CATEGORY_FAMILIES

    frozen = {"access_control", "arithmetic", "reentrancy", "unchecked_low_level_calls", "denial_of_service",
              "bad_randomness", "front_running", "time_manipulation", "short_addresses", "other", "state_transition"}
    assert frozen | {"accounting", "multi_transaction"} == set(CATEGORY_FAMILIES)
    assert CATEGORY_FAMILIES["arithmetic"] == {"arithmetic", "asset_conservation", "accounting", "asset_outflow",
                                               "account_isolation"}  # unchanged


def test_repair_rows_keep_automated_and_human_apart():
    rec = {"_path": "r.json", "runtime_s": 12.0, "diff": {"lines_added": 2, "lines_removed": 1},
           "manifest_check": {"complete": True}, "reviews": [],
           "obligations": [{"id": "sanity.compile", "status": "PASS"}, {"id": "security.main", "status": "PASS"}],
           "classification": {"label": "bounded_verified", "correct_repair_evaluation": {"verified_correct_repair": True}}}
    r = S.repair_row("sguard", "c1", {"outcome": "PATCHED", "process": {"wall_s": 0.4}}, rec)
    assert r["verified_correct_repair"] and r["patch_lines"] == 3 and r["human"]["status"] == "insufficient_reviews"
    n = S.repair_row("sguard", "c2", {"outcome": "NO_PATCH"}, None)
    rep = S.repair_report([r, n])["sguard"]
    assert (rep["cases"], rep["patches_produced"], rep["verified"], rep["verified_correct_repair"]) == (2, 1, 1, 1)
    assert rep["human_adjudication"] == {"insufficient_reviews": 1}


# ----------------------------------------------------------------------------------------------- loop policies (B/D)
def test_feedback_and_acceptance_policies():
    from patchwarden.repair.loop import RepairLoop, policy_items
    from patchwarden.repair.validate import Stage

    stages = [Stage("compile", "PASS", ""), Stage("counterexample_replay", "FAIL", "the attack still works"),
              Stage("regression_tests", "FAIL", "1 failed", {"results": [{"test": "t1", "status": "Failure",
                                                                         "reason": "boom"}]})]
    rep = NS(stages=stages, feedback=["counterexample_replay: the attack still works", "x"])
    full = policy_items("full", ["verifier says no"], rep, ["e1"])
    assert full[0] == "verifier says no" and "your edits were: e1" in full
    ct = policy_items("compiler_tests", ["verifier says no"], rep, ["e1"])
    assert ct == ["legitimate-functionality test t1 failed: boom", "your edits were: e1"]
    assert policy_items("none", ["v"], rep, ["e1"]) == []
    with pytest.raises(ValueError):
        RepairLoop(None, None, None, Path("."), feedback_policy="oracle")
    with pytest.raises(ValueError):
        RepairLoop(None, None, None, Path("."), acceptance="verified_by_reference")


def test_part_b_arms_share_one_configuration_table():
    import importlib.util

    spec = importlib.util.spec_from_file_location("p6b", ROOT / "scripts" / "phase6_ollama_experiment.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.arm_config("patchwarden_combined") == {"localization_mode": "combined", "feedback_policy": "full",
                                                  "acceptance": "default", "verifier_in_loop": True}
    assert mod.arm_config("ollama_direct")["feedback_policy"] == "none"
    assert mod.arm_config("ollama_compiler_tests")["localization_mode"] == "none"
    assert {mod.arm_config(a)["localization_mode"] for a in mod.ARMS if a.startswith("patchwarden_")} == {
        "none", "static", "counterexample", "combined"}


# ----------------------------------------------------------------------------------------------- repair-only information
def test_repair_information_names_lines_functions_and_a_single_contract(tmp_path):
    d = tmp_path / "src"
    d.mkdir()
    (d / "Target.sol").write_text("pragma solidity 0.4.25;\ncontract T {\n  uint x;\n  function f(uint a) public {\n"
                                  "    x += a;\n  }\n}\n")
    case = {"case_id": "c", "inputs": {"source_dir": "src", "entry_file": "Target.sol", "contract_candidates": ["T"]}}
    lab = {"label": "vulnerable", "category": "arithmetic", "lines": [5], "functions": []}
    assert B.repair_information(tmp_path, case, lab) == {
        "contract": "T", "vulnerability_class": "arithmetic", "functions": ["f"], "lines": [5],
        "statement": B.STATEMENTS["arithmetic"] + " (function(s): f)", "exploit_available": False}
    case["inputs"]["contract_candidates"] = ["T", "U"]  # two candidates: no contract named
    r = B.repair_information(tmp_path, case, dict(lab, functions=["g"]))  # a label's own functions are kept
    assert r["functions"] == ["g"] and r["contract"] is None and r["lines"] == [5]
    assert not {"patch", "reference", "variant", "label", "category"} & set(r)


@pytest.mark.skipif(not (P6 / "manifest.json").is_file() or not (ROOT / "data" / "tasks").is_dir(),
                    reason="bench/phase6 or the dataset tasks are not present")
def test_the_repair_info_amendment_is_recorded_and_reproducible():
    fz = _rj(P6 / "FREEZE.json")
    if not fz.get("amendments"):
        pytest.skip("no amendment recorded")
    a = fz["amendments"][-1]
    rel = "bench/phase6/repair_only/repair_info.json"
    assert a["file"] == rel and fz["files"][rel] == a["new_sha256"]
    assert B.sha_json(_rj(ROOT / a["previous_copy"])) == a["previous_sha256"]
    assert all(fz["files"][k] == h for k, h in a["unchanged"].items())  # manifest and labels never changed
    new = B.amend_repair_info(ROOT, _rj(P6 / "manifest.json"), _rj(P6 / "ground_truth" / "labels.json"))
    assert B.sha_json(new) == a["new_sha256"]  # reproducible from the frozen manifest and labels
    old = _rj(ROOT / a["previous_copy"])["cases"]
    assert set(new["cases"]) == set(old)
    for k, v in new["cases"].items():  # additions only: class kept, functions a label named are kept
        assert v["vulnerability_class"] == old[k]["vulnerability_class"]
        assert not old[k]["functions"] or v["functions"] == old[k]["functions"]
        assert "see lines" not in v["statement"] or v["lines"]


# ----------------------------------------------------------------------------------------------- adapters
def test_sguard_plus_needs_its_image_and_the_authors_model(monkeypatch, tmp_path):
    monkeypatch.setenv("patchwarden_P6_TOOLS", str(tmp_path))
    monkeypatch.setattr(A.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(A, "_docker_image", lambda name: False)
    ad = A.SGuardPlusAdapter()
    av = ad.availability()
    assert av["status"] == A.NOT_EXECUTED and "not built" in av["reason"]
    monkeypatch.setattr(A, "_docker_image", lambda name: True)
    av = ad.availability()
    assert av["status"] == A.NOT_EXECUTED and "word2vec" in av["reason"]
    (tmp_path / "sguardplus").mkdir()
    (tmp_path / "sguardplus" / "word2vec.model").write_bytes(b"not the authors' model")
    av = ad.availability()
    assert av["status"] == A.NOT_EXECUTED and A.SGuardPlusAdapter.MODEL_SHA256 in av["reason"]


def test_an_slm_arm_without_a_repair_task_never_calls_the_model(monkeypatch):
    from patchwarden.bench.phase6 import slm

    monkeypatch.setattr(slm, "generator", lambda *a, **k: pytest.fail("the model must not be called"))
    r = A.OllamaRepairAdapter("direct", "some-model").repair({"case_id": "c"}, None, ROOT, ROOT / "unused", 10)
    assert r["status"] == A.EXECUTED and r["outcome"] == "UNSUPPORTED" and "requirement" in r["reason"]


def test_run_arm_submits_the_loops_best_candidate_to_the_same_verifier(monkeypatch, tmp_path):
    import patchwarden.repair.loop as L
    import patchwarden.verification.verifier as V
    from patchwarden.bench.phase6 import slm

    calls = {"verify": [], "loop": [], "manifests": []}

    class FakeVerifier:
        def __init__(self, cfg, task, out, opts, obligation_manifest=None):
            calls["manifests"].append(obligation_manifest)

        def verify(self, text, provenance=None, label=None):
            calls["verify"].append((text, label))
            return {"classification": {"label": "bounded_verified",
                                       "correct_repair_evaluation": {"verified_correct_repair": True}}, "_path": "v"}

    class FakeLoop:
        def __init__(self, cfg, task, gen, out, **kw):
            calls["loop"].append(kw)
            self.out = Path(out)

        def run(self):
            (self.out / "attempts" / "01").mkdir(parents=True)
            (self.out / "attempts" / "01" / "patched_T.sol").write_text("patched")
            return {"run_dir": str(self.out), "final_status": "provisionally_repaired", "attempts": [{}],
                    "best_candidate": {"patched_file": "attempts/01/patched_T.sol"}, "_path": "r"}

    monkeypatch.setattr(L, "RepairLoop", FakeLoop)
    monkeypatch.setattr(V, "IndependentVerifier", FakeVerifier)
    task, sel = NS(task_id="t1"), NS(name="m")
    row = slm.run_arm(None, task, object(), sel, "ollama_direct", tmp_path / "a", None, {"m": 1})
    assert calls["loop"][0]["verifier"] is None and calls["loop"][0]["feedback_policy"] == "none"
    assert calls["loop"][0]["acceptance"] == "compile" and calls["manifests"] == [{"m": 1}]
    assert row["patched_text"] == "patched" and row["final_label"] == "bounded_verified"
    assert row["verified_correct_repair"] is True and calls["verify"] == [("patched", "phase6/ollama_direct/t1/final")]
    row2 = slm.run_arm(None, task, object(), sel, "patchwarden_static", tmp_path / "b", None, None, final_verify=False)
    assert calls["loop"][1]["verifier"] is not None and calls["loop"][1]["localization_mode"] == "static"
    assert len(calls["verify"]) == 1 and row2["final_label"] is None and row2["patched_text"] == "patched"
    with pytest.raises(ValueError):
        slm.arm_config("ollama_reference_patch")


def test_every_arm_shares_one_generator_object(monkeypatch):
    import patchwarden.repair.llm.select as SEL
    import patchwarden.repair.patch as P
    from patchwarden.bench.phase6 import slm

    n = []
    monkeypatch.setattr(SEL, "establish_model",
                        lambda s, model, interactive=False: n.append(model) or NS(name=model, options={"top_k": 1}))
    monkeypatch.setattr(P, "OllamaPatchGenerator", lambda client, sel, structured_retries=None: ("gen", sel))
    monkeypatch.setattr(slm, "_GENERATORS", {})
    g1, g2 = slm.generator("m1", seed=3), slm.generator("m1", seed=3)
    assert g1 is g2 and n == ["m1"] and g1[1].options == {"top_k": 1, "seed": 3}
    assert slm.generator("m1", seed=4) is not g1 and n == ["m1", "m1"]


# ----------------------------------------------------------------------------------------------- SymGPT
def test_symgpt_rule_families_are_conservative():
    assert A.symgpt_family("throw", " throw if the message caller's account balance does not have enough tokens") == \
        "accounting"
    assert A.symgpt_family("throw", " throw if the _from account has not deliberately authorized the sender") == \
        "authorization"
    assert A.symgpt_family("throw", " throw if `_to` is the zero address") == "input_validation"
    assert A.symgpt_family("throw", "not throw if Transfers of 0 values") == "erc_compliance"
    assert A.symgpt_family("assign", "allowance is reset to _value") == "authorization"
    for t in ("emit", "return", "semantic_return", "call", None):
        assert A.symgpt_family(t, "emit 'Transfer' if the balance changes") == "erc_compliance"


def test_symgpt_report_parsing_keeps_every_violation_as_a_claim():
    src = "contract T {\n  function transfer(address a, uint v) public returns (bool) {\n  }\n" \
          "  function T() public {}\n}\n"
    data = {"sol_file": "x", "contract": {"T": [
        {"erc": "ERC20", "type": "throw", "rule": " throw if the message caller's account balance does not have enough "
         "tokens to spend", "fn_interface": "function transfer(address _to, uint256 _value) public returns (bool)",
         "contract": "T", "rid": 1},
        {"erc": "ERC20", "type": "emit", "rule": "emit 'Transfer'", "fn_interface": "T() returns()", "contract": "T"}]}}
    f, contracts = A.parse_symgpt(data, src)
    assert contracts == ["T"] and [x["claim"] for x in f] == ["finding", "finding"]
    assert f[0]["family"] == "accounting" and f[0]["functions"] == ["transfer"] and f[0]["sites"][0]["line"] == 2
    assert f[1]["family"] == "erc_compliance" and f[1]["functions"] == ["T"] and f[1]["sites"][0]["line"] == 4
    assert A.parse_symgpt({"contract": {}}, src) == ([], [])  # no ERC contract recognised


def test_symgpt_is_scored_only_on_its_applicable_erc_subset():
    done = fr()
    assert S.erc_applicability(VULN, ["transfer"], done) == (True, None)
    out = S.erc_applicability(VULN, ["batchTransfer"], done)
    assert out[0] is False and "batchTransfer" in out[1]
    assert S.erc_applicability(BENIGN, [], done) == (True, None)
    assert S.erc_applicability(VULN, ["transfer"], fr(status="unsupported")) is None  # the run decides
    c = S.cells_for(VULN, done, None, {"arithmetic"}, applicable=out)
    assert c["strict"]["cell"] == c["conventional"]["cell"] == "UNSUPPORTED"
    assert c["conventional"]["reason_code"] == "outside_applicable_subset"
    unsup = S.cells_for(VULN, fr(status="unsupported"), None, {"arithmetic"})
    assert unsup["conventional"]["cell"] == "UNSUPPORTED" and unsup["strict"]["cell"] == "UNSUPPORTED"

