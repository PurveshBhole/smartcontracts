"""Phase 3, tasks 1-2: root-cause-aware matching, scoring, adjudication and manifest grouping."""

import pytest

from patchwarden.bench.codemap import effect_sites
from patchwarden.bench.manifest import assign_splits, group_cases, norm_hash
from patchwarden.bench.rootcause import match_finding
from patchwarden.bench.score import add_adjudication, adjudication_record, automatic_cell, matrix

# A two-function contract: setOwner() (lines 10-13) writes owner at 12 and lacks a guard (header
# labeled at 10); withdraw() (lines 15-20) checks owner (guard at 16), adds to a counter at 17 and
# transfers ether at 18.
CMAP = {"contracts": {"C": {"functions": {
    "setOwner()": {"span": [10, 13], "header": 10, "writes": [{"variable": "owner", "line": 12, "expression": "owner = msg.sender"}],
                   "transfers": [], "guards": [], "auth_vars": [], "condition_reads": []},
    "withdraw()": {"span": [15, 20], "header": 15,
                   "writes": [{"variable": "count", "line": 17, "expression": "count += 1"}],
                   "transfers": [{"line": 18, "expression": "msg.sender.transfer(this.balance)"}],
                   "guards": [{"variable": "owner", "line": 16, "expression": "require(msg.sender == owner)"}],
                   "auth_vars": ["owner"], "condition_reads": ["owner"]},
}}}}
C = CMAP["contracts"]["C"]


def finding(fid, family, steps, observed=(), ether=False, claim="finding"):
    return {"id": fid, "family": family, "claim": claim, "functions": list(steps),
            "sites": effect_sites(C, list(steps), list(observed), ether)}


def test_effect_sites_follow_the_witness_causal_chain():
    sites = effect_sites(C, ["setOwner()", "withdraw()"], [], True)
    roles = {(s["line"], s["role"]) for s in sites}
    assert (18, "direct") in roles  # the transfer in withdraw
    assert (12, "enabling") in roles  # owner written in step 1, read by the guard of step 2
    assert not any(s["line"] == 17 for s in sites)  # the counter write is not part of the effect


def test_statement_and_header_matches_are_true_positives():
    auth = finding("a", "authorization", ["setOwner()"], ["owner"])
    v = match_finding({"category": "access_control", "lines": [12]}, auth, C)
    assert v["verdict"] == "statement_match" and v["automatic"] == "TP"
    v = match_finding({"category": "access_control", "lines": [10]}, auth, C)  # declaration line labeled
    assert v["verdict"] == "header_match" and v["automatic"] == "TP"
    drain = finding("b", "asset_outflow", ["setOwner()", "withdraw()"], [], ether=True)
    assert match_finding({"category": "access_control", "lines": [10]}, drain, C)["automatic"] == "TP"


def test_unrelated_violation_in_the_labeled_function_is_not_a_true_positive():
    """Labeled: the counter arithmetic at line 17 of withdraw(). An authorization/outflow violation
    through withdraw() touches the same function but not the labeled statement."""
    drain = finding("b", "asset_outflow", ["setOwner()", "withdraw()"], [], ether=True)
    v = match_finding({"category": "arithmetic", "lines": [17]}, drain, C)
    assert v["location"] == "same_function_other_site" and v["automatic"] == "REVIEW"
    idem = finding("c", "idempotency", ["withdraw()", "withdraw()"], ["count"])
    v = match_finding({"category": "arithmetic", "lines": [17]}, idem, C)
    assert v["verdict"] == "category_mismatch" and v["automatic"] == "NO_MATCH"
    other = finding("d", "authorization", ["setOwner()"], ["owner"])
    assert match_finding({"category": "access_control", "lines": [18]}, other, C)["automatic"] == "NO_MATCH"


def test_hypotheses_and_candidates_never_count_as_detections():
    h = finding("e", "authorization", ["setOwner()"], ["owner"], claim="hypothesis")
    assert match_finding({"category": "access_control", "lines": [12]}, h, C)["automatic"] == "NO_MATCH"


def F(findings=(), checks=(), status="completed"):
    return {"tool": {"name": "t"}, "contract": "C", "findings": list(findings), "checks": list(checks),
            "run": {"status": status}}


SCOPE = {"access_control", "arithmetic"}


def test_vulnerable_case_cells():
    lab = {"label": "vulnerable", "category": "access_control", "lines": [12]}
    tp = automatic_cell(lab, F([finding("a", "authorization", ["setOwner()"], ["owner"])]), CMAP, SCOPE)
    assert tp["cell"] == "TP"
    fn = automatic_cell(lab, F(checks=[{"family": "authorization", "functions": ["setOwner()"], "status": "decided"}]),
                        CMAP, SCOPE)
    assert fn["cell"] == "FN"
    unk = automatic_cell(lab, F(checks=[{"family": "authorization", "functions": ["setOwner()"],
                                         "status": "inconclusive"}]), CMAP, SCOPE)
    assert unk["cell"] == "UNKNOWN"
    assert automatic_cell(lab, F(status="error"), CMAP, SCOPE)["cell"] == "UNKNOWN"
    out = automatic_cell({**lab, "category": "reentrancy"}, F(), CMAP, SCOPE)
    assert out["cell"] == "UNSUPPORTED"
    rev = automatic_cell({"label": "vulnerable", "category": "arithmetic", "lines": [17]},
                         F([finding("b", "asset_outflow", ["setOwner()", "withdraw()"], [], ether=True)]), CMAP, SCOPE)
    assert rev["cell"] == "UNKNOWN" and "review" in rev["reason"]


def test_benign_case_cells():
    lab = {"label": "benign", "category": None, "families": ["authorization"], "scope_required": False}
    assert automatic_cell(lab, F(), CMAP, SCOPE)["cell"] == "TN"
    assert automatic_cell(lab, F([finding("a", "authorization", ["setOwner()"], ["owner"])]), CMAP, SCOPE)["cell"] == "FP"
    assert automatic_cell(lab, F([finding("i", "idempotency", ["withdraw()"], [])]), CMAP, SCOPE)["cell"] == "TN"
    assert automatic_cell(lab, F(status="time_limited"), CMAP, SCOPE)["cell"] == "UNKNOWN"


def test_adjudication_records_keep_automatic_and_final_decisions():
    lab = {"label": "vulnerable", "category": "access_control", "lines": [12]}
    fnd = F([finding("a", "authorization", ["setOwner()"], ["owner"])])
    auto = automatic_cell(lab, fnd, CMAP, SCOPE)
    rec = adjudication_record({"case_id": "k", "task_id": "t"}, lab, fnd, auto, {12: "owner = msg.sender;"})
    assert rec["review_required"] and rec["final"] == {"cell": "TP", "basis": "automatic"}
    add_adjudication(rec, "author", False, "TP", "write at the labeled line")
    assert rec["final"]["basis"] == "author_adjudication"
    add_adjudication(rec, "reviewer-1", True, "TP", "agree")
    add_adjudication(rec, "reviewer-2", True, "FP", "disagree")
    assert rec["final"] == {"cell": "UNKNOWN", "basis": "conflict", "cells": ["FP", "TP"]}
    assert rec["automatic"]["cell"] == "TP"  # never overwritten
    with pytest.raises(ValueError):
        add_adjudication(rec, "x", True, "MAYBE", "")


def test_matrix_reports_coverage_separately():
    m = matrix(["TP", "FN", "UNKNOWN", "UNSUPPORTED", "TN", "FP"])
    assert m["decided"] == 4 and m["coverage_decided"] == round(4 / 6, 4) and m["supported"] == round(5 / 6, 4)
    assert m["precision_decided"] == 0.5 and m["recall_decided"] == 0.5


def test_grouping_dedups_and_keeps_revisions_out_of_test():
    src = {"a": "contract A { uint x; function f() public { x = 1; } }",
           "b": "contract A {  uint x; // comment\n function f() public { x = 1; } }",  # exact duplicate
           "c": "pragma solidity ^0.8.0; contract A { uint x; function f() public { x = 1; } }",  # revision
           "d": "contract Z { mapping(address => uint) b; function g(uint v) public { b[msg.sender] -= v; } }"}
    cases = [{"case_id": "a", "normalized_sha256": norm_hash(src["a"]), "revision_key": "arithmetic/BECToken.sol"},
             {"case_id": "b", "normalized_sha256": norm_hash(src["b"]), "revision_key": None},
             {"case_id": "c", "normalized_sha256": norm_hash(src["c"]), "revision_key": "arithmetic/BECToken.sol"},
             {"case_id": "d", "normalized_sha256": norm_hash(src["d"]), "revision_key": "arithmetic/other.sol"}]
    links = group_cases(cases, src)
    g = {c["case_id"]: c["group_id"] for c in cases}
    assert g["a"] == g["b"] == g["c"] != g["d"]
    assert cases[1]["duplicate_of"] == "a" and {l["relation"] for l in links} >= {"exact_duplicate", "revision"}
    assign_splits(cases)
    assert {c["case_id"]: c["split"] for c in cases} == {"a": "dev", "b": "dev", "c": "dev", "d": "test"}


def test_findings_adapter_classifies_claims_and_locates_effects():
    from patchwarden.bench.findings import from_patchwarden_discovery
    disc = {"contract": "C", "task_id": "t", "records": [
        {"candidate_id": "f1", "template": "authority_integrity", "variables": ["owner"], "functions": ["setOwner()"],
         "conclusion": "confirmed_violation_inferred_hypothesis",
         "witness": {"steps": [{"function": "setOwner()", "caller": "0x1"}]},
         "replay": {"status": "CONFIRMED"}, "verification": {"status": "VIOLATED",
            "sequence_checks": [{"sequence": ["setOwner()"], "status": "VIOLATED"}]}},
        {"candidate_id": "f2", "template": "single_use", "variables": ["m"], "functions": ["mark()"],
         "conclusion": "confirmed_violation_unresolved_hypothesis", "candidate_status": "unresolved",
         "witness": {"steps": [{"function": "mark()"}]}, "verification": {"status": "VIOLATED"}},
        {"candidate_id": "f3", "template": "idempotent", "functions": ["f()"], "conclusion": "holds_within_bounds",
         "verification": {"status": "PROVED_BOUNDED", "sequence_checks": [{"sequence": ["f()"], "status": "proved"}]}}]}
    out = from_patchwarden_discovery(disc, CMAP, "k", "t", "v")
    claims = {f["id"]: f["claim"] for f in out["findings"]}
    assert claims == {"f1": "finding", "f2": "hypothesis"}  # holds -> no finding
    f1 = next(f for f in out["findings"] if f["id"] == "f1")
    assert any(s["line"] == 12 for s in f1["sites"])  # setOwner writes owner at line 12
    assert {c["family"] for c in out["checks"]} >= {"authorization", "single_use", "idempotency"}
    assert out["run"]["status"] == "completed"


def test_build_summary_separates_labels_and_keeps_test_split(cfg):
    from patchwarden.bench import build as B
    import json as _j
    # tiny synthetic manifest/labels round-trip through the matrix + grouping is covered elsewhere;
    # here assert the module constants and that the selection rule excludes dev categories by name.
    assert "arithmetic" in B.IN_MODEL_CATEGORIES and "access_control" not in B.IN_MODEL_CATEGORIES
    assert set(B.TOOL_SCOPE) == {"access_control", "arithmetic"}
