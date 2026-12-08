"""Phase 3.1 task 1/2: protocol v2 cells, check breakdown, result tiers and root-cause annotations."""

from __future__ import annotations

import json

from patchwarden.bench.annotations import annotate_case, review_sheet, write_case_annotations
from patchwarden.bench.findings import from_patchwarden_discovery
from patchwarden.bench.score import add_adjudication, adjudication_record, automatic_cell_v2, matrix, tier_matrices

BENIGN = {"case_id": "b", "task_id": "b", "label": "benign", "category": None, "families": ["authorization",
                                                                                           "accounting"],
          "scope_required": False}
VULN = {"case_id": "v", "task_id": "v", "label": "vulnerable", "category": "access_control", "lines": [12]}
SCOPE = {"access_control", "arithmetic"}


def _f(checks=(), findings=(), rejections=(), status="completed"):
    return {"tool": {"name": "patchwarden", "version": "test"}, "run": {"status": status},
            "findings": list(findings), "checks": list(checks), "applicability_rejections": list(rejections)}


def _chk(family, outcome, cid="c", fns=("f()",)):
    status = {"held": "decided", "violated_confirmed": "violated", "not_run": "not_checked"}.get(outcome, outcome)
    return {"family": family, "template": "t", "candidate_id": cid, "functions": list(fns), "status": status,
            "outcome": outcome}


def test_benign_needs_a_negative_verification_to_be_tn():
    assert automatic_cell_v2(BENIGN, _f([_chk("authorization", "held")]), None, SCOPE)["cell"] == "TN"
    # vacuous: nothing relevant was checked (all rejected at applicability) -> UNKNOWN, not TN
    vac = automatic_cell_v2(BENIGN, _f(rejections=[{"family": "authorization", "template": "t",
                                                    "candidate_id": "r", "functions": [], "reason": "x"}]), None, SCOPE)
    assert vac["cell"] == "UNKNOWN" and vac["reason_code"] == "not_exercised"
    assert vac["check_breakdown"]["applicability_rejections"][0]["candidate_id"] == "r"
    # one held + one inconclusive -> UNKNOWN (an inconclusive result is never a negative)
    mixed = automatic_cell_v2(BENIGN, _f([_chk("authorization", "held"), _chk("accounting", "inconclusive", "d")]),
                              None, SCOPE)
    assert mixed["cell"] == "UNKNOWN" and mixed["reason_code"] == "inconclusive"
    for oc, code in (("timed_out", "timed_out"), ("not_run", "not_run"), ("violated_unconfirmed", "unconfirmed")):
        assert automatic_cell_v2(BENIGN, _f([_chk("authorization", "held"), _chk("accounting", oc, "d")]),
                                 None, SCOPE)["reason_code"] == code
    # checks outside the tested families do not decide the case
    other = automatic_cell_v2(BENIGN, _f([_chk("idempotency", "held")]), None, SCOPE)
    assert other["reason_code"] == "not_exercised"


def test_benign_claimed_finding_is_fp():
    fnd = {"id": "x", "claim": "finding", "family": "authorization", "sites": []}
    assert automatic_cell_v2(BENIGN, _f([_chk("authorization", "violated_confirmed", "x")], [fnd]), None,
                             SCOPE)["cell"] == "FP"


def test_vulnerable_reason_codes():
    held = automatic_cell_v2(VULN, _f([_chk("authorization", "held")]), None, SCOPE)
    assert held["cell"] == "FN" and held["reason_code"] == "missed_after_check"
    none = automatic_cell_v2(VULN, _f(), None, SCOPE)
    assert none["cell"] == "FN" and none["reason_code"] == "no_relevant_check"
    unres = automatic_cell_v2(VULN, _f([_chk("authorization", "violated_unresolved")]), None, SCOPE)
    assert unres["cell"] == "UNKNOWN" and unres["reason_code"] == "hypothesis_only"
    oos = automatic_cell_v2(dict(VULN, category="reentrancy"), _f(), None, SCOPE)
    assert oos["cell"] == "UNSUPPORTED" and oos["reason_code"] == "out_of_scope"
    assert automatic_cell_v2(VULN, _f(status="error"), None, SCOPE)["reason_code"] == "run_failed"


def _rec(cid, cell):
    r = {"case_id": cid, "automatic": {"cell": cell}, "adjudications": []}
    return r


def test_tiers_keep_automatic_author_and_independent_apart():
    a, b, c = _rec("a", "TP"), _rec("b", "FN"), _rec("c", "FP")
    b["adjudications"].append({"independent": False, "cell": "LABEL_INVALID"})
    c["adjudications"].append({"independent": False, "cell": "UNLABELED_DEFECT"})
    a["adjudications"].append({"independent": True, "cell": "TP"})
    t = tier_matrices([a, b, c])
    assert t["automatic"]["cells"]["FN"] == 1 and t["automatic"]["cells"]["FP"] == 1
    assert t["author_adjudicated"]["label_invalid_excluded"] == ["b"]
    assert t["author_adjudicated"]["other"] == {"UNLABELED_DEFECT": 1}
    iv = t["independently_validated"]
    assert iv["validated"] == 1 and iv["pending"] == 2 and iv["cells"]["TP"] == 1
    # disagreeing independent reviewers -> UNKNOWN
    a["adjudications"].append({"independent": True, "cell": "FP"})
    assert tier_matrices([a])["independently_validated"]["cells"]["UNKNOWN"] == 1


def test_matrix_reports_f1():
    m = matrix(["TP", "TP", "FP", "FN", "UNKNOWN"])
    assert m["precision_decided"] == 0.6667 and m["recall_decided"] == 0.6667 and m["f1_decided"] == 0.6667
    assert matrix(["FN"])["f1_decided"] == 0.0 and matrix(["UNKNOWN"])["f1_decided"] is None


def test_findings_adapter_records_rejections_and_outcomes():
    disc = {"contract": "C", "records": [
        {"candidate_id": "a", "template": "authority_integrity", "conclusion": "holds_within_bounds",
         "candidate_status": "proposed", "functions": ["f()"], "budget_status": "completed"},
        {"candidate_id": "b", "template": "no_wraparound", "conclusion": "not_applicable",
         "candidate_status": "rejected_not_applicable", "functions": ["g()"],
         "rejection_reason": "checked arithmetic reverts on wraparound"},
        {"candidate_id": "c", "template": "ledger_credit", "conclusion": "inconclusive",
         "candidate_status": "proposed", "functions": ["h()"], "budget_status": "timed_out"}]}
    f = from_patchwarden_discovery(disc, None, "k", "t", "v")
    assert [c["outcome"] for c in f["checks"]] == ["held", "timed_out"]
    assert f["applicability_rejections"][0]["reason"].startswith("checked arithmetic")


def test_annotations_link_requirement_statement_effect_and_ground_truth(tmp_path):
    replay = tmp_path / "replay.json"
    replay.write_text(json.dumps([{"confirmation": {"status": "CONFIRMED"}, "anvil_replay": {
        "status": "reproduced", "pre_state": {}, "post_state": {"at1.owner": "0x1", "at2.owner": "0xbad"},
        "property_holds": False, "step_txs": [{"function": "setOwner(address)", "status": 1}]}}]))
    finding = {"id": "auth.x", "claim": "finding", "family": "authorization", "template": "authority_integrity",
               "requirement": "only the owner changes owner",
               "sites": [{"line": 12, "function": "setOwner(address)", "role": "direct", "kind": "write"}]}
    disc = {"contract": "C", "records": [{"candidate_id": "auth.x", "title": "only the owner changes owner",
                                          "provenance": {"origin": "inferred", "validation_status": "unreviewed"},
                                          "applicability": [{"name": "c1", "holds": True, "detail": "d"}],
                                          "assumptions": ["EOA"], "replay": {"file": str(replay)},
                                          "witness": {"steps": [{"function": "setOwner(address)", "caller": "0xa",
                                                                 "value": "0", "args": [{"name": "o", "value": 7}]}]}}]}
    auto = automatic_cell_v2(VULN, _f([_chk("authorization", "violated_confirmed", "auth.x")], [finding]),
                             None, SCOPE)
    rec = adjudication_record({"case_id": "v", "task_id": "v"}, VULN, _f(findings=[finding]), auto,
                              {12: "owner = o;"})
    rec["framework"] = "new"
    add_adjudication(rec, "author", False, "TP", "write at the labeled line", {"auth.x": "TP"})
    src = [f"line {i}" for i in range(1, 30)]
    anns = annotate_case(rec, disc, src)
    a = anns[0]
    assert a["kind"] == "claimed_finding" and a["requirement"]["accepted_automatically"] is False
    assert a["affected_statement"]["lines"] == [12] and a["affected_statement"]["code"] == {"12": "line 12"}
    assert a["execution_effect"]["observed_state"]["at2.owner"] == "0xbad"
    assert a["execution_effect"]["property_holds_on_replay"] is False
    assert a["ground_truth"]["lines"] == [12] and a["decisions"]["author"]["cell"] == "TP"
    assert a["independent_review"]["decision"] is None and a["independent_review"]["questions"]
    md = review_sheet(anns)
    assert "Independent review" in md and "setOwner" in md
    write_case_annotations(tmp_path / "ann", "v", [(rec, disc)], src)
    assert (tmp_path / "ann" / "v.json").is_file() and (tmp_path / "ann" / "v.md").is_file()
