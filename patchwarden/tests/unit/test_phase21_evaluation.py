"""Phase 2.1, tasks 1 and 4: evaluation classification and inference-quality metrics.

Regression for the Phase 2 flaw: ``no_violation`` expectations accepted ``inconclusive``, i.e. an
inconclusive verification could count as a proved negative."""

from patchwarden.discovery.evaluate import (
    _best,
    aggregate,
    cell,
    detection_ratios,
    external_outcome,
    inference_quality,
    ratios,
    record_outcome,
    validated_cell,
)


def R(cid, template, conclusion, status="proposed", functions=(), variables=(), params=None, witness_fns=None,
      provenance=None):
    rec = {"candidate_id": cid, "template": template, "candidate_status": status, "conclusion": conclusion,
           "functions": list(functions), "variables": list(variables), "property": {"params": params or {}},
           "provenance": provenance}
    if witness_fns:
        rec["witness"] = {"steps": [{"function": f} for f in witness_fns]}
    return rec


def test_inconclusive_is_never_a_negative():
    for conclusion in ("inconclusive", "unconfirmed_counterexample", "not_checked"):
        out = record_outcome(R("c", "t", conclusion))
        assert out == "unknown"
        assert cell(False, out) == "unknown" and cell(True, out) == "unknown"


def test_confusion_cells():
    assert cell(True, "flagged") == "TP" and cell(False, "flagged") == "FP"
    assert cell(True, "cleared") == "FN" and cell(False, "cleared") == "TN"
    assert cell(True, "not_inferred") == "FN" and cell(False, "rejected") == "TN"
    assert cell(True, "flagged_unresolved") == "unresolved" and cell(False, "flagged_unresolved") == "unresolved"
    assert cell(True, "unsupported") == "unsupported"
    assert record_outcome(R("c", "t", "confirmed_violation_unresolved_hypothesis", status="unresolved")) == \
        "flagged_unresolved"
    assert record_outcome(R("c", "t", "not_applicable", status="rejected_not_applicable")) == "rejected"


def test_strongest_matching_record_decides():
    recs = [R("a", "t", "holds_within_bounds"), R("b", "t", "confirmed_violation_inferred_hypothesis")]
    assert _best(recs)[0] == "flagged"
    assert _best([])[0] == "not_inferred"
    assert _best([R("a", "t", "inconclusive"), R("b", "t", "holds_within_bounds")])[0] == "cleared"


def test_validated_matrix_requires_validation_evidence():
    raw = R("a", "t", "confirmed_violation_inferred_hypothesis")
    assert validated_cell(True, "flagged", raw) == "awaiting_validation"
    sec = R("a", "t", "confirmed_security_finding")
    assert validated_cell(True, "flagged", sec) == "TP" and validated_cell(False, "flagged", sec) == "FP"
    assert validated_cell(False, "cleared", None) == "TN"


ANNS = [{"id": "r1", "kind": "requirement", "match": {"template": "single_use"}, "defect": True, "expressible": True},
        {"id": "r2", "kind": "requirement", "match": {"template": "idempotent"}, "defect": False, "expressible": True},
        {"id": "r3", "kind": "requirement", "match": {"template": "invariant"}, "defect": False, "expressible": False},
        {"id": "x1", "kind": "invalid_property", "match": {"template": "terminal_absorbing"}, "defect": False},
        {"id": "x2", "kind": "invalid_property", "match": {"template": "step_transitions", "params": {"allowed": [[0, 1]]}},
         "defect": False}]


def test_inference_quality_counts_and_ratios():
    est = {"validation_status": "independently_established"}
    recs = [R("a", "single_use", "confirmed_violation_inferred_hypothesis", provenance=est),
            R("b", "idempotent", "holds_within_bounds"),
            R("c", "terminal_absorbing", "confirmed_violation_inferred_hypothesis"),
            R("d", "step_transitions", "holds_within_bounds", params={"allowed": [[0, 1], [1, 0]]}),  # unannotated
            R("e", "step_transitions", "not_applicable", status="rejected_not_applicable", params={"allowed": [[0, 1]]}),
            R("f", "single_use", "confirmed_violation_unresolved_hypothesis", status="unresolved")]
    q = inference_quality(recs, ANNS)
    assert (q["applicable"], q["applicable_valid"], q["applicable_invalid"], q["applicable_unannotated"]) == (4, 2, 1, 1)
    assert (q["unresolved"], q["unresolved_valid"]) == (1, 1)
    assert (q["rejected"], q["rejected_invalid"]) == (1, 1)
    assert (q["requirements"], q["requirements_matched"], q["requirements_expressible"]) == (3, 2, 2)
    r = ratios(q)
    assert r["precision"] == round(2 / 3, 4) and r["false_hypothesis_rate"] == round(1 / 3, 4)
    assert r["recall"] == round(2 / 3, 4) and r["recall_expressible"] == 1.0
    assert r["validation_coverage"] == 0.25


def test_aggregate_and_ratios_with_undecided_cases():
    e1 = {"confusion": {"TP": 1, "FP": 1, "FN": 0, "TN": 2, "unresolved": 1, "unknown": 1, "unsupported": 0},
          "validated_confusion": {"TP": 0, "FP": 0, "FN": 0, "TN": 2, "unresolved": 0, "unknown": 1, "unsupported": 0,
                                  "awaiting_validation": 3}}
    agg = aggregate([e1, e1])
    assert agg["confusion"]["TP"] == 2 and agg["confusion"]["unknown"] == 2
    d = detection_ratios(agg["confusion"])
    assert d["precision"] == 0.5 and d["recall"] == 1.0 and d["undecided_cases"] == 4


def test_external_outcomes_follow_benchmark_labels():
    hit = R("a", "authority_integrity", "confirmed_violation_inferred_hypothesis", witness_fns=["setOwner(address)"])
    other = R("b", "single_use", "confirmed_violation_inferred_hypothesis", witness_fns=["claim()"])
    out, _, matched, unmatched = external_outcome("access_control", ["setOwner(address)"], [hit, other])
    assert out == "flagged" and len(matched) == 1 and unmatched[0]["candidate_id"] == "b"
    unres = R("c", "single_use", "confirmed_violation_unresolved_hypothesis", status="unresolved",
              witness_fns=["setOwner(address)"])
    assert external_outcome("access_control", ["setOwner(address)"], [unres])[0] == "flagged_unresolved"
    assert external_outcome("reentrancy", ["withdraw()"], [])[0] == "unsupported"
    inc = R("d", "authority_integrity", "inconclusive", functions=["setOwner(address)"])
    assert external_outcome("access_control", ["setOwner(address)"], [inc])[0] == "unknown"
    ok = R("e", "authority_integrity", "holds_within_bounds", functions=["setOwner(address)"])
    assert external_outcome("access_control", ["setOwner(address)"], [ok])[0] == "cleared"
    assert external_outcome("arithmetic", ["add(uint256)"], [ok])[0] == "not_inferred"
    assert external_outcome("arithmetic", [], [])[0] == "unknown"  # labeled lines outside entry points


def test_contract_wide_property_exercises_every_checked_entry_point():
    """Regression (first external run): a contract-wide property has no target function, so its
    inconclusive check of the labeled function was reported as 'not_inferred' (an FN)."""
    def wide(cid, conclusion, statuses):
        rec = R(cid, "authority_integrity", conclusion)
        rec["verification"] = {"sequence_checks": [{"sequence": [f], "status": st} for f, st in statuses]}
        return rec

    inc = wide("a", "inconclusive", [("set(uint256,uint256)", "PROVED_BOUNDED"), ("withdraw()", "UNKNOWN")])
    out, reason, _, _ = external_outcome("access_control", ["set(uint256,uint256)"], [inc])
    assert out == "unknown" and "inconclusive" in reason
    held = wide("b", "holds_within_bounds", [("<fallback>", "PROVED_BOUNDED"), ("kill()", "PROVED_BOUNDED")])
    assert external_outcome("access_control", ["fallback"], [held])[0] == "cleared"
    assert external_outcome("access_control", ["other()"], [held])[0] == "not_inferred"
    from patchwarden.discovery.evaluate import labeled_checks

    rows = labeled_checks(["set(uint256,uint256)"], [inc])
    assert rows == [{"candidate_id": "a", "template": "authority_integrity", "sequence": ["set(uint256,uint256)"],
                     "status": "PROVED_BOUNDED", "record_conclusion": "inconclusive"}]


def test_labeled_entry_point_the_harness_cannot_model_is_unsupported():
    """Regression (first external run): a labeled entry point excluded from every check because
    of an unsupported parameter type was reported as 'not_inferred' (an FN)."""
    rec = R("a", "authority_integrity", "inconclusive", functions=["transferOwnership(address)"])
    rec["verification"] = {"sequence_checks": [{"sequence": ["pause()"], "status": "PROVED_BOUNDED"}],
                           "coverage": {"excluded_entry_points": [
                               {"signature": "batchTransfer(address[],uint256)",
                                "reason": "parameter type(s) ['address[]'] not supported"}]}}
    out, reason, _, _ = external_outcome("arithmetic", ["batchTransfer(address[],uint256)"], [rec])
    assert out == "unsupported" and "address[]" in reason
    assert external_outcome("arithmetic", ["other()"], [rec])[0] == "not_inferred"


def test_review_rejected_property_is_a_rejection_not_a_pending_flag():
    """Regression (Phase 2.1 demo): after a review rejected the property, the violation was still
    counted as a flag (raw matrix FP, validated matrix 'awaiting_validation')."""
    rej = R("a", "single_use", "confirmed_violation_rejected_property", status="unresolved")
    assert record_outcome(rej) == "rejected"
    assert cell(False, "rejected") == "TN" and validated_cell(False, "rejected", rej) == "TN"
    assert validated_cell(True, "rejected", rej) == "FN"  # rejecting a real requirement is a miss
