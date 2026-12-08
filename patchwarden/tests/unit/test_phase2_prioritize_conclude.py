"""Phase 2, tasks 6 and 8: prioritization (semantic + deterministic baseline), the per-function
non-vacuity refinement, strict conclusions and validation reviews."""

import copy

from patchwarden.analysis.sdg import build_sdg
from patchwarden.discovery.conclude import (HOLDS, INCONCLUSIVE, NOT_APPLICABLE, NOT_CHECKED, UNSUPPORTED, conclude,
                                       refine, refinement)
from patchwarden.discovery.infer import CHECKABLE, infer_candidates
from patchwarden.discovery.prioritize import WEIGHTS, prioritize, rank_semantic
from patchwarden.discovery.run import apply_reviews, review_for

from tests.unit.test_phase2_inference import escrow, settings, wallet


def _rank(c):
    sdg = build_sdg(c)
    cands = infer_candidates(c, sdg)
    return cands, prioritize(cands, sdg, c)


def test_rankings_are_deterministic_and_cover_only_proposed_candidates():
    cands, r1 = _rank(wallet())
    _, r2 = _rank(wallet())
    assert r1 == r2
    proposed = {c.id for c in cands if c.status in CHECKABLE}  # applicable + unresolved
    for s in ("semantic", "baseline"):
        assert {e["candidate_id"] for e in r1[s]} == proposed
        assert [e["rank"] for e in r1[s]] == list(range(1, len(proposed) + 1))
    assert abs(sum(WEIGHTS.values()) - 1.0) < 1e-9


def test_semantic_features_are_bounded_and_explained():
    _, r = _rank(wallet())
    for e in r["semantic"]:
        f = e["features"]
        for k in ("dependency_relevance", "evidence_quality", "uncovered_states"):
            assert 0.0 <= f[k] <= 1.0
        assert 0.0 <= e["score"] <= 1.0
    # security-relevant candidates with a cross-account decrease outrank pure functional relations
    order = [e["candidate_id"] for e in r["semantic"]]
    assert order.index(next(i for i in order if ".account_isolation." in i)) < order.index(
        next(i for i in order if ".ledger_credit." in i))


def test_greedy_novelty_lowers_redundant_candidates():
    c = escrow()
    sdg = build_sdg(c)
    cands = [x for x in infer_candidates(c, sdg) if x.template in ("step_transitions", "terminal_absorbing")]
    ranked = rank_semantic(cands, sdg)
    assert ranked[0]["features"]["uncovered_states"] > ranked[1]["features"]["uncovered_states"]


def test_baseline_ignores_semantic_features():
    cands, r = _rank(settings())
    fam = [e["features"]["family"] for e in r["baseline"]]
    assert fam == sorted(fam, key=["authorization_integrity", "asset_consistency", "single_use",
                                   "state_transition", "idempotency"].index)
    assert all(e["score"] is None for e in r["baseline"])


# --- refinement (Phase 2.1 audited rule R1) ----------------------------------------------------

def _check(seq, status, fr="REACHABLE", last="REACHABLE", complete=None, complete_exploration=True, extra=None):
    covers = [{"id": "assumptions_satisfiable", "required": True, "status": "REACHABLE"},
              {"id": "function_reachable", "required": True, "status": fr},
              {"id": "last_step_success", "required": False, "status": last}]
    if complete is not None:
        covers.append({"id": "sequence_executable", "required": False, "status": complete})
    covers += extra or []
    return {"check_id": "q" + "_".join(seq), "sequence": seq, "unmodeled_behaviours": [], "classification": {
        "status": status, "main_exitcode": 0 if complete_exploration else None,
        "incomplete_signals": [] if complete_exploration else ["x"], "run_signals": [], "modelling_blockers": [],
        "covers": covers}}


def _result(checks, status="UNKNOWN", **cov):
    return {"status": status, "unsupported": [], "reason": "r", "sequence_checks": checks,
            "coverage": {"excluded_entry_points": [], "truncated": False, "sequences_required": len(checks), **cov}}


ESCROW_CHECKS = [_check(["lock()"], "PROVED_BOUNDED", complete="REACHABLE"),
                 _check(["settle()"], "UNKNOWN", fr="UNREACHABLE", last="UNREACHABLE", complete="UNREACHABLE"),
                 _check(["lock()", "settle()"], "PROVED_BOUNDED", complete="REACHABLE")]


def test_refinement_upgrades_vacuous_sequences_with_recorded_conditions():
    rec = refinement(_result(ESCROW_CHECKS))
    assert rec["applied"] and rec["refined_status"] == "PROVED_BOUNDED" and rec["original_status"] == "UNKNOWN"
    assert rec["rule"] == "R1_vacuous_sequence_discharge"
    assert [c["id"] for c in rec["conditions"]] == ["C1_coverage_complete", "C2_only_vacuity",
                                                   "C3_per_function_reachability",
                                                   "C4_effective_depth_measured_and_positive"]
    assert all(c["holds"] for c in rec["conditions"])
    assert rec["reachability"]["per_function"]["settle()"]["via_sequence"] == "lock() -> settle()"
    assert rec["effective_depth"] == 2 and rec["requested_depth"] == 2
    assert refine(_result(ESCROW_CHECKS))[0] == "PROVED_BOUNDED"


def test_refinement_requires_measured_complete_sequence_reachability():
    unmeasured = [_check(s["sequence"], s["classification"]["status"],
                         fr=s["classification"]["covers"][1]["status"],
                         last=s["classification"]["covers"][2]["status"]) for s in ESCROW_CHECKS]
    rec = refinement(_result(unmeasured))
    assert not rec["applied"] and rec["effective_depth"] is None
    assert next(c for c in rec["conditions"] if c["id"].startswith("C4"))["holds"] is False


def _individually_reachable(length2_complete: str):
    """f and g each succeed only after h, so each is reachable as a function, but no sequence
    that starts with f or g can execute any step; [h, f] / [h, g] are the only depth-2 routes."""
    fns = ["h()", "f()", "g()"]
    checks = []
    for a in fns:
        checks.append(_check([a], "PROVED_BOUNDED" if a == "h()" else "UNKNOWN",
                             fr="REACHABLE" if a == "h()" else "UNREACHABLE",
                             last="REACHABLE" if a == "h()" else "UNREACHABLE",
                             complete="REACHABLE" if a == "h()" else "UNREACHABLE"))
    for a in fns:
        for b in fns:
            if a == "h()":
                checks.append(_check([a, b], "PROVED_BOUNDED", last="REACHABLE" if b != "h()" else "UNREACHABLE",
                                     complete=length2_complete if b != "h()" else "UNREACHABLE"))
            else:  # a in {f, g}: step 0 always reverts; step 1 runs from the deployed state
                ok = b == "h()"
                checks.append(_check([a, b], "PROVED_BOUNDED" if ok else "UNKNOWN",
                                     fr="REACHABLE" if ok else "UNREACHABLE",
                                     last="REACHABLE" if ok else "UNREACHABLE", complete="UNREACHABLE"))
    return checks


def test_individually_reachable_functions_do_not_make_their_sequence_reachable():
    rec = refinement(_result(_individually_reachable("REACHABLE")))
    reach = rec["reachability"]
    assert reach["per_function"]["f()"]["reachable"] and reach["per_function"]["g()"]["reachable"]
    assert reach["sequences"]["f() -> g()"]["reachability"] == "none"  # per-function != sequence reachability
    assert reach["sequences"]["g() -> f()"]["reachability"] == "none"
    assert reach["sequences"]["h() -> f()"]["reachability"] == "complete"
    assert "f() -> g()" in reach["vacuous_sequences"]
    assert rec["applied"] and rec["effective_depth"] == 2
    assert "cannot execute any step" in rec["claim"]


def test_claim_is_restricted_to_the_effective_depth():
    """f and g succeed for *some* caller after h, but no depth-2 sequence completes under the
    property assumptions: the bound is depth 2, the explored states are those of 1 transaction."""
    rec = refinement(_result(_individually_reachable("UNREACHABLE")))
    assert rec["applied"] and rec["effective_depth"] == 1 and rec["requested_depth"] == 2
    assert "at most 1 successful transactions" in rec["claim"]
    assert rec["reachability"]["sequences"]["h() -> f()"]["reachability"] == "partial"


def test_no_refinement_when_no_sequence_executes_completely():
    checks = [_check(["a()"], "UNKNOWN", fr="UNREACHABLE", last="UNREACHABLE", complete="UNREACHABLE"),
              _check(["b()"], "PROVED_BOUNDED", last="REACHABLE", complete="UNREACHABLE")]
    rec = refinement(_result(checks))
    assert not rec["applied"] and rec["effective_depth"] == 0


def test_pinned_sequence_that_never_completes_is_not_refined():
    """A relation pinned to [f, g]: f and g succeed individually, but never together. The required
    complete-sequence cover fails, so the check is not 'vacuous only' and stays UNKNOWN."""
    extra = [{"id": "all_steps_success", "required": True, "status": "UNREACHABLE"}]
    checks = [_check(["f()", "g()"], "UNKNOWN", fr="REACHABLE", last="REACHABLE", extra=extra)]
    rec = refinement(_result(checks))
    assert not rec["applied"] and rec["refined_status"] == "UNKNOWN"
    assert rec["reachability"]["sequences"]["f() -> g()"]["reachability"] == "partial"


def test_refinement_never_hides_incompleteness_or_coverage_gaps():
    checks = list(ESCROW_CHECKS)
    checks[1] = _check(["settle()"], "UNKNOWN", fr="UNREACHABLE", complete_exploration=False, complete="UNREACHABLE")
    assert not refinement(_result(checks))["applied"]
    assert not refinement(_result(ESCROW_CHECKS, excluded_entry_points=[{"signature": "f(uint256[])"}]))["applied"]
    assert not refinement(_result(ESCROW_CHECKS, sequences_required=4))["applied"]
    assert refinement(_result(ESCROW_CHECKS, status="VIOLATED"))["refined_status"] == "VIOLATED"


def test_phase11_proof_with_low_effective_depth_is_annotated():
    checks = [_check(["a()"], "PROVED_BOUNDED", complete="REACHABLE"),
              _check(["a()", "a()"], "PROVED_BOUNDED", complete="UNREACHABLE")]
    rec = refinement(_result(checks, status="PROVED_BOUNDED"))
    assert not rec["applied"] and rec["effective_depth"] == 1 and "effective depth" in rec["claim"]


# --- conclusions --------------------------------------------------------------------------------

PROPOSED_C = {"status": "proposed"}
INFERRED = {"origin": "inferred_from_code", "validation_status": "unreviewed", "validation_evidence": []}
ESTABLISHED = {"origin": "inferred_from_code", "validation_status": "independently_established",
               "validation_evidence": [{"kind": "design_document", "reference": "d", "statement": "s"}]}


def test_conclusions_keep_statuses_separate():
    viol = {"status": "VIOLATED", "unsupported": [], "reason": ""}
    assert conclude({"status": "rejected_not_applicable", "rejection_reason": "x"}, None, None, None, None)[0] == NOT_APPLICABLE
    assert conclude(PROPOSED_C, None, None, None, None)[0] == NOT_CHECKED
    assert conclude(PROPOSED_C, {"status": "UNKNOWN", "unsupported": ["no ledger"]}, None, None, INFERRED)[0] == UNSUPPORTED
    assert conclude(PROPOSED_C, {"status": "UNKNOWN", "unsupported": [], "reason": "t"}, "UNKNOWN", None, INFERRED)[0] == INCONCLUSIVE
    assert conclude(PROPOSED_C, {"status": "UNKNOWN", "unsupported": []}, "PROVED_BOUNDED", None, INFERRED)[0] == HOLDS
    assert conclude(PROPOSED_C, viol, "VIOLATED", "UNCONFIRMED", ESTABLISHED)[0] == "unconfirmed_counterexample"
    assert conclude(PROPOSED_C, viol, "VIOLATED", "CONFIRMED", INFERRED)[0] == "confirmed_violation_inferred_hypothesis"
    assert conclude(PROPOSED_C, viol, "VIOLATED", "CONFIRMED", ESTABLISHED)[0] == "confirmed_security_finding"


def _discovery():
    rec = {"candidate_id": "single_use.single_use.1", "contract": "CheckInRegistry", "family": "single_use",
           "template": "single_use", "relation": None, "functions": ["checkIn()"], "variables": ["checkedIn"],
           "candidate_status": "proposed", "verification": {"status": "VIOLATED", "unsupported": [], "reason": "",
                                                           "refined_status": "VIOLATED"},
           "replay": {"status": "CONFIRMED"}, "provenance": dict(INFERRED),
           "conclusion": "confirmed_violation_inferred_hypothesis", "accepted_as_security_finding": False}
    return {"records": [rec], "summary": {"by_conclusion": {}}}


def test_reviews_reclassify_without_reverification():
    rejected = [{"match": {"contract": "CheckInRegistry", "template": "single_use", "functions": ["checkIn()"]},
                 "validation": {"status": "rejected", "reason": "repeat check-ins are intended"}}]
    out = apply_reviews(_discovery(), rejected)
    (r,) = out["records"]
    assert r["conclusion"] == "confirmed_violation_rejected_property" and not r["accepted_as_security_finding"]
    assert r["verification"]["status"] == "VIOLATED"  # verification untouched
    est = [{"match": {"template": "single_use"}, "validation": {"status": "independently_established", "evidence": [
        {"kind": "specification", "reference": "terms §2", "statement": "one check-in per member"}]}}]
    (r2,) = apply_reviews(_discovery(), est)["records"]
    assert r2["conclusion"] == "confirmed_security_finding" and r2["accepted_as_security_finding"]
    other = [{"match": {"contract": "Airdrop"}, "validation": {"status": "rejected", "reason": "x"}}]
    assert apply_reviews(_discovery(), other)["records"][0]["conclusion"] == "confirmed_violation_inferred_hypothesis"


def test_review_matching_needs_every_field():
    rec = _discovery()["records"][0]
    assert review_for(rec, [{"match": {"template": "single_use", "functions": ["checkIn()"]}, "validation": {}}])
    assert review_for(rec, [{"match": {"template": "single_use", "functions": ["claim()"]}, "validation": {}}]) is None
    assert review_for(rec, [{"match": {}, "validation": {}}]) is None  # an empty match never applies
