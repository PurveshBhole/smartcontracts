"""Phase 5, Task 1: repair result classification, and regression tests for the Phase 4.1 acceptance-label
limitation (an unexecuted behavioural-preservation check read as successful preservation)."""

from __future__ import annotations

from patchwarden.verification.classify import LABELS, classify, from_validation_report


def stage(name, status, **details):
    return {"name": name, "status": status, "summary": "", "details": details, "wall_s": 0.0}


def phase41_report(behaviour="SKIPPED", tests="SKIPPED", related="SKIPPED", obligations=None, replay="PASS",
                   symbolic="PASS", liveness="PASS", candidate_status="provisionally_validated"):
    bh = stage("behaviour_preservation", behaviour, **({"obligations": obligations} if obligations else {}))
    return {"schema": "patchwarden.repair_validation/1", "candidate_status": candidate_status, "failed_stage": None,
            "stages": [stage("schema", "PASS"), stage("anchors", "PASS"), stage("policy", "PASS"),
                       stage("compile", "PASS"), stage("interface", "PASS"), stage("counterexample_replay", replay),
                       stage("regression_tests", tests), bh, stage("symbolic_recheck", symbolic),
                       stage("functionality", liveness), stage("related_properties", related)]}


ALL5 = {k: {"status": "PASS", "unsupported": False} for k in
        ("authorized_calls", "parameter_ranges", "state_updates", "asset_consistency", "witness_variants")}


# ----------------------------------------------------------------------------------------------- the 4.1 limitation
def test_regression_phase41_skipped_preservation_was_provisionally_validated_and_is_now_unassessed():
    """Phase 4.1 labelled this candidate ``provisionally_validated`` ("provisionally_repaired"): every REQUIRED
    stage passed and the behaviour check and the tests were merely SKIPPED. Phase 5 must not read that as preserved."""
    rep = phase41_report(behaviour="SKIPPED", tests="SKIPPED", related="SKIPPED")
    c = from_validation_report(rep)
    assert c["phase4_1"]["candidate_status"] == "provisionally_validated"  # the 4.1 status is preserved verbatim
    assert c["label"] == "security_passed_preservation_unassessed" and not c["accepted"]
    assert c["title"] == "Security obligations passed, preservation unassessed"


def test_regression_phase41_unsupported_behaviour_obligations_are_partial_not_preserved():
    """Phase 4.1 let unsupported behaviour obligations (UNKNOWN, unsupported) through as a stage PASS."""
    obs = dict(ALL5, parameter_ranges={"status": "UNKNOWN", "unsupported": True},
               witness_variants={"status": "UNKNOWN", "unsupported": True})
    c = from_validation_report(phase41_report(behaviour="PASS", tests="PASS", obligations=obs))
    assert c["label"] == "security_passed_partial_preservation"
    assert "parameter_ranges=UNSUPPORTED" in c["reason"]


def test_regression_liveness_alone_is_not_preservation_evidence():
    c = from_validation_report(phase41_report(behaviour="SKIPPED", tests="SKIPPED", liveness="PASS"))
    assert c["label"] == "security_passed_preservation_unassessed"
    assert any(o["id"] == "liveness.function_liveness" and o["status"] == "PASS" for o in c["obligations"])


def test_phase41_fully_checked_candidate_is_bounded_verified():
    c = from_validation_report(phase41_report(behaviour="PASS", tests="PASS", related="PASS", obligations=ALL5))
    assert c["label"] == "bounded_verified" and c["accepted"]


def test_phase41_failures_and_open_security_obligations():
    assert from_validation_report(phase41_report(behaviour="FAIL", obligations=dict(ALL5, authorized_calls={
        "status": "FAIL"}), candidate_status="rejected"))["label"] == "incorrect_repair"
    assert from_validation_report(phase41_report(liveness="FAIL", candidate_status="rejected"))["label"] == \
        "incorrect_repair"
    assert from_validation_report(phase41_report(replay="UNKNOWN", candidate_status="inconclusive"))["label"] == \
        "inconclusive_repair"
    assert from_validation_report(phase41_report(symbolic="SKIPPED", candidate_status="inconclusive"))["label"] == \
        "inconclusive_repair"


# ----------------------------------------------------------------------------------------------- verifier obligations
def ob(i, cat, st, blocking=True):
    return {"id": i, "category": cat, "status": st, "blocking": blocking, "outcome": st}


SEC = [ob("sanity.compile", "sanity", "PASS"), ob("sanity.interface", "sanity", "PASS"),
       ob("security.main", "security", "PASS")]


def test_six_labels():
    assert set(LABELS) == {"incorrect_repair", "unsupported_verification", "inconclusive_repair",
                           "security_passed_preservation_unassessed", "security_passed_partial_preservation",
                           "bounded_verified"}


def test_unexecuted_preservation_is_never_successful_preservation():
    skipped = [ob("preservation.relational_symbolic", "preservation", "SKIPPED"),
               ob("preservation.differential", "preservation", "SKIPPED"),
               ob("preservation.regression_tests", "preservation", "SKIPPED")]
    assert classify(SEC + skipped)["label"] == "security_passed_preservation_unassessed"
    unknown = [ob("preservation.relational_symbolic", "preservation", "UNKNOWN"),
               ob("preservation.differential", "preservation", "UNSUPPORTED")]
    assert classify(SEC + unknown)["label"] == "security_passed_preservation_unassessed"


def test_partial_and_full_preservation():
    part = [ob("preservation.relational_symbolic", "preservation", "PASS"),
            ob("preservation.relational_coverage", "preservation", "UNKNOWN"),
            ob("preservation.regression_tests", "preservation", "SKIPPED")]
    c = classify(SEC + part)
    assert c["label"] == "security_passed_partial_preservation" and "relational_coverage=UNKNOWN" in c["reason"]
    full = [ob("preservation.relational_symbolic", "preservation", "PASS"),
            ob("preservation.relational_coverage", "preservation", "PASS"),
            ob("preservation.differential", "preservation", "PASS"),
            ob("preservation.regression_tests", "preservation", "SKIPPED"),  # not configured: no tests in the task
            ob("regression.x", "regression", "PASS")]
    c = classify(SEC + full)
    assert c["label"] == "bounded_verified" and c["accepted"] and "not complete functional equivalence" in c["statement"]


def test_unknown_and_unsupported_are_never_correct():
    assert classify([ob("security.main", "security", "UNKNOWN")])["label"] == "inconclusive_repair"
    assert classify([ob("security.main", "security", "UNSUPPORTED")])["label"] == "unsupported_verification"
    assert classify(SEC + [ob("security.alt.y", "security", "UNKNOWN"),
                           ob("preservation.relational_symbolic", "preservation", "PASS")])["label"] == \
        "inconclusive_repair"
    for lab in ("inconclusive_repair", "unsupported_verification"):
        assert lab not in {"bounded_verified"}


def test_failures_are_incorrect_and_hypotheses_never_decide():
    pres = [ob("preservation.relational_symbolic", "preservation", "PASS")]
    assert classify(SEC + pres + [ob("security.alt.z", "security", "FAIL")])["label"] == "incorrect_repair"
    assert classify(SEC + pres + [ob("regression.r", "regression", "FAIL")])["label"] == "incorrect_repair"
    assert classify(SEC + [ob("preservation.differential", "preservation", "FAIL")])["label"] == "incorrect_repair"
    assert classify([ob("sanity.compile", "sanity", "FAIL")])["label"] == "incorrect_repair"
    c = classify(SEC + pres + [ob("hypothesis.alt.h", "hypothesis", "FAIL", blocking=False)])
    assert c["label"] == "bounded_verified" and any("hypothes" in n for n in c["notes"])


def test_rejected_requirement_and_research_mode():
    c = classify(SEC, requirement_status="rejected")
    assert c["label"] == "unsupported_verification" and c["reason_code"] == "requirement_rejected"
    c = classify(SEC + [ob("preservation.differential", "preservation", "PASS")], research=True)
    assert c["label"] == "bounded_verified" and any("provisional" in n for n in c["notes"])


def test_regression_disabled_preservation_with_passing_regression_properties_is_unassessed():
    """Found during the Phase 5 demonstration: with preservation disabled, passing REGRESSION properties were counted
    as preservation evidence and the disabled checks (then SKIPPED, i.e. 'not configured') were ignored, so the
    candidate read as bounded_verified. Regression properties never stand in for behavioural preservation, and a
    disabled check is NOT_RUN, never satisfied."""
    obs = SEC + [ob("regression.idempotent.a", "regression", "PASS"), ob("regression.idempotent.b", "regression", "PASS"),
                 ob("preservation.relational_symbolic", "preservation", "NOT_RUN"),
                 ob("preservation.differential", "preservation", "NOT_RUN"),
                 ob("preservation.regression_tests", "preservation", "NOT_RUN")]
    c = classify(obs)
    assert c["label"] == "security_passed_preservation_unassessed" and not c["accepted"]
    assert "not behavioural-preservation evidence" in c["reason"]
    part = SEC + [ob("regression.r", "regression", "PASS"), ob("preservation.differential", "preservation", "PASS"),
                  ob("preservation.relational_symbolic", "preservation", "NOT_RUN")]
    assert classify(part)["label"] == "security_passed_partial_preservation"
