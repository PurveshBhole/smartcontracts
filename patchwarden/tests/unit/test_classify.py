"""Result classification: VIOLATED / PROVED_BOUNDED / UNKNOWN. A timeout or incomplete
exploration must never be reported as safe."""

from patchwarden.symbolic import classify as C
from patchwarden.toolchain.halmos import HalmosTestOutcome, HalmosWarning


def oc(exitcode, models=None, bounded_loops=0, warnings=None, num_paths=(3, 3, 0)):
    return HalmosTestOutcome(signature="check_prop()", exitcode=exitcode, models=models or [],
                             num_bounded_loops=bounded_loops, warnings=warnings or [], num_paths=list(num_paths))


def cover(exitcode, valid=True):
    return HalmosTestOutcome(signature="check_cover_x()", exitcode=exitcode,
                             models=[{"is_valid": valid}] if exitcode == 1 else [])


REQ = {"id": "assumptions_satisfiable", "required": True}
REQ2 = {"id": "function_reachable", "required": True}


def test_violated_on_valid_counterexample():
    r = C.classify(oc(1, models=[{"is_valid": True, "model": {}}]), [(REQ, cover(1))])
    assert r.status == C.VIOLATED


def test_potentially_invalid_counterexample_is_unknown():
    r = C.classify(oc(1, models=[{"is_valid": False}]), [(REQ, cover(1))])
    assert r.status == C.UNKNOWN


def test_proved_bounded_requires_pass_and_covers():
    r = C.classify(oc(0), [(REQ, cover(1)), (REQ2, cover(1))])
    assert r.status == C.PROVED_BOUNDED


def test_pass_with_unreachable_required_cover_is_unknown():
    r = C.classify(oc(0), [(REQ, cover(0))])  # cover PASS => unreachable
    assert r.status == C.UNKNOWN
    assert "vacuous" in r.reason


def test_pass_with_loop_bound_is_unknown():
    r = C.classify(oc(0, bounded_loops=2), [(REQ, cover(1))])
    assert r.status == C.UNKNOWN
    assert "incomplete" in r.reason.lower()


def test_pass_with_loop_warning_is_unknown():
    w = [HalmosWarning(code="loop-bound", function="check_prop", text="...")]
    r = C.classify(oc(0, warnings=w), [(REQ, cover(1))])
    assert r.status == C.UNKNOWN


def test_timeout_is_unknown_not_safe():
    r = C.classify(oc(2), [(REQ, cover(1))])
    assert r.status == C.UNKNOWN
    assert "timeout" in r.reason.lower()


def test_revert_all_is_unknown():
    r = C.classify(oc(4), [(REQ, cover(1))])
    assert r.status == C.UNKNOWN


def test_no_main_result_is_unknown():
    r = C.classify(None, [])
    assert r.status == C.UNKNOWN


def test_cover_classification():
    assert C.classify_cover(cover(1), True, REQ).status == "REACHABLE"
    assert C.classify_cover(cover(0), True, REQ).status == "UNREACHABLE"
    assert C.classify_cover(cover(2), True, REQ).status == C.UNKNOWN
