"""Issue 2 regressions: no timeout, interruption, incomplete-exploration warning, unsupported
behaviour or missing result may ever produce PROVED_BOUNDED.

Tests marked [P1] use inputs for which the Phase 1 classifier/aggregator returned PROVED_BOUNDED
(verified by running the Phase 1 code on the same inputs; table in docs/PHASE1_1.md). The other
negative tests pin behaviour that Phase 1 already handled conservatively (unsupported-opcode
warning, missing exit code, missing cover result, nothing checked) or inputs that did not exist
in Phase 1 (sequence-enumeration truncation).
"""

from patchwarden.symbolic import classify as C
from patchwarden.toolchain.halmos import HalmosRun, HalmosTestOutcome, HalmosWarning, parse_stdout


def outcome(exitcode=0, models=None, loops=0, warnings=None, paths=(3, 3, 0)):
    return HalmosTestOutcome(signature="check_prop()", exitcode=exitcode, models=models or [],
                             num_bounded_loops=loops, warnings=warnings or [], num_paths=list(paths))


def cover(exitcode=1):
    return HalmosTestOutcome(signature="check_cover_x()", exitcode=exitcode,
                             models=[{"is_valid": True}] if exitcode == 1 else [], num_paths=[2, 1, 0],
                             num_bounded_loops=0)


def run(returncode=1, timed_out=False, error=None, warnings=None, stdout="", stderr=""):
    return HalmosRun(argv=["halmos"], returncode=returncode, timed_out=timed_out, duration_s=1.0, stdout=stdout,
                     stderr=stderr, json_path=None, json_data=None, outcomes={}, global_warnings=warnings or [],
                     error=error)


COVERS = [({"id": "assumptions_satisfiable", "required": True}, cover()),
          ({"id": "function_reachable", "required": True}, cover())]


def test_clean_pass_is_proved_bounded():
    assert C.classify(outcome(), COVERS, run()).status == C.PROVED_BOUNDED


def test_neg_timed_out_run_with_pass_is_unknown():
    """[P1] timeout after the main check reported PASS."""
    r = C.classify(outcome(), COVERS, run(returncode=None, timed_out=True, error="timeout"))
    assert r.status == C.UNKNOWN and "timeout" in r.reason


def test_neg_interrupted_run_exit_codes_are_unknown():
    """[P1] abnormal exit codes after a PASS."""
    for rc in (130, 137, 143, -9, -15, 2):
        r = C.classify(outcome(), COVERS, run(returncode=rc))
        assert r.status == C.UNKNOWN, rc
        assert "abnormally" in r.reason


def test_neg_global_setup_loop_bound_warning_is_unknown():
    """[P1] global (setUp) loop-bound warning."""
    w = HalmosWarning(code="loop-bound", function=None,
                      text="setUp(): paths have not been fully explored due to the loop unrolling bound: 3")
    r = C.classify(outcome(), COVERS, run(warnings=[w]))
    assert r.status == C.UNKNOWN and "global" in r.reason


def test_neg_codeless_width_limit_warning_is_unknown():
    """[P1] code-less --width limit warning."""
    _, warnings = parse_stdout("WARNING  check_prop(): incomplete execution due to the specified limit: --width 10\n")
    assert warnings and warnings[0].code is None and warnings[0].function == "check_prop"
    r = C.classify(outcome(warnings=warnings), COVERS, run())
    assert r.status == C.UNKNOWN and "incomplete execution" in r.reason


def test_neg_codeless_depth_limit_global_warning_is_unknown():
    """[P1] global code-less --depth limit warning."""
    w = HalmosWarning(code=None, function=None, text="setUp(): incomplete execution due to the specified limit: --depth 5")
    assert C.classify(outcome(), COVERS, run(warnings=[w])).status == C.UNKNOWN


def test_neg_internal_error_and_traceback_are_unknown():
    """[P1] internal error / Python traceback."""
    w = HalmosWarning(code="internal-error", function=None, text="Encountered ValueError: x")
    assert C.classify(outcome(), COVERS, run(warnings=[w])).status == C.UNKNOWN
    tb = "Traceback (most recent call last):\n  File ...\nKeyError: 'x'"
    assert C.classify(outcome(), COVERS, run(stderr=tb)).status == C.UNKNOWN


def test_neg_unsupported_opcode_warning_is_unknown():
    w = HalmosWarning(code="unsupported-opcode", function="check_prop", text="unsupported opcode")
    assert C.classify(outcome(warnings=[w]), COVERS, run()).status == C.UNKNOWN


def test_neg_unrecognized_warning_is_unknown():
    """[P1] a warning code/text this version does not know (e.g. from another Halmos release)."""
    w = HalmosWarning(code="some-future-code", function="check_prop", text="check_prop(): new condition")
    r = C.classify(outcome(warnings=[w]), COVERS, run())
    assert r.status == C.UNKNOWN and "unrecognized" in r.reason
    w2 = HalmosWarning(code=None, function=None, text="something nobody has seen before")
    assert C.classify(outcome(), COVERS, run(warnings=[w2])).status == C.UNKNOWN


def test_known_benign_warnings_do_not_block_a_proof():
    # "unknown deployed bytecode" is Halmos failing to *name* a deployed contract for traces
    # (SEVM.try_resolve_contract_info); the code is still executed. It appears in real runs on
    # 0.4.x targets, e.g. controls:unprotected-fixed.
    for text in ("Failed to generate flamegraph: boom", "console.handle: ValueError() with arg=0x00",
                 "Failed to infer type for symbol 'p_x'", "unknown deployed bytecode: 0x6080604052"):
        w = HalmosWarning(code=None, function=None, text=text)
        assert C.classify(outcome(), COVERS, run(warnings=[w])).status == C.PROVED_BOUNDED, text


def test_neg_missing_exit_code_is_unknown():
    assert C.classify(outcome(exitcode=None), COVERS, run()).status == C.UNKNOWN


def test_neg_missing_required_cover_result_is_unknown():
    covers = [({"id": "assumptions_satisfiable", "required": True}, cover()),
              ({"id": "function_reachable", "required": True}, None)]
    r = C.classify(outcome(), covers, run())
    assert r.status == C.UNKNOWN and "function_reachable" in r.reason


def test_neg_unmodeled_behaviour_is_unknown():
    """[P1] Phase 1 had no unmodeled-behaviour check."""
    r = C.classify(outcome(), COVERS, run(), unmodeled=["f(): delegatecall to a parameter-controlled address"])
    assert r.status == C.UNKNOWN and "unmodeled" in r.reason


def test_neg_uncontrolled_environment_is_unknown():
    """[P1] Phase 1 did not track environment inputs."""
    r = C.classify(outcome(), COVERS, run(), uncontrolled_env=["block.coinbase"])
    assert r.status == C.UNKNOWN and "block.coinbase" in r.reason


def test_cover_pass_under_incomplete_run_is_unknown_not_unreachable():
    cov = C.classify_cover(cover(exitcode=0), True, {"id": "c"}, run_level=["halmos run exceeded its timeout"])
    assert cov.status == C.UNKNOWN


def test_violation_survives_later_interruption_but_is_annotated():
    r = C.classify(outcome(exitcode=1, models=[{"is_valid": True, "model": {}}]), COVERS, run(returncode=137))
    assert r.status == C.VIOLATED and "137" in r.reason


# --- property-level aggregation -------------------------------------------------------------

def test_aggregate_all_proved():
    st, _ = C.aggregate([("a", C.PROVED_BOUNDED), ("b", C.PROVED_BOUNDED)], expected=2, blockers=[])
    assert st == C.PROVED_BOUNDED


def test_neg_aggregate_missing_sequence_result_is_unknown():
    """[P1] Phase 1 skipped functions whose check plan could not be compiled (PropertyError) and
    aggregated the remaining checks."""
    st, why = C.aggregate([("a", C.PROVED_BOUNDED)], expected=2, blockers=[])
    assert st == C.UNKNOWN and "1 of 2" in why


def test_neg_aggregate_excluded_entry_points_is_unknown():
    """[P1] Phase 1 never checked fallback/receive or unsupported-ABI functions yet reported
    PROVED_BOUNDED."""
    st, why = C.aggregate([("a", C.PROVED_BOUNDED)], expected=1,
                          blockers=["entry points not modeled: g(uint256[]) (array)"])
    assert st == C.UNKNOWN and "g(uint256[])" in why


def test_neg_aggregate_truncated_enumeration_is_unknown():
    st, _ = C.aggregate([("a", C.PROVED_BOUNDED)], expected=1,
                        blockers=["sequence enumeration truncated at 1 of 12"])
    assert st == C.UNKNOWN


def test_neg_aggregate_nothing_checked_is_unknown():
    assert C.aggregate([], expected=0, blockers=[])[0] == C.UNKNOWN


def test_aggregate_violation_wins():
    st, why = C.aggregate([("a", C.UNKNOWN), ("deposit() -> claimOwnership(address)", C.VIOLATED)],
                          expected=12, blockers=["x"])
    assert st == C.VIOLATED and "claimOwnership" in why
