"""Phase 4.1 (Tasks 1 and 2): patch-validation replay outcomes, revert attribution and regression-test judging.

The legacy rule below is the Phase 4 ``Validator._replay`` acceptance rule, kept only to reproduce its weakness:
it read the evidence of the confirmation replay, whose test asserts that the violation reproduces (so on a repaired
contract that test fails by design and its status could not be required), and accepted "not reproduced" without
checking the assumption flags, the harness outcome or why a step reverted.
"""

from __future__ import annotations

import json

import pytest

from patchwarden.repair import patch_replay as PR
from patchwarden.repair.apply import AppliedEdit, ApplyResult
from patchwarden.repair.validate import Stage, expected_test_names, feedback_items, judge_test_run

ATTACKER = "0x0046850000040001118001000090000000000002"
TARGET = "0xaaaa00000000000000000000000000000000aaaa"
WITNESS = {"leaves": {"caller": ATTACKER},
           "steps": [{"function": "proposeOwner(address)", "caller": ATTACKER, "value": "0", "calldata": "0x1234abcd",
                      "block_number": 7000001, "block_timestamp": 1700000012},
                     {"function": "acceptOwnership()", "caller": ATTACKER, "value": "0", "calldata": "0x79ba5097",
                      "block_number": 7000002, "block_timestamp": 1700000024}]}


def err(msg: str) -> str:
    data = msg.encode()
    return ("0x08c379a0" + f"{32:064x}" + f"{len(data):064x}" + data.hex().ljust(((len(data) + 31) // 32) * 64, "0"))


def panic(code: int) -> str:
    return "0x4e487b71" + f"{code:064x}"


def evidence(oks=(True, True), rets=("0x", "0x"), *, assumptions=True, post=True, prop=True, **over):
    ev = {"run_token": "tok", "case": "cex", "target": TARGET, "steps": len(oks), "completed": True,
          "assumptions_hold": assumptions, "post_assumptions_hold": post, "property_holds": prop}
    for i, (ok, ret) in enumerate(zip(oks, rets)):
        st = WITNESS["steps"][i]
        ev.update({f"s{i}.caller": ATTACKER, f"s{i}.value": 0, f"s{i}.calldata": st["calldata"], f"s{i}.ok": ok,
                   f"s{i}.ret": ret, f"s{i}.block_number": st["block_number"],
                   f"s{i}.block_timestamp": st["block_timestamp"]})
    ev.update(over)
    return ev


GUARD_INFO = PR.PatchInfo(edited_functions=["proposeOwner(address)"], messages_added=["not owner"],
                          messages_touched=["not owner"], check_functions=["proposeOwner(address)"])


def classify(ev, *, info=GUARD_INFO, run_ok=True, timed_out=False, test_status="Success", problems=(),
             structural=(), original_step_ok=None, test_reason=None):
    return PR.classify_counterexample(structural_problems=list(structural), run_ok=run_ok, timed_out=timed_out,
                                      test_status=test_status, evidence=ev, evidence_problems=list(problems),
                                      witness=WITNESS, info=info, original_step_ok=original_step_ok,
                                      test_reason=test_reason)


def legacy_phase4_decision(checks: dict, violation_reproduced) -> str:
    trusted = all(checks.get(k) for k in ("witness_matches_plan", "forge_completed", "evidence_present",
                                          "evidence_fresh", "evidence_token_matches", "steps_match_witness"))
    if violation_reproduced is True:
        return "FAIL"
    return "PASS" if trusted and violation_reproduced is False else "UNKNOWN"


LEGACY_TRUSTED = {k: True for k in ("witness_matches_plan", "forge_completed", "evidence_present", "evidence_fresh",
                                    "evidence_token_matches", "steps_match_witness")}


# ----------------------------------------------------------------------------------------------- the old weakness
def test_regression_assumptions_no_longer_hold_was_accepted_and_is_now_invalid_evidence():
    """Phase 4 accepted a replay whose witness no longer satisfied the property's assumptions (e.g. the patch
    changed what the plan reads), because only ``violation_reproduced`` was consulted."""
    assert legacy_phase4_decision(LEGACY_TRUSTED, violation_reproduced=False) == "PASS"
    r = classify(evidence(assumptions=False, prop=True))
    assert (r.outcome, r.stage_status) == (PR.EVIDENCE_INVALID, "UNKNOWN") and "assumptions" in r.reason


def test_regression_unrelated_revert_was_accepted_and_is_now_unexpected_revert():
    """Phase 4 reported PASS ("step(s) [1] now revert") when the violation disappeared because a PRE-EXISTING check
    failed (here acceptOwnership's 'not proposed' after a patch that writes address(0))."""
    assert legacy_phase4_decision(LEGACY_TRUSTED, violation_reproduced=False) == "PASS"
    info = PR.PatchInfo(edited_functions=["proposeOwner(address)"])  # `pendingOwner = address(0);`
    r = classify(evidence((True, False), ("0x", err("not proposed"))), info=info)
    assert (r.outcome, r.stage_status) == (PR.UNEXPECTED_REVERT, "UNKNOWN")
    assert r.first_revert["index"] == 1 and r.first_revert["message"] == "not proposed"
    assert "not counted as mitigation" in r.reason


def test_regression_failed_harness_after_writing_evidence_is_never_mitigation():
    """A harness that wrote evidence and then failed (or a non-zero forge exit) must not count: Phase 4 could not
    require the test to pass because its confirmation test fails whenever the violation does not reproduce."""
    ev = evidence((False, False), (err("not owner"), err("not proposed")))
    for kw in ({"test_status": "Failure"}, {"run_ok": False}, {"test_status": None}):
        r = classify(ev, **kw)
        assert (r.outcome, r.stage_status) == (PR.HARNESS_FAILURE, "UNKNOWN"), kw
    r = classify(ev, test_status=None, run_ok=False, test_reason="setUp failed: patchwarden: target deployment failed")
    assert "deployment failed" in r.reason


# ----------------------------------------------------------------------------------------------- outcomes
def test_violation_persists():
    r = classify(evidence(prop=False))
    assert (r.outcome, r.stage_status) == (PR.VIOLATION_PERSISTS, "FAIL")


def test_prevented_by_check_with_cascade():
    r = classify(evidence((False, False), (err("not owner"), err("not proposed"))))
    assert (r.outcome, r.stage_status) == (PR.PREVENTED_BY_CHECK, "PASS")
    assert r.first_revert["index"] == 0 and "[1]" in r.reason and "not owner" in r.attribution


def test_no_violation_without_reverts_requires_post_assumptions():
    assert classify(evidence()).outcome == PR.NO_VIOLATION
    assert classify(evidence(post=False)).outcome == PR.EVIDENCE_INVALID


def test_property_value_must_be_recorded():
    ev = evidence()
    del ev["property_holds"]
    assert classify(ev).outcome == PR.EVIDENCE_INVALID


@pytest.mark.parametrize("problem", ["no evidence file was written", "evidence file predates this run (stale)",
                                     "evidence run token does not match this run", "evidence belongs to another case",
                                     "evidence is incomplete"])
def test_missing_stale_foreign_or_incomplete_evidence_is_invalid(problem):
    r = classify(None, problems=[problem])
    assert (r.outcome, r.stage_status) == (PR.EVIDENCE_INVALID, "UNKNOWN") and problem in r.reason


def test_structurally_mismatched_evidence_is_invalid():
    r = classify(evidence(**{"s1.calldata": "0xdeadbeef"}))
    assert r.outcome == PR.EVIDENCE_INVALID and "calldata" in r.reason
    r = classify(evidence(**{"steps": 1}))
    assert r.outcome == PR.EVIDENCE_INVALID and "expected steps" in r.reason
    r = classify(evidence(), structural=["leaf s0arg0 missing"])
    assert r.outcome == PR.EVIDENCE_INVALID and "does not match the replay plan" in r.reason


def test_timeout_is_harness_failure():
    assert classify(evidence(), timed_out=True, run_ok=False).outcome == PR.HARNESS_FAILURE


def test_reverts_that_already_happened_on_the_original_are_not_attributed():
    r = classify(evidence((False, True), (err("x"), "0x")), info=PR.PatchInfo(), original_step_ok=[False, True])
    assert r.outcome == PR.NO_VIOLATION and r.preexisting_reverts == [0]


def test_stage_status_mapping_is_complete():
    assert PR.STAGE_STATUS == {PR.VIOLATION_PERSISTS: "FAIL", PR.PREVENTED_BY_CHECK: "PASS", PR.NO_VIOLATION: "PASS",
                               PR.UNEXPECTED_REVERT: "UNKNOWN", PR.HARNESS_FAILURE: "UNKNOWN",
                               PR.EVIDENCE_INVALID: "UNKNOWN"}


# ----------------------------------------------------------------------------------------------- revert data / attribution
def test_decode_revert():
    assert PR.decode_revert("0x") == {"kind": "empty"} and PR.decode_revert(None) == {"kind": "empty"}
    assert PR.decode_revert(err("not owner")) == {"kind": "error", "selector": "0x08c379a0", "message": "not owner"}
    p = PR.decode_revert(panic(0x11))
    assert p["kind"] == "panic" and p["code"] == 0x11 and "overflow" in p["message"]
    c = PR.decode_revert("0x82b42900")
    assert c["kind"] == "custom" and c["selector"] == "0x82b42900"


ORIGINAL = """pragma solidity 0.8.28;
contract V {
    address public owner;
    uint256 public total;
    modifier quiet() { require(owner != address(0)); _; }
    function setFee(uint256 b) external { require(msg.sender == owner, "not owner"); }
    function propose(address n) external { total = 1; }
    function add(uint256 x) external { unchecked { total += x; } }
    function guarded(uint256 x) external quiet { total = x; }
    function helper() internal { total = 2; }
    function entry() external { helper(); }
}
"""
RANGES = [("setFee(uint256)", 6, 6), ("propose(address)", 7, 7), ("add(uint256)", 8, 8), ("guarded(uint256)", 9, 9),
          ("helper()", 10, 10), ("entry()", 11, 11)]


def _ar(*edits):
    return ApplyResult(ok=True, patched_text="", edits=[
        AppliedEdit(index=i, location_id=f"L{i}", function="", matched_by="exact", start_line=ln, end_line=ln,
                    byte_start=0, byte_end=0, original=o, replacement=r, explanation="")
        for i, (ln, o, r) in enumerate(edits)])


def test_patch_info_distinguishes_new_added_and_existing_messages():
    info = PR.patch_info(_ar((7, "total = 1;", 'require(msg.sender == owner, "not owner"); require(n != address(0), '
                                               '"zero proposal"); total = 1;')), RANGES, "", original_text=ORIGINAL)
    assert info.edited_functions == ["propose(address)"] and info.check_functions == ["propose(address)"]
    assert info.messages_added == ["not owner", "zero proposal"] and info.messages_new == ["zero proposal"]
    assert info.silent_check_functions == [] and info.silent_modifiers == ["quiet"]
    ok, why = PR.attribute_revert("propose(address)", {"kind": "error", "message": "not owner"}, info)
    assert ok and "propose" in why
    # the same pre-existing message raised from a function the patch did not touch is NOT the patch's check
    assert not PR.attribute_revert("setFee(uint256)", {"kind": "error", "message": "not owner"}, info)[0]
    # a message new to the contract can only come from the patch
    assert PR.attribute_revert("entry()", {"kind": "error", "message": "zero proposal"}, info)[0]


def test_attribution_follows_internal_calls():
    info = PR.patch_info(_ar((10, "total = 2;", "require(total < 5); total = 2;")), RANGES, "",
                         original_text=ORIGINAL, reach={"entry()": ["helper()"]})
    assert info.edited_functions == ["helper()"]
    assert PR.attribute_revert("entry()", {"kind": "empty"}, info)[0]  # helper() is on entry()'s call path
    assert not PR.attribute_revert("propose(address)", {"kind": "empty"}, info)[0]


def test_message_less_revert_is_ambiguous_when_the_original_path_had_silent_checks():
    info = PR.patch_info(_ar((9, "total = x;", "require(x > 0); total = x;")), RANGES, "",
                         original_text=ORIGINAL, modifiers={"guarded(uint256)": ["quiet"]})
    ok, why = PR.attribute_revert("guarded(uint256)", {"kind": "empty"}, info)
    assert not ok and "ambiguous" in why and "quiet" in why


def test_panic_attribution_requires_the_patch_to_enable_the_check():
    info = PR.patch_info(_ar((8, "unchecked { total += x; }", "total += x;")), RANGES, "", original_text=ORIGINAL)
    assert info.unchecked_removed == ["add(uint256)"]
    assert PR.attribute_revert("add(uint256)", PR.decode_revert(panic(0x11)), info)[0]
    other = PR.patch_info(_ar((7, "total = 1;", "total = 1 + 0;")), RANGES, "", original_text=ORIGINAL)
    assert not PR.attribute_revert("propose(address)", PR.decode_revert(panic(0x11)), other)[0]


def test_custom_error_selector_is_attributed():
    patched = "error NotOwner(address who, uint x);"
    info = PR.patch_info(_ar((7, "total = 1;", "if (msg.sender != owner) revert NotOwner(msg.sender, 1); total = 1;")),
                         RANGES, patched, original_text=ORIGINAL)
    assert info.error_selectors == [PR._keccak_selector("NotOwner(address,uint256)")]
    assert PR.attribute_revert("propose(address)", {"kind": "custom", "selector": info.error_selectors[0]}, info)[0]


def test_silent_checks_scanner():
    found = PR.silent_checks('require(a == b); require(x, "m"); require(f(a, b)); assert(x); revert(); '
                             'revert("x"); // require(z)\n throw;')
    assert found == ["require(a == b)", "require(f(a, b))", "assert(x)", "revert()", "throw"]


# ----------------------------------------------------------------------------------------------- the harness
def test_rendered_suite_never_asserts_the_outcome(tmp_path):
    from patchwarden.repair.patch_replay import render_suite

    class _Env:
        chain_id, caller_balance = 31337, 10 ** 20

        @staticmethod
        def block_of(i):
            return 7000000 + i, 1700000000 + 12 * i

    class _Fn:
        signature, selector, is_special, raw_calldata = "f()", "0x26121ff0", False, None

    class _Step:
        def __init__(self, i):
            self.index, self.function, self.caller_local, self.value_local = i, _Fn(), "caller", None
            self.arg_locals, self.block_number, self.block_timestamp = [], 7000001 + i, 1700000012 + 12 * i

    class _Plan:
        observations, sequence_depth, steps = [], 2, [_Step(0), _Step(1)]
        env, deployer, deploy_contract = _Env(), "address(0xDE910)", "V"
        constructor_args_sol, constructor_calldata_hex, constructor_value, initial_target_balance = [], None, 0, 0
        setup_calls, env_assumptions_sol, assumptions_sol, post_assumptions_sol = [], [], ["caller != DEPLOYER"], []
        assertion_sol = "true"

    import patchwarden.repair.patch_replay as M

    orig = (M.input_state_decls, M.render_inputs)
    M.input_state_decls = lambda plan: ["    address internal caller;"]
    M.render_inputs = lambda plan, leaf_values, declare: [f"        caller = {leaf_values['caller']};"]
    try:
        src = render_suite(_Plan(), [PR.ReplayCase("cex", {"caller": "address(0xBEEF)"}),
                                     PR.ReplayCase("probe", {"caller": "address(0xBEEF)"}, steps=[0],
                                                   callers={0: "DEPLOYER"}, evaluate_property=False,
                                                   snapshot=PR.SnapshotSpec(slots=[("s0", "bytes32(uint256(0))")],
                                                                            accounts=[("t", "target")]))], "tok123")
    finally:
        M.input_state_decls, M.render_inputs = orig
    assert "assertTrue" not in src and "assertEq" not in src and "violated" not in src
    assert "function test_cex() public" in src and "function test_probe() public" in src
    assert '"./aegis-out/cex.json"' in src and '"./aegis-out/probe.json"' in src
    assert src.count('"run_token", "tok123"') == 2 and src.count('"completed", true') == 2
    assert "vm.prank(DEPLOYER, DEPLOYER);" in src  # per-step caller override in the probe
    assert 'snap.pre.s0' in src and 'eth.post.t' in src
    probe = src[src.index("function test_probe"):]
    assert "propertyHolds" not in probe and "cd1 =" not in probe  # only step 0, no property evaluation


# ----------------------------------------------------------------------------------------------- regression tests
EXPECTED = {"test/VaultRegression.t.sol": ["test_ownerCanPropose", "test_proposedCanAccept"]}


def forge_json(results: dict, suite="test/VaultRegression.t.sol:VaultRegression") -> str:
    return "Compiling...\n" + json.dumps({suite: {"duration": "1ms", "test_results": {
        name: {"status": st, "reason": reason, "decoded_logs": []} for name, (st, reason) in results.items()}}})


OK2 = {"test_ownerCanPropose()": ("Success", None), "test_proposedCanAccept()": ("Success", None)}


def test_tests_pass_only_with_clean_exit_and_every_expected_test():
    st, summary, det = judge_test_run(returncode=0, timed_out=False, stdout=forge_json(OK2), expected=EXPECTED)
    assert st == "PASS" and "2 expected" in summary and det["missing"] == [] and det["unexplained"] == []


def test_tests_nonzero_exit_never_passes_even_if_every_parsed_test_succeeded():
    st, summary, _ = judge_test_run(returncode=1, timed_out=False, stdout=forge_json(OK2), expected=EXPECTED)
    assert st == "UNKNOWN" and "does not override a failed process" in summary


def test_tests_timeout_is_unknown_even_with_partial_successes():
    st, summary, _ = judge_test_run(returncode=None, timed_out=True, stdout=forge_json(OK2), expected=EXPECTED)
    assert st == "UNKNOWN" and "timed out" in summary
    st, _, _ = judge_test_run(returncode=None, timed_out=True, stdout="", expected=EXPECTED, budget_event="cut")
    assert st == "UNKNOWN"


def test_tests_partial_results_and_missing_tests_are_unknown():
    part = {"test_ownerCanPropose()": ("Success", None)}
    st, summary, det = judge_test_run(returncode=0, timed_out=False, stdout=forge_json(part), expected=EXPECTED)
    assert st == "UNKNOWN" and det["missing"] == ["test/VaultRegression.t.sol:test_proposedCanAccept"]
    st, summary, det = judge_test_run(returncode=0, timed_out=False, stdout=forge_json({}), expected=EXPECTED)
    assert st == "UNKNOWN" and len(det["missing"]) == 2


def test_tests_failure_is_fail_and_setup_failure_is_not_ignored():
    bad = {**OK2, "test_proposedCanAccept()": ("Failure", "not proposed")}
    st, summary, _ = judge_test_run(returncode=1, timed_out=False, stdout=forge_json(bad), expected=EXPECTED)
    assert st == "FAIL" and "not proposed" in summary
    setup = {"setUp()": ("Failure", "deployment reverted")}
    st, _, det = judge_test_run(returncode=1, timed_out=False, stdout=forge_json(setup), expected=EXPECTED)
    assert st == "FAIL" and len(det["missing"]) == 2


def test_tests_unexplained_or_skipped_results_are_unknown():
    extra = {**OK2, "test_somethingElse()": ("Success", None)}
    st, summary, det = judge_test_run(returncode=0, timed_out=False, stdout=forge_json(extra), expected=EXPECTED)
    assert st == "UNKNOWN" and "unexplained" in summary
    skipped = {**OK2, "test_proposedCanAccept()": ("Skipped", None)}
    st, summary, _ = judge_test_run(returncode=0, timed_out=False, stdout=forge_json(skipped), expected=EXPECTED)
    assert st == "UNKNOWN" and "did not execute successfully" in summary
    other_file = forge_json(OK2, suite="test/Other.t.sol:VaultRegression")
    st, _, det = judge_test_run(returncode=0, timed_out=False, stdout=other_file, expected=EXPECTED)
    assert st == "UNKNOWN" and det["missing"] and det["unexplained"]


def test_tests_unparseable_output():
    st, summary, _ = judge_test_run(returncode=1, timed_out=False, stdout="", stderr="Error (7576): Undeclared identifier.\n"
                                    "Compiler run failed:", expected=EXPECTED)
    assert st == "FAIL" and "do not compile" in summary
    st, summary, _ = judge_test_run(returncode=1, timed_out=False, stdout="", stderr="killed", expected=EXPECTED)
    assert st == "UNKNOWN"
    st, _, _ = judge_test_run(returncode=0, timed_out=False, stdout="garbage {not json", expected=EXPECTED)
    assert st == "UNKNOWN"


def test_expected_test_names_ignore_comments_and_helpers():
    src = ("contract T { function setUp() public {} function test_a() public {} // function test_old() public {}\n"
           "/* function test_gone() */ function testFuzz_b(uint x) public {} function invariant_c() public {} "
           "function helper() internal {} }")
    assert expected_test_names({"test/T.t.sol": src}) == {"test/T.t.sol": ["invariant_c", "testFuzz_b", "test_a"]}


# ----------------------------------------------------------------------------------------------- feedback
def test_feedback_names_the_unrelated_revert_and_the_harness_failure():
    unexpected = Stage("counterexample_replay", "UNKNOWN", "x", {"outcome": PR.UNEXPECTED_REVERT, "first_revert": {
        "index": 1, "function": "acceptOwnership()", "kind": "error", "message": "not proposed"}})
    harness = Stage("counterexample_replay", "UNKNOWN", "x", {"outcome": PR.HARNESS_FAILURE, "reason": "setUp failed",
                                                              "forge": {"test": {"reason": "deployment failed"}}})
    items = feedback_items([unexpected]) + feedback_items([harness])
    assert "acceptOwnership()" in items[0] and "not a check your patch introduced" in items[0]
    assert "deployment failed" in items[1] and "setup" in items[1]
