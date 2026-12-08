"""Issue 3 regressions: CONFIRMED requires a successful replay run with fresh evidence that
matches the witness. Failed runs and stale evidence must be UNCONFIRMED.

The Phase 1 logic confirmed on ``violation_reproduced`` read from the evidence file alone, even
when ``forge test`` failed (test_neg_failed_run_with_violation_evidence)."""

import time

from patchwarden.properties.templates import compile_property, entry_points
from patchwarden.replay.foundry_replay import CONFIRMED, UNCONFIRMED, decide_confirmation, generate_replay_test
from patchwarden.symbolic.witness import extract

from tests.unit.factories import authority_property, cfg, two_step_contract

TOKEN = "a" * 32


def _plan_and_witness():
    c = two_step_contract()
    p = authority_property(depth=2)
    deposit, claim, _ = entry_points(c, p)[0]
    plan = compile_property(cfg(), c, p, sequence=[deposit, claim])
    plan.property_id = "p__q4"
    model = {"a": {"variable_name": "caller", "value": 0xD0000, "size_bits": 256},
             "b": {"variable_name": "val0", "value": 10**18, "size_bits": 256},
             "c": {"variable_name": "s1arg0F", "value": 4, "size_bits": 256},
             "d": {"variable_name": "s1arg0T", "value": False, "size_bits": 1}}
    return plan, extract(plan, model)


def _evidence(witness, **over):
    ev = {"run_token": TOKEN, "target": "0x000000000000000000000000000000000000beef",
          "steps": len(witness["steps"]), "assumptions_hold": True, "post_assumptions_hold": True,
          "property_holds": False, "violation_reproduced": True}
    for i, s in enumerate(witness["steps"]):
        ev.update({f"s{i}.caller": s["caller"], f"s{i}.value": int(s["value"]), f"s{i}.calldata": s["calldata"],
                   f"s{i}.ok": True, f"s{i}.block_number": s["block_number"],
                   f"s{i}.block_timestamp": s["block_timestamp"]})
    ev.update(over)
    return ev


def _decide(witness, *, rc=0, status="Success", evidence="default", mtime_offset=1.0, token=TOKEN, completed=True,
            problems=None):
    started = time.time()
    ev = _evidence(witness) if evidence == "default" else evidence
    return decide_confirmation(forge_completed=completed, forge_returncode=rc, test_status=status, evidence=ev,
                               evidence_mtime=None if ev is None else started + mtime_offset, run_started=started,
                               token=token, witness=witness, structural_problems=problems or [])


def test_all_checks_pass_is_confirmed():
    _, w = _plan_and_witness()
    status, checks, reasons = _decide(w)
    assert status == CONFIRMED and all(checks.values()) and reasons == []


def test_neg_failed_run_with_violation_evidence():
    _, w = _plan_and_witness()
    status, checks, _ = _decide(w, rc=1, status="Failure")
    assert status == UNCONFIRMED and not checks["forge_exit_ok"] and not checks["test_passed"]


def test_neg_timed_out_run():
    _, w = _plan_and_witness()
    assert _decide(w, rc=None, status=None, completed=False)[0] == UNCONFIRMED


def test_neg_stale_evidence_token():
    _, w = _plan_and_witness()
    status, checks, _ = _decide(w, evidence=_evidence(w, run_token="b" * 32))
    assert status == UNCONFIRMED and not checks["evidence_token_matches"]


def test_neg_stale_evidence_mtime():
    _, w = _plan_and_witness()
    status, checks, _ = _decide(w, mtime_offset=-60.0)
    assert status == UNCONFIRMED and not checks["evidence_fresh"]


def test_neg_missing_evidence():
    _, w = _plan_and_witness()
    status, checks, _ = _decide(w, evidence=None)
    assert status == UNCONFIRMED and not checks["evidence_present"]


def test_neg_evidence_for_different_transactions():
    _, w = _plan_and_witness()
    for over in ({"s0.value": 5}, {"s1.calldata": "0xda92d3ae" + "00" * 32}, {"s1.block_number": 1},
                 {"s0.caller": "0x0000000000000000000000000000000000000001"}, {"steps": 1}):
        status, checks, _ = _decide(w, evidence=_evidence(w, **over))
        assert status == UNCONFIRMED and not checks["steps_match_witness"], over


def test_neg_assumptions_or_property_not_violated():
    _, w = _plan_and_witness()
    assert _decide(w, evidence=_evidence(w, assumptions_hold=False))[0] == UNCONFIRMED
    assert _decide(w, evidence=_evidence(w, post_assumptions_hold=False))[0] == UNCONFIRMED
    assert _decide(w, evidence=_evidence(w, property_holds=True, violation_reproduced=False))[0] == UNCONFIRMED


def test_neg_structural_mismatch():
    _, w = _plan_and_witness()
    assert _decide(w, problems=["witness has 1 step(s); plan has 2"])[0] == UNCONFIRMED


def test_replay_test_executes_every_step_in_order_with_environment():
    plan, w = _plan_and_witness()
    src = generate_replay_test(plan, w, TOKEN)
    body = src.split("function test_replay")[1]
    assert f'vm.serializeString(obj, "run_token", "{TOKEN}");' in body
    # concrete leaves, not symbolic ones
    assert "svm." not in src and "caller = address(uint160(851968));" in body
    assert "val0 = uint256(1000000000000000000);" in body
    i0, i1 = body.index("step 0: deposit()"), body.index("step 1: claimOwnership(address)")
    assert i0 < i1
    assert f"vm.roll({plan.steps[0].block_number});" in body and f"vm.roll({plan.steps[1].block_number});" in body
    assert f"vm.deal(caller, {plan.env.caller_balance});" in body  # identical funding rule to the harness
    assert "assumptionsHold = assumptionsHold && (caller != DEPLOYER);" in body
    assert body.index("vm.writeJson") < body.index('assertTrue(violated')


def test_replay_keeps_its_scalars_off_the_stack():
    """Regression: the replay used to declare every input, observation and verdict flag as a
    stack local on top of the harness logic, so a sequence whose symbolic harness compiled could
    produce a replay test that failed with solc 'Stack too deep' (sb-heists multiowned_vulnerable)
    and therefore never confirm. They are now storage variables of the test contract."""
    plan, w = _plan_and_witness()
    src = generate_replay_test(plan, w, TOKEN)
    head, body = src.split("function test_replay")
    for decl in ("address internal caller;", "uint256 internal val0;", "address internal s1arg0F;",
                 "bool internal s1arg0T;", "address internal s1arg0;", "bool internal violated;",
                 'string internal constant obj = "aegis_replay";'):
        assert decl in head, decl
    for o in plan.observations:
        assert f" internal {o.local};" in head
    # no scalar is declared as a local inside the test function (only calldata/success per step)
    for leaf in ("address caller ", "uint256 val0 ", "address s1arg0 ", "bool violated ", "bool assumptionsHold "):
        assert leaf not in body, leaf
    assert "bytes memory cd0" in body and "(bool ok1, )" in body
