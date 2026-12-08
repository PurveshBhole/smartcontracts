"""Phase 1.1 end-to-end regression tests on the real toolchain (slither, halmos+z3, forge, anvil).

Covered:

* Issue 1: the locally controlled two-transaction example (examples/local/DepositClaimVault.sol).
  At depth 1 no violation exists; at depth 2 the detector reports the violating sequence
  deposit() -> claimOwnership(address) with a complete two-step witness that is replayed step by
  step, in the recorded blocks, by Foundry and by an independent Anvil node, deterministically.
* Issue 2: real Halmos output for an input-dependent loop and for a timed-out run is UNKNOWN,
  never PROVED_BOUNDED.
* Issue 3: replays that do not execute the witness faithfully (single transaction, a skipped
  step, a skipped block advance), stale evidence and failed runs are UNCONFIRMED.
* Issue 4: Anvil executes setup transactions and evaluates the actual property: a withdrawal
  within the caller's recorded entitlement lowers the target balance but is not a violation.
* Issue 5 (revised in Phase 2): the confirmed finding on a property with explicit validation
  evidence is a confirmed security finding.

Negative tests marked [P1] are scenarios that the Phase 1 decision logic labelled CONFIRMED or
"reproduced" (checked against the Phase 1 source; see docs/PHASE1_1.md). The other negative tests
are guards that pin the Phase 1.1 behaviour on real tool output; the Phase 1 classifier already
returned UNKNOWN for the loop-bound and no-result timeout cases exercised here, and its own
unit-level mislabels (timeout after a PASS, global warnings, ...) are covered by
tests/unit/test_phase11_classification.py.
"""

from __future__ import annotations

import copy
import json
import os
import time
from pathlib import Path

import pytest

from patchwarden.config import Config
from patchwarden.pipeline import (
    FINDING_SECURITY,
    FINDING_UNCONFIRMED,
    load_replay_inputs,
    run_detect,
    run_replay,
)
from patchwarden.util.jsonio import read_json, write_json
from tests.conftest import have_tools, requires_datasets

REPO = Path(__file__).resolve().parent.parent.parent
LEX = "local-examples:deposit-claim-vault"
PROP = REPO / "properties" / "examples" / "multitx_owner_integrity.json"
WALLET = "sb-heists:access_control/wallet_04_confused_sign.sol"
USER1 = 0xA6E15001  # "@user1"
ETHER = 10**18

pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")


def _int(v) -> int:
    if isinstance(v, bool):
        return int(v)
    return int(v, 0) if isinstance(v, str) else int(v)


# --------------------------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def lex_ingested(cfg):
    from patchwarden.datasets.registry import get_adapter

    if not (cfg.tasks_dir / "local-examples" / "tasks.json").is_file():
        get_adapter("local-examples", cfg).ingest(cfg.tasks_dir)
    return True


@pytest.fixture(scope="module")
def depth1(cfg, lex_ingested, tmp_path_factory):
    return run_detect(cfg, LEX, mode="blind", property_file=str(PROP), depth=1,
                      out_dir=tmp_path_factory.mktemp("lex_depth1"), run_replay=True)


@pytest.fixture(scope="module")
def depth2(cfg, lex_ingested, tmp_path_factory):
    return run_detect(cfg, LEX, mode="blind", property_file=str(PROP),
                      out_dir=tmp_path_factory.mktemp("lex_depth2"), run_replay=True)


def _violating(res: dict) -> dict:
    (prop,) = res["properties"]
    hits = [sc for sc in prop["sequence_checks"] if sc["classification"]["status"] == "VIOLATED"]
    assert len(hits) == 1, [sc["sequence"] for sc in hits]
    return hits[0]


# --------------------------------------------------------------------------------------------
# Issue 1: the two-transaction example
# --------------------------------------------------------------------------------------------

def test_depth1_finds_no_single_transaction_violation(depth1):
    (prop,) = depth1["properties"]
    assert prop["requirement"]["requirement_status"] == "independently_established"
    assert prop["coverage"]["sequences_required"] == prop["coverage"]["sequences_enumerated"] == 3
    assert not prop["coverage"]["truncated"] and prop["coverage"]["excluded_entry_points"] == []
    assert depth1["summary"]["violated"] == 0 and depth1["replays"] == []
    for sc in prop["sequence_checks"]:
        cl = sc["classification"]
        assert len(sc["sequence"]) == 1 and sc["witness"] is None
        # every single-transaction main check explored all paths and found no counterexample
        assert cl["main_exitcode"] == 0, sc["sequence"]
        assert not cl["incomplete_signals"] and not cl["run_signals"], sc["sequence"]
    # claimOwnership() always reverts from the deployed state, so its reachability cover fails and
    # the check is conservatively UNKNOWN rather than a (vacuous) PROVED_BOUNDED.
    claim = next(sc for sc in prop["sequence_checks"] if sc["sequence"] == ["claimOwnership(address)"])
    assert claim["classification"]["status"] == "UNKNOWN"
    assert prop["status"] == "UNKNOWN"


def test_depth2_violation_needs_both_transactions(depth2):
    (prop,) = depth2["properties"]
    assert prop["status"] == "VIOLATED"
    assert prop["coverage"]["sequences_required"] == prop["coverage"]["sequences_enumerated"] == 12
    assert _violating(depth2)["sequence"] == ["deposit()", "claimOwnership(address)"]
    singles = [sc for sc in prop["sequence_checks"] if len(sc["sequence"]) == 1]
    assert len(singles) == 3 and all(sc["classification"]["status"] != "VIOLATED" for sc in singles)


def test_depth2_witness_is_complete_and_ordered(depth2):
    sc = _violating(depth2)
    w = sc["witness"]
    assert w["schema"] == "patchwarden.witness/2" and w["source"] == "halmos_model"
    assert w["sequence"] == ["deposit()", "claimOwnership(address)"] and w["sequence_depth"] == 2
    s0, s1 = w["steps"]
    assert (s0["index"], s0["function"], s1["index"], s1["function"]) == (0, "deposit()", 1, "claimOwnership(address)")
    # step 0: a payable deposit of at least 1 ether; step 1: the claim, no value
    assert int(s0["value"]) >= ETHER and s1["value"] == "0"
    assert s0["calldata"] == "0xd0e30db0"
    assert s1["calldata_requires_target_address"] or s1["calldata"].startswith("0xda92d3ae")
    # same EOA for both steps, not the deployer
    assert s0["caller"] == s1["caller"] == w["leaves"]["caller"]
    assert int(s0["caller"], 16) != int(w["deployment"]["deployer_addr"], 16)
    # environment: deployment block, then one block (and one interval) per transaction
    env = w["environment"]
    assert s0["block_number"] == env["deploy_block"] + 1 and s1["block_number"] == s0["block_number"] + 1
    assert s1["block_timestamp"] - s0["block_timestamp"] == env["block_interval"]
    assert env["uncontrolled_dependencies"] == []
    # the provenance of the requirement travels with the witness
    assert w["requirement"]["requirement_basis"] == "user_specified"
    assert read_json(sc["witness_file"]) == w


def test_depth2_witness_confirmed_by_foundry_and_anvil(depth2):
    w = _violating(depth2)["witness"]
    (rec,) = depth2["replays"]
    fr, ar = rec["foundry_replay"], rec["anvil_replay"]
    assert fr["status"] == "CONFIRMED" and all(fr["checks"].values()), fr["reason"]
    assert [s["index"] for s in fr["executed_steps"]] == [0, 1]
    for got, exp in zip(fr["executed_steps"], w["steps"]):
        assert _int(got["caller"]) == int(exp["caller"], 16)
        assert _int(got["value"]) == int(exp["value"])
        assert (_int(got["block_number"]), _int(got["block_timestamp"])) == (exp["block_number"], exp["block_timestamp"])
        assert got["ok"] is True
    # independent node: deployment and both steps mined in the recorded blocks; property is false
    assert ar["status"] == "reproduced", ar["reason"]
    assert ar["environment_matches"] is True
    assert ar["assumptions_hold"] and ar["post_assumptions_hold"] and ar["property_holds"] is False
    assert (ar["deploy_tx"]["block_number"], ar["deploy_tx"]["block_timestamp"]) == (
        w["environment"]["deploy_block"], w["environment"]["deploy_timestamp"])
    assert [t["function"] for t in ar["step_txs"]] == w["sequence"]
    assert all(t["status"] == 1 for t in ar["step_txs"])
    assert [(t["block_number"], t["block_timestamp"]) for t in ar["step_txs"]] == [
        (s["block_number"], s["block_timestamp"]) for s in w["steps"]]
    assert rec["confirmation"]["independently_reproduced"] is True
    (finding,) = depth2["findings"]
    assert finding["finding_class"] == FINDING_SECURITY and finding["is_security_finding"] is True


def test_witness_replay_is_deterministic(cfg, depth2, tmp_path):
    wf = _violating(depth2)["witness_file"]
    a = run_replay(cfg, None, wf, out_dir=tmp_path / "a")
    b = run_replay(cfg, None, wf, out_dir=tmp_path / "b")
    for r in (a, b):
        assert r["confirmation"]["status"] == "CONFIRMED" and r["confirmation"]["independently_reproduced"]
        assert r["finding"]["finding_class"] == FINDING_SECURITY
    fa, fb = a["foundry_replay"], b["foundry_replay"]
    assert fa["run_token"] != fb["run_token"]  # fresh evidence per run ...
    assert (fa["executed_steps"], fa["pre_state"], fa["post_state"]) == (  # ... identical execution
        fb["executed_steps"], fb["pre_state"], fb["post_state"])

    def node_view(ar):
        return ([(t["block_number"], t["block_timestamp"], t["status"], t["calldata"], t["value"])
                 for t in ar["step_txs"]], ar["target_address"], ar["pre_state"], ar["post_state"])

    assert node_view(a["anvil_replay"]) == node_view(b["anvil_replay"])


# --------------------------------------------------------------------------------------------
# Issue 3 (and 1): replays that must not be confirmed
# --------------------------------------------------------------------------------------------

def _single_step_witness(cfg, depth2) -> dict:
    """A well-formed ONE-transaction witness: claimOwnership(newOwner) from the same caller and
    with the same argument as the confirmed two-step witness, but without the deposit."""
    from patchwarden.properties.model import Property
    from patchwarden.properties.templates import compile_property, resolve_sequence
    from patchwarden.symbolic.witness import extract

    w2 = _violating(depth2)["witness"]
    ri = load_replay_inputs(cfg, None, w2)
    prop = Property.model_validate(w2["property_spec"])
    plan = compile_property(cfg, ri.contract, prop,
                            sequence=resolve_sequence(cfg, ri.contract, prop, ["claimOwnership(address)"]))
    plan.property_id = f"{prop.id}__single_claim"
    lv = w2["leaves"]
    model = {"m0": {"variable_name": "caller", "value": int(lv["caller"], 16), "size_bits": 256},
             "m1": {"variable_name": "s0arg0F", "value": int(lv["s1arg0F"], 16), "size_bits": 256},
             "m2": {"variable_name": "s0arg0T", "value": bool(lv["s1arg0T"]), "size_bits": 1}}
    w1 = extract(plan, model, task_id=w2["task_id"], mode="blind", property_spec=w2["property_spec"])
    w1["source"] = "test_constructed"
    return w1


def test_neg_single_transaction_witness_is_not_confirmed(cfg, depth2, tmp_path):
    w1 = _single_step_witness(cfg, depth2)
    wf = tmp_path / "single.witness.json"
    write_json(wf, w1)
    r = run_replay(cfg, None, str(wf), out_dir=tmp_path / "run")
    fr, ar = r["foundry_replay"], r["anvil_replay"]
    assert fr["status"] == "UNCONFIRMED"
    assert fr["checks"]["witness_matches_plan"] and fr["checks"]["forge_completed"]
    assert fr["checks"]["evidence_token_matches"] and fr["checks"]["steps_match_witness"]
    assert not fr["checks"]["test_passed"] and not fr["checks"]["violation_reproduced"]
    assert len(fr["executed_steps"]) == 1 and fr["executed_steps"][0]["ok"] is False  # "deposit first"
    assert ar["status"] == "not_reproduced" and ar["property_holds"] is True
    assert len(ar["step_txs"]) == 1 and ar["step_txs"][0]["status"] == 0
    assert r["confirmation"]["independently_reproduced"] is False
    assert r["finding"]["finding_class"] == FINDING_UNCONFIRMED and r["finding"]["is_security_finding"] is False


def _prepared(cfg, depth2, workdir):
    from patchwarden.replay.foundry_replay import prepare_replay

    w = _violating(depth2)["witness"]
    ri = load_replay_inputs(cfg, None, w)
    prep = prepare_replay(cfg, workdir, ri.sources, ri.spec, ri.plan, w, ri.target_file)
    assert not prep.structural_problems
    return w, ri, prep


@pytest.mark.parametrize("mutation", ["skip_step0", "skip_step1_block_advance"])
def test_neg_replay_that_does_not_execute_the_witness_is_unconfirmed(cfg, depth2, tmp_path, mutation):
    """The generated replay is tampered with so it no longer executes the witness faithfully
    (Phase 1 replayed a single step and did not advance blocks between transactions)."""
    from patchwarden.replay.foundry_replay import UNCONFIRMED, execute_replay

    w, ri, prep = _prepared(cfg, depth2, tmp_path / "ws")
    src = prep.test_file.read_text()
    if mutation == "skip_step0":
        a, b = src.index("// --- step 0:"), src.index("// --- step 1:")
        src = src[:a] + src[b:]
    else:
        s1 = w["steps"][1]
        roll, warp = f"vm.roll({s1['block_number']});", f"vm.warp({s1['block_timestamp']});"
        assert roll in src and warp in src
        src = src.replace(roll, "").replace(warp, "")
    prep.test_file.write_text(src)
    fr = execute_replay(cfg, prep, ri.plan, w)
    assert fr.status == UNCONFIRMED
    assert fr.checks["forge_completed"] and fr.checks["evidence_token_matches"]  # the run itself completed
    assert not fr.checks["steps_match_witness"]
    assert not fr.checks["violation_reproduced"] and not fr.checks["test_passed"]
    if mutation == "skip_step1_block_advance":
        # the claim ran in the deposit's block, so `block.number > depositBlock` failed
        assert _int(fr.executed_steps[1]["block_number"]) == _int(fr.executed_steps[0]["block_number"])
        assert fr.executed_steps[1]["ok"] is False


def _previous_evidence(depth2) -> dict:
    (rec,) = depth2["replays"]
    return read_json(rec["foundry_replay"]["evidence_file"])  # a real, successful run's evidence


def test_neg_successful_run_with_stale_evidence_is_unconfirmed(cfg, depth2, tmp_path):
    """[P1] forge test passes but this run writes no evidence; a previous run's evidence (which
    claims the violation) is lying in the workspace."""
    from patchwarden.replay.foundry_replay import UNCONFIRMED, execute_replay

    w, ri, prep = _prepared(cfg, depth2, tmp_path / "ws")
    stale = _previous_evidence(depth2)
    assert stale["violation_reproduced"] is True
    prep.evidence.parent.mkdir(parents=True, exist_ok=True)
    write_json(prep.evidence, stale)
    old = time.time() - 3600
    os.utime(prep.evidence, (old, old))
    lines = prep.test_file.read_text().splitlines()
    writes = [ln for ln in lines if "vm.writeJson(" in ln]
    assert len(writes) == 1
    prep.test_file.write_text("\n".join(ln for ln in lines if "vm.writeJson(" not in ln) + "\n")
    fr = execute_replay(cfg, prep, ri.plan, w)
    assert fr.checks["forge_exit_ok"] and fr.checks["test_passed"]  # the run succeeded ...
    assert not fr.checks["evidence_fresh"] and not fr.checks["evidence_token_matches"]  # ... evidence is stale
    assert fr.status == UNCONFIRMED and fr.violation_reproduced is None


def test_neg_failed_build_with_stale_matching_evidence_is_unconfirmed(cfg, depth2, tmp_path):
    """[P1] The replay cannot even compile; stale evidence carrying this run's token and a
    reproduced violation is present. Phase 1 confirmed on the evidence flag alone."""
    from patchwarden.replay.foundry_replay import UNCONFIRMED, execute_replay

    w, ri, prep = _prepared(cfg, depth2, tmp_path / "ws")
    stale = dict(_previous_evidence(depth2), run_token=prep.token)
    prep.evidence.parent.mkdir(parents=True, exist_ok=True)
    write_json(prep.evidence, stale)
    old = time.time() - 3600
    os.utime(prep.evidence, (old, old))
    for rel in ri.sources:
        (prep.workdir / rel).write_text("this is not solidity\n")
    fr = execute_replay(cfg, prep, ri.plan, w)
    assert fr.status == UNCONFIRMED
    assert not fr.checks["forge_exit_ok"] and not fr.checks["test_passed"]
    assert not fr.checks["evidence_fresh"]
    assert fr.checks["evidence_token_matches"]  # even a matching token does not rescue stale evidence


# --------------------------------------------------------------------------------------------
# Issue 4: Anvil setup transactions and actual property evaluation (wallet_04, sb-heists)
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def wallet_ctx(cfg):
    from patchwarden.analysis.slither_runner import analyze
    from patchwarden.datasets.manifest import load_detector_view
    from patchwarden.datasets.registry import get_adapter, resolve_task

    if not (cfg.tasks_dir / "sb-heists" / "tasks.json").is_file():
        get_adapter("sb-heists", cfg).ingest(cfg.tasks_dir)
    task_dir = resolve_task(cfg, WALLET)
    view = load_detector_view(task_dir, "blind")
    _, facts = analyze(cfg, view)
    contract = next(c for c in facts if c.name == "Wallet")
    return view, contract


def _wallet_witness(cfg, wallet_ctx, amount_wei: int) -> dict:
    """Synthetic witness: @user1 deposited 5 ether in a setup transaction and now withdraws
    ``amount_wei``. Its entitlement is 5 ether."""
    from patchwarden.properties.model import Property, dump_property
    from patchwarden.properties.templates import compile_property, entry_points
    from patchwarden.symbolic.witness import extract

    view, contract = wallet_ctx
    prop = Property.model_validate({
        "schema": "patchwarden.property/1", "id": "acct-entitlement-with-setup",
        "title": "no ether outflow beyond the caller's recorded deposit", "kind": "accounting",
        "template": "ether_outflow_bounded", "target": {"contract": "Wallet"}, "params": {"ledger": "balances"},
        "initial_state": {"setup_calls": [{"caller": "@user1", "function": "deposit()", "value": "5 ether"}]},
        "bounds": {"sequence_depth": 1},
        "evidence": {"source": "user", "justification": "integration-test requirement"}})
    (withdraw,) = [a for a in entry_points(contract, prop)[0] if a.name == "withdraw"]
    plan = compile_property(cfg, contract, prop, sequence=[withdraw])
    plan.property_id = f"{prop.id}__withdraw"
    model = {"m0": {"variable_name": "caller", "value": USER1, "size_bits": 256},
             "m1": {"variable_name": "s0arg0", "value": amount_wei, "size_bits": 256}}
    w = extract(plan, model, task_id=view.task_id, mode="blind", property_spec=dump_property(prop))
    w["source"] = "test_constructed"
    return w


def _target_balance(state: dict, point: str) -> int:
    (v,) = [val for k, val in state.items() if k.startswith(f"{point}.eth(target)")]
    return _int(v)


@requires_datasets
def test_neg_anvil_withdrawal_within_entitlement_is_not_reproduced(cfg, wallet_ctx, tmp_path):
    """[P1] Phase 1's Anvil path never sent setup transactions and judged ether_outflow_bounded
    by "target balance decreased", so this within-entitlement withdrawal was "reproduced"."""
    w = _wallet_witness(cfg, wallet_ctx, 5 * ETHER)
    wf = tmp_path / "within.witness.json"
    write_json(wf, w)
    r = run_replay(cfg, WALLET, str(wf), out_dir=tmp_path / "run")
    ar, fr = r["anvil_replay"], r["foundry_replay"]
    # the setup deposit was actually sent and mined in its own block before the witness step
    (setup,) = ar["setup_txs"]
    assert setup["status"] == 1 and setup["block_number"] == w["environment"]["deploy_block"] + 1
    assert ar["environment_matches"] is True and ar["assumptions_hold"] is True
    (step,) = ar["step_txs"]
    assert step["status"] == 1  # the withdrawal succeeded ...
    pre, post = _target_balance(ar["pre_state"], "pre"), _target_balance(ar["post_state"], "post")
    assert pre - post == 5 * ETHER  # ... and the target balance dropped (Phase 1 said "reproduced")
    assert ar["property_holds"] is True and ar["status"] == "not_reproduced"
    assert fr["status"] == "UNCONFIRMED" and not fr["checks"]["violation_reproduced"]
    assert fr["checks"]["assumptions_hold"] and fr["checks"]["steps_match_witness"]


@requires_datasets
def test_anvil_withdrawal_beyond_entitlement_is_reproduced(cfg, wallet_ctx, tmp_path):
    w = _wallet_witness(cfg, wallet_ctx, 8 * ETHER)
    wf = tmp_path / "beyond.witness.json"
    write_json(wf, w)
    r = run_replay(cfg, WALLET, str(wf), out_dir=tmp_path / "run")
    ar, fr = r["anvil_replay"], r["foundry_replay"]
    assert ar["setup_txs"][0]["status"] == 1
    assert ar["status"] == "reproduced" and ar["property_holds"] is False, ar["reason"]
    assert fr["status"] == "CONFIRMED", fr["reason"]


# --------------------------------------------------------------------------------------------
# Issue 2: real Halmos incompleteness (loop bound, timeout) is never PROVED_BOUNDED
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def fixture_cfg(cfg, tmp_path_factory):
    from patchwarden.datasets.registry import get_adapter

    tasks = tmp_path_factory.mktemp("fixture_tasks")
    data = copy.deepcopy(cfg.data)
    data["paths"]["tasks_dir"] = str(tasks)
    data["datasets"]["local-examples"]["path"] = str(REPO / "tests" / "fixtures" / "loop")
    c2 = Config(root=cfg.root, data=data, source=cfg.source)
    get_adapter("local-examples", c2).ingest(c2.tasks_dir)
    return c2


def _owner_prop(tmp_path: Path, **bounds) -> str:
    spec = json.loads(PROP.read_text())
    spec.update({"id": "fixture-owner-unchanged", "bounds": {"sequence_depth": 1, "loop": 3, **bounds}})
    p = tmp_path / "prop.json"
    p.write_text(json.dumps(spec))
    return str(p)


def test_neg_loop_bound_incompleteness_is_unknown(fixture_cfg, tmp_path):
    res = run_detect(fixture_cfg, "local-examples:batch-fill", property_file=_owner_prop(tmp_path),
                     out_dir=tmp_path / "run")
    (prop,) = res["properties"]
    (sc,) = prop["sequence_checks"]
    cl = sc["classification"]
    assert sc["sequence"] == ["fill(uint256)"]
    assert cl["main_exitcode"] == 0  # no counterexample on the explored paths ...
    assert cl["status"] == "UNKNOWN" and prop["status"] == "UNKNOWN"  # ... but not every path was explored
    assert (cl["num_bounded_loops"] or 0) > 0 or any("loop" in s for s in cl["incomplete_signals"])
    assert res["summary"]["proved_bounded"] == 0


def test_neg_halmos_timeout_is_unknown(fixture_cfg, tmp_path):
    res = run_detect(fixture_cfg, "local-examples:batch-fill", property_file=_owner_prop(tmp_path, timeout_seconds=1),
                     out_dir=tmp_path / "run")
    (prop,) = res["properties"]
    (sc,) = prop["sequence_checks"]
    cl = sc["classification"]
    assert cl["status"] == "UNKNOWN" and prop["status"] == "UNKNOWN"
    assert any("timeout" in s or "timed out" in s for s in cl["run_signals"]), cl
    assert res["summary"]["proved_bounded"] == 0
