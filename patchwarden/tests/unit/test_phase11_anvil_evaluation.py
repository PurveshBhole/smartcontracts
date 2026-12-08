"""Issue 4 regressions: the Anvil replay evaluates the actual compiled property (assumptions +
assertion) over exactly-read observations, instead of an approximate indicator such as "any
ether balance decrease"."""

import pytest
from eth_abi import encode
from eth_utils import keccak

from patchwarden.analysis.facts import StateVar
from patchwarden.properties.dsl import Observation
from patchwarden.properties.evaluator import EvaluationError, evaluate, evaluate_bool, free_names
from patchwarden.properties.model import Property
from patchwarden.properties.templates import compile_property, entry_points
from patchwarden.replay.anvil_replay import decode_word, leaf_binding, mapping_slot

from tests.unit.factories import cfg, contract, fn


def test_evaluator_semantics():
    env = {"o0": 10, "o1": 3, "caller": 0xABC, "ok0": True}
    assert evaluate_bool("(o1 >= o0) || (o0 - o1 <= 7)", env) is True
    assert evaluate_bool("(o1 >= o0) || (o0 - o1 <= 6)", env) is False
    assert evaluate_bool("caller != address(uint160(911632)) && ok0", env) is True
    assert evaluate("1 ether", {}) == 10**18
    assert evaluate("uint8(300)", {}) == 44 and evaluate("int8(255)", {}) == -1
    assert evaluate_bool("false && (o1 - o0 > 0)", env) is False  # short-circuit: no underflow
    with pytest.raises(EvaluationError):
        evaluate("o1 - o0", env)  # checked arithmetic (would revert in Solidity)
    with pytest.raises(EvaluationError):
        evaluate("unknown + 1", env)
    assert free_names("(o1) == (o0) && probe != target") == {"o1", "o0", "probe", "target"}


def test_mapping_slot_matches_solidity_layout():
    addr = 0xA6E15001
    expected = int.from_bytes(keccak(encode(["address", "uint256"], ["0x" + f"{addr:040x}", 1])), "big")
    assert mapping_slot(1, [("address", addr)]) == expected
    inner = keccak(encode(["uint256", "uint256"], [7, 3]))
    nested = int.from_bytes(keccak(encode(["address", "bytes32"], ["0x" + f"{addr:040x}", inner])), "big")
    assert mapping_slot(3, [("uint256", 7), ("address", addr)]) == nested


def test_decode_word_packed_values():
    word = (0xAB << (8 * 20)) | 0x1234  # bool/uint8 at offset 20, address at offset 0
    addr_obs = Observation("o0", 0, "storage", "a", [], "address", None, "pre.a", slot=0, offset=0, size_bytes=20)
    u8_obs = Observation("o1", 0, "storage", "b", [], "uint8", None, "pre.b", slot=0, offset=20, size_bytes=1)
    b_obs = Observation("o2", 0, "storage", "c", [], "bool", None, "pre.c", slot=0, offset=20, size_bytes=1)
    assert decode_word(word, addr_obs) == 0x1234
    assert decode_word(word, u8_obs) == 0xAB
    assert decode_word(word, b_obs) is True


def test_leaf_binding_resolves_target_reference():
    assert leaf_binding({"ref": "target"}, "address", 0xBEEF) == 0xBEEF
    assert leaf_binding("0x00000000000000000000000000000000000d0000", "address", 0) == 0xD0000
    assert leaf_binding(True, "bool", 0) is True


def _outflow_plan():
    c = contract([fn("deposit", selector="0xd0e30db0", payable=True, writes=["balances"]),
                  fn("withdraw", [("amount", "uint256")], selector="0x2e1a7d4d", writes=["balances"])],
                 state_vars=[StateVar("creator", "address", "internal", 0, 0, 20, "C", value_abi="address"),
                             StateVar("balances", "mapping(address => uint256)", "internal", 1, 0, 32, "C",
                                      value_abi="uint256", key_abis=["address"])],
                 auth_vars=["creator"])
    p = Property.model_validate({
        "schema": "patchwarden.property/1", "id": "acct", "title": "t", "kind": "accounting",
        "template": "ether_outflow_bounded", "target": {"contract": "C"}, "params": {"ledger": "balances"},
        "evidence": {"source": "user", "justification": "x"}})
    withdraw = [a for a in entry_points(c, p)[0] if a.name == "withdraw"]
    return compile_property(cfg(), c, p, sequence=withdraw)


def _obs_env(plan, pre_target, post_target, entitlement):
    env = {}
    for o in plan.observations:
        if o.text == "pre.eth(target)":
            env[o.local] = pre_target
        elif o.text == "post.eth(target)":
            env[o.local] = post_target
        elif o.text.startswith("pre.balances"):
            env[o.local] = entitlement
    return env


def test_neg_withdrawal_within_entitlement_is_not_a_violation():
    """A caller withdrawing its own 5-ether deposit lowers the target balance. Phase 1's Anvil
    judge reported this as 'reproduced' (drop > 0); the actual property holds."""
    plan = _outflow_plan()
    env = _obs_env(plan, pre_target=15 * 10**18, post_target=10 * 10**18, entitlement=5 * 10**18)
    drop = 15 * 10**18 - 10 * 10**18
    assert drop > 0  # the Phase 1 indicator would have fired
    assert evaluate_bool(plan.assertion_sol, env) is True  # property holds -> not reproduced


def test_withdrawal_beyond_entitlement_is_a_violation():
    plan = _outflow_plan()
    env = _obs_env(plan, pre_target=15 * 10**18, post_target=5 * 10**18, entitlement=5 * 10**18)
    assert evaluate_bool(plan.assertion_sol, env) is False


def test_accounting_assertion_cannot_overflow():
    """Phase 1 used `post + entitlement >= pre`, which reverts (instead of failing) for huge
    entitlements, e.g. an underflowed 0.4.x ledger."""
    plan = _outflow_plan()
    env = _obs_env(plan, pre_target=10, post_target=1, entitlement=(1 << 256) - 1)
    assert evaluate_bool(plan.assertion_sol, env) is True  # evaluates, no overflow
    with pytest.raises(EvaluationError):
        evaluate("o1 + (o2) >= o0", {"o0": 10, "o1": 1, "o2": (1 << 256) - 1})
