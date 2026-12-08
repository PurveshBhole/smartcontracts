"""Witness extraction (v2, multi-transaction) and replay-plan consistency — issue 1 regressions."""

import copy

import pytest

from patchwarden.errors import PatchWardenError
from patchwarden.properties.templates import compile_property, entry_points
from patchwarden.symbolic.witness import (
    WITNESS_SCHEMA,
    check_witness_matches_plan,
    decode_value,
    environment_from_witness,
    extract,
    render_calldata,
)

from tests.unit.factories import authority_property, cfg, contract, fn, two_step_contract


def _model(**leaves):
    """Halmos-style model: {full_name: {variable_name, value, size_bits}}."""
    out = {}
    for i, (name, (value, bits)) in enumerate(leaves.items()):
        out[f"halmos_{name}_x_{i:02d}"] = {"variable_name": name, "value": value, "size_bits": bits}
    return out


def _two_step_plan():
    c = two_step_contract()
    p = authority_property(depth=2)
    deposit, claim, _ = entry_points(c, p)[0]
    plan = compile_property(cfg(), c, p, sequence=[deposit, claim])
    plan.property_id = "p__q4"
    return plan


MODEL = _model(caller=(0xD0000, 256), val0=(1002543463535738880, 256), s1arg0F=(0x4, 256), s1arg0T=(False, 1))


def test_decode_value_types():
    assert decode_value("address", 0xABCD) == "0x000000000000000000000000000000000000abcd"
    assert decode_value("bool", 1) is True and decode_value("bool", "false") is False
    assert decode_value("uint8", 257) == 1
    assert decode_value("int256", (1 << 256) - 1) == -1
    assert decode_value("bytes4", 0x11223344, 32) == "0x11223344"
    assert decode_value("bytes2", int("aabb" + "00" * 30, 16), 256) == "0xaabb"  # high-order bytes


def test_extract_preserves_all_steps_in_order():
    plan = _two_step_plan()
    w = extract(plan, MODEL, task_id="T", mode="blind", property_spec={"id": "p"})
    assert w["schema"] == WITNESS_SCHEMA
    assert w["sequence"] == ["deposit()", "claimOwnership(address)"] and w["sequence_depth"] == 2
    s0, s1 = w["steps"]
    # step 0: payable deposit with the model's ETH value, in the first block after deployment
    assert (s0["function"], s0["caller"], s0["value"], s0["calldata"]) == (
        "deposit()", "0x00000000000000000000000000000000000d0000", "1002543463535738880", "0xd0e30db0")
    # step 1: same caller, the argument from the model, the next block
    assert s1["caller"] == s0["caller"] and s1["value"] == "0"
    assert s1["args"][0]["value"] == "0x0000000000000000000000000000000000000004"
    assert s1["calldata"] == "0xda92d3ae" + "00" * 31 + "04"
    assert s1["block_number"] == s0["block_number"] + 1
    assert s1["block_timestamp"] == s0["block_timestamp"] + plan.env.block_interval
    assert w["environment"]["deploy_block"] == plan.env.block_number
    assert w["notes"] == []


def test_target_reference_is_portable():
    plan = _two_step_plan()
    w = extract(plan, _model(caller=(0xD0000, 256), val0=(10**18, 256), s1arg0F=(0x4, 256), s1arg0T=(True, 1)))
    arg = w["steps"][1]["args"][0]
    assert arg["value"] == {"ref": "target"}
    assert w["steps"][1]["calldata"] is None and w["steps"][1]["calldata_requires_target_address"]
    assert render_calldata(w["steps"][1], 0xBEEF).endswith("beef")
    with pytest.raises(PatchWardenError):
        render_calldata(w["steps"][1], None)


def test_unconstrained_leaf_is_defaulted_and_noted():
    plan = _two_step_plan()
    w = extract(plan, _model(caller=(0xD0000, 256), val0=(10**18, 256), s1arg0T=(False, 1)))
    assert w["leaves"]["s1arg0F"] == "0x" + "00" * 20
    assert any("s1arg0F" in n for n in w["notes"])


def test_witness_matches_its_plan():
    plan = _two_step_plan()
    w = extract(plan, MODEL)
    assert check_witness_matches_plan(w, plan) == []
    assert environment_from_witness(w) == plan.env


def test_truncated_witness_is_rejected():
    """Negative: a witness with only the first step must not be replayed as if complete."""
    plan = _two_step_plan()
    w = extract(plan, MODEL)
    w["steps"] = w["steps"][:1]
    w["sequence"] = w["sequence"][:1]
    problems = check_witness_matches_plan(w, plan)
    assert any("sequence" in p for p in problems) and any("step" in p for p in problems)


def test_reordered_or_rescheduled_witness_is_rejected():
    plan = _two_step_plan()
    w = extract(plan, MODEL)
    r = copy.deepcopy(w)
    r["sequence"] = list(reversed(r["sequence"]))
    assert check_witness_matches_plan(r, plan)
    e = copy.deepcopy(w)
    e["steps"][1]["block_number"] = e["steps"][0]["block_number"]  # same block as step 0
    assert any("block/timestamp" in p for p in check_witness_matches_plan(e, plan))


def test_old_schema_rejected():
    plan = _two_step_plan()
    w = extract(plan, MODEL)
    w["schema"] = "patchwarden.witness/1"
    assert check_witness_matches_plan(w, plan)


def test_extract_requires_fixed_sequence():
    c = contract([fn("f", writes=["owner"])])
    p = authority_property()
    plan = compile_property(cfg(), c, p)  # no sequence => symbolic_any
    assert plan.strategy == "symbolic_any"
    with pytest.raises(PatchWardenError):
        extract(plan, {})
