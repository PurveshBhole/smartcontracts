"""Phase 3, task 5: bounded dynamic-array parameters in harnesses, witnesses and replay."""

from eth_abi import decode as abi_decode

from patchwarden.properties.harness import array_inputs, input_leaves, input_state_decls, render_inputs
from patchwarden.properties.templates import compile_property, entry_points
from patchwarden.symbolic.witness import check_witness_matches_plan, extract, render_calldata

from tests.unit.factories import authority_property, cfg, contract, fn


def _plan():
    c = contract([fn("batch", [("to", "address[]"), ("v", "uint256")], writes=["owner"], selector="0x83f12fec")])
    p = authority_property(depth=1)
    (batch,), excluded, _ = entry_points(c, p)
    assert not excluded
    return compile_property(cfg(), c, p, sequence=[batch])


def test_array_arguments_have_bounded_symbolic_elements():
    plan = _plan()
    assert plan.dynamic_array_length == 2
    names = [lf.name for lf in input_leaves(plan)]
    assert {"s0arg0e0F", "s0arg0e0T", "s0arg0e1F", "s0arg0e1T", "s0arg1"} <= set(names)
    (local, elem, exprs), = array_inputs(plan)
    assert elem == "address" and len(exprs) == 2
    harness = "\n".join(render_inputs(plan))
    assert f"address[] memory {local} = new address[](2);" in harness and f"{local}[1] = {local}e1T ? target : {local}e1F;" in harness
    replay = "\n".join(render_inputs(plan, leaf_values={n: 0 for n in names}, declare=False))
    assert f"delete {local};" in replay and f"{local}.push(" in replay
    assert f"address[] internal {local};" in "\n".join(input_state_decls(plan))


def test_witness_decodes_arrays_and_calldata_encodes_them():
    plan = _plan()
    model = {f"halmos_{n}_x_{i:02d}": {"variable_name": n, "value": v, "size_bits": b} for i, (n, (v, b)) in enumerate({
        "caller": (0xD0000, 256), "s0arg0e0F": (0xA1, 256), "s0arg0e0T": (False, 1), "s0arg0e1F": (0xA2, 256),
        "s0arg0e1T": (False, 1), "s0arg1": (2 ** 255, 256)}.items())}
    w = extract(plan, model, task_id="T", mode="blind", property_spec={"id": "p"})
    (step,) = w["steps"]
    arr = step["args"][0]
    assert arr["abi_type"] == "address[]" and [int(a, 16) for a in arr["value"]] == [0xA1, 0xA2]
    cd = bytes.fromhex(step["calldata"][2:])
    assert cd[:4].hex() == "83f12fec"
    to, v = abi_decode(["address[]", "uint256"], cd[4:])
    assert [int(a, 16) for a in to] == [0xA1, 0xA2] and v == 2 ** 255
    assert check_witness_matches_plan(w, plan) == []
    # an element that refers to the target is resolved only when the target address is known
    model2 = dict(model)
    model2["halmos_s0arg0e1T_x_04"] = {"variable_name": "s0arg0e1T", "value": True, "size_bits": 1}
    w2 = extract(plan, model2, task_id="T", mode="blind", property_spec={"id": "p"})
    assert w2["steps"][0]["calldata"] is None and w2["steps"][0]["calldata_requires_target_address"]
    cd2 = bytes.fromhex(render_calldata(w2["steps"][0], target_addr=0xBEEF)[10:])
    assert [int(a, 16) for a in abi_decode(["address[]", "uint256"], cd2)[0]] == [0xA1, 0xBEEF]
