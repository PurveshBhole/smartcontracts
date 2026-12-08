"""Rules v4 (src/patchwarden/rules_v4): install/uninstall, the stub placed without a created instance, U4's ordering of
writes by call site and its multiplication probe, one-call pruning, and the modular tier's order.

Synthetic facts only (no benchmark input, no model call, no tools). Tests that install the overlay restore the frozen
state afterwards, so the v1, v2 and v3 suites are unaffected."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from tests.unit.factories import contract, fn, sv


@pytest.fixture
def v4():
    from patchwarden import rules_v4

    h = rules_v4.install()
    try:
        yield h
    finally:
        rules_v4.uninstall()


def test_install_chains_v3_and_uninstall_restores_the_frozen_state(v4):
    from patchwarden import rules_v4
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R
    from patchwarden.properties import harness as Hm
    from patchwarden.rules_v4 import infer_v4

    assert v4.startswith("f0acc0e40298cddf+v2.") and "+v3." in v4 and "+v4." in v4
    assert R.rules_hash() == v4 and R.infer_candidates is infer_v4.infer_candidates
    assert X.explore.__module__.endswith("explore_v4") and Hm.deploy_setup_lines.__module__.endswith("env_v4")
    rules_v4.uninstall()
    assert R.rules_hash() == "f0acc0e40298cddf" and X.explore.__module__ == "patchwarden.discovery.explore"
    rules_v4.install()


def test_the_stub_code_is_etched_without_creating_an_instance(v4):
    from patchwarden.properties import harness as Hm
    from patchwarden.rules_v3 import env_v3

    env_v3.ENV["Tok"] = {"addresses": [0x7A250D5630B4CF539739DF2C5DACB4C659F2488D], "functions": {}, "attacker": True}

    @dataclass
    class Plan:
        deploy_contract: str = "Tok"
        v3_symbolic_storage: bool = False

    orig = env_v3._ORIG["deploy_setup_lines"]
    env_v3._ORIG["deploy_setup_lines"] = lambda plan, target_file, indent="        ": [indent + "DEPLOY;"]
    try:
        lines = [x.strip() for x in Hm.deploy_setup_lines(Plan(), "Target.sol")]
    finally:
        env_v3._ORIG["deploy_setup_lines"] = orig
        env_v3.ENV.pop("Tok", None)
    stub = f"type({env_v3.STUB_NAME}).runtimeCode"
    assert lines == [f"vm.etch(address(uint160({0x7A250D5630B4CF539739DF2C5DACB4C659F2488D})), {stub});",
                     f"vm.etch(address(uint160({env_v3.ATTACKER_ADDRESS})), {stub});", "DEPLOY;"]
    assert not any("new " in x for x in lines)


# ---------------------------------------------------------------- U4
def test_writes_are_ordered_by_where_the_measured_function_calls_the_writer():
    from patchwarden.rules_v4.infer_v4 import _before

    f = fn("buy", [("price", "uint256")], payable=True, writes=["buyPrice"])
    f.v4 = {"call_lines": {"setPrices": [15]}}
    e = {"variable": "buyPrice", "via": "internal:setPrices", "line": 11, "op": "assign", "value": "param:price"}
    assert _before(f, e, 16) is True and _before(f, e, 15) is False and _before(f, e, 14) is False
    f.v4 = None  # without call sites: the callee's own line (v3's order)
    assert _before(f, e, 12) is True


@pytest.mark.parametrize("params, side", [
    ({"left": "s{L}.value", "right": "s{L}.arg0"}, "right"),
    ({"left": "at{P}.price", "right": "s{L}.arg0"}, "right"),
    ({"left": "at{P}.price", "right": "s{L}.value"}, "left"),
    ({"left": "s{L}.value", "right": "10"}, None),
])
def test_the_probe_pins_a_caller_input_when_there_is_one(params, side):
    from patchwarden.rules_v4.infer_v4 import _pin_side

    assert _pin_side(params) == side


# ---------------------------------------------------------------- scheduling
def test_one_call_units_that_cannot_change_the_observation_are_pruned(v4):
    from patchwarden.discovery.explore import Unit
    from patchwarden.rules_v4 import explore_v4

    c = contract([fn("setOwner", [("o", "address")], writes=["owner"]), fn("ping", selector="0x22222222")])

    class Prop:
        template = "authority_integrity"
        params = {"variable": "owner"}

    @dataclass
    class AF:
        signature: str
        kind: str = "function"

    a, b = AF("setOwner(address)"), AF("ping()")
    pool = {"x": [Unit("x1", "x", ("setOwner(address)",), [a], "enumerated"),
                  Unit("x2", "x", ("ping()",), [b], "enumerated"),
                  Unit("x3", "x", ("ping()", "setOwner(address)"), [b, a], "enumerated")]}
    orig = explore_v4._ORIG["build_pool"]
    explore_v4._ORIG["build_pool"] = lambda cfg, contract_, items, depth=None: (dict(pool), {"x": {"units": 3}})
    from patchwarden.rules_v3 import explore_v3 as E3

    saved = E3.may_change
    E3.may_change = lambda contract_, prop, af: af.signature == "setOwner(address)"
    try:
        got, info = explore_v4.build_pool(None, c, [(type("Cand", (), {"id": "x"})(), Prop())])
    finally:
        explore_v4._ORIG["build_pool"] = orig
        E3.may_change = saved
    assert [u.uid for u in got["x"]] == ["x1", "x3"]
    assert info["x"]["rules_v4"] == {"pruned_single_call_cannot_change": 1}


def test_short_first_pass_and_modular_budgets():
    from patchwarden.rules_v4 import explore_v4

    assert (explore_v4.PASS1_S, explore_v4.MODULAR_S, explore_v4.MODULAR_UNIT_S) == (20.0, 60.0, 15.0)


def test_facts_record_call_lines_and_abi_return_types():
    from patchwarden.rules_v4.facts_v4 import call_lines

    class Node:
        def __init__(self, line, calls):
            self.source_mapping = type("SM", (), {"lines": [line]})()
            self.internal_calls = calls

    callee = type("F", (), {"name": "setPrices"})()
    f = type("Fn", (), {"nodes": [Node(15, [callee]), Node(16, []), Node(20, [callee])]})()
    assert call_lines(f) == {"setPrices": [15, 20]}


def test_supply_like_state_vars_are_left_to_v3(v4):
    """A stored operand with no prior write in the function stays the stored value (v3's behaviour)."""
    from patchwarden.rules_v4.infer_v4 import InferenceV4

    c = contract([fn("buy", [("price", "uint256")], payable=True)], state_vars=[sv("buyPrice", slot=0)])
    f = c.functions[0]
    f.v4 = {"call_lines": {}}
    inf = InferenceV4.__new__(InferenceV4)
    inf.c = c
    assert inf._operand_dsl(f, "storage:buyPrice", 10) == ("at{P}.buyPrice", False)
