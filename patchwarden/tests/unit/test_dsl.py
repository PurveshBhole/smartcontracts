"""The property-expression DSL compiles state references into observation locals and rejects
unsafe expressions."""

import pytest

from patchwarden.analysis.facts import StateVar
from patchwarden.errors import PropertyError
from patchwarden.properties.dsl import DslContext, ObservationRegistry, compile_expr


def _layout():
    return {
        "owner": StateVar("owner", "address", "private", 0, 0, 20, "C", value_abi="address"),
        "balances": StateVar("balances", "mapping(address => uint256)", "public", 1, 0, 32, "C",
                             value_abi="uint256", key_abis=["address"]),
        "locked": StateVar("locked", "bool", "public", 2, 0, 1, "C", value_abi="bool"),
    }


def _ctx(max_point=1):
    reg = ObservationRegistry(_layout())
    names = {"caller": "caller", "probe": "probe", "target": "target"}
    return DslContext({"pre": 0, "post": 1}, names, reg, max_point=max_point), reg


def test_scalar_reference_registers_observation():
    ctx, reg = _ctx()
    out = compile_expr("post.owner == pre.owner", ctx)
    assert len(reg.items) == 2
    assert all(o.var == "owner" for o in reg.items)
    assert "==" in out


def test_mapping_reference():
    ctx, reg = _ctx()
    compile_expr("pre.balances[caller] >= 0", ctx)
    obs = reg.items[0]
    assert "caller" in obs.keys[0]  # key expression (may be parenthesised)
    assert obs.key_abis == ["address"]
    assert obs.slot == 1


def test_eth_reference():
    ctx, reg = _ctx()
    compile_expr("post.eth(target) >= pre.eth(target)", ctx)
    assert any(o.kind == "eth" for o in reg.items)


def test_assignment_rejected():
    ctx, _ = _ctx()
    with pytest.raises(PropertyError):
        compile_expr("pre.owner = caller", ctx)


def test_forbidden_characters_rejected():
    ctx, _ = _ctx()
    with pytest.raises(PropertyError):
        compile_expr("pre.owner; selfdestruct(caller)", ctx)


def test_unknown_variable_rejected():
    ctx, _ = _ctx()
    with pytest.raises(PropertyError):
        compile_expr("pre.nonexistent == caller", ctx)


def test_unknown_identifier_rejected():
    ctx, _ = _ctx()
    with pytest.raises(PropertyError):
        compile_expr("pre.owner == mysteryVar", ctx)


def test_point_not_available():
    ctx, _ = _ctx(max_point=0)  # assumptions may only reference pre-state
    with pytest.raises(PropertyError):
        compile_expr("post.owner == caller", ctx)
