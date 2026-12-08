"""Phase 3, task 3: arithmetic (no_wraparound) and asset-conservation inference, with explicit,
compiler-dependent applicability."""

from patchwarden.analysis.facts import Param
from patchwarden.analysis.sdg import build_sdg
from patchwarden.discovery.infer import Inference

from tests.unit.factories import contract, fn


def _we(var, op, operand, keys):
    return {"variable": var, "keys": keys, "op": "rmw", "operator": op, "operand": operand, "value": None,
            "via": "function", "line": 1, "expression": f"{var} {op}= {operand[6:] if operand.startswith('param:') else operand}"}


def infer(c):
    return Inference(c, build_sdg(c)).run()


def _cond(cand, name):
    return next(a for a in cand.applicability if a["condition"] == name)


def test_scalar_increment_yields_no_wraparound_gated_by_compiler():
    def make(ver):
        add = fn("add", [("x", "uint256")], writes=["total"])
        add.write_effects = [_we("total", "+", "param:x", [])]
        from tests.unit.factories import sv
        c = contract([add], state_vars=[sv("total", "uint256")], auth_vars=[], name="Counter")
        c.solc_version = ver
        return c
    cands = {c.template: c for c in infer(make("0.4.25"))}
    assert "no_wraparound" in cands
    nw = cands["no_wraparound"]
    assert nw.status == "proposed" and nw.property["params"]["direction"] == "increase"
    assert _cond(nw, "wrapping_arithmetic_possible")["holds"] is True
    # under 0.8 the overflow reverts unless `unchecked`; applicability is undecided -> unresolved
    nw8 = {c.template: c for c in infer(make("0.8.28"))}["no_wraparound"]
    assert nw8.status == "unresolved" and _cond(nw8, "wrapping_arithmetic_possible")["holds"] is None


def test_safeMath_style_indirect_update_is_not_matched():
    from tests.unit.factories import sv
    # an 'assign' from an expression (what a SafeMath .add() call lowers to) is not a direct rmw
    f = fn("add", [("x", "uint256")], writes=["total"])
    f.write_effects = [{"variable": "total", "keys": [], "op": "assign", "operator": None, "operand": None,
                        "value": "expr", "via": "function", "line": 1, "expression": "total = total.add(x)"}]
    c = contract([f], state_vars=[sv("total", "uint256")], auth_vars=[], name="C"); c.solc_version = "0.4.25"
    assert "no_wraparound" not in {x.template for x in infer(c)}


def test_transfer_shape_yields_conservation():
    from tests.unit.factories import sv
    t = fn("transfer", [("to", "address"), ("v", "uint256")], writes=["balances"])
    t.write_effects = [_we("balances", "-", "param:v", ["msg.sender"]), _we("balances", "+", "param:v", ["param:to"])]
    c = contract([t], state_vars=[sv("balances", "uint256", mapping=True, key="address")], auth_vars=[], name="Tok")
    c.solc_version = "0.4.25"
    cons = {x.template: x for x in infer(c)}.get("transfer_conservation")
    assert cons and cons.status == "proposed"
    assert cons.property["params"] == {"contract": "Tok", "ledger": "balances", "recipient_param": "to"} or \
        cons.property["params"]["recipient_param"] == "to"
    assert any("different account" in a for a in cons.assumptions)
