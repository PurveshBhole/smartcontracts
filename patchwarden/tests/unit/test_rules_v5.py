"""Rules v5 (src/patchwarden/rules_v5): install/uninstall, the widened wraparound rule (A1/A2), the subtraction
expression rule (A3), and the tail scheduling (v4's rankings, unit order and exploration first, the new candidates
after; the modular tier gets v4's candidates only).

Synthetic facts only (no benchmark input, no model call, no tools). Tests that install the overlay restore the
frozen state afterwards, so the v1-v4 suites are unaffected."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from tests.unit.factories import contract, fn, sv


@pytest.fixture
def v5():
    from patchwarden import rules_v5

    h = rules_v5.install()
    try:
        yield h
    finally:
        rules_v5.uninstall()


def test_install_chains_v4_and_uninstall_restores_the_frozen_state(v5):
    from patchwarden import rules_v5
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R
    from patchwarden.properties.templates import TemplateCompiler
    from patchwarden.rules_v4 import explore_v4
    from patchwarden.rules_v5 import infer_v5

    assert v5.startswith("f0acc0e40298cddf+v2.") and "+v3." in v5 and "+v4." in v5 and "+v5." in v5
    assert R.rules_hash() == v5 and R.infer_candidates is infer_v5.infer_candidates
    for f in (X.explore, X.order_units, R.prioritize, R.run_discovery, explore_v4._modular):
        assert f.__module__.endswith("explore_v5"), f
    assert TemplateCompiler.__dict__["_t_no_overflow_expr"].__module__.endswith("infer_v5")
    rules_v5.uninstall()
    assert R.rules_hash() == "f0acc0e40298cddf" and X.explore.__module__ == "patchwarden.discovery.explore"
    assert X.order_units.__module__ == "patchwarden.discovery.explore" and explore_v4._modular.__module__.endswith(
        "explore_v4")
    rules_v5.install()


def _inference(c):
    from patchwarden.rules_v5.infer_v5 import InferenceV5

    inf = InferenceV5.__new__(InferenceV5)
    inf.c, inf.out, inf.v5_rule, inf.hyp_ids = c, [], {}, []
    inf.entries = [f for f in c.mutating_entry_points() if f.signature or f.is_fallback or f.is_receive]
    return inf


def _rmw(var, op, operand, keys=(), line=5):
    return {"variable": var, "keys": list(keys), "op": "rmw", "operator": op, "operand": operand, "value": None,
            "via": "function", "line": line, "expression": f"{var} {op}= {operand}", "unchecked": False}


# ---------------------------------------------------------------- A1 / A2
def test_widened_wraparound_covers_other_operands_and_external_effects(v5):
    withdraw = fn("withdraw", [("amount", "uint256")], selector="0x2e1a7d4d")
    withdraw.sends_eth = True
    withdraw.write_effects = [_rmw("balances", "-", "param:amount", ["msg.sender"])]
    take = fn("take", selector="0x22222222")
    take.write_effects = [_rmw("remaining", "-", "constant:1")]
    deposit = fn("deposit", selector="0x33333333", payable=True)
    deposit.write_effects = [_rmw("balances", "+", "msg.value", ["msg.sender"])]
    double = fn("double", selector="0x44444444")
    double.write_effects = [_rmw("remaining", "*", "constant:2")]
    scale = fn("scale", selector="0x55555555")
    scale.write_effects = [_rmw("remaining", "*", "storage:factor")]  # may be 0: not a monotone update
    move = fn("move", [("to", "address"), ("v", "uint256")], selector="0x66666666")
    move.write_effects = [_rmw("balances", "-", "param:v", ["msg.sender"]), _rmw("balances", "+", "param:v",
                                                                               ["param:to"], line=6)]
    burn = fn("burn", [("v", "uint256")], selector="0x77777777", selfdestruct=True)
    burn.write_effects = [_rmw("remaining", "-", "constant:1")]
    c = contract([withdraw, take, deposit, double, scale, move, burn],
                 state_vars=[sv("balances", mapping=True, slot=0), sv("remaining", slot=1), sv("factor", slot=2)])
    c.solc_version = "0.4.24"
    inf = _inference(c)
    inf.no_wraparound_widened([])
    got = {(x.functions[0], x.property["params"]["variable"], x.property["params"]["operator"]): x for x in inf.out}
    assert set(got) == {("withdraw(uint256)", "balances", "-"), ("take()", "remaining", "-"),
                        ("deposit()", "balances", "+"), ("double()", "remaining", "*")}
    assert inf.v5_rule[got[("withdraw(uint256)", "balances", "-")].id] == "A2"
    assert inf.v5_rule[got[("take()", "remaining", "-")].id] == "A1"
    for cand in inf.out:
        assert cand.template == "no_wraparound" and cand.family == "arithmetic" and cand.status == "proposed"
        assert cand.property["target"]["sequence"] == [cand.functions[0]] * 2
        assert "min_operand_param" not in cand.property["params"]
    w = got[("withdraw(uint256)", "balances", "-")]
    assert w.property["params"] == {"variable": "balances", "keyed": True, "direction": "decrease", "operator": "-"}
    assert any(a["condition"] == "external_effects_modeled" for a in w.applicability)
    # the same scheme as v1's ids: a v4 candidate with the same id makes the v5 one a duplicate
    from patchwarden.discovery.infer import _cid

    assert w.id == _cid("arithmetic", "no_wraparound", "withdraw(uint256):balances[msg.sender]:-")


def test_checked_arithmetic_is_rejected_as_in_v1(v5):
    take = fn("take", selector="0x22222222")
    take.write_effects = [_rmw("remaining", "-", "constant:1")]
    c = contract([take], state_vars=[sv("remaining", slot=0)])  # factories: solc 0.8.28, checked update
    inf = _inference(c)
    inf.no_wraparound_widened([])
    assert len(inf.out) == 1 and inf.out[0].status == "rejected_not_applicable"
    assert "wrapping_arithmetic_possible" in inf.out[0].rejection_reason


# ---------------------------------------------------------------- A3
def _sub(left, right, sinks=("storage",), checked=False, line=7):
    return {"op": "-", "left": left, "right": right, "type": "uint256", "checked": checked, "sinks": list(sinks),
            "line": line, "expression": f"net = {left} - {right}"}


def test_subtraction_expressions_get_the_expression_check(v5):
    buy = fn("buy", selector="0xa6f2ae3a", payable=True)
    buy.v4 = {"call_lines": {}}
    buy.v5 = {"arith_sub": [_sub("msg.value", "storage:fee"),
                            _sub("msg.value", "storage:fee", line=8),  # the same operation again: one candidate
                            _sub("msg.value", "storage:fee", sinks=("return",), line=9),  # result not used
                            _sub("constant:5", "constant:3", line=10),  # no caller input
                            _sub("msg.value", "storage:fee", checked=True, line=11)]}
    dec = fn("dec", [("v", "uint256")], selector="0x12345678")
    dec.v4 = {"call_lines": {}}
    dec.v5 = {"arith_sub": [_sub("storage:total", "param:v", line=3)]}
    dec.write_effects = [_rmw("total", "-", "param:v", line=3)]  # an update of the scalar: no_wraparound's
    c = contract([buy, dec], state_vars=[sv("fee", slot=0), sv("total", slot=1)])
    c.solc_version = "0.4.24"
    inf = _inference(c)
    inf.no_underflow_expr([])
    assert len(inf.out) == 1
    cand = inf.out[0]
    assert cand.template == "no_overflow_expr" and cand.family == "arithmetic" and cand.status == "proposed"
    assert cand.property["params"]["op"] == "-" and cand.property["params"]["left"] == "s{L}.value"
    assert cand.property["params"]["right"] == "at{P}.fee" and cand.property["target"]["sequence"] == ["buy()"]
    assert inf.v5_rule[cand.id] == "A3"


def test_the_expression_builder_delegates_other_operators(v5):
    from patchwarden.rules_v5 import infer_v5

    calls = []
    saved = infer_v5._ORIG["builder"]
    infer_v5._ORIG["builder"] = lambda self, p, reg, points, il: calls.append(p.params["op"]) or {"assertion": "x"}
    try:
        @dataclass
        class P:
            params: dict

        assert infer_v5._t_no_overflow_expr(None, P({"op": "*"}), None, None, None) == {"assertion": "x"}
        assert calls == ["*"]
    finally:
        infer_v5._ORIG["builder"] = saved


# ---------------------------------------------------------------- tail scheduling
@dataclass
class _C:
    id: str
    status: str = "proposed"


@dataclass
class _U:
    uid: str
    cand_id: str
    sigs: tuple = ("f()",)


def test_rankings_keep_v4_order_and_append_the_new_candidates(v5):
    from patchwarden.rules_v5 import explore_v5, infer_v5

    def fake(cands, sdg, contract_, seed=0):  # a relative ranking: positions depend on the whole list
        ids = sorted(c.id for c in cands)[::-1]
        return {"semantic": [{"candidate_id": i, "rank": k + 1} for k, i in enumerate(ids)], "random_seed": seed,
                "rules_v2_deferred_templates": ["no_wraparound_deep"]}

    saved = explore_v5._ORIG["prioritize"]
    explore_v5._ORIG["prioritize"] = fake
    infer_v5.NEW_IDS["C"] = ["n1", "n2"]
    try:
        cands = [_C("a"), _C("n1"), _C("b"), _C("n2")]
        out = explore_v5.prioritize(cands, {}, contract([], name="C"))
    finally:
        explore_v5._ORIG["prioritize"] = saved
        infer_v5.NEW_IDS.clear()
    assert [r["candidate_id"] for r in out["semantic"]] == ["b", "a", "n2", "n1"]
    assert [r["rank"] for r in out["semantic"]] == [1, 2, 3, 4]
    assert out["rules_v2_deferred_templates"] == ["no_wraparound_deep"] and out["rules_v5_tail_candidates"] == 2


def test_unit_order_is_v4s_then_the_new_units(v5):
    from patchwarden.rules_v5 import explore_v5, infer_v5

    seen = []

    def fake(strategy, pool, rankings, sdg, contract_, cands, seed=0):
        seen.append((sorted(pool), [r["candidate_id"] for r in rankings["semantic"]], sorted(cands)))
        return sorted((u for us in pool.values() for u in us), key=lambda u: u.uid)

    pool = {"a": [_U("a2", "a"), _U("a1", "a")], "n1": [_U("n0", "n1")], "b": [_U("b1", "b")]}
    rankings = {"semantic": [{"candidate_id": i, "rank": k + 1} for k, i in enumerate(["b", "a", "n1"])]}
    saved = explore_v5._ORIG["order_units"]
    explore_v5._ORIG["order_units"] = fake
    infer_v5.NEW_IDS["C"] = ["n1"]
    try:
        out = explore_v5.order_units("semantic", pool, rankings, {}, contract([], name="C"),
                                     {"a": 1, "b": 2, "n1": 3})
    finally:
        explore_v5._ORIG["order_units"] = saved
        infer_v5.NEW_IDS.clear()
    assert [u.uid for u in out] == ["a1", "a2", "b1", "n0"]
    assert seen == [(["a", "b"], ["b", "a"], ["a", "b"]), (["n1"], ["n1"], ["n1"])]


def test_exploration_runs_every_v4_unit_before_the_new_ones(v5):
    from patchwarden.rules_v3 import explore_v3 as E3
    from patchwarden.rules_v5 import explore_v5, infer_v5

    calls, workers = [], []

    def fake_explore(det, contract_, items, ordered, pool_info, witness_dir, replay_fn, t0=None):
        calls.append(([c.id for c, _p in items], [u.uid for u in ordered]))
        workers.append(E3._clone(det, 1))  # what v4's worker loop does for its second worker
        k = len(calls)
        return {"results": {c.id: {"status": "PROVED_BOUNDED"} for c, _p in items},
                "timeline": [{"unit": u.uid, "start_s": float(k), "end_s": float(k)} for u in ordered],
                "units_checked": len(ordered), "first_confirmed_s": 5.0 if k == 2 else None,
                "rules_v4": {"pass1_cap_s": 20.0, "deferred_to_pass2": k, "pass2_checked": 1}}

    made = []
    saved_explore, saved_clone = explore_v5._ORIG["explore"], E3._clone
    explore_v5._ORIG["explore"] = fake_explore
    E3._clone = lambda det, k: made.append(k) or object()
    infer_v5.NEW_IDS["C"] = ["n1"]
    pool_info = {"a": {"units": 2}, "n1": {"units": 1}}
    try:
        out = explore_v5.explore("det", contract([], name="C"), [(_C("a"), None), (_C("n1"), None)],
                                 [_U("n0", "n1"), _U("a1", "a"), _U("a2", "a")], pool_info, None, None, t0=0.0)
    finally:
        explore_v5._ORIG["explore"] = saved_explore
        E3._clone = saved_clone
        infer_v5.NEW_IDS.clear()
    assert calls == [(["a"], ["a1", "a2"]), (["n1"], ["n0"])]
    assert made == [1] and workers[0] is workers[1]  # one workspace per worker across both phases
    assert set(out["results"]) == {"a", "n1"} and out["units_checked"] == 3 and out["first_confirmed_s"] == 5.0
    assert [e.get("rules_v5_tail", False) for e in out["timeline"]] == [False, False, True]
    assert out["rules_v4"]["deferred_to_pass2"] == 3 and pool_info["n1"]["rules_v5_tail"] is True
    assert "rules_v5_tail" not in pool_info["a"]
    assert out["rules_v5"]["tail_candidates"] == 1 and out["rules_v5"]["tail_units"] == 1


def test_without_new_candidates_v4s_exploration_runs_unchanged(v5):
    from patchwarden.rules_v5 import explore_v5

    calls = []
    saved = explore_v5._ORIG["explore"]
    explore_v5._ORIG["explore"] = lambda *a, **k: calls.append(a) or {"results": {}}
    try:
        explore_v5.explore("det", contract([], name="C"), [(_C("a"), None)], [_U("a1", "a")], {}, None, None, t0=0.0)
    finally:
        explore_v5._ORIG["explore"] = saved
    assert len(calls) == 1 and [c.id for c, _p in calls[0][2]] == ["a"]


def test_the_modular_tier_gets_v4s_candidates_only(v5):
    from patchwarden.rules_v5 import explore_v5, infer_v5

    got = []
    saved = explore_v5._ORIG["modular"]
    explore_v5._ORIG["modular"] = lambda cfg, ref, mode, c, records, run_dir: got.extend(records) or []
    infer_v5.NEW_IDS["C"] = ["n1"]
    try:
        explore_v5._modular(None, "t", "blind", contract([], name="C"),
                            [{"candidate_id": "a"}, {"candidate_id": "n1"}], None)
    finally:
        explore_v5._ORIG["modular"] = saved
        infer_v5.NEW_IDS.clear()
    assert got == [{"candidate_id": "a"}]
