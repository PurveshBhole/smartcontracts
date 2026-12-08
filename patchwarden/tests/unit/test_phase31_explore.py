"""Phase 3.1 task 4: exploration pool and strategy orders (no external tools)."""

from __future__ import annotations

from types import SimpleNamespace

from patchwarden.discovery.explore import STRATEGIES, Relations, Unit, build_pool, order_units
from tests.unit.factories import authority_property, cfg, contract, fn, two_step_contract

INIT, RUN, DEP, WD = "init()", "run(uint256)", "deposit()", "withdraw(uint256)"


def _contract():
    return contract([fn("init", selector="0xe1c7392a", writes=["initialized"]),
                     fn("run", [("x", "uint256")], selector="0xa444f5e9", writes=["count"]),
                     fn("deposit", selector="0xd0e30db0", payable=True, writes=["bal"]),
                     fn("withdraw", [("a", "uint256")], selector="0x2e1a7d4d", writes=["bal"])])


def _sdg():
    return {"edges": [{"src": f"fn:{INIT}", "dst": f"fn:{RUN}", "kind": "enables"},
                      {"src": f"fn:{DEP}", "dst": f"fn:{WD}", "kind": "data_flow"}]}


def _u(cid, *sigs, kind="enumerated"):
    return Unit(f"{cid}::{'>'.join(sigs)}", cid, tuple(sigs), [], kind)


def _pool():
    return {"c1": [_u("c1", RUN), _u("c1", RUN, RUN), _u("c1", DEP, RUN), _u("c1", INIT, RUN), _u("c1", WD, RUN)],
            "c2": [_u("c2", WD), _u("c2", DEP, WD), _u("c2", WD, DEP)]}


RANKINGS = {"semantic": [{"candidate_id": "c1"}, {"candidate_id": "c2"}],
            "baseline": [{"candidate_id": "c2"}, {"candidate_id": "c1"}]}
CANDS = {"c1": SimpleNamespace(functions=[RUN]), "c2": SimpleNamespace(functions=[WD])}


def _order(strategy, seed=0):
    return order_units(strategy, _pool(), RANKINGS, _sdg(), _contract(), CANDS, seed=seed)


def test_every_strategy_orders_the_same_pool():
    ref = sorted(u.uid for us in _pool().values() for u in us)
    for s in STRATEGIES:
        assert sorted(u.uid for u in _order(s)) == ref, s


def test_semantic_puts_the_enabling_prefix_first():
    first = _order("semantic")[0]
    assert first.sigs == (INIT, RUN)  # init() enables run(): the dependency graph ranks it first
    # the asset-flow pair deposit -> withdraw outranks its reverse for the withdraw candidate
    c2 = [u.sigs for u in _order("semantic") if u.cand_id == "c2"]
    assert c2.index((DEP, WD)) < c2.index((WD, DEP))


def test_semantic_no_sdg_ignores_dependencies():
    c1 = [u.sigs for u in _order("semantic_no_sdg") if u.cand_id == "c1"]
    assert c1[0] == (RUN,)  # shortest first, declaration order: no dependency bonus
    assert _order("semantic_no_sdg")[0].cand_id == "c1"  # but candidates still follow semantic priority


def test_deterministic_is_shortest_first_with_baseline_candidate_order():
    o = _order("deterministic")
    assert [len(u.sigs) for u in o] == sorted(len(u.sigs) for u in o)
    assert o[0].cand_id == "c2"  # baseline ranks c2 first


def test_random_is_seeded_and_reproducible():
    a, b, c = _order("random", 1), _order("random", 1), _order("random", 2)
    assert [u.uid for u in a] == [u.uid for u in b] and [u.uid for u in a] != [u.uid for u in c]


def test_coverage_reaches_every_function_and_candidate_early():
    o = _order("coverage")
    covered = set()
    for k, u in enumerate(o):
        covered |= set(u.sigs) | {u.cand_id}
        if covered >= {INIT, RUN, DEP, WD, "c1", "c2"}:
            break
    assert k <= 3


def test_semantic_cost_prefers_cheaper_units_among_equals():
    o = [u for u in _order("semantic_cost") if u.cand_id == "c2"]
    assert len(o[0].sigs) <= len(o[-1].sigs)


def test_relations_from_the_dependency_graph():
    r = Relations(_sdg(), _contract())
    assert r.pair(INIT, RUN) > 0 and r.pair(DEP, WD) > 0 and r.pair(RUN, INIT) < 0


def test_pool_for_a_contract_wide_property_enumerates_sequences():
    c = two_step_contract()
    cand = SimpleNamespace(id="p")
    entries = [f.signature for f in c.functions]
    # contract-wide properties keep the depth inference chose; the exploration depth does not deepen them
    pool, info = build_pool(cfg(), c, [(cand, authority_property(depth=2))], depth=3)
    assert info["p"]["kind"] == "enumerated" and info["p"]["units"] == len(entries) + len(entries) ** 2
    assert len({u.uid for u in pool["p"]}) == len(pool["p"])
    pool1, info1 = build_pool(cfg(), c, [(cand, authority_property(depth=1))], depth=3)
    assert info1["p"]["units"] == len(entries)


def test_semantic_orders_interleave_candidates_under_a_budget():
    for s in ("semantic", "semantic_cost", "semantic_no_sdg"):
        head = [u.cand_id for u in _order(s)[:3]]
        assert {"c1", "c2"} <= set(head), (s, head)  # both candidates start before either is exhausted
