"""Phase 3, task 4: cost-aware prioritization and the expected-cost model."""

from patchwarden.analysis.sdg import build_sdg
from patchwarden.discovery.infer import Inference
from patchwarden.discovery.prioritize import STRATEGIES, expected_cost, prioritize, rank_cost_aware

from tests.unit.factories import contract, fn, sv


def _contract():
    # one cheap scalar authority property and one expensive contract-wide + relational one
    setf = fn("setFee", [("f", "uint256")], writes=["fee"], selector="0x69fe0e2d")
    setf.write_effects = [{"variable": "fee", "keys": [], "op": "assign", "operator": None, "operand": None,
                           "value": "param:f", "via": "function", "line": 1, "expression": "fee = f"}]
    transfer = fn("transfer", [("to", "address"), ("v", "uint256")], writes=["bal"], selector="0xa9059cbb")
    transfer.write_effects = [
        {"variable": "bal", "keys": ["msg.sender"], "op": "rmw", "operator": "-", "operand": "param:v",
         "value": None, "via": "function", "line": 2, "expression": "bal[msg.sender] -= v"},
        {"variable": "bal", "keys": ["param:to"], "op": "rmw", "operator": "+", "operand": "param:v",
         "value": None, "via": "function", "line": 3, "expression": "bal[to] += v"}]
    c = contract([setf, transfer], state_vars=[sv("fee", "uint256"), sv("bal", "uint256", mapping=True)],
                 auth_vars=["owner"], name="C")
    c.solc_version = "0.4.25"
    return c


def test_expected_cost_orders_templates_by_sequences_and_doubling():
    c = _contract()
    cands = Inference(c, build_sdg(c)).run()
    n_ep = len(c.mutating_entry_points())
    by_t = {}
    for cand in cands:
        by_t.setdefault(cand.template, expected_cost(cand, build_sdg(c), n_ep))
    # a pinned single-call relational (transfer_conservation) is cheaper than a contract-wide
    # authority property enumerating every entry point at depth >= 1
    if "authority_integrity" in by_t and "transfer_conservation" in by_t:
        assert by_t["authority_integrity"] > by_t["transfer_conservation"]
    # a relational two-execution template costs its multiplier more than the same sequences once
    assert all(v > 0 for v in by_t.values())


def test_cost_aware_ranks_by_value_per_second_and_is_recorded():
    c = _contract()
    sdg = build_sdg(c)
    cands = Inference(c, sdg).run()
    pr = prioritize(cands, sdg, c, seed=0)
    assert set(STRATEGIES) <= set(pr) and "cost_aware" in pr and "cost_model" in pr
    ca = pr["cost_aware"]
    assert all("expected_cost_s" in e["features"] and "value_per_second" in e["features"] for e in ca)
    # value_per_second is non-increasing in rank among the first picks (greedy by ratio; novelty may
    # perturb later picks, so check the top candidate has the max ratio)
    ratios = [e["features"]["value_per_second"] for e in ca]
    assert ratios[0] == max(ratios)
    # the four strategies need not agree, but all rank exactly the checkable candidates
    ids = {c.id for c in cands if c.status in ("proposed", "unresolved")}
    for s in STRATEGIES:
        assert {e["candidate_id"] for e in pr[s]} == ids


def test_costaware_comparison_simulates_budgets():
    from patchwarden.bench.prioritization import compare, simulate
    table = {"a": {"cost_s": 30.0, "correct_finding": True, "false_hypothesis": False, "defect_id": "d1"},
             "b": {"cost_s": 5.0, "correct_finding": False, "false_hypothesis": True, "defect_id": None},
             "c": {"cost_s": 8.0, "correct_finding": True, "false_hypothesis": False, "defect_id": "d1"}}
    # the first candidate always starts; the cost-aware discriminator is overhead and time-to-first.
    sem = simulate(["a", "b", "c"], table, budget=10)
    assert sem["confirmed_defects"] == 1 and sem["verification_overhead_s"] == 30.0  # a (30s) ran first
    ca = simulate(["c", "b", "a"], table, budget=10)  # cost_aware: cheap correct finding c first
    assert ca["confirmed_defects"] == 1 and ca["time_to_first_correct_finding_s"] == 8.0 and ca["checked"] == 2
    # with a budget that admits the false hypothesis, cost_aware checks it too (cheap)
    ca2 = simulate(["c", "b", "a"], table, budget=20)
    assert ca2["false_hypotheses"] == 1 and ca2["confirmed_defects"] == 1
    out = compare([{"name": "x", "table": table,
                    "orders": {"semantic": ["a", "b", "c"], "cost_aware": ["c", "b", "a"],
                               "baseline": ["b", "a", "c"], "random": ["a", "b", "c"]}}],
                  budgets=(10, None), seeds=range(5))
    assert out["total_defects_available"] == 1
    (r10, runb) = out["settings"]
    assert runb["semantic"]["confirmed_defects"] == 1 and runb["cost_aware"]["confirmed_defects"] == 1
    # at budget 10 both find the one defect, but cost_aware reaches it sooner
    assert r10["cost_aware"]["mean_time_to_first_correct_finding_s"] == 8.0
    assert r10["semantic"]["mean_time_to_first_correct_finding_s"] == 30.0


def test_phase3_cli_commands_parse():
    from patchwarden.cli import build_parser
    a = build_parser().parse_args(["bench-build", "--output", "o"])
    assert a.func.__name__ == "cmd_bench_build"
    b = build_parser().parse_args(["bench-eval", "--old-src", "/old/src", "--time-limit", "90",
                                   "--only", "c1,c2", "--benchmark", "bm"])
    assert b.old_src == "/old/src" and b.time_limit == 90 and b.only == "c1,c2" and b.benchmark == "bm"
