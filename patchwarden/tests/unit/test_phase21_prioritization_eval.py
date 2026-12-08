"""Phase 2.1, task 5: strategies are compared on identical candidate pools, costs, budgets and
time limits."""

import pytest

from patchwarden.discovery.infer import Candidate
from patchwarden.discovery.prioritization_eval import candidate_table, compare, random_order, simulate
from patchwarden.discovery.prioritize import rank_random

TABLE = {"a": {"cost_s": 10.0, "outcome": "cleared", "defects": [], "false_hypothesis": False},
         "b": {"cost_s": 5.0, "outcome": "flagged", "defects": ["d1"], "false_hypothesis": False},
         "c": {"cost_s": 20.0, "outcome": "flagged", "defects": [], "false_hypothesis": True}}


def test_budget_and_time_limit_semantics():
    r = simulate(["a", "b", "c"], TABLE, budget=2)
    assert r["checked"] == ["a", "b"] and r["defects_found"] == 1 and r["time_to_first_valid_finding_s"] == 15.0
    assert r["verification_cost_s"] == 15.0
    t = simulate(["c", "a", "b"], TABLE, time_limit=25)  # c (20 s) started, a started at 20 < 25, b not
    assert t["checked"] == ["c", "a"] and t["defects_found"] == 0 and t["false_hypotheses_checked"] == 1
    assert simulate(["b"], TABLE)["time_to_first_valid_finding_s"] == 5.0


def test_random_order_matches_the_live_strategy():
    cands = [Candidate(id=i, family="f", template="t", relation=None, title="", status="proposed", rationale="")
             for i in TABLE]
    for seed in range(5):
        assert random_order(TABLE, seed) == [e["candidate_id"] for e in rank_random(cands, seed)]


def test_compare_uses_identical_pools_and_reports_random_spread():
    contracts = [{"name": "x", "table": TABLE, "orders": {"semantic": ["b", "a", "c"], "baseline": ["c", "a", "b"]}}]
    out = compare(contracts, budgets=(1,), time_limits=(), seeds=range(10))
    (row,) = out["settings"]
    assert row["semantic"]["defects_found"] == 1 and row["baseline"]["defects_found"] == 0
    assert row["baseline"]["false_hypotheses_checked"] == 1
    assert 0 <= row["random"]["defects_found"]["min"] <= row["random"]["defects_found"]["max"] <= 1
    assert out["total_defects_available"] == 1 and out["total_cost_exhaustive_s"] == 35.0


def test_cost_table_requires_an_exhaustive_run():
    rec = {"candidate_id": "a", "candidate_status": "proposed", "checked": False, "verification": None}
    with pytest.raises(ValueError):
        candidate_table({"records": [rec]})


def _write(path, obj):
    import json

    path.write_text(json.dumps(obj))
    return str(path)


def test_external_comparison_keeps_excluded_contracts(tmp_path):
    from patchwarden.discovery.prioritization_eval import compare_external

    def rec(cid, conclusion, fn, checked=True):
        return {"candidate_id": cid, "candidate_status": "proposed", "checked": checked, "conclusion": conclusion,
                "verification": {"status": "VIOLATED"} if checked else None, "functions": [fn],
                "runtime": {"verification_s": 4.0, "replay_s": 1.0}, "property": {"params": {}}}

    ranking = _write(tmp_path / "ranking.json", {"semantic": [{"candidate_id": "a"}, {"candidate_id": "b"}],
                                                 "baseline": [{"candidate_id": "b"}, {"candidate_id": "a"}]})
    full = _write(tmp_path / "full.json", {"artifacts": {"ranking": ranking}, "records": [
        rec("a", "confirmed_violation_inferred_hypothesis", "withdraw()"),
        rec("b", "holds_within_bounds", "deposit()")]})
    partial = _write(tmp_path / "partial.json", {"artifacts": {"ranking": ranking}, "records": [
        rec("a", "holds_within_bounds", "f()"), rec("b", "not_checked", "g()", checked=False)]})
    external = {"rules_hash": "h", "rows": [
        {"task_id": "t1", "dataset_path": "x/full.sol", "discovery": full, "labeled_functions": ["withdraw()"],
         "cell": "TP"},
        {"task_id": "t2", "dataset_path": "x/partial.sol", "discovery": partial, "labeled_functions": ["f()"],
         "cell": "unknown"},
        {"task_id": "t3", "dataset_path": "x/broken.sol", "discovery": None, "error": "CompilationError: x",
         "cell": "unsupported"}]}
    out = compare_external(external, budgets=(1,), time_limits=(), seeds=range(3))
    assert [i["contract"] for i in out["included"]] == ["x/full.sol"]
    reasons = {e["contract"]: e["reason"] for e in out["excluded"]}
    assert "not exhaustive" in reasons["x/partial.sol"] and reasons["x/broken.sol"] == "CompilationError: x"
    (row,) = out["comparison"]["settings"]
    assert row["semantic"]["defects_found"] == 1 and row["baseline"]["defects_found"] == 0
    assert out["comparison"]["total_defects_available"] == 1 and out["label_source"] == "benchmark"
