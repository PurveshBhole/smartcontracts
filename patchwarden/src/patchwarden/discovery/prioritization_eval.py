"""Fair comparison of prioritization strategies (Phase 2.1, task 5).

Method. For each contract, one *exhaustive* discovery run verifies every checkable candidate and
records its measured cost (verification + replay seconds) and outcome. Verification of a candidate
does not depend on the order in which candidates are checked (each property has its own harness
and Halmos runs), so every strategy faces the identical candidate pool and identical per-candidate
costs. Each strategy's order is then replayed under the same candidate budgets (top-k) and time
limits (a candidate is started only while the elapsed cost is below the limit, as in
``run_discovery(time_limit_s=...)``). Random ordering is averaged over seeds.

A separate consistency check runs the strategies for real with ``budget=k`` and compares the
checked candidates and outcomes with this replay.

Metrics per strategy and budget (summed over contracts):
  defects_found              independently labeled defects flagged by a replay-confirmed violation of
                             an applicable hypothesis (author annotations / benchmark labels)
  false_hypotheses_checked   checked candidates matching an annotated invalid property
  time_to_first_valid_finding  cumulative measured cost until the first such defect (per contract;
                             reported as mean over contracts where one was found, plus the count)
  verification_cost_s        total measured cost of the checked candidates
"""

from __future__ import annotations

import random
import statistics

from patchwarden.discovery.evaluate import _matches, involved_functions, record_outcome
from patchwarden.util.jsonio import read_json

CHECKABLE = ("proposed", "unresolved")
_involve = involved_functions  # only flagged (witnessed) records count as defect discoveries


def candidate_table(discovery: dict, annotations: list[dict] | None = None,
                    labeled_functions: list[str] | None = None) -> dict[str, dict]:
    """Measured cost and label-derived usefulness of every checkable candidate of an exhaustive run."""
    rows = {}
    for r in discovery["records"]:
        if r.get("candidate_status") not in CHECKABLE:
            continue
        if not r.get("checked") or r.get("verification") is None:
            raise ValueError(f"{r['candidate_id']} was not verified: the cost table needs an exhaustive run")
        rt = r.get("runtime") or {}
        outcome = record_outcome(r)
        defects, false_h = [], False
        for a in annotations or []:
            if _matches(r, a["match"]):
                if a["kind"] == "requirement" and a["defect"] and outcome == "flagged":
                    defects.append(a["id"])
                if a["kind"] == "invalid_property":
                    false_h = True
        if labeled_functions is not None and outcome == "flagged" and _involve(r) & set(labeled_functions):
            defects.append("benchmark-label")
        rows[r["candidate_id"]] = {"cost_s": round((rt.get("verification_s") or 0) + (rt.get("replay_s") or 0), 2),
                                   "outcome": outcome, "defects": defects, "false_hypothesis": false_h}
    return rows


def random_order(table: dict[str, dict], seed: int) -> list[str]:
    """Identical to prioritize.rank_random on the same candidate set."""
    ids = sorted(table)
    random.Random(seed).shuffle(ids)
    return ids


def simulate(order: list[str], table: dict[str, dict], budget: int | None = None,
             time_limit: float | None = None) -> dict:
    elapsed, found, first, false_h, checked = 0.0, set(), None, 0, []
    for cid in order:
        if budget is not None and len(checked) >= budget:
            break
        if time_limit is not None and elapsed >= time_limit:
            break
        row = table[cid]
        elapsed += row["cost_s"]
        checked.append(cid)
        false_h += row["false_hypothesis"]
        if row["defects"] and first is None:
            first = round(elapsed, 2)
        found |= set(row["defects"])
    return {"checked": checked, "defects_found": len(found), "false_hypotheses_checked": false_h,
            "time_to_first_valid_finding_s": first, "verification_cost_s": round(elapsed, 2)}


def _sum(results: list[dict]) -> dict:
    firsts = [r["time_to_first_valid_finding_s"] for r in results if r["time_to_first_valid_finding_s"] is not None]
    return {"defects_found": sum(r["defects_found"] for r in results),
            "false_hypotheses_checked": sum(r["false_hypotheses_checked"] for r in results),
            "checked": sum(len(r["checked"]) for r in results),
            "verification_cost_s": round(sum(r["verification_cost_s"] for r in results), 2),
            "contracts_with_valid_finding": len(firsts),
            "mean_time_to_first_valid_finding_s": round(statistics.mean(firsts), 2) if firsts else None}


def compare(contracts: list[dict], budgets=(1, 2, 3, None), time_limits=(15, 30, 60, 120, 300),
            seeds=range(20)) -> dict:
    """contracts: [{"name", "table", "orders": {"semantic": [...], "baseline": [...]}}]"""
    settings = [("budget", b) for b in budgets] + [("time_limit_s", t) for t in time_limits]
    out = {"settings": [], "seeds": list(seeds), "contracts": [c["name"] for c in contracts],
           "total_defects_available": sum(len({d for row in c["table"].values() for d in row["defects"]})
                                          for c in contracts),
           "total_cost_exhaustive_s": round(sum(r["cost_s"] for c in contracts for r in c["table"].values()), 2)}
    for kind, value in settings:
        kw = {"budget": value} if kind == "budget" else {"time_limit": value}
        row = {"setting": kind, "value": value if value is not None else "all"}
        for s in ("semantic", "baseline"):
            row[s] = _sum([simulate(c["orders"][s], c["table"], **kw) for c in contracts])
        per_seed = [_sum([simulate(random_order(c["table"], seed), c["table"], **kw) for c in contracts])
                    for seed in seeds]
        row["random"] = {k: {"mean": round(statistics.mean(v), 2), "min": min(v), "max": max(v)}
                         for k in ("defects_found", "false_hypotheses_checked", "verification_cost_s", "checked")
                         for v in [[p[k] for p in per_seed]]}
        ttf = [p["mean_time_to_first_valid_finding_s"] for p in per_seed if p["mean_time_to_first_valid_finding_s"]]
        row["random"]["mean_time_to_first_valid_finding_s"] = round(statistics.mean(ttf), 2) if ttf else None
        row["random"]["contracts_with_valid_finding"] = round(statistics.mean(
            p["contracts_with_valid_finding"] for p in per_seed), 2)
        out["settings"].append(row)
    return out


def orders_from_run(discovery: dict) -> dict[str, list[str]]:
    ranking = read_json(discovery["artifacts"]["ranking"])
    return {s: [e["candidate_id"] for e in ranking[s]] for s in ("semantic", "baseline")}


def compare_external(external: dict, budgets=(1, 2, 3, None), time_limits=(15, 30, 60, 120, 300),
                     seeds=range(20)) -> dict:
    """The same comparison on the external validation set, with the benchmark labels (independent of
    patchwarden) as the usefulness signal: a candidate counts as a defect discovery when its violation of
    an applicable hypothesis is replay-confirmed and its witness exercises an entry point containing
    a benchmark-labeled line. Only contracts whose (time-limited) discovery run verified every
    checkable candidate can be replayed; the others are listed with the reason, never dropped
    silently."""
    contracts, included, excluded = [], [], []
    for row in external["rows"]:
        name = row.get("dataset_path") or row["task_id"]
        if not row.get("discovery"):
            excluded.append({"contract": name, "reason": row.get("error") or "discovery did not run"})
            continue
        disc = read_json(row["discovery"])
        try:
            table = candidate_table(disc, labeled_functions=row.get("labeled_functions") or [])
        except ValueError as exc:
            excluded.append({"contract": name, "reason": f"not exhaustive within the time limit ({exc})"})
            continue
        if not table:
            excluded.append({"contract": name, "reason": "no checkable candidate"})
            continue
        contracts.append({"name": name, "table": table, "orders": orders_from_run(disc)})
        included.append({"contract": name, "candidates": len(table), "cell": row.get("cell")})
    out = compare(contracts, budgets=budgets, time_limits=time_limits, seeds=seeds) if contracts else None
    return {"schema": "patchwarden.prioritization_external/1", "label_source": "benchmark",
            "rules_hash": external.get("rules_hash"), "included": included, "excluded": excluded,
            "comparison": out}
