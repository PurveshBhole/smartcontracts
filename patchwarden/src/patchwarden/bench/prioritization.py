"""Cost-aware prioritization comparison under identical per-contract wall-clock budgets
(Phase 3, task 4).

An exhaustive discovery run per contract records every checkable candidate's measured cost
(verification + replay seconds), its rank under each strategy (``semantic``, ``cost_aware``,
``baseline``, ``random``), and — via the findings/root-cause machinery and the case labels —
whether checking it yields a *correct* finding (a replay-confirmed violation whose root cause
matches a labeled defect) or a *false hypothesis* (a confirmed violation matching an annotated
invalid property, or any confirmed violation on a benign case).

Each strategy's order is then replayed under per-contract wall-clock budgets: a candidate is
started only while the elapsed measured cost is below the budget (as ``run_discovery(time_limit_s)``
behaves). Reported per strategy and budget, summed over contracts:

  confirmed_defects              distinct labeled defects flagged within the budget
  false_hypotheses               checked candidates that are false hypotheses
  verification_overhead_s        total measured cost of the checked candidates
  time_to_first_correct_finding  mean over contracts of the elapsed cost at the first correct
                                 finding (and the number of contracts that reached one)

Random is averaged over seeds. The replay itself is evaluation-side arithmetic over recorded costs; it
does not re-run any check. Whether it matches a real budgeted run is checked separately by running
each strategy live with budget 1 and comparing the candidate it verifies and the conclusion it
reaches (Phase 2.1: 39/39; Phase 3: ``results/phase3/live_consistency/``).
"""

from __future__ import annotations

import statistics

from patchwarden.bench.findings import from_patchwarden_discovery
from patchwarden.bench.rootcause import MATCHING, match_finding
from patchwarden.discovery.prioritize import STRATEGIES

BUDGETS_S = (5, 10, 20, 40, 80, None)


def candidate_table(disc: dict, codemap: dict, label: dict) -> dict[str, dict]:
    """Per checkable candidate: measured cost, whether it is a correct finding for the labeled
    defect, and whether it is a false hypothesis. ``label`` is a case label (vulnerable/benign)."""
    findings = from_patchwarden_discovery(disc, codemap, label.get("case_id", ""), disc["task_id"],
                                      tool_version="patchwarden-phase3")
    fmap = {f["id"]: f for f in findings["findings"]}
    contract = disc.get("contract")
    cmap_c = ((codemap or {}).get("contracts") or {}).get(contract)
    defect = {"category": label.get("category"), "lines": label.get("lines") or []} if label["label"] == "vulnerable" \
        else None
    inv = [a for a in label.get("annotations") or [] if a.get("kind") == "invalid_property"]
    rows = {}
    for r in disc["records"]:
        if r.get("candidate_status") not in ("proposed", "unresolved"):
            continue
        if not r.get("checked") or r.get("verification") is None:
            raise ValueError(f"{r['candidate_id']} not verified: cost comparison needs an exhaustive run")
        rt = r.get("runtime") or {}
        cost = round((rt.get("verification_s") or 0) + (rt.get("replay_s") or 0), 3)
        f = fmap.get(r["candidate_id"])
        correct = False
        if defect and f is not None:
            v = match_finding(defect, f, cmap_c)
            correct = v["automatic"] == "TP" and v["verdict"] in MATCHING
        if label["label"] == "benign":
            false_h = f is not None and f.get("claim") == "finding" and (
                not label.get("families") or f.get("family") in (label.get("families") or []))
        else:
            false_h = f is not None and f.get("claim") == "finding" and any(
                _ann_matches(r, a) for a in inv)
        # one labeled defect per case (a case may label several lines of the same defect): two
        # candidates that both match it count once, consistent with the confusion matrix
        rows[r["candidate_id"]] = {"cost_s": cost, "correct_finding": correct, "false_hypothesis": bool(false_h),
                                   "defect_id": (label.get("defect_id") or label.get("case_id")) if correct else None}
    return rows


def _ann_matches(rec: dict, ann: dict) -> bool:
    m = ann.get("match") or {}
    if m.get("template") and rec.get("template") != m["template"]:
        return False
    if m.get("functions") and sorted(rec.get("functions") or []) != sorted(m["functions"]):
        return False
    return True


def orders(disc: dict) -> dict[str, list[str]]:
    from patchwarden.util.jsonio import read_json

    ranking = read_json(disc["artifacts"]["ranking"])
    return {s: [e["candidate_id"] for e in ranking[s]] for s in STRATEGIES}


def simulate(order: list[str], table: dict[str, dict], budget: float | None) -> dict:
    elapsed, checked, defects, first, false_h = 0.0, [], set(), None, 0
    for cid in order:
        if cid not in table:
            continue
        if budget is not None and elapsed >= budget:
            break
        row = table[cid]
        elapsed += row["cost_s"]
        checked.append(cid)
        false_h += int(row["false_hypothesis"])
        if row["correct_finding"]:
            defects.add(row["defect_id"] or cid)
            if first is None:
                first = round(elapsed, 3)
    return {"checked": len(checked), "confirmed_defects": len(defects), "false_hypotheses": false_h,
            "verification_overhead_s": round(elapsed, 3), "time_to_first_correct_finding_s": first}


def _agg(sims: list[dict]) -> dict:
    firsts = [s["time_to_first_correct_finding_s"] for s in sims if s["time_to_first_correct_finding_s"] is not None]
    return {"confirmed_defects": sum(s["confirmed_defects"] for s in sims),
            "false_hypotheses": sum(s["false_hypotheses"] for s in sims),
            "checked": sum(s["checked"] for s in sims),
            "verification_overhead_s": round(sum(s["verification_overhead_s"] for s in sims), 2),
            "contracts_with_a_finding": len(firsts),
            "mean_time_to_first_correct_finding_s": round(statistics.mean(firsts), 3) if firsts else None}


def compare(contracts: list[dict], budgets=BUDGETS_S, seeds=range(20)) -> dict:
    """contracts: [{"name", "table", "orders", "random_tables"?}]; random is averaged over seeds by
    re-shuffling each contract's candidate ids with the seed (identical to prioritize.rank_random)."""
    import random

    out = {"schema": "patchwarden.prioritization_costaware/1", "budgets": [b if b is not None else "unbounded"
                                                                       for b in budgets],
           "contracts": [c["name"] for c in contracts], "seeds": list(seeds),
           "total_defects_available": sum(len({r["defect_id"] or cid for cid, r in c["table"].items()
                                               if r["correct_finding"]}) for c in contracts),
           "total_cost_exhaustive_s": round(sum(r["cost_s"] for c in contracts for r in c["table"].values()), 2),
           "settings": []}
    for b in budgets:
        row = {"budget_s": b if b is not None else "unbounded"}
        for s in ("semantic", "cost_aware", "baseline"):
            row[s] = _agg([simulate(c["orders"][s], c["table"], b) for c in contracts])
        per_seed = []
        for seed in seeds:
            sims = []
            for c in contracts:
                ids = sorted(c["table"])
                random.Random(seed).shuffle(ids)
                sims.append(simulate(ids, c["table"], b))
            per_seed.append(_agg(sims))
        row["random"] = {k: {"mean": round(statistics.mean(p[k] for p in per_seed), 2),
                             "min": min(p[k] for p in per_seed), "max": max(p[k] for p in per_seed)}
                         for k in ("confirmed_defects", "false_hypotheses", "verification_overhead_s", "checked")}
        ttf = [p["mean_time_to_first_correct_finding_s"] for p in per_seed
               if p["mean_time_to_first_correct_finding_s"] is not None]
        row["random"]["mean_time_to_first_correct_finding_s"] = round(statistics.mean(ttf), 3) if ttf else None
        out["settings"].append(row)
    return out
