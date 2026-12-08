"""Phase 2.1 evaluation harness on the controlled examples (``patchwarden discovery-demo``).

1. exhaustive blind discovery on every controlled example (every checkable candidate verified,
   costs measured);
2. evaluation against the author-specified annotations (evaluation-side): per-labeled-case
   confusion cells (TP/FP/FN/TN with unresolved/unknown/unsupported kept separate) and
   property-inference quality, before and after the explicit validation reviews;
3. prioritization comparison: semantic, deterministic baseline and seeded random orders replayed on
   identical candidate pools, measured costs, budgets and time limits;
4. consistency check: each strategy is also run for real with ``budget=1`` (random: seed 0) and the
   checked candidate and outcome are compared with the replay.

Nothing is hard-coded: all numbers come from the tool runs. The controlled labels are author-specified
(established before the runs, hidden from discovery) and are not independent of the rule designer.
"""

from __future__ import annotations

from pathlib import Path

from patchwarden.config import Config
from patchwarden.datasets.registry import get_adapter, resolve_task
from patchwarden.discovery.evaluate import aggregate, evaluate_discovery, record_outcome
from patchwarden.discovery.prioritization_eval import candidate_table, compare, orders_from_run, random_order
from patchwarden.discovery.run import apply_reviews, load_reviews, rules_hash, run_discovery
from patchwarden.logging_utils import get_logger
from patchwarden.provenance import new_run_id, provenance
from patchwarden.util.jsonio import read_json, write_json

log = get_logger("discovery-demo")
QUICK = ["airdrop-vulnerable", "airdrop-corrected", "check-in-registry", "staged-escrow-vulnerable",
         "staged-escrow-corrected", "settings", "round-game"]
# (example, template, conclusion expected after the explicit validation reviews)
REVIEW_EXPECTATIONS = [
    ("airdrop-vulnerable", "single_use", "confirmed_security_finding"),
    ("check-in-registry", "single_use", "confirmed_violation_rejected_property"),
    ("owned-vault-vulnerable", "authority_integrity", "confirmed_security_finding"),
]


def run_discovery_demo(cfg: Config, out_dir: Path | None = None, quick: bool = False,
                       consistency_budget: int | None = 1) -> dict:
    run_id = new_run_id("discovery-demo")
    demo_dir = ((out_dir or cfg.runs_dir.parent / "discovery_demo") / run_id).resolve()
    demo_dir.mkdir(parents=True, exist_ok=True)
    root = cfg.dataset_dir("phase2-examples")
    get_adapter("phase2-examples", cfg).ingest(cfg.tasks_dir)  # annotations may have changed
    examples = [e["id"] for e in read_json(root / "examples.json")["examples"]]
    if quick:
        examples = [e for e in examples if e in QUICK]
    reviews = load_reviews(root / "reviews.json")

    rows, evals, evals_reviewed, review_rows, contracts = [], [], [], [], []
    for ex in examples:
        log.info("DISCOVER %s (exhaustive)", ex)
        disc = run_discovery(cfg, f"phase2-examples:{ex}", out_dir=demo_dir / "runs")
        ev = evaluate_discovery(cfg, disc)
        reviewed = apply_reviews(disc, reviews)
        ev_r = evaluate_discovery(cfg, reviewed)
        write_json(Path(disc["_run_dir"]) / "evaluation.json", ev)
        write_json(Path(disc["_run_dir"]) / "discovery_reviewed.json", reviewed)
        write_json(Path(disc["_run_dir"]) / "evaluation_reviewed.json", ev_r)
        evals.append(ev)
        evals_reviewed.append(ev_r)
        anns = (read_json(resolve_task(cfg, disc["task_id"]) / "ground_truth.json").get("metadata") or {}).get(
            "annotations") or []
        contracts.append({"name": ex, "table": candidate_table(disc, annotations=anns), "orders": orders_from_run(disc),
                          "discovery": disc})
        rows.append({"example": ex, "variant": ev["variant"], "family": ev["family"], "discovery": disc["_path"],
                     "summary": {k: disc["summary"][k] for k in ("candidates", "proposed", "unresolved",
                                                                 "rejected_not_applicable", "checked", "by_conclusion",
                                                                 "runtime_s")},
                     "confusion": ev["confusion"], "validated_confusion_after_reviews": ev_r["validated_confusion"],
                     "confusion_after_reviews": ev_r["confusion"], "inference": ev["inference"],
                     "inference_after_reviews": ev_r["inference"], "cases": ev["cases"],
                     "cases_after_reviews": ev_r["cases"], "global_checks": ev["global_checks"],
                     "global_checks_after_reviews": ev_r["global_checks"], "rules_hash": disc["rules_hash"]})
        for name, template, expected in REVIEW_EXPECTATIONS:
            if name != ex:
                continue
            for r in reviewed["records"]:
                if r["template"] == template and r.get("review"):
                    before = next(x["conclusion"] for x in disc["records"] if x["candidate_id"] == r["candidate_id"])
                    review_rows.append({"example": ex, "template": template, "candidate_id": r["candidate_id"],
                                        "applicability": r.get("applicability_status"), "before": before,
                                        "after": r["conclusion"], "expected_after": expected,
                                        "validation": r["review"]["validation"]["status"],
                                        "ok": r["conclusion"] == expected})
    prioritization = compare([{k: c[k] for k in ("name", "table", "orders")} for c in contracts])
    consistency = _consistency(cfg, contracts, demo_dir, consistency_budget) if consistency_budget else None
    ok = (bool(rows) and all(all(r["global_checks"].values()) and all(r["global_checks_after_reviews"].values())
                             for r in rows) and all(r["ok"] for r in review_rows)
          and len(review_rows) == len([x for x in REVIEW_EXPECTATIONS if x[0] in examples])
          and (consistency is None or consistency["all_consistent"]))
    out = {
        "schema": "patchwarden.discovery_demo/2", "run_id": run_id, "ok": ok, "quick": quick, "rules_hash": rules_hash(),
        "label_source": "author_specification (established before the runs; not independent of the rule designer)",
        "aggregate": aggregate(evals), "aggregate_after_reviews": aggregate(evals_reviewed),
        "review_checks": review_rows, "prioritization": prioritization, "consistency": consistency,
        "examples": rows,
        "notes": ["Blind mode: detectors never see intent, annotations or reviews.",
                  "Inconclusive, unconfirmed and unchecked outcomes are 'unknown', never negatives.",
                  "Small authored set: descriptive measurements only, not precision/recall estimates for real code."],
        "provenance": provenance(cfg, {"command": "discovery-demo", "quick": quick}),
    }
    path = write_json(demo_dir / "discovery_demo.json", out)
    out["_path"] = str(path)
    return out


def _consistency(cfg: Config, contracts: list[dict], demo_dir: Path, k: int) -> dict:
    """Run each strategy for real with budget k and compare with the cost replay."""
    rows = []
    for c in contracts:
        for strategy in ("semantic", "baseline", "random"):
            order = random_order(c["table"], 0) if strategy == "random" else c["orders"][strategy]
            expected = order[:k]
            live = run_discovery(cfg, c["discovery"]["task_id"], strategy=strategy, budget=k, seed=0,
                                 out_dir=demo_dir / "budgeted" / strategy)
            checked = [r["candidate_id"] for r in live["records"] if r.get("verification") is not None]
            same_outcomes = all(record_outcome(next(r for r in live["records"] if r["candidate_id"] == cid))
                                == c["table"][cid]["outcome"] for cid in checked if cid in c["table"])
            rows.append({"example": c["name"], "strategy": strategy, "expected": expected, "checked": checked,
                         "same_candidates": checked == expected, "same_outcomes": same_outcomes,
                         "verification_s": live["summary"]["runtime_s"]["verification"]})
    return {"budget": k, "rows": rows, "all_consistent": all(r["same_candidates"] and r["same_outcomes"] for r in rows)}


def reevaluate_demo(cfg: Config, demo_path: Path, note: str) -> dict:
    """Re-run only the evaluation of a finished demo on its saved discovery results (unreviewed and
    reviewed); no rediscovery, no re-verification, prioritization and consistency kept as run.
    The original demo file is left untouched; every changed case is listed."""
    demo_path = Path(demo_path)
    demo = read_json(demo_path)
    evals, evals_r, changed, rows = [], [], [], []
    for row in demo["examples"]:
        disc = read_json(row["discovery"])
        reviewed = read_json(Path(row["discovery"]).with_name("discovery_reviewed.json"))
        ev, ev_r = evaluate_discovery(cfg, disc), evaluate_discovery(cfg, reviewed)
        evals.append(ev)
        evals_r.append(ev_r)
        old = {c["annotation"]: c for c in row.get("cases_after_reviews") or []}
        for c in ev_r["cases"]:
            o = old.get(c["annotation"])
            if o and (o["cell"], o["validated_cell"]) != (c["cell"], c["validated_cell"]):
                changed.append({"annotation": c["annotation"], "after_reviews_cell": f"{o['cell']} -> {c['cell']}",
                                "after_reviews_validated_cell": f"{o['validated_cell']} -> {c['validated_cell']}",
                                "conclusion": c["conclusion"]})
        old_b = {c["annotation"]: c for c in row.get("cases") or []}
        for c in ev["cases"]:
            o = old_b.get(c["annotation"])
            if o and (o["cell"], o["validated_cell"]) != (c["cell"], c["validated_cell"]):
                changed.append({"annotation": c["annotation"], "before_reviews_cell": f"{o['cell']} -> {c['cell']}",
                                "conclusion": c["conclusion"]})
        rows.append(dict(row, confusion=ev["confusion"], validated_confusion_after_reviews=ev_r["validated_confusion"],
                         confusion_after_reviews=ev_r["confusion"], inference=ev["inference"],
                         inference_after_reviews=ev_r["inference"], cases=ev["cases"], cases_after_reviews=ev_r["cases"],
                         global_checks=ev["global_checks"], global_checks_after_reviews=ev_r["global_checks"]))
    out = dict(demo, examples=rows, aggregate=aggregate(evals), aggregate_after_reviews=aggregate(evals_r),
               original_file=str(demo_path), original_aggregate=demo["aggregate"],
               original_aggregate_after_reviews=demo["aggregate_after_reviews"],
               reevaluation={"note": note, "changed": changed, "discovery_rerun": False})
    out["ok"] = (demo["ok"] and all(all(r["global_checks"].values()) and all(r["global_checks_after_reviews"].values())
                                    for r in rows))
    path = write_json(demo_path.with_name("discovery_demo_reevaluated.json"), out)
    out["_path"] = str(path)
    return out
