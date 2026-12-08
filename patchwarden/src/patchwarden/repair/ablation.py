"""Localization ablation for repair (Phase 4, Task 9).

Runs the same repair tasks under each localization configuration -- ``none`` (SLM patching without fault
localization), ``static``, ``counterexample``, ``combined`` and ``combined_rerank`` -- with the SAME generator
object (same model, digest and inference options), the same attempt/time budget and the same validation. For each
(task, configuration) it records: localization accuracy (top-1 / top-3, function and statement level, when
evaluation labels are supplied), patch compilation rate, provisional repair success, runtime (total, inference,
validation), patch size of the best candidate, attempts used and model tokens.

Labels (``--labels``) are read ONLY here, after a run has finished, to score the localization it produced. They are
never passed to the localizer, the prompt or the model. Results are descriptive; no configuration is claimed to be
better without experimental evidence of adequate size.
"""

from __future__ import annotations

import time
from pathlib import Path

from patchwarden.config import Config
from patchwarden.util.jsonio import read_json, write_json

ABLATION_SCHEMA = "patchwarden.repair_ablation/1"
CONFIGS = ("none", "static", "counterexample", "combined", "combined_rerank")


def localization_accuracy(candidates: list[dict], labeled_lines: list[int]) -> dict:
    """Top-k hits of a localization against labeled defect lines (evaluation only)."""
    if not labeled_lines:
        return {"labeled": False}
    lab = set(labeled_lines)

    def fn_hit(c):
        a, b = c["lines"]
        return any(a <= x <= b for x in lab)

    def stmt_hit(c):
        return bool(lab & set(c.get("focus_lines") or []))
    out = {"labeled": True, "labeled_lines": sorted(lab), "candidates": len(candidates)}
    for k in (1, 3):
        top = candidates[:k]
        out[f"top{k}_function"] = any(fn_hit(c) for c in top)
        out[f"top{k}_statement"] = any(stmt_hit(c) for c in top)
    ranks = [i + 1 for i, c in enumerate(candidates) if fn_hit(c)]
    out["first_hit_rank"] = ranks[0] if ranks else None
    return out


def _labels_for(labels: dict, task) -> list[int]:
    for key in (task.candidate_id, task.task_id):
        if key in labels:
            v = labels[key]
            return list(v.get("lines") if isinstance(v, dict) else v)
    return []


def run_ablation(cfg: Config, task_files: list[str], generator, out_dir: Path, *, configs: list[str] | None = None,
                 budget=None, symbolic: bool = True, reranker_factory=None, labels_file: str | None = None) -> dict:
    from patchwarden.repair.loop import RepairBudget, RepairLoop
    from patchwarden.repair.task import load_repair_task

    configs = list(configs or CONFIGS)
    for c in configs:
        if c not in CONFIGS:
            raise ValueError(f"unknown configuration {c!r} (choose from {CONFIGS})")
    budget = budget or RepairBudget()
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    labels = read_json(labels_file) if labels_file else {}
    runs = []
    for tf in task_files:
        task = load_repair_task(tf)
        slug = f"{task.task_id}__{task.candidate_id}"[:120]
        for conf in configs:
            t0 = time.monotonic()
            res = RepairLoop(cfg, task, generator, out_dir / slug / conf, localization_mode=conf, budget=budget,
                             symbolic=symbolic, reranker_factory=reranker_factory, label=f"ablation:{conf}").run()
            atts = res.get("attempts") or []
            proposed = [a for a in atts if a.get("status") not in ("generation_failed", None)]
            compiled = [a for a in atts if (a.get("stages") or {}).get("compile") == "PASS"]
            best = res.get("best_candidate") or {}
            size = best.get("patch_size") or {}
            loc_c = (res.get("localization") or {}).get("candidates") or []
            row = {"task": tf, "task_id": task.task_id, "candidate_id": task.candidate_id, "config": conf,
                   "final_status": res.get("final_status"), "provisional_success": res.get("final_status") ==
                   "provisionally_repaired", "attempts": len(atts), "proposals": len(proposed),
                   "compiled": len(compiled), "compile_rate": round(len(compiled) / len(proposed), 4) if proposed else None,
                   "best_patch_lines": (size.get("lines_added", 0) + size.get("lines_removed", 0)) if size else None,
                   "wall_s": res.get("wall_s"), "spent": res.get("spent"), "usage": res.get("inference_usage_total"),
                   "run_dir": res.get("run_dir"), "harness_wall_s": round(time.monotonic() - t0, 2)}
            if conf != "none":  # the evaluation-only scorer reads labels AFTER the run
                row["localization_accuracy"] = localization_accuracy(loc_c, _labels_for(labels, task))
            runs.append(row)
            write_json(out_dir / "ablation_runs.json", {"schema": ABLATION_SCHEMA + "-runs", "runs": runs})
    agg = {}
    for conf in configs:
        rs = [r for r in runs if r["config"] == conf]
        acc = [r["localization_accuracy"] for r in rs if (r.get("localization_accuracy") or {}).get("labeled")]
        agg[conf] = {"runs": len(rs), "provisional_success": sum(r["provisional_success"] for r in rs),
                     "proposals": sum(r["proposals"] for r in rs), "compiled": sum(r["compiled"] for r in rs),
                     "compile_rate": round(sum(r["compiled"] for r in rs) / max(1, sum(r["proposals"] for r in rs)), 4),
                     "mean_attempts": round(sum(r["attempts"] for r in rs) / max(1, len(rs)), 2),
                     "mean_wall_s": round(sum(r["wall_s"] or 0 for r in rs) / max(1, len(rs)), 2),
                     "top1_function_accuracy": (round(sum(a["top1_function"] for a in acc) / len(acc), 4)
                                                if acc else None),
                     "top3_function_accuracy": (round(sum(a["top3_function"] for a in acc) / len(acc), 4)
                                                if acc else None),
                     "labeled_runs": len(acc)}
    report = {"schema": ABLATION_SCHEMA, "generator": generator.describe(), "budget": budget.as_dict(),
              "symbolic_validation": symbolic, "configs": configs, "tasks": task_files,
              "labels_file": labels_file, "aggregate": agg, "runs": runs,
              "note": "same generator, model options, attempt and time budgets, and validation for every configuration; "
                      "labels are used only to score localization after each run; results are descriptive"}
    write_json(out_dir / "ablation_report.json", report)
    return report
