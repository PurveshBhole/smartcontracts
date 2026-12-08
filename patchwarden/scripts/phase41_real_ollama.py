"""Phase 4.1, Tasks 5 and 6: real-SLM repair with a user-selected Ollama model.

    python scripts/phase41_real_ollama.py --model MODEL [--base-url http://127.0.0.1:11434] [--ablation]
        [--output results/phase4_1/real_ollama] [--max-attempts 3] [--inference-s 1800] [--seed 0]

* The model must be named explicitly (``--model``) and already installed on the server: nothing is pulled,
  downloaded or substituted. Without a reachable server or the named model, the run is recorded as
  ``NOT EXECUTED`` (``status.json``) and nothing else happens: no scripted or mocked proposal ever stands in.
* Task 5: one real model-generated repair attempt sequence per defect family (access control, accounting,
  arithmetic, multi-transaction state), each through the full Phase 4.1 validation. Every prompt, raw response,
  structured-output and transport attempt, runtime, token count, patch and validation outcome is recorded by the
  repair loop under ``<output>/families/<case>/runs/<run>/``.
* Task 6 (``--ablation``): the same tasks under ``none``, ``static``, ``counterexample``, ``combined`` and
  ``combined_rerank`` localization with the SAME generator object (model, digest, options, seed), the same attempt
  limit, inference deadline and validation. Localization is scored afterwards against the diff-derived fault
  annotations (never shown to the model); reference patches are never in a prompt.
* ``summary.json``: real-SLM metrics computed ONLY from these real-model runs.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

FAMILY_CASES = {"access_control": "missing-access-control", "accounting": "incorrect-accounting",
                "arithmetic": "arithmetic-wraparound", "multi_transaction_state": "multi-transaction-state"}
SCHEMA = "patchwarden.real_slm_evaluation/1"


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def not_executed(out: Path, reason: str, **kw) -> int:
    from patchwarden.util.jsonio import write_json

    rec = {"schema": SCHEMA, "status": "NOT EXECUTED", "reason": reason, "checked_utc": _utc(),
           "note": "no real-SLM result exists for this run; no scripted or mocked proposal was substituted", **kw}
    out.mkdir(parents=True, exist_ok=True)
    write_json(out / "status.json", rec)
    print(json.dumps(rec, indent=1))
    return 0


def main() -> int:
    from patchwarden.config import load_config
    from patchwarden.repair.llm.ollama import OllamaError
    from patchwarden.repair.llm.select import ModelSelectionError, establish_model
    from patchwarden.repair.llm.settings import load_settings
    from patchwarden.util.jsonio import read_json, write_json

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", help="installed Ollama model to use (required; never pulled or substituted)")
    ap.add_argument("--base-url")
    ap.add_argument("--settings", help="repair settings TOML (default: the user settings file, if any)")
    ap.add_argument("--output", default=str(ROOT / "results" / "phase4_1" / "real_ollama"))
    ap.add_argument("--families", nargs="*", default=list(FAMILY_CASES), choices=list(FAMILY_CASES))
    ap.add_argument("--max-attempts", type=int, default=3)
    ap.add_argument("--inference-s", type=float, default=1800.0, help="absolute inference deadline per run")
    ap.add_argument("--total-s", type=float, default=3600.0)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--ablation", action="store_true", help="also run the localization ablation (Task 6)")
    a = ap.parse_args()
    out = Path(a.output).resolve()
    cfg = load_config(ROOT / "patchwarden.toml")
    s = load_settings(a.settings, must_exist=bool(a.settings))
    if a.base_url:
        s.base_url = a.base_url
    chk = s.client().check()
    if not a.model:
        srv = "reachable" if chk["reachable"] else "not reachable either"
        return not_executed(out, f"no model was selected: --model is required and patchwarden never picks one; the Ollama "
                                 f"server at {s.base_url} is {srv}", server_check=chk)
    if not chk["reachable"]:
        return not_executed(out, f"the Ollama server is not reachable at {s.base_url}", server_check=chk,
                            requested_model=a.model)
    try:
        sel = establish_model(s, a.model, interactive=False)
    except (ModelSelectionError, OllamaError) as exc:
        return not_executed(out, f"model selection failed: {exc}", server_check=chk, requested_model=a.model)
    sel.options = {**sel.options, "seed": a.seed}

    from patchwarden.repair.ablation import CONFIGS, run_ablation
    from patchwarden.repair.demo import run_demo
    from patchwarden.repair.loceval import build_annotations
    from patchwarden.repair.loop import RepairBudget
    from patchwarden.repair.patch import OllamaPatchGenerator, make_reranker
    from patchwarden.repair.task import load_repair_task

    client = s.client()
    gen = OllamaPatchGenerator(client, sel, structured_retries=s.structured_retries)

    def rerank(recs, deadline=None):
        return make_reranker(client, sel, recs, deadline=deadline)
    budget = RepairBudget(max_attempts=a.max_attempts, inference_s=a.inference_s, total_s=a.total_s,
                          validation_s=a.total_s)
    started = _utc()
    write_json(out / "status.json", {"schema": SCHEMA, "status": "RUNNING", "started_utc": started,
                                     "model": sel.as_dict(), "budget": budget.as_dict()})
    cases = [FAMILY_CASES[f] for f in a.families]
    demo = run_demo(cfg, out / "families", provider="ollama", generator_factory=lambda: (gen, rerank), cases=cases,
                    budget=budget)
    fam = {}
    for f in a.families:
        row = next((c for c in demo["cases"] if c["case"] == FAMILY_CASES[f]), {})
        runs = row.get("runs") or []
        r0 = read_json(Path(runs[0]["run_dir"]) / "repair_result.json") if runs else {}
        fam[f] = {"case": FAMILY_CASES[f], "final_status": r0.get("final_status"), "outcome": row.get("outcome"),
                  "attempts": [{k: x.get(k) for k in ("attempt", "status", "failed_stage", "stages", "inference_s",
                                                       "validation_s", "usage")} for x in r0.get("attempts") or []],
                  "inference": r0.get("inference"), "stop_reason": r0.get("stop_reason"), "wall_s": r0.get("wall_s"),
                  "run_dir": runs[0]["run_dir"] if runs else None}
    summary = {"schema": SCHEMA, "status": "EXECUTED", "started_utc": started, "finished_utc": _utc(),
               "model": {k: sel.as_dict().get(k) for k in ("name", "digest", "size", "details", "server_version",
                                                           "base_url", "options", "selected_by", "show")},
               "budget": budget.as_dict(), "families": fam,
               "real_slm_repair": {"tasks": len(fam),
                                   "provisionally_repaired": sum(1 for v in fam.values()
                                                                 if v["final_status"] == "provisionally_repaired"),
                                   "inconclusive": sum(1 for v in fam.values() if v["final_status"] == "inconclusive"),
                                   "not_repaired_or_other": sum(1 for v in fam.values() if v["final_status"] not in
                                                                ("provisionally_repaired", "inconclusive"))},
               "note": "computed only from real-model runs of this invocation; provisional (bounded validation)"}
    if a.ablation:
        tasks = [str(out / "families" / FAMILY_CASES[f] / "repair_task.json") for f in a.families
                 if (out / "families" / FAMILY_CASES[f] / "repair_task.json").is_file()]
        ann = build_annotations(ROOT)["annotations"]
        labels = {}
        for tf in tasks:
            t = load_repair_task(tf)
            hit = next((v for v in ann.values() if v["vulnerable_sha256"] == t.source_sha256), None)
            if hit:
                labels[t.task_id] = {"lines": hit["lines"], "source": "diff-derived fault annotation"}
        write_json(out / "ablation_labels.json", labels)
        abl = run_ablation(cfg, tasks, gen, out / "ablation", configs=list(CONFIGS), budget=budget,
                           reranker_factory=rerank, labels_file=str(out / "ablation_labels.json"))
        summary["ablation"] = {"aggregate": abl["aggregate"], "configs": abl["configs"],
                               "report": str(out / "ablation" / "ablation_report.json")}
    write_json(out / "summary.json", summary)
    write_json(out / "status.json", {"schema": SCHEMA, "status": "EXECUTED", "started_utc": started,
                                     "finished_utc": _utc(), "summary": "summary.json"})
    print(json.dumps({k: summary[k] for k in ("status", "model", "real_slm_repair")}, indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
