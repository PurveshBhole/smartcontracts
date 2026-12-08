"""Phase 6, Part B: the real Ollama repair experiment (and the two direct-SLM repair baselines).

    python scripts/phase6_ollama_experiment.py --model MODEL [--base-url URL] [--tasks T.json ...]
        [--max-attempts 3] [--inference-s 1800] [--seed 0] [--output results/phase6/ollama]

* The model is the one the researcher names (``--model``), resolved by the existing model-selection system
  (:func:`patchwarden.repair.llm.select.establish_model`): its exact name, digest, details and generation options are
  recorded. Nothing is pulled, downloaded or substituted. Without a reachable server or the named model the run is
  ``NOT EXECUTED`` (``status.json``) and nothing else happens: no scripted proposal, reference patch or mock ever
  stands in for model output.
* Arms, all with the SAME generator object (model, digest, options, seed), the same attempt limit, the same
  inference deadline and the same final verification (the independent verifier with the task's obligation
  manifest):
  - ``patchwarden_none`` / ``patchwarden_static`` / ``patchwarden_counterexample`` / ``patchwarden_combined``: the patchwarden loop with
    that fault-localization mode and the verifier's feedback;
  - ``ollama_direct``: no fault localization, no feedback; the first candidate that compiles is submitted;
  - ``ollama_compiler_tests``: no patchwarden localization; compiler and regression-test feedback only; the first
    candidate that compiles and passes the tests is submitted.
* Every prompt and raw response is recorded by the repair loop under ``<output>/runs/<arm>/<task>/``;
  ``summary.json`` is computed ONLY from these real-model runs.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.bench.phase6.slm import ARMS, arm_config  # noqa: E402,F401 - arm_config re-exported for callers

SCHEMA = "patchwarden.phase6_slm_experiment/1"
DEFAULT_TASKS = ["results/phase5/demo/access-control/repair_task.json", "results/phase5/demo/accounting/repair_task.json",
                 "results/phase5/demo/arithmetic/repair_task.json",
                 "results/phase5/demo/multi-transaction-state/repair_task.json"]


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def not_executed(out: Path, reason: str, **kw) -> int:
    from patchwarden.util.jsonio import write_json

    rec = {"schema": SCHEMA, "status": "NOT EXECUTED", "reason": reason, "checked_utc": _utc(), "arms": list(ARMS),
           "note": "no real-SLM result exists; no scripted, reference or mocked proposal was substituted", **kw}
    out.mkdir(parents=True, exist_ok=True)
    write_json(out / "status.json", rec)
    print(json.dumps(rec, indent=1))
    return 0


def main() -> int:
    from patchwarden.config import load_config
    from patchwarden.repair.llm.ollama import OllamaError
    from patchwarden.repair.llm.select import ModelSelectionError
    from patchwarden.repair.llm.settings import load_settings
    from patchwarden.util.jsonio import write_json

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model")
    ap.add_argument("--base-url")
    ap.add_argument("--settings")
    ap.add_argument("--tasks", nargs="*", default=DEFAULT_TASKS)
    ap.add_argument("--arms", nargs="*", default=list(ARMS), choices=list(ARMS))
    ap.add_argument("--max-attempts", type=int, default=3)
    ap.add_argument("--inference-s", type=float, default=1800.0)
    ap.add_argument("--total-s", type=float, default=3600.0)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--output", default=str(ROOT / "results" / "phase6" / "ollama"))
    a = ap.parse_args()
    out = Path(a.output).resolve()
    cfg = load_config(ROOT / "patchwarden.toml")
    s = load_settings(a.settings, must_exist=bool(a.settings))
    if a.base_url:
        s.base_url = a.base_url
    chk = s.client().check()
    if not a.model:
        return not_executed(out, f"no model was selected: --model is required and patchwarden never picks one (server at "
                                 f"{s.base_url}: {'reachable' if chk.get('reachable') else 'not reachable'})",
                            server_check=chk)
    if not chk.get("reachable"):
        return not_executed(out, f"the Ollama server is not reachable at {s.base_url}", server_check=chk,
                            requested_model=a.model)
    from patchwarden.bench.phase6 import slm

    try:  # ONE generator object (model, digest, options, seed) for every arm
        gen, sel = slm.generator(a.model, base_url=a.base_url, seed=a.seed, settings=a.settings)
    except (ModelSelectionError, OllamaError) as exc:
        return not_executed(out, f"model selection failed: {exc}", server_check=chk, requested_model=a.model)

    from patchwarden.repair.loop import RepairBudget
    from patchwarden.repair.task import load_repair_task
    from patchwarden.verification import manifest as MF
    from patchwarden.verification.verifier import load_discovery

    budget = RepairBudget(max_attempts=a.max_attempts, inference_s=a.inference_s, total_s=a.total_s,
                          validation_s=a.total_s)
    write_json(out / "status.json", {"schema": SCHEMA, "status": "RUNNING", "started_utc": _utc(),
                                     "model": sel.as_dict(), "budget": budget.as_dict(), "arms": a.arms})
    rows = []
    for tf in a.tasks:
        task = load_repair_task(ROOT / tf)
        mpath = out / "obligation_manifests" / f"{task.task_id}.json"
        if not mpath.is_file():
            write_json(mpath, dict(MF.derive(task, load_discovery(task)), source="explicit"))
        manifest = MF.load(mpath, task)
        for arm in a.arms:
            row = slm.run_arm(cfg, task, gen, sel, arm, out, budget, manifest)
            row["patched"] = row.pop("patched_text") is not None
            rows.append(row)
            write_json(out / "rows.json", rows)
    write_json(out / "summary.json", {"schema": SCHEMA, "status": "EXECUTED", "finished_utc": _utc(),
                                      "model": {k: sel.as_dict().get(k) for k in ("name", "digest", "size", "details",
                                                                                   "server_version", "base_url",
                                                                                   "options", "selected_by")},
                                      "budget": budget.as_dict(), "rows": rows,
                                      "note": "computed only from real-model runs of this invocation"})
    print(json.dumps(rows, indent=1)[:3000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
