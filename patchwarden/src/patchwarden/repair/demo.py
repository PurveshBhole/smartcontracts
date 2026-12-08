"""Phase 4 demonstrations (Task 8) on authorized local examples (``examples/phase2``), driven by
``examples/phase4/demo_cases.json``.

For every case: blind discovery with the Phase 4 requirement reviews (``examples/phase4/reviews.json``), selection
of the confirmed violation by template/variables (never by label), repair-task construction with the eligibility
check, then the repair loop with the chosen generator (``scripted`` proposals from ``examples/phase4/scripts``, or a
user-selected Ollama model). Cases marked ``expect_ineligible`` demonstrate that a repair is refused; with
``research_script`` they additionally run in the explicit research mode and are reported as provisional.
"""

from __future__ import annotations

import time
from pathlib import Path

from patchwarden.config import Config
from patchwarden.errors import PatchWardenError
from patchwarden.util.jsonio import read_json, write_json

DEMO_SCHEMA = "patchwarden.repair_demo/1"


def _repo() -> Path:
    return Path(__file__).resolve().parent.parent.parent.parent


def _select(disc: dict, sel: dict) -> dict | None:
    def ok(r):
        return all((r.get(k) == v) if not isinstance(v, list) else (sorted(r.get(k) or []) == sorted(v))
                   for k, v in sel.items())
    recs = [r for r in disc.get("records") or [] if ok(r) and str(r.get("conclusion", "")).startswith("confirmed_")]
    return recs[0] if recs else None


def run_demo(cfg: Config, out_dir: Path, *, provider: str = "scripted", generator_factory=None,
             cases: list[str] | None = None, budget=None, symbolic: bool = True,
             cases_file: str | Path | None = None) -> dict:
    from patchwarden.discovery.run import run_discovery
    from patchwarden.repair.loop import RepairBudget, RepairLoop
    from patchwarden.repair.patch import ScriptedPatchGenerator
    from patchwarden.repair.task import RepairTaskError, build_repair_task, save_repair_task

    repo = _repo()
    spec = read_json(cases_file or repo / "examples" / "phase4" / "demo_cases.json")
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    reviews = str(repo / spec["reviews"])
    budget = budget or RepairBudget(max_attempts=3)
    gen_cache = None
    disc_cache: dict[str, Path] = {}
    report = {"schema": DEMO_SCHEMA, "provider": provider, "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "reviews": spec["reviews"], "cases": []}
    previous = read_json(out_dir / "demo_report.json") if (cases and (out_dir / "demo_report.json").is_file()) else None
    for case in spec["cases"]:
        if cases and case["id"] not in cases:
            continue
        cd = out_dir / case["id"]
        cd.mkdir(parents=True, exist_ok=True)
        row: dict = {"case": case["id"], "title": case.get("title"), "task": case["task"], "demonstrates": case.get("demonstrates")}
        try:
            # a case may override the reviews ("reviews": null runs discovery without any requirement review)
            case_reviews = str(repo / case["reviews"]) if case.get("reviews") else (None if "reviews" in case else reviews)
            key = f"{case['task']}|{case_reviews}"
            if key not in disc_cache:
                d = run_discovery(cfg, case["task"], "blind", out_dir=out_dir / "discovery", reviews_file=case_reviews,
                                  time_limit_s=case.get("discovery_time_limit_s", 420))
                disc_cache[key] = Path(d["_path"]) if d.get("_path") else Path(d["artifacts"]["discovery"])
            dpath = disc_cache[key]
            row["reviews"] = case_reviews and str(Path(case_reviews).relative_to(repo))
            disc = read_json(dpath)
            rec = _select(disc, case["select"])
            if rec is None:
                row.update(outcome="no confirmed violation matched the selection", discovery=str(dpath))
                report["cases"].append(row)
                continue
            row.update(candidate_id=rec["candidate_id"], conclusion=rec["conclusion"], discovery=str(dpath))
            tests = [str(repo / t) for t in case.get("tests") or []]
            task = build_repair_task(cfg, dpath, rec["candidate_id"], regression_tests=tests, require_eligible=False)
            save_repair_task(task, cd / "repair_task.json")
            row["eligibility"] = task.eligibility.model_dump(mode="json")
            runs = []
            if not task.eligibility.eligible:
                row["outcome"] = "refused: " + "; ".join(task.eligibility.reasons)
                if case.get("research_script"):
                    rt = build_repair_task(cfg, dpath, rec["candidate_id"], research_unreviewed=True,
                                           regression_tests=tests, require_eligible=False)
                    if rt.eligibility.eligible:
                        save_repair_task(rt, cd / "repair_task_research.json")
                        g = ScriptedPatchGenerator.from_file(repo / case["research_script"])
                        r = RepairLoop(cfg, rt, g, cd / "runs", budget=budget, symbolic=symbolic,
                                       label=f"{case['id']} (research mode)").run()
                        runs.append(r)
                        row["outcome"] += f" | research mode (provisional): {r['final_status']}"
                    else:
                        row["outcome"] += " | research mode also refused: " + "; ".join(rt.eligibility.reasons)
            else:
                if provider == "scripted":
                    g = ScriptedPatchGenerator.from_file(repo / case["script"])
                    rerank = None
                else:
                    if gen_cache is None:
                        if generator_factory is None:
                            raise PatchWardenError("an Ollama demo needs an established model")
                        gen_cache = generator_factory()
                    g, rerank = gen_cache
                r = RepairLoop(cfg, task, g, cd / "runs", budget=budget, symbolic=symbolic, reranker_factory=rerank,
                               label=case["id"], localization_mode=case.get("localization", "combined")).run()
                runs.append(r)
                row["outcome"] = r["final_status"] + "; attempts: " + ", ".join(
                    f"{a['attempt']}={a.get('status')}" + (f"@{a['failed_stage']}" if a.get("failed_stage") else "")
                    for a in r.get("attempts") or [])
            row["runs"] = [{"run_dir": r["run_dir"], "final_status": r["final_status"],
                            "attempts": [{k: a.get(k) for k in ("attempt", "status", "failed_stage", "stages")}
                                         for a in r.get("attempts") or []],
                            "localization_top": (r.get("localization") or {}).get("candidates", [])[:3],
                            "wall_s": r.get("wall_s")} for r in runs]
        except (PatchWardenError, RepairTaskError) as exc:
            row["outcome"] = f"error: {exc}"
        report["cases"].append(row)
        write_json(out_dir / "demo_report.json", report)
    if previous:  # a subset re-run replaces only its own cases, in the original order
        order = [c["id"] for c in spec["cases"]]
        merged = {c["case"]: c for c in previous.get("cases") or []}
        merged.update({c["case"]: c for c in report["cases"]})
        report["cases"] = [merged[i] for i in order if i in merged]
        report["rerun_cases"] = sorted({c["case"] for c in report["cases"]} & set(cases))
        report["started_utc"] = previous.get("started_utc")
    report["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    write_json(out_dir / "demo_report.json", report)
    return report
