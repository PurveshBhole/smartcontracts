"""Phase 5 demonstrations: the independent verifier on authorized local fixtures (examples/phase5/cases.json),
plus the counterexample-guided repair loop with verification feedback.

    python scripts/phase5_demo.py [OUTPUT] [--cases id,id] [--no-loop]

Candidates are pre-written (NOT model output); reference corrected twins test the verifier only. Every record is
written under OUTPUT/<case>/verification/<candidate>/verification.json; the summary is OUTPUT/demo_report.json.
Derived Foundry/Halmos workspaces are deleted after each verification (verdicts stay in the records).
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.config import load_config  # noqa: E402
from patchwarden.util.jsonio import read_json, write_json  # noqa: E402

SCHEMA = "patchwarden.phase5_demo/1"


def _select(disc: dict, sel: dict) -> dict | None:
    def ok(r):
        return all((r.get(k) == v) if not isinstance(v, list) else sorted(r.get(k) or []) == sorted(v)
                   for k, v in sel.items())
    recs = [r for r in disc.get("records") or [] if ok(r) and str(r.get("conclusion", "")).startswith("confirmed_")]
    return recs[0] if recs else None


def candidate_text(task, cand: dict) -> str:
    if cand.get("file"):
        return (ROOT / cand["file"]).read_text(encoding="utf-8")
    text = task.source_text
    for orig, rep in cand["edits"]:
        if text.count(orig) < 1:
            raise SystemExit(f"{cand['id']}: original text not found: {orig!r}")
        text = text.replace(orig, rep, 1)
    return text


def clean_discovery(path: Path) -> None:
    for d in path.rglob("workspace"):
        if d.is_dir():
            shutil.rmtree(d, ignore_errors=True)


def main() -> int:
    from patchwarden.discovery.run import load_reviews, run_discovery
    from patchwarden.repair.task import build_repair_task, save_repair_task
    from patchwarden.verification.verifier import IndependentVerifier, VerifierOptions

    ap = argparse.ArgumentParser()
    ap.add_argument("output", nargs="?", default=str(ROOT / "results" / "phase5" / "demo"))
    ap.add_argument("--cases")
    ap.add_argument("--no-loop", action="store_true")
    a = ap.parse_args()
    cfg = load_config(ROOT / "patchwarden.toml")
    spec = read_json(ROOT / "examples" / "phase5" / "cases.json")
    out = Path(a.output).resolve()
    out.mkdir(parents=True, exist_ok=True)
    only = set(a.cases.split(",")) if a.cases else None
    prev = read_json(out / "demo_report.json") if (only and (out / "demo_report.json").is_file()) else None
    report = {"schema": SCHEMA, "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "cases_file": "examples/phase5/cases.json", "rows": [], "cases": []}
    disc_cache: dict[str, Path] = {}
    for case in spec["cases"]:
        if only and case["id"] not in only:
            continue
        rv_file = case.get("reviews", spec["reviews"]) if "reviews" in case else spec["reviews"]
        rv_path = str(ROOT / rv_file) if rv_file else None
        key = f"{case['task']}|{rv_path}"
        if key not in disc_cache:
            d = run_discovery(cfg, case["task"], "blind", out_dir=out / "discovery", reviews_file=rv_path, time_limit_s=420)
            disc_cache[key] = Path(d["_path"])
            clean_discovery(out / "discovery")
        disc = read_json(disc_cache[key])
        rec = _select(disc, case["select"])
        crow = {"case": case["id"], "family": case["family"], "discovery": str(disc_cache[key])}
        if rec is None:
            crow["error"] = "no confirmed violation matched the selection"
            report["cases"].append(crow)
            continue
        tests = [str(ROOT / t) for t in case.get("tests") or []]
        task = build_repair_task(cfg, disc_cache[key], rec["candidate_id"], research_unreviewed=bool(case.get("research")),
                                 regression_tests=tests, require_eligible=False)
        cd = out / case["id"]
        cd.mkdir(parents=True, exist_ok=True)
        save_repair_task(task, cd / "repair_task.json")
        crow.update(candidate_id=rec["candidate_id"], conclusion=rec["conclusion"],
                    requirement_status=task.requirement.get("requirement_status"),
                    eligibility=task.eligibility.model_dump(mode="json"))
        reviews = load_reviews(rv_path) if rv_path else []
        for cand in case["candidates"]:
            opts = VerifierOptions(**(cand.get("options") or {}))
            v = IndependentVerifier(cfg, task, cd / "verification", opts, reviews=reviews, reviews_file=rv_file)
            t0 = time.monotonic()
            r = v.verify(candidate_text(task, cand), provenance=cand["kind"], label=f"{case['id']}/{cand['id']}")
            cl = r["classification"]
            row = {"case": case["id"], "family": case["family"], "candidate": cand["id"], "kind": cand["kind"],
                   "case_types": cand.get("case_types") or [], "options": cand.get("options") or {},
                   "expected": cand["expect"], "label": cl["label"], "as_expected": cl["label"] == cand["expect"],
                   "reason": cl["reason"], "note": cand.get("note"),
                   "technical_outcome": cl.get("technical_outcome"), "acceptance": cl.get("acceptance"),
                   "requirement_validation": (cl.get("requirement_validation") or {}).get("status"),
                   "research_only": cl.get("research_only"),
                   "verified_correct_repair": (cl.get("correct_repair_evaluation") or {}).get("verified_correct_repair"),
                   "obligations": {o["id"]: [o["status"], o["outcome"]] for o in r["obligations"]},
                   "tool_exits": tool_exits(r), "error": r.get("error"),
                   "feedback": [f["text"] for f in r.get("feedback") or []][:3], "record": r["_path"],
                   "runtime_s": round(time.monotonic() - t0, 1)}
            report["rows"].append(row)
            print(f"{case['id']:<34} {cand['id']:<38} {cl['label']:<40} expected {cand['expect']:<40} "
                  f"{'OK' if row['as_expected'] else 'MISMATCH'} [{row['runtime_s']} s]", flush=True)
            write_json(out / "demo_report.json", report)
        report["cases"].append(crow)
    if not a.no_loop and (not only or "loop" in only):
        report["loop"] = loop_demo(cfg, out)
    if prev:
        keep = [r for r in prev.get("rows") or [] if r["case"] not in {x["case"] for x in report["rows"]}]
        report["rows"] = keep + report["rows"]
        kc = [c for c in prev.get("cases") or [] if c["case"] not in {x["case"] for x in report["cases"]}]
        report["cases"] = kc + report["cases"]
        if "loop" not in report and prev.get("loop"):
            report["loop"] = prev["loop"]
    report["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    report["summary"] = {"candidates": len(report["rows"]),
                         "as_expected": sum(1 for r in report["rows"] if r["as_expected"]),
                         "mismatches": [f"{r['case']}/{r['candidate']}: {r['label']} (expected {r['expected']})"
                                        for r in report["rows"] if not r["as_expected"]]}
    report["summary"]["by_case_type"] = {
        t: [f"{r['case']}/{r['candidate']}: {r['label']}" for r in report["rows"] if t in (r.get("case_types") or [])]
        for t in spec.get("case_types") or []}
    write_json(out / "demo_report.json", report)
    write_json(out.parent / "reproducibility.json", reproducibility(report))
    clean_discovery(out)
    print(json.dumps({k: v for k, v in report["summary"].items() if k != "by_case_type"}, indent=1))
    return 0


def tool_exits(rec: dict) -> dict:
    """Per obligation: the tool exit codes / timeouts recorded by the verifier."""
    out = {}
    for o in rec.get("obligations") or []:
        t = o.get("tool") or {}
        e = {k: t[k] for k in ("returncode", "original_returncode", "patched_returncode", "original_timed_out",
                               "patched_timed_out", "halmos_runs", "halmos_nonzero_exits", "halmos_timeouts",
                               "sequences_checked", "sequences_required", "sequences_omitted") if k in t}
        forge = (o.get("evidence") or {}).get("forge") if o["id"] == "preservation.differential" else None
        if forge:
            e.update(forge_returncode=forge.get("returncode"), forge_timed_out=forge.get("timed_out"),
                     forge_run_valid=forge.get("valid"))
        if e:
            out[o["id"]] = e
    return out


def reproducibility(report: dict) -> dict:
    """Task 7: for every verification record, the original and patched source hashes, the toolchain (compiler,
    harness solc, solver/tool versions, rules hash), the verification bounds and options, every obligation's status,
    outcome, tool exits and runtime, and the record's total runtime."""
    rows = []
    for r in report["rows"]:
        rec = read_json(Path(r["record"]))
        tc = rec.get("toolchain") or {}
        rows.append({"case": r["case"], "candidate": r["candidate"], "candidate_id": rec["candidate"]["id"],
                     "record": str(Path(r["record"]).relative_to(ROOT)) if Path(r["record"]).is_relative_to(ROOT)
                     else r["record"],
                     "original_sha256": rec["original"]["sha256"], "patched_sha256": rec["candidate"]["patched_sha256"],
                     "compiler": tc.get("compiler"), "harness_solc": tc.get("harness_solc"),
                     "rules_hash": tc.get("rules_hash"), "options": rec.get("options"),
                     "obligations": [{"id": o["id"], "status": o["status"], "outcome": o["outcome"],
                                      "bounds": o.get("bounds"), "tool": o.get("tool"), "runtime_s": o.get("runtime_s")}
                                     for o in rec.get("obligations") or []],
                     "label": (rec.get("classification") or {}).get("label"), "runtime_s": rec.get("runtime_s"),
                     "error": rec.get("error")})
    tools = {}
    for r in report["rows"]:
        tools = (read_json(Path(r["record"])).get("toolchain") or {}).get("tools") or {}
        if tools:
            break
    return {"schema": "patchwarden.phase5_reproducibility/1", "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tool_versions": tools, "records": rows}


def loop_demo(cfg, out: Path) -> dict:
    """The repair loop with the independent verifier: scripted generator, no regression tests (so the Phase 4.1
    preliminary stages alone would accept attempt 1)."""
    from patchwarden.repair.loop import RepairBudget, RepairLoop
    from patchwarden.repair.patch import ScriptedPatchGenerator
    from patchwarden.repair.task import load_repair_task
    from patchwarden.verification.verifier import IndependentVerifier, VerifierOptions

    tf = out / "access-control" / "repair_task.json"
    if not tf.is_file():
        return {"error": "run the access-control case first"}
    task = load_repair_task(tf)
    task.regression_tests = []
    v = IndependentVerifier(cfg, task, out / "loop" / "verification", VerifierOptions())
    gen = ScriptedPatchGenerator.from_file(ROOT / "examples" / "phase5" / "scripts" /
                                           "owned-vault-unrelated-change-then-correct.json")
    res = RepairLoop(cfg, task, gen, out / "loop" / "runs", budget=RepairBudget(max_attempts=3),
                     verifier=lambda text, label: v.verify(text, provenance="patchwarden:scripted", label=label),
                     label="phase5-loop").run()
    for d in (Path(res["run_dir"]) / "attempts").glob("*/validation"):
        shutil.rmtree(d, ignore_errors=True)
    shutil.rmtree(Path(res["run_dir"]) / "original", ignore_errors=True)
    att = [{"attempt": x["attempt"], "phase4_1_status": x.get("status"), "classification": x.get("classification"),
            "verification": x.get("verification")} for x in res.get("attempts") or []]
    fb1 = read_json(Path(res["run_dir"]) / "attempts" / "01" / "feedback.json") if att else {}
    prompt2 = read_json(Path(res["run_dir"]) / "attempts" / "02" / "prompt.json") if len(att) > 1 else {}
    text2 = "\n".join(m.get("content") or "" for m in prompt2.get("messages") or [])
    seen = "legitimate behaviour changed" in text2
    vfb = [f for f in fb1.get("verification_feedback") or [] if f.get("category") == "preservation"]
    cex_steps = [st for f in vfb for st in ((f.get("counterexample") or {}).get("steps") or [])]
    cex_in_prompt = bool(cex_steps) and all(str(st.get("caller", "")).lower()[-6:] in text2.lower() for st in cex_steps)
    print(f"loop: {res.get('final_status')} / {res.get('final_classification')}; attempts "
          f"{[(x['attempt'], x['phase4_1_status'], x['classification']) for x in att]}", flush=True)
    return {"run_dir": res["run_dir"], "final_status": res.get("final_status"),
            "final_classification": res.get("final_classification"), "stop_reason": res.get("stop_reason"),
            "attempts": att, "attempt1_feedback_items": (fb1.get("items") or [])[:3],
            "attempt1_failed_preservation_obligations": sorted({f.get("obligation") for f in vfb}),
            "attempt1_counterexample_steps": cex_steps[:4],
            "verifier_feedback_reached_attempt2_prompt": seen,
            "counterexample_reached_attempt2_prompt": cex_in_prompt,
            "same_generator_interface": gen.describe() if hasattr(gen, "describe") else type(gen).__name__}


if __name__ == "__main__":
    raise SystemExit(main())
