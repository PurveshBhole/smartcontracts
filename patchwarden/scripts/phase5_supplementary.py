"""Phase 5 finalization: supplementary (post-hoc) re-verification of demonstration candidates whose PRIMARY record
contains a relational sequence without a verdict (a solver timeout or unknown).

    python scripts/phase5_supplementary.py [--solver-timeout 60s]

Rule, applied to every primary row alike (not chosen per result): a candidate qualifies when its primary record's
``preservation.relational_symbolic`` evidence has at least one sequence with status UNKNOWN. Candidates whose options
deliberately starve or cap the verifier (``property_solver_timeout``, ``relational_max_sequences``, preservation
disabled) are excluded. Each one is re-verified ONCE, with the same task, reviews and options except the
relational solver timeout. The records go to ``results/phase5/supplementary/`` with the report
``supplementary_report.json``. The primary records and the primary demonstration report are never modified; the
documentation lists both results.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from patchwarden.config import load_config  # noqa: E402
from patchwarden.util.jsonio import read_json, write_json  # noqa: E402

DELIBERATE = ("property_solver_timeout", "relational_max_sequences", "preservation")


def qualifies(row: dict) -> bool:
    if any(k in (row.get("options") or {}) for k in DELIBERATE):
        return False
    rec = read_json(Path(row["record"]))
    rel = next((o for o in rec.get("obligations") or [] if o["id"] == "preservation.relational_symbolic"), None)
    return bool(rel) and any(s["status"] == "UNKNOWN" for s in (rel.get("evidence") or {}).get("sequences") or [])


def main() -> int:
    from patchwarden.discovery.run import load_reviews
    from patchwarden.repair.task import load_repair_task
    from patchwarden.verification.verifier import IndependentVerifier, VerifierOptions
    from phase5_demo import candidate_text

    ap = argparse.ArgumentParser()
    ap.add_argument("--solver-timeout", default="60s")
    a = ap.parse_args()
    cfg = load_config(ROOT / "patchwarden.toml")
    spec = read_json(ROOT / "examples" / "phase5" / "cases.json")
    demo = read_json(ROOT / "results" / "phase5" / "demo" / "demo_report.json")
    out = ROOT / "results" / "phase5" / "supplementary"
    out.mkdir(parents=True, exist_ok=True)
    rep = {"schema": "patchwarden.phase5_supplementary/1", "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "rule": __doc__.split("Rule, ")[1].split("The primary records")[0].strip().replace("\n", " "),
           "relational_solver_timeout": a.solver_timeout, "rows": []}
    cases = {c["id"]: c for c in spec["cases"]}
    for row in demo["rows"]:
        if not qualifies(row):
            continue
        case = cases[row["case"]]
        cand = next(c for c in case["candidates"] if c["id"] == row["candidate"])
        task = load_repair_task(ROOT / "results" / "phase5" / "demo" / case["id"] / "repair_task.json")
        rv_file = case.get("reviews", spec["reviews"]) if "reviews" in case else spec["reviews"]
        reviews = load_reviews(str(ROOT / rv_file)) if rv_file else []
        opts = VerifierOptions(**{**(cand.get("options") or {}), "solver_timeout": a.solver_timeout})
        v = IndependentVerifier(cfg, task, out / case["id"] / "verification", opts, reviews=reviews, reviews_file=rv_file)
        t0 = time.monotonic()
        r = v.verify(candidate_text(task, cand), provenance=cand["kind"],
                     label=f"{case['id']}/{cand['id']} (supplementary: relational solver timeout {a.solver_timeout})")
        rel = next((o for o in r["obligations"] if o["id"] == "preservation.relational_symbolic"), {})
        res = {"case": row["case"], "candidate": row["candidate"], "expected": row["expected"],
               "primary_label": row["label"], "primary_record": row["record"], "label": r["classification"]["label"],
               "as_expected": r["classification"]["label"] == row["expected"],
               "relational": [rel.get("status"), rel.get("outcome")],
               "unknown_sequences": [s["sequence"] for s in (rel.get("evidence") or {}).get("sequences") or []
                                     if s["status"] == "UNKNOWN"],
               "record": r["_path"], "runtime_s": round(time.monotonic() - t0, 1)}
        rep["rows"].append(res)
        print(f"{row['case']:<28} {row['candidate']:<30} primary {row['label']:<38} supplementary {res['label']} "
              f"[{res['runtime_s']} s]", flush=True)
        write_json(out / "supplementary_report.json", rep)
    rep["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    write_json(out / "supplementary_report.json", rep)
    print(json.dumps({"rows": len(rep["rows"])}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
