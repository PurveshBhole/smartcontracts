"""Re-derive target selection for every TEST case with the post-run (fixed) code and compare it with
what the frozen new-framework run recorded. Read-only on results/phase3 (writes only the report
path given as argv[1])."""
import json
import sys
from pathlib import Path

from patchwarden.config import load_config
from patchwarden.datasets.registry import resolve_task
from patchwarden.discovery.run import rules_hash
from patchwarden.pipeline import _open_view
from patchwarden.analysis.slither_runner import analyze as slither_analyze
from patchwarden.pipeline import select_target

cfg = load_config("patchwarden.toml")
R = Path("results/phase3")
out = {"schema": "patchwarden.deployability_check/1", "purpose": "Re-derive target selection for every TEST case with the post-run code and compare it with the frozen new-framework run (read-only on the primary results).", "post_run_hash": rules_hash(), "cases": []}
for rec_p in sorted((R / "adjudication").glob("*.new.json")):
    rec = json.load(open(rec_p))
    cid, tid = rec["case_id"], rec["task_id"]
    ran = None
    if rec.get("discovery") and Path(rec["discovery"]).is_file():
        d = json.load(open(rec["discovery"]))
        ran = d.get("target_selection") or {"selected": d.get("contract"), "candidates": None}
    view = _open_view(cfg, resolve_task(cfg, tid), "blind")
    record, facts = slither_analyze(cfg, view, None)
    try:
        _c, sel = select_target(facts, view, None)
        now_sel, err = sel, None
    except Exception as exc:
        now_sel, err = None, f"{type(exc).__name__}: {exc}"
    def proj(s):
        return None if s is None or s.get("candidates") is None else \
            [(r["name"], r["kind"], r["deployable"]) for r in s["candidates"]]
    row = {"case_id": cid, "ran_selected": ran and ran.get("selected"),
           "now_selected": now_sel and now_sel.get("selected"), "now_error": err,
           "ran_error": None if ran else (rec.get("automatic") or {}).get("reason"),
           "candidate_kinds_identical": proj(ran) == proj(now_sel) if ran else None,
           "ran_kinds": proj(ran), "now_kinds": proj(now_sel)}
    row["selection_identical"] = row["ran_selected"] == row["now_selected"]
    out["cases"].append(row)
    print(cid, "ran:", row["ran_selected"], "now:", row["now_selected"], "kinds same:",
          row["candidate_kinds_identical"], err or "", flush=True)
out["summary"] = {"cases": len(out["cases"]),
                  "selection_identical": sum(r["selection_identical"] for r in out["cases"]),
                  "kinds_identical": sum(bool(r["candidate_kinds_identical"]) for r in out["cases"]),
                  "differences": [r["case_id"] for r in out["cases"]
                                  if not r["selection_identical"] or r["candidate_kinds_identical"] is False]}
Path(sys.argv[1]).write_text(json.dumps(out, indent=2))
print(json.dumps(out["summary"]))
