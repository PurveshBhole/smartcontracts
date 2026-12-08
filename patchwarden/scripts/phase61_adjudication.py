"""Phase 6.1, Task 5: build the blinded two-evaluator review package, and score returned forms.

    python scripts/phase61_adjudication.py build                 # from the pilot report, the oracles and the patches
    python scripts/phase61_adjudication.py status [--forms DIR] [--adjudications FILE]

``build`` writes ``results/phase6_1/adjudication/package/`` (``items/*.json``, ``forms/evaluator_{1,2}.json``,
``package.json``: the only part given to evaluators) and ``results/phase6_1/adjudication/key.json`` (blinded id ->
item; kept away from evaluators). ``status`` merges completed forms (one per evaluator) and adjudicator decisions
into ``status.json``; without forms every item is ``insufficient_reviews``. See
:mod:`patchwarden.bench.phase61.adjudication`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.bench.phase61 import adjudication as AJ  # noqa: E402
from patchwarden.util.jsonio import read_json, write_json  # noqa: E402

OUT = ROOT / "results" / "phase6_1" / "adjudication"
PILOT = ROOT / "results" / "phase6_1" / "pilot"
MAT = ROOT / "data" / "materialized" / "phase6_1"
TOOLS = re.compile(r"patchwarden|slither|ityfuzz\w*|symgpt|sguard\w*|ollama\w*", re.I)


def _clean(text) -> str:
    """Evidence text without tool names or local paths."""
    t = re.sub(r"(/[\w.@-]+)+/([\w.@-]+)", r"\2", str(text or ""))
    return TOOLS.sub("[tool]", t)[:600]


def _source(cid: str) -> str:
    idx = read_json(ROOT / "bench" / "phase6_1" / "evaluation_index.v1.json")["cases"][cid]
    return (MAT / idx["blind_id"] / "src" / "Target.sol").read_text(encoding="utf-8")


def _finding_ev(f: dict) -> dict:
    return {"family": f.get("family"), "functions": f.get("functions") or [],
            "lines": sorted({s.get("line") for s in f.get("sites") or [] if s.get("line")})[:20],
            "description": _clean((f.get("evidence") or {}).get("description") or (f.get("evidence") or {}).get("rule")
                                  or (f.get("evidence") or {}).get("bug_info") or f.get("requirement") or "")}


def cmd_build(a) -> int:
    labels = read_json(ROOT / "bench" / "phase6" / "ground_truth" / "labels.json")["labels"]
    rep = read_json(PILOT / "pilot_report.json")
    items = []
    # oracle requirements (Task 1's independent adjudication)
    for odir in sorted((ROOT / "bench" / "phase6_1" / "oracles").glob("*/oracle.json")):
        o = read_json(odir)
        cid = o["case_id"]
        items.append({"kind": "oracle_requirement",
                      "evidence": {"source": _source(cid), "requirement": o["requirement"],
                                   "justification": o["justification"], "legitimate_behaviour": o["legitimate_behaviour"],
                                   "security_tests": (odir.parent / o["tests"]["security"]).read_text(),
                                   "preservation_tests": (odir.parent / o["tests"]["preservation"]).read_text()},
                      "ref": {"case_id": cid, "oracle": str(odir.relative_to(ROOT))}})
    # detection items
    for row in rep["detection_cells"]:
        cid, tool = row["case_id"], row["tool"]
        conv = row["cells"]["conventional"]
        rec = read_json(PILOT / "detection" / tool / f"{cid}.json")
        claimed = {f["id"]: f for f in rec["findings_record"].get("findings") or [] if f.get("claim") == "finding"}
        lab = labels[cid]
        root = {"category": lab.get("category"), "lines": lab.get("lines") or []}
        for v in conv.get("verdicts") or []:
            f = claimed.get(v.get("finding_id"))
            if not f:
                continue
            if v.get("automatic") == "REVIEW":
                items.append({"kind": "ambiguous_finding", "evidence": {"source": _source(cid), "finding": _finding_ev(f),
                                                                        "labelled_root_cause": root},
                              "ref": {"case_id": cid, "tool": tool, "finding_id": f["id"]}})
            elif v.get("automatic") == "TP":
                items.append({"kind": "root_cause_match", "evidence": {"source": _source(cid), "finding": _finding_ev(f),
                                                                       "labelled_root_cause": root},
                              "ref": {"case_id": cid, "tool": tool, "finding_id": f["id"]}})
        if row.get("pending_fp"):
            for fid in conv.get("findings") or []:
                if fid in claimed:
                    items.append({"kind": "apparent_false_positive",
                                  "evidence": {"source": _source(cid), "finding": _finding_ev(claimed[fid])},
                                  "ref": {"case_id": cid, "tool": tool, "finding_id": fid, "origin": "benign case"}})
    for e in rep.get("additional_findings") or []:
        rec = read_json(PILOT / "detection" / e["tool"] / f"{e['case_id']}.json")
        f = next((x for x in rec["findings_record"].get("findings") or [] if x.get("id") == e["finding"]), None)
        if f:
            items.append({"kind": "apparent_false_positive",
                          "evidence": {"source": _source(e["case_id"]), "finding": _finding_ev(f)},
                          "ref": {"case_id": e["case_id"], "tool": e["tool"], "finding_id": e["finding"],
                                  "origin": "additional finding on a vulnerable case"}})
    # repair items: every oracle-evaluated patch
    for r in rep["repair_rows"]:
        if not r.get("oracle_label"):
            continue
        rec = read_json(PILOT / "repair" / r["tool"] / f"{r['case_id']}.json")
        o = read_json(ROOT / "bench" / "phase6_1" / "oracles" / r["case_id"] / "oracle.json")
        patched, replaced = AJ.neutralize_code((ROOT / rec["patched_file"]).read_text())
        ev = {"original": _source(r["case_id"]), "patched": patched,
              "requirement": o["requirement"], "legitimate_behaviour": o["legitimate_behaviour"]}
        ref = {"case_id": r["case_id"], "tool": r["tool"], "patch": rec["patched_file"],
               "patched_sha256": rec.get("patched_sha256"), "review_copy_replaced_identifiers": replaced,
               "oracle_verification": rec.get("oracle_verification")}
        items.append({"kind": "repair_security", "evidence": ev, "ref": ref})
        items.append({"kind": "repair_preservation", "evidence": ev, "ref": ref})
    key = AJ.build_package(items, OUT / "package")
    write_json(OUT / "key.json", key)
    st = AJ.status(key, {})
    write_json(OUT / "status.json", st)
    print(json.dumps({"items": len(items), "by_kind": {k: v for k, v in st["counts"].items()}}, indent=1))
    return 0


def cmd_status(a) -> int:
    key = read_json(OUT / "key.json")
    forms = [read_json(p) for p in sorted(Path(a.forms).glob("*.json"))] if a.forms else []
    adj = read_json(Path(a.adjudications)) if a.adjudications else {}
    st = AJ.status(key, AJ.read_forms(forms, key), adj)
    write_json(OUT / "status.json", st)
    print(json.dumps(st["counts"], indent=1))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage", choices=["build", "status"])
    ap.add_argument("--forms")
    ap.add_argument("--adjudications")
    a = ap.parse_args()
    return {"build": cmd_build, "status": cmd_status}[a.stage](a)


if __name__ == "__main__":
    raise SystemExit(main())
