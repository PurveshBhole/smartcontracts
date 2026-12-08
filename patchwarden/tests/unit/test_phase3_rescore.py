"""Phase 3 corrected re-scoring (``bench.evaluate_phase3.rescore``) on a synthetic finished run.

Checks the properties the reported numbers depend on: the primary matrix keeps the automatic cells
(benchmark labels as given); LABEL_INVALID cases are excluded from the adjudicated matrix and listed;
a decision with framework "*" applies to both frameworks; author decisions never overwrite the
automatic cell; the provenance correction touches only the new framework and keeps the old value under
``audit``; and the frozen primary files are not modified."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from patchwarden.bench.evaluate_phase3 import rescore
from patchwarden.bench.score import adjudication_record


def _w(p: Path, obj) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj))


def _label(cid, label="vulnerable", lines=(10,)):
    return {"case_id": cid, "task_id": cid, "label": label, "category": "arithmetic" if label == "vulnerable" else None,
            "lines": list(lines) if label == "vulnerable" else [], "families": [] if label == "vulnerable" else
            ["arithmetic"], "scope_required": label == "vulnerable"}


def _record(cid, fw, cell, version, findings=()):
    findings_doc = {"tool": {"name": "patchwarden", "version": version, "config": {}},
                    "run": {"status": "completed", "wall_s": 1.0, "error": None},
                    "findings": list(findings), "checks": []}
    auto = {"cell": cell, "reason": "synthetic", "verdicts": [
        {"finding_id": f["id"], "claim": f["claim"], "verdict": "statement_match", "automatic": "TP",
         "matched_lines": [10]} for f in findings], "unmatched_findings": [], "relevant_checks": []}
    rec = adjudication_record({"case_id": cid, "task_id": cid}, _label(cid), findings_doc, auto, {})
    rec["framework"], rec["discovery"] = fw, None
    return rec


def _run_dir(tmp_path: Path) -> Path:
    d = tmp_path / "run"
    cases = [("c1", "g1"), ("c1b", "g1"), ("c2", "g2")]  # c1/c1b: one revision group (0.4.x / 0.8.x)
    _w(d / "benchmark" / "manifest.json", {"cases": [{"case_id": c, "group_id": g} for c, g in cases]})
    _w(d / "benchmark" / "labels.json", {"labels": [_label("c1"), _label("c1b"), _label("c2")]})
    tp = {"id": "arithmetic.no_wraparound.x", "claim": "finding", "family": "arithmetic"}
    recs = {("c1", "new"): _record("c1", "new", "TP", "MISLABELED", [tp]),
            ("c1", "old"): _record("c1", "old", "FN", "OLDHASH"),
            ("c1b", "new"): _record("c1b", "new", "FN", "MISLABELED"),
            ("c1b", "old"): _record("c1b", "old", "FN", "OLDHASH"),
            ("c2", "new"): _record("c2", "new", "FN", "RANHASH"),
            ("c2", "old"): _record("c2", "old", "FN", "OLDHASH")}
    for (cid, fw), rec in recs.items():
        _w(d / "adjudication" / f"{cid}.{fw}.json", rec)
    rows = [{"case_id": c, "label": "vulnerable", "tree": "0.4.x", "dataset_path": f"x/{c}.sol",
             "new_cell": recs[(c, "new")]["automatic"]["cell"], "old_cell": recs[(c, "old")]["automatic"]["cell"]}
            for c, _g in cases]
    _w(d / "phase3_evaluation.json", {"protocol": "patchwarden.bench_protocol/1", "rows": rows, "time_limit_s": 150,
                                      "tool_scope": ["arithmetic"], "new_rules_hash": "MISLABELED",
                                      "old_rules_hash": "OLDHASH"})
    _w(d / "decisions.json", {"adjudicator": "author", "independent": False, "date": "2026-11-02", "decisions": [
        {"case_id": "c1", "framework": "new", "cell": "TP", "finding_decisions": {tp["id"]: "TP"},
         "rationale": "statement match"},
        {"case_id": "c1b", "framework": "*", "cell": "LABEL_INVALID", "rationale": "checked arithmetic"}]})
    return d


def _digest(d: Path) -> dict:
    files = sorted((d / "adjudication").glob("*.json")) + [d / "phase3_evaluation.json"]
    return {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in files}


def test_rescore_excludes_label_invalid_and_keeps_primary_and_frozen_files(cfg, tmp_path):
    d = _run_dir(tmp_path)
    before = _digest(d)
    out = rescore(cfg, d, d / "decisions.json", ran_hash_new="RANHASH", post_run_hash="POST")

    # primary = automatic cells, labels as given (c1b still counts as FN)
    assert out["new"]["primary"]["cells"]["TP"] == 1 and out["new"]["primary"]["cells"]["FN"] == 2
    assert out["old"]["primary"]["cells"]["FN"] == 3
    # adjudicated: the "*" LABEL_INVALID decision applies to both frameworks and is excluded + listed
    for fw in ("new", "old"):
        assert out[fw]["label_invalid_excluded"] == ["c1b"]
        assert out[fw]["adjudicated"]["n"] == 2
    assert out["new"]["adjudicated"]["recall_decided"] == 0.5  # TP c1, FN c2
    # revision groups: c1 and c1b form one group; the label-invalid member does not count
    assert out["new"]["groups"] == 2 and out["new"]["grouped_adjudicated"]["cells"]["TP"] == 1
    assert out["new"]["finding_level"]["TP"] == 1
    # provenance: new framework relabelled to the code that ran, old value kept under audit; old untouched
    final = d / "adjudication_final"
    n1 = json.loads((final / "c1.new.json").read_text())
    o1 = json.loads((final / "c1.old.json").read_text())
    assert n1["tool"]["version"] == "RANHASH" and n1["audit"]["recorded_version_at_scoring"] == "MISLABELED"
    assert o1["tool"]["version"] == "OLDHASH" and "audit" not in o1
    # author decisions never overwrite the automatic cell
    c1b = json.loads((final / "c1b.new.json").read_text())
    assert c1b["automatic"]["cell"] == "FN" and c1b["final"] == {"cell": "LABEL_INVALID",
                                                               "basis": "author_adjudication", "n": 1}
    assert out["rules_hash"] == {"new_ran": "RANHASH", "new_recorded_in_original": "MISLABELED",
                                 "old": "OLDHASH", "post_run": "POST"}
    # the frozen primary files are byte-identical
    assert _digest(d) == before
