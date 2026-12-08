"""Phase 3 controlled evaluation driver (task 6).

For every TEST case it runs the NEW framework (in process) and the OLD Phase 2.1 framework (a
subprocess against an extracted copy of its source) on the *same* task, locates each framework's
findings with one evaluation-side code map (so both are judged identically), scores automatic
confusion cells with the root-cause matcher, and writes a reviewable adjudication record per
(case, framework). It then aggregates confusion matrices, an old-vs-new per-case table, and a
cost-aware prioritization comparison on the new exhaustive runs.

Labels are read only here; discovery never sees them. The old source is run exactly as shipped, so
the comparison is on identical inputs and the only difference is the framework version.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from patchwarden.bench.codemap import build_codemap
from patchwarden.bench.findings import from_patchwarden_discovery
from patchwarden.bench.prioritization import candidate_table, compare, orders
from patchwarden.bench.score import ADJ_SCHEMA, add_adjudication, adjudication_record, automatic_cell, matrix
from patchwarden.config import Config
from patchwarden.datasets.registry import resolve_task
from patchwarden.discovery.run import rules_hash, run_discovery
from patchwarden.util.jsonio import read_json, write_json

OLD_SRC_ENV = "patchwarden_OLD_SRC"  # path to the extracted Phase 2.1 src/ (for the old framework)


def _labeled_source_lines(cfg: Config, task_id: str, lines: list[int]) -> dict:
    try:
        text = (resolve_task(cfg, task_id) / "detector" / "Target.sol").read_text().splitlines()
    except Exception:
        return {}
    return {ln: text[ln - 1].strip() for ln in lines if 1 <= ln <= len(text)}


def run_new(cfg: Config, task_id: str, out_dir: Path, time_limit_s: float) -> tuple[dict | None, str | None]:
    try:
        return run_discovery(cfg, task_id, out_dir=out_dir, time_limit_s=time_limit_s), None
    except Exception as exc:  # recorded, never dropped
        return None, f"{type(exc).__name__}: {exc}"


def run_old(cfg_path: str, task_id: str, out_dir: Path, time_limit_s: float, old_src: str,
            venv_python: str) -> tuple[dict | None, str | None]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    marker = out_dir / f"{task_id}.path"
    script = (
        "import json,sys;from pathlib import Path;from patchwarden.config import load_config;"
        "from patchwarden.discovery.run import run_discovery;"
        f"cfg=load_config({cfg_path!r});"
        f"d=run_discovery(cfg,{task_id!r},out_dir=Path({str(out_dir)!r}),time_limit_s={float(time_limit_s)});"
        f"open({str(marker)!r},'w').write(d['_path'])")
    env = {"PATH": "/root/.foundry/bin:/usr/local/bin:/usr/bin:/bin", "PYTHONPATH": old_src}
    try:
        subprocess.run([venv_python, "-c", script], env=env, check=True, capture_output=True,
                       timeout=time_limit_s + 600, text=True)
    except subprocess.CalledProcessError as exc:
        return None, f"old framework failed: {exc.stderr[-800:]}"
    except subprocess.TimeoutExpired:
        return None, "old framework timed out"
    if not marker.is_file():
        return None, "old framework produced no discovery output"
    return read_json(marker.read_text().strip()), None


def score(cfg: Config, label: dict, disc: dict | None, error: str | None, codemap: dict, scope: set[str],
          framework: str, version: str) -> dict:
    case_id, task_id = label["case_id"], label["task_id"]
    if disc is None:
        findings = {"schema": "patchwarden.findings/1", "tool": {"name": framework, "version": version},
                    "case_id": case_id, "task_id": task_id, "findings": [], "checks": [],
                    "run": {"status": "error", "error": error}, "contract": None}
    else:
        findings = from_patchwarden_discovery(disc, codemap, case_id, task_id, version,
                                          wall_s=(disc.get("summary") or {}).get("runtime_s", {}).get("total"))
    auto = automatic_cell(label, findings, codemap, scope)
    rec = adjudication_record({"case_id": case_id, "task_id": task_id}, label, findings, auto,
                              _labeled_source_lines(cfg, task_id, label.get("lines") or []))
    rec["framework"] = framework
    rec["discovery"] = disc.get("_path") if disc else None
    rec["target_selection"] = (disc or {}).get("target_selection")
    return rec


def evaluate(cfg: Config, cfg_path: str, benchmark_dir: Path, out_dir: Path, old_src: str, venv_python: str,
             time_limit_s: float = 120, only: list[str] | None = None, resume: bool = True) -> dict:
    benchmark_dir, out_dir = Path(benchmark_dir), Path(out_dir)
    (out_dir / "adjudication").mkdir(parents=True, exist_ok=True)
    (out_dir / "codemaps").mkdir(parents=True, exist_ok=True)
    manifest = read_json(benchmark_dir / "manifest.json")
    labels = {r["case_id"]: r for r in read_json(benchmark_dir / "labels.json")["labels"]}
    scope = set(manifest["tool_scope"])
    test_cases = [c for c in manifest["cases"] if c["split"] == "test"]
    if only:
        test_cases = [c for c in test_cases if c["case_id"] in only]

    def reusable(rec: dict | None) -> bool:
        return bool(rec) and (rec.get("automatic", {}).get("reason") or "").split(":")[0] != "run failed"

    frozen_hash = rules_hash()  # the code loaded in this process; computed once (see run.rules_hash)
    rows, new_cells, old_cells, contracts_for_cost = [], [], [], []
    for c in test_cases:
        cid = c["case_id"]
        codemap = build_codemap(cfg, cid, cache_dir=out_dir / "codemaps")
        nrp, orp = out_dir / "adjudication" / f"{cid}.new.json", out_dir / "adjudication" / f"{cid}.old.json"
        new_rec = read_json(nrp) if nrp.is_file() else None
        old_rec = read_json(orp) if orp.is_file() else None
        reused = resume and reusable(new_rec) and reusable(old_rec)
        if reused:
            new_disc = read_json(new_rec["discovery"]) if new_rec.get("discovery") else None
            nw = ow = None
        else:
            t0 = time.time()
            new_disc, new_err = run_new(cfg, cid, out_dir / "new_runs", time_limit_s)
            t1 = time.time()
            old_disc, old_err = run_old(cfg_path, cid, out_dir / "old_runs", time_limit_s, old_src, venv_python)
            t2 = time.time()
            new_rec = score(cfg, labels[cid], new_disc, new_err, codemap, scope, "new", frozen_hash)
            old_rec = score(cfg, labels[cid], old_disc, old_err, codemap, scope, "old(phase2.1)", "32920564ab9868d3")
            new_rec["wall_s"], old_rec["wall_s"] = round(t1 - t0, 1), round(t2 - t1, 1)
            write_json(nrp, new_rec)
            write_json(orp, old_rec)
            nw, ow = new_rec["wall_s"], old_rec["wall_s"]
        new_cells.append(new_rec["final"]["cell"])
        old_cells.append(old_rec["final"]["cell"])
        rows.append({"case_id": cid, "dataset_path": c["dataset_path"], "tree": c["tree"],
                     "label": labels[cid]["label"], "category": labels[cid].get("category"),
                     "new_cell": new_rec["final"]["cell"], "old_cell": old_rec["final"]["cell"],
                     "new_contract": (new_disc or {}).get("contract") if new_disc else (new_rec.get("target_selection")
                                                                                        or {}).get("selected"),
                     "new_reason": new_rec["automatic"]["reason"], "old_reason": old_rec["automatic"]["reason"],
                     "new_wall_s": nw if nw is not None else new_rec.get("wall_s"),
                     "old_wall_s": ow if ow is not None else old_rec.get("wall_s"), "reused": reused,
                     "review_required": new_rec["review_required"] or old_rec["review_required"]})
        if new_disc is not None:
            try:
                tbl = candidate_table(new_disc, codemap, labels[cid])
                if tbl:
                    contracts_for_cost.append({"name": cid, "table": tbl, "orders": orders(new_disc)})
            except (ValueError, KeyError):
                pass  # not exhaustive within the time limit; excluded from the cost comparison
        write_json(out_dir / "progress.json", {"done": [r["case_id"] for r in rows]})

    cost = compare(contracts_for_cost) if contracts_for_cost else None
    out = {"schema": "patchwarden.phase3_evaluation/1", "protocol": manifest["protocol"],
           "new_rules_hash": frozen_hash, "old_rules_hash": "32920564ab9868d3", "tool_scope": sorted(scope),
           "time_limit_s": time_limit_s, "cases": len(rows),
           "confusion_new": matrix(new_cells), "confusion_old": matrix(old_cells),
           "cost_aware": cost, "cost_contracts": [c["name"] for c in contracts_for_cost], "rows": rows,
           "note": "Automatic cells; independent adjudication records are under adjudication/. "
                   "FP/FN are measurements, not failures. Both frameworks were run on identical cases with "
                   "the same evaluation-side code map and scorer."}
    write_json(out_dir / "phase3_evaluation.json", out)
    out["_path"] = str(out_dir / "phase3_evaluation.json")
    return out


# ---------------------------------------------------------------------------------------------
# Corrected re-scoring of a finished run (evaluation-only; nothing is re-run, raw outputs untouched)
# ---------------------------------------------------------------------------------------------

_GROUP_ORDER_VULN = ["TP", "FN", "UNKNOWN", "UNSUPPORTED"]
_GROUP_ORDER_BENIGN = ["FP", "TN", "UNKNOWN", "UNSUPPORTED"]


def _group_cell(label: str, cells: list[str]) -> str | None:
    order = _GROUP_ORDER_VULN if label == "vulnerable" else _GROUP_ORDER_BENIGN
    for c in order:
        if c in cells:
            return c
    return None


def rescore(cfg: Config, run_dir: Path, decisions_file: Path | None = None,
            ran_hash_new: str | None = None, post_run_hash: str | None = None) -> dict:
    """Re-score a finished Phase 3 run from its saved records and discoveries.

    * provenance: the new-framework hash is set to ``ran_hash_new`` (the code that actually ran);
      the value written at scoring time is kept under ``audit``;
    * adjudication: decisions from ``decisions_file`` are appended with ``add_adjudication`` (the
      automatic cell is never changed; ``final`` follows ``final_decision``);
    * matrices: PRIMARY (automatic cells, benchmark labels as given) and ADJUDICATED (final cells,
      ``LABEL_INVALID`` cases excluded and listed), per case and per revision group; finding-level
      precision; the cost-aware table recomputed from the saved discoveries.
    The original ``phase3_evaluation.json`` and ``adjudication/`` records are not modified; the result
    is written to ``phase3_evaluation_corrected.json`` and ``adjudication_final/``."""
    import copy

    run_dir = Path(run_dir)
    orig = read_json(run_dir / "phase3_evaluation.json")
    manifest = read_json(run_dir / "benchmark" / "manifest.json")
    labels = {r["case_id"]: r for r in read_json(run_dir / "benchmark" / "labels.json")["labels"]}
    groups = {c["case_id"]: c["group_id"] for c in manifest["cases"]}
    decisions = read_json(decisions_file)["decisions"] if decisions_file else []
    meta = read_json(decisions_file) if decisions_file else {}
    out_rec_dir = run_dir / "adjudication_final"
    out_rec_dir.mkdir(parents=True, exist_ok=True)

    per_fw: dict[str, dict] = {"new": {}, "old": {}}
    for r in orig["rows"]:
        cid = r["case_id"]
        for fw in ("new", "old"):
            rec = copy.deepcopy(read_json(run_dir / "adjudication" / f"{cid}.{fw}.json"))
            if fw == "new" and ran_hash_new:
                rec["audit"] = {"recorded_version_at_scoring": rec["tool"].get("version"),
                                "note": "rules_hash() was read from disk at scoring time; a source edit at "
                                        "06:39:54 UTC (after 15 of 22 cases) relabelled later records with a "
                                        "hash of code that never ran. Every new-framework discovery in this "
                                        f"run executed with the code loaded at start: {ran_hash_new}."}
                rec["tool"]["version"] = ran_hash_new
            for d in decisions:
                if d["case_id"] == cid and d.get("framework", "*") in ("*", fw):
                    add_adjudication(rec, meta.get("adjudicator", "author"), bool(meta.get("independent", False)),
                                     d["cell"], d["rationale"], d.get("finding_decisions"), meta.get("date"))
            write_json(out_rec_dir / f"{cid}.{fw}.json", rec)
            per_fw[fw][cid] = rec

    def build(fw: str) -> dict:
        recs = per_fw[fw]
        primary = matrix([recs[c]["automatic"]["cell"] for c in recs])
        excluded = sorted(c for c in recs if recs[c]["final"]["cell"] == "LABEL_INVALID")
        valid = [c for c in recs if c not in excluded]
        adjudicated = matrix([recs[c]["final"]["cell"] for c in valid])
        # revision groups: one cell per group (best member), label-invalid members excluded
        gcells: dict[str, list[str]] = {}
        glabel: dict[str, str] = {}
        for c in valid:
            gcells.setdefault(groups[c], []).append(recs[c]["final"]["cell"])
            glabel[groups[c]] = labels[c]["label"]
        grouped = matrix([x for g, cs in gcells.items() if (x := _group_cell(glabel[g], cs))])
        # finding level
        fl = {"TP": 0, "FP": 0, "UNLABELED_DEFECT": 0, "UNKNOWN": 0}
        for c, rec in recs.items():
            fdec = {}
            for a in rec["adjudications"]:
                fdec.update(a.get("finding_decisions") or {})
            for v in rec["automatic"]["verdicts"]:
                if v.get("claim") != "finding":
                    continue
                fid = v["finding_id"]
                if fid in fdec:
                    k = fdec[fid] if fdec[fid] in fl else "UNKNOWN"
                elif v.get("automatic") in ("TP", "FP"):
                    k = v["automatic"]
                else:
                    k = "UNKNOWN"
                if c in excluded and k == "TP":
                    k = "UNKNOWN"
                fl[k] += 1
        decided = fl["TP"] + fl["FP"]
        fl["precision_decided"] = round(fl["TP"] / decided, 4) if decided else None
        return {"primary": primary, "adjudicated": adjudicated, "label_invalid_excluded": excluded,
                "grouped_adjudicated": grouped, "groups": len(gcells), "finding_level": fl}

    # cost-aware table recomputed from the saved discoveries (defect counted once per case), on the
    # label-valid cases (consistent with the adjudicated matrix) and on every exhaustive contract
    contracts, contracts_all = [], []
    for cid, rec in per_fw["new"].items():
        if not rec.get("discovery"):
            continue
        disc = read_json(rec["discovery"])
        codemap = build_codemap(cfg, cid, cache_dir=run_dir / "codemaps")
        try:
            tbl = candidate_table(disc, codemap, labels[cid])
        except (ValueError, KeyError):
            continue
        if tbl:
            entry = {"name": cid, "table": tbl, "orders": orders(disc)}
            contracts_all.append(entry)
            if rec["final"]["cell"] != "LABEL_INVALID":
                contracts.append(entry)
    cost = compare(contracts) if contracts else None
    cost_all = compare(contracts_all) if contracts_all else None

    rows = []
    for r in orig["rows"]:
        cid = r["case_id"]
        n, o = per_fw["new"][cid], per_fw["old"][cid]
        rows.append({**r, "new_final": n["final"]["cell"], "old_final": o["final"]["cell"],
                     "new_final_basis": n["final"]["basis"], "old_final_basis": o["final"]["basis"],
                     "group_id": groups[cid]})
    out = {"schema": "patchwarden.phase3_evaluation_corrected/1", "protocol": orig["protocol"],
           "source": str(run_dir / "phase3_evaluation.json"),
           "rules_hash": {"new_ran": ran_hash_new, "new_recorded_in_original": orig.get("new_rules_hash"),
                          "old": orig.get("old_rules_hash"), "post_run": post_run_hash},
           "time_limit_s": orig.get("time_limit_s"), "cases": len(rows), "tool_scope": orig.get("tool_scope"),
           "adjudication": {"file": str(decisions_file) if decisions_file else None,
                            "adjudicator": meta.get("adjudicator"), "independent": bool(meta.get("independent")),
                            "decisions": len(decisions)},
           "new": build("new"), "old": build("old"), "cost_aware": cost,
           "cost_contracts": [c["name"] for c in contracts], "cost_aware_all_exhaustive": cost_all,
           "cost_contracts_all_exhaustive": [c["name"] for c in contracts_all], "rows": rows,
           "note": "PRIMARY = automatic cells against the benchmark labels as given; ADJUDICATED = final cells "
                   "after author adjudication (not independent), LABEL_INVALID cases excluded and listed. "
                   "Nothing was re-run; the original file and adjudication/ records are unchanged."}
    write_json(run_dir / "phase3_evaluation_corrected.json", out)
    out["_path"] = str(run_dir / "phase3_evaluation_corrected.json")
    return out
