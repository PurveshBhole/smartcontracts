"""Phase 3.1 held-out evaluation and live exploration ablation (tasks 4-6).

* ``build31``      the frozen TEST benchmark: held-out benign controls + seeded faults (bench/heldout31)
                   and a fixed-seed sample of unused SmartBugs-curated contracts; ``manifest.json`` carries
                   no labels, ``labels.json`` is read only by the scorer.
* ``freeze``       copies the implementation under test to ``<out>/frozen/src`` and records source,
                   rules, configuration, benchmark, dependency and tool hashes/versions, dataset revisions,
                   seeds and limits *before* any test run. Every new-framework run executes that copy in
                   a subprocess, so later edits to the repository cannot change the evaluated code.
* ``evaluate31``   runs the frozen new framework and the prior Phase 3 implementation (an extracted copy
                   of its source) on identical cases with identical limits, scores both with protocol v2
                   (v1 cells kept for reference), writes adjudication records and root-cause annotations.
* ``ablation31``   live runs of every exploration strategy under the same hard per-contract budget.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from patchwarden.bench.annotations import write_case_annotations
from patchwarden.bench.codemap import build_codemap
from patchwarden.bench.findings import from_patchwarden_discovery
from patchwarden.bench.manifest import DEV_REGISTRY, LABELS_SCHEMA, MANIFEST_SCHEMA, group_cases, norm_hash, rel_key
from patchwarden.bench.score import (PROTOCOL_V2, adjudication_record, automatic_cell, automatic_cell_v2, matrix,
                                 tier_matrices)
from patchwarden.config import Config
from patchwarden.datasets.registry import resolve_task
from patchwarden.util.paths import portable, resolve
from patchwarden.util.jsonio import read_json, write_json

TOOL_SCOPE_31 = ["access_control", "arithmetic", "state_transition"]
EVAL_SCHEMA = "patchwarden.phase31_evaluation/1"
ABLATION_SCHEMA = "patchwarden.phase31_ablation/1"
FREEZE_SCHEMA = "patchwarden.freeze_record/1"


# ---------------------------------------------------------------------------------------------
# benchmark
# ---------------------------------------------------------------------------------------------

def _source_of(cfg: Config, task_id: str) -> str:
    return (resolve_task(cfg, task_id) / "detector" / "Target.sol").read_text(encoding="utf-8")


def build31(cfg: Config, out_dir: Path, repo_root: Path) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cases, labels, sources = [], {}, {}
    h_index = read_json(cfg.tasks_dir / "heldout31" / "ground_truth_index.json")["tasks"]
    for tid in sorted(h_index):
        gt = read_json(resolve_task(cfg, tid) / "ground_truth.json")
        meta = gt.get("metadata") or {}
        src = _source_of(cfg, tid)
        sources[tid] = src
        variant = meta.get("variant")
        cases.append({"case_id": tid, "task_id": tid, "dataset": "heldout31",
                      "dataset_path": f"bench/heldout31/{meta.get('example_id')}", "subset":
                      "benign_control" if variant == "benign" else "seeded_fault", "tree": "0.8.x",
                      "revision_key": None, "normalized_sha256": norm_hash(src), "entry_file": "Target.sol",
                      "forced_split": "test", "shares_dev_code": meta.get("shares_dev_code") or [],
                      "control_group": meta.get("group")})
        if variant == "benign":
            labels[tid] = {"case_id": tid, "task_id": tid, "label": "benign", "category": None,
                           "families": meta.get("benign_for") or [], "annotations": [], "scope_required": False,
                           "label_source": (meta.get("provenance") or {}).get("basis"),
                           "justification": "independent OpenZeppelin-based control; no defect in the tested "
                                            "families (bench/heldout31/PROVENANCE.md)",
                           "provenance": meta.get("provenance")}
        else:
            ann = (meta.get("annotations") or [{}])[0]
            labels[tid] = {"case_id": tid, "task_id": tid, "label": "vulnerable", "category": ann.get("category"),
                           "lines": ann.get("lines") or [], "annotations": meta.get("annotations") or [],
                           "label_source": "seeded_fault", "justification": meta.get("seeded_defect"),
                           "provenance": meta.get("provenance"),
                           "label_review": "author pre-run review (bench/heldout31/label_review.json)"}
    sample = read_json(Path(repo_root) / "bench" / "heldout31" / "natural_sample.json")["cases"]
    for r in sample:
        tid = r["task_id"]
        gt = read_json(resolve_task(cfg, tid) / "ground_truth.json")
        src = _source_of(cfg, tid)
        sources[tid] = src
        assert rel_key(r["dataset_path"]) not in DEV_REGISTRY, f"{tid} is a development contract"
        cases.append({"case_id": tid, "task_id": tid, "dataset": "sb-heists", "dataset_path": r["dataset_path"],
                      "subset": "natural_out_of_scope", "tree": "0.4.x", "revision_key": rel_key(r["dataset_path"]),
                      "normalized_sha256": norm_hash(src), "entry_file": "Target.sol", "forced_split": "test",
                      "shares_dev_code": []})
        labels[tid] = {"case_id": tid, "task_id": tid, "label": "vulnerable", "category": r["category"],
                       "lines": sorted(gt.get("vulnerable_lines") or []), "annotations": gt.get("annotations") or [],
                       "exploitability": gt.get("exploitability"), "label_source": "smartbugs-curated",
                       "justification": f"SmartBugs-curated DASP category '{r['category']}' with annotated "
                                        f"vulnerable line(s) {sorted(gt.get('vulnerable_lines') or [])}"}
    links = group_cases(cases, sources)
    for c in cases:
        c["split"] = "test"
        if c.get("control_group"):  # a control and its seeded faults form one group
            c["group_id"] = f"g:control:{c['control_group']}"
    manifest = {"schema": MANIFEST_SCHEMA, "protocol": PROTOCOL_V2, "tool_scope": TOOL_SCOPE_31,
                "selection_rule": {"benign_controls": "bench/heldout31 CONTROLS (OpenZeppelin modules unused in "
                                                      "Phases 1-3)",
                                   "seeded_faults": "patchwarden.bench.seeded operators, seed 31, <=2 per operator, "
                                                    "pre-run label review",
                                   "natural_out_of_scope": "bench/heldout31/natural_sample.json (seed 31)"},
                "near_duplicate_threshold": 0.9, "links": links,
                "cases": sorted(cases, key=lambda c: c["case_id"])}
    labels_doc = {"schema": LABELS_SCHEMA, "protocol": PROTOCOL_V2,
                  "labels": [labels[c["case_id"]] for c in sorted(cases, key=lambda c: c["case_id"])]}
    write_json(out_dir / "manifest.json", manifest)
    write_json(out_dir / "labels.json", labels_doc)
    summary = {"cases": len(cases), "by_subset": {s: sum(c["subset"] == s for c in cases)
                                                  for s in ("benign_control", "seeded_fault", "natural_out_of_scope")},
               "groups": len({c.get("group_id") for c in cases})}
    write_json(out_dir / "build_summary.json", summary)
    return summary


# ---------------------------------------------------------------------------------------------
# freeze
# ---------------------------------------------------------------------------------------------

def _tree_hash(root: Path, pattern: str = "*.py") -> str:
    h = hashlib.sha256()
    for f in sorted(Path(root).rglob(pattern)):
        if "__pycache__" in f.parts:
            continue
        h.update(f.relative_to(root).as_posix().encode())
        h.update(f.read_bytes())
    return h.hexdigest()


def _sha(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def freeze(cfg: Config, cfg_path: str, repo_root: Path, out_dir: Path, old_src: Path, benchmark_dir: Path,
           settings: dict, venv_python: str) -> dict:
    """Copy the implementation under test and record everything needed to reproduce the run."""
    from patchwarden.provenance import provenance

    out_dir = Path(out_dir)
    frozen = out_dir / "frozen" / "src"
    if frozen.exists():
        raise RuntimeError(f"{frozen} exists: the implementation is already frozen for this run")
    shutil.copytree(Path(repo_root) / "src", frozen, ignore=shutil.ignore_patterns("__pycache__", "*.pyc",
                                                                                     "*.egg-info"))
    shutil.copy2(cfg_path, out_dir / "frozen" / "patchwarden.toml")
    probe = subprocess.run([venv_python, "-c", "from patchwarden.discovery.run import rules_hash; print(rules_hash())"],
                           env={**os.environ, "PYTHONPATH": str(frozen)}, capture_output=True, text=True, check=True)
    old_probe = subprocess.run([venv_python, "-c", "from patchwarden.discovery.run import rules_hash; print(rules_hash())"],
                               env={**os.environ, "PYTHONPATH": str(old_src)}, capture_output=True, text=True,
                               check=True)
    pip = subprocess.run([venv_python, "-m", "pip", "freeze"], capture_output=True, text=True).stdout.splitlines()
    datasets = {}
    for name in ("sb-heists", "FORGE-Curated"):
        d = cfg.data_dir / "datasets" / name if hasattr(cfg, "data_dir") else Path(repo_root) / "data/datasets" / name
        try:
            datasets[name] = subprocess.run(["git", "-C", str(d), "rev-parse", "HEAD"], capture_output=True,
                                            text=True).stdout.strip()
        except Exception:
            datasets[name] = None
    rec = {"schema": FREEZE_SCHEMA, "frozen_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "new": {"src_copy": str(frozen), "src_tree_sha256": _tree_hash(frozen),
                   "rules_hash": probe.stdout.strip(), "config_sha256": _sha(out_dir / "frozen" / "patchwarden.toml")},
           "old": {"src": str(old_src), "src_tree_sha256": _tree_hash(Path(old_src)),
                   "rules_hash": old_probe.stdout.strip(), "note": "Phase 3 implementation (patchwarden-phase3.zip src)"},
           "benchmark": {"manifest_sha256": _sha(Path(benchmark_dir) / "manifest.json"),
                         "labels_sha256": _sha(Path(benchmark_dir) / "labels.json"),
                         "heldout_sources_sha256": _tree_hash(Path(repo_root) / "bench" / "heldout31", "*.sol")},
           "datasets": datasets, "settings": settings, "python": sys.version, "pip_freeze": pip,
           "tools": (prov := provenance(cfg, {"command": "freeze"})).get("tool_versions"),
           "dataset_revisions_recorded": prov.get("dataset_revisions"),
           "vendor_revisions": prov.get("vendor_revisions"),
           "rule": "the frozen copy is never edited; defects found after inspecting test results are reported and "
                   "corrected separately, never patched into this run"}
    write_json(out_dir / "freeze_record.json", rec)
    return rec


# ---------------------------------------------------------------------------------------------
# runs (subprocess per framework run)
# ---------------------------------------------------------------------------------------------

def run_framework(src: Path, cfg_path: str, venv_python: str, task_id: str, out_dir: Path, time_limit_s: float,
                  kwargs: dict, timeout_extra_s: float = 600) -> tuple[dict | None, str | None, float]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    tag = hashlib.sha1(json.dumps([task_id, kwargs], sort_keys=True).encode()).hexdigest()[:10]
    marker = out_dir / f"{task_id}.{tag}.path"
    script = ("import json,sys;from pathlib import Path;from patchwarden.config import load_config;"
              "from patchwarden.discovery.run import run_discovery;"
              f"cfg=load_config({cfg_path!r});"
              f"d=run_discovery(cfg,{task_id!r},out_dir=Path({str(out_dir)!r}),time_limit_s={float(time_limit_s)},"
              f"**json.loads({json.dumps(json.dumps(kwargs))}));"
              f"open({str(marker)!r},'w').write(d['_path'])")
    env = {"PATH": "/root/.foundry/bin:" + os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
           "PYTHONPATH": str(src), "HOME": os.environ.get("HOME", "/root")}
    t0 = time.time()
    try:
        subprocess.run([venv_python, "-c", script], env=env, check=True, capture_output=True,
                       timeout=time_limit_s + timeout_extra_s, text=True)
    except subprocess.CalledProcessError as exc:
        return None, f"run failed: {(exc.stderr or '')[-600:]}", time.time() - t0
    except subprocess.TimeoutExpired:
        return None, "run failed: timed out (external guard)", time.time() - t0
    if not marker.is_file():
        return None, "run failed: no discovery output", time.time() - t0
    path = marker.read_text().strip()
    d = read_json(path)
    d["_path"] = path  # the in-memory key run_discovery adds is not part of discovery.json
    return d, None, time.time() - t0


def _discovery_path(out_dir: Path, rec: dict) -> str | None:
    """The record's discovery.json; records written before the ``_path`` fix are resolved through the run
    markers (``<runs>/<case>.<tag>.path``)."""
    if rec.get("discovery"):
        return rec["discovery"]
    runs = {"new": "new_runs", "old": "old_runs"}.get(rec.get("framework"))
    if not runs:
        return None
    marks = sorted((Path(out_dir) / runs).glob(f"{rec['case_id']}.*.path"))
    return marks[-1].read_text().strip() if marks else None


def _score(cfg: Config, label: dict, disc: dict | None, err: str | None, codemap: dict, scope: set[str],
           framework: str, version: str) -> dict:
    cid, tid = label["case_id"], label["task_id"]
    if disc is None:
        findings = {"schema": "patchwarden.findings/1", "tool": {"name": framework, "version": version},
                    "case_id": cid, "task_id": tid, "findings": [], "checks": [], "applicability_rejections": [],
                    "run": {"status": "error", "error": err}, "contract": None}
    else:
        findings = from_patchwarden_discovery(disc, codemap, cid, tid, version,
                                          wall_s=(disc.get("summary") or {}).get("runtime_s", {}).get("total"))
    auto = automatic_cell_v2(label, findings, codemap, scope)
    rec = adjudication_record({"case_id": cid, "task_id": tid}, label, findings, auto, {})
    rec["framework"] = framework
    rec["protocol"] = PROTOCOL_V2
    rec["automatic_v1"] = automatic_cell(label, findings, codemap, scope)["cell"]
    rec["discovery"] = (disc or {}).get("_path")
    rec["contract"] = (disc or {}).get("contract")
    rec["target_selection"] = (disc or {}).get("target_selection")
    b = ((disc or {}).get("summary") or {}).get("budget") or {}
    rt = ((disc or {}).get("summary") or {}).get("runtime_s") or {}
    rec["runtime"] = {"wall_s": rt.get("total"), "verification_s": rt.get("verification"), "replay_s": rt.get("replay"),
                      "analysis_s": rt.get("analysis"), "overrun_s": b.get("overrun_s"),
                      "candidates": b.get("candidates"), "sequence_checks": b.get("sequence_checks")}
    return rec


def evaluate31(cfg: Config, cfg_path: str, repo_root: Path, benchmark_dir: Path, out_dir: Path, old_src: Path,
               venv_python: str, time_limit_s: float = 240, exploration: str = "semantic", workers: int = 2,
               resume: bool = True, only: list[str] | None = None) -> dict:
    out_dir, benchmark_dir = Path(out_dir), Path(benchmark_dir)
    rec_dir = out_dir / "adjudication"
    rec_dir.mkdir(parents=True, exist_ok=True)
    fr = read_json(out_dir / "freeze_record.json")
    new_src = Path(fr["new"]["src_copy"])
    manifest = read_json(benchmark_dir / "manifest.json")
    labels = {r["case_id"]: r for r in read_json(benchmark_dir / "labels.json")["labels"]}
    scope = set(manifest["tool_scope"])
    cases = [c for c in manifest["cases"] if not only or c["case_id"] in only]
    frozen_cfg = _checked_config(cfg_path, fr)

    def one(c: dict) -> str:
        cid = c["case_id"]
        nrp, orp = rec_dir / f"{cid}.new.json", rec_dir / f"{cid}.old.json"
        if resume and nrp.is_file() and orp.is_file():
            return cid
        codemap = build_codemap(cfg, cid, cache_dir=out_dir / "codemaps")
        nd, ne, nw = run_framework(new_src, frozen_cfg, venv_python, cid, out_dir / "new_runs", time_limit_s,
                                   {"time_limit_mode": "hard", "exploration": exploration})
        od, oe, ow = run_framework(Path(old_src), cfg_path, venv_python, cid, out_dir / "old_runs", time_limit_s, {})
        nr = _score(cfg, labels[cid], nd, ne, codemap, scope, "new", fr["new"]["rules_hash"])
        orr = _score(cfg, labels[cid], od, oe, codemap, scope, "old", fr["old"]["rules_hash"])
        nr["process_wall_s"], orr["process_wall_s"] = round(nw, 2), round(ow, 2)
        write_json(nrp, nr)
        write_json(orp, orr)
        return cid

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for cid in ex.map(one, cases):
            done = sorted(p.name.split(".")[0] for p in rec_dir.glob("*.new.json"))
            write_json(out_dir / "progress.json", {"done": done, "total": len(cases)})
    return summarize31(cfg, out_dir, benchmark_dir)


def summarize31(cfg: Config, out_dir: Path, benchmark_dir: Path, decisions_file: Path | None = None) -> dict:
    """Aggregate the per-case records (and, if given, author/independent decisions) into tier matrices
    per framework and subset, runtime statistics and annotations."""
    from patchwarden.bench.score import add_adjudication

    out_dir = Path(out_dir)
    manifest = read_json(Path(benchmark_dir) / "manifest.json")
    labels = {r["case_id"]: r for r in read_json(Path(benchmark_dir) / "labels.json")["labels"]}
    subset = {c["case_id"]: c["subset"] for c in manifest["cases"]}
    shares = {c["case_id"]: bool(c.get("shares_dev_code")) for c in manifest["cases"]}
    decisions = read_json(decisions_file)["decisions"] if decisions_file else []
    meta = read_json(decisions_file) if decisions_file else {}
    recs: dict[str, dict[str, dict]] = {"new": {}, "old": {}}
    for fw in ("new", "old"):
        for p in sorted((out_dir / "adjudication").glob(f"*.{fw}.json")):
            r = read_json(p)
            r["discovery"] = _discovery_path(out_dir, r)
            r["adjudications"] = []
            for d in decisions:
                if d["case_id"] == r["case_id"] and d.get("framework", "*") in ("*", fw):
                    add_adjudication(r, d.get("adjudicator") or meta.get("adjudicator", "author"),
                                     bool(d.get("independent", meta.get("independent", False))), d["cell"],
                                     d["rationale"], d.get("finding_decisions"), meta.get("date"))
            recs[fw][r["case_id"]] = r
    out: dict = {"schema": EVAL_SCHEMA, "protocol": PROTOCOL_V2, "tool_scope": manifest["tool_scope"],
                 "freeze_record": portable(out_dir / "freeze_record.json"), "cases": len(recs["new"]),
                 "decisions": {"file": portable(decisions_file) if decisions_file else None, "count": len(decisions)}}
    for fw in ("new", "old"):
        rs = recs[fw]
        block = {"all": tier_matrices(list(rs.values()))}
        for s in ("benign_control", "seeded_fault", "natural_out_of_scope"):
            block[s] = tier_matrices([r for c, r in rs.items() if subset.get(c) == s])
        block["in_scope_excluding_dev_shared"] = tier_matrices(
            [r for c, r in rs.items() if subset.get(c) != "natural_out_of_scope" and not shares.get(c)])
        block["v1_cells"] = matrix([r.get("automatic_v1") for r in rs.values()])
        codes: dict[str, int] = {}
        for r in rs.values():
            k = f"{r['automatic']['cell']}:{r['automatic'].get('reason_code')}"
            codes[k] = codes.get(k, 0) + 1
        block["reason_codes"] = dict(sorted(codes.items()))
        walls = [r["runtime"]["wall_s"] for r in rs.values() if r["runtime"].get("wall_s") is not None]
        block["runtime"] = {"runs": len(rs), "wall_s_total": round(sum(walls), 1),
                            "wall_s_max": round(max(walls), 1) if walls else None,
                            "verification_s_total": round(sum(r["runtime"].get("verification_s") or 0 for r in rs.values()), 1),
                            "replay_s_total": round(sum(r["runtime"].get("replay_s") or 0 for r in rs.values()), 1),
                            "overruns": sum(1 for r in rs.values() if (r["runtime"].get("overrun_s") or 0) > 1),
                            "max_overrun_s": max([r["runtime"].get("overrun_s") or 0 for r in rs.values()], default=0),
                            "candidates_completed": sum(((r["runtime"].get("candidates") or {}).get("completed") or 0)
                                                        for r in rs.values()),
                            "candidates_timed_out": sum(((r["runtime"].get("candidates") or {}).get("timed_out") or 0)
                                                        for r in rs.values()),
                            "candidates_not_run": sum(((r["runtime"].get("candidates") or {}).get("not_run") or 0)
                                                      for r in rs.values())}
        fl = {"claimed_findings": 0, "matched_TP": 0, "unmatched": 0, "on_benign": 0}
        for r in rs.values():
            for v in r["automatic"].get("verdicts") or []:
                if v.get("claim") == "finding" or (r["label"]["label"] == "benign" and v.get("automatic") == "FP"):
                    fl["claimed_findings"] += 1
                    if r["label"]["label"] == "benign":
                        fl["on_benign"] += 1
                    elif v.get("automatic") == "TP":
                        fl["matched_TP"] += 1
                    else:
                        fl["unmatched"] += 1
        block["finding_level_automatic"] = fl
        out[fw] = block
    rows = []
    for cid in sorted(recs["new"]):
        n, o = recs["new"][cid], recs["old"].get(cid) or {}
        rows.append({"case_id": cid, "subset": subset.get(cid), "label": labels[cid]["label"],
                     "category": labels[cid].get("category"), "shares_dev_code": shares.get(cid),
                     "new": n["automatic"]["cell"], "new_code": n["automatic"].get("reason_code"),
                     "new_final": n["final"]["cell"], "old": (o.get("automatic") or {}).get("cell"),
                     "old_code": (o.get("automatic") or {}).get("reason_code"), "old_final": (o.get("final") or {}).get("cell"),
                     "new_wall_s": n["runtime"].get("wall_s"), "old_wall_s": (o.get("runtime") or {}).get("wall_s"),
                     "new_checks": (n["automatic"].get("check_breakdown") or {}).get("counts"),
                     "new_rejections": len((n["automatic"].get("check_breakdown") or {}).get("applicability_rejections") or [])})
    out["rows"] = rows
    # root-cause annotations + review sheets
    ann_dir = out_dir / "annotations"
    for cid in sorted(recs["new"]):
        pairs = []
        for fw in ("new", "old"):
            r = recs[fw].get(cid)
            if r:
                dp = resolve(r["discovery"]) if r.get("discovery") else None  # re-rooted at read time
                disc = read_json(dp) if dp and dp.is_file() else None
                pairs.append((r, disc))
        try:
            src = _source_of(cfg, cid).splitlines()
        except Exception:
            src = None
        write_case_annotations(ann_dir, cid, pairs, src)
    name = "phase31_evaluation.json" if not decisions_file else "phase31_evaluation_adjudicated.json"
    write_json(out_dir / name, out)
    out["_path"] = str(out_dir / name)
    return out


# ---------------------------------------------------------------------------------------------
# live exploration ablation
# ---------------------------------------------------------------------------------------------

def _checked_config(cfg_path: str, fr: dict) -> str:
    """The configuration the runs use: the repository file, which must be byte-identical to the frozen copy
    (relative data paths resolve against the configuration file's directory, so the copy itself is kept
    only as a record)."""
    if _sha(Path(cfg_path)) != fr["new"]["config_sha256"]:
        raise RuntimeError(f"{cfg_path} differs from the frozen configuration; refusing to run")
    return str(Path(cfg_path).resolve())


def ablation31(cfg: Config, out_dir: Path, benchmark_dir: Path, venv_python: str, strategies: list[str],
               budget_s: float, cases: list[str], random_seeds: tuple = (0,), workers: int = 2,
               resume: bool = True, cfg_path: str = "patchwarden.toml") -> dict:
    """Every strategy runs LIVE (frozen code, hard budget) on every case; nothing is simulated."""
    out_dir = Path(out_dir)
    fr = read_json(out_dir / "freeze_record.json")
    new_src = Path(fr["new"]["src_copy"])
    frozen_cfg = _checked_config(cfg_path, fr)
    labels = {r["case_id"]: r for r in read_json(Path(benchmark_dir) / "labels.json")["labels"]}
    scope = set(read_json(Path(benchmark_dir) / "manifest.json")["tool_scope"])
    runs = [(cid, s, seed) for cid in cases for s in strategies for seed in (random_seeds if s == "random" else (0,))]
    res_dir = out_dir / "ablation" / "records"
    res_dir.mkdir(parents=True, exist_ok=True)

    def one(job) -> dict:
        cid, s, seed = job
        rp = res_dir / f"{cid}.{s}.{seed}.json"
        if resume and rp.is_file():
            return read_json(rp)
        codemap = build_codemap(cfg, cid, cache_dir=out_dir / "codemaps")
        d, err, wall = run_framework(new_src, frozen_cfg, venv_python, cid, out_dir / "ablation" / "runs" / s,
                                     budget_s, {"time_limit_mode": "hard", "exploration": s, "seed": seed})
        rec = _score(cfg, labels[cid], d, err, codemap, scope, f"new:{s}", fr["new"]["rules_hash"])
        x = (d or {}).get("exploration") or {}
        correct_ids = {v["finding_id"] for v in rec["automatic"].get("verdicts") or []
                       if v.get("automatic") == "TP" and v.get("claim") == "finding"}
        tl = []
        if x.get("file") and Path(x["file"]).is_file():
            tl = read_json(x["file"]).get("timeline") or []
        first_correct = next((e["end_s"] for e in tl if e.get("replay") == "CONFIRMED"
                              and e["candidate_id"] in correct_ids), None)
        false_h = sum(1 for v in rec["automatic"].get("verdicts") or [] if v.get("automatic") == "FP")
        out = {"case_id": cid, "strategy": s, "seed": seed, "budget_s": budget_s, "label": labels[cid]["label"],
               "cell": rec["automatic"]["cell"], "reason_code": rec["automatic"].get("reason_code"),
               "correct_findings": len(correct_ids), "false_hypotheses": false_h,
               "first_confirmed_s": x.get("first_confirmed_violation_s"), "first_correct_s": first_correct,
               "units_checked": x.get("units_checked"), "pool_units": x.get("pool_units"),
               "wall_s": rec["runtime"].get("wall_s"), "verification_s": rec["runtime"].get("verification_s"),
               "replay_s": rec["runtime"].get("replay_s"), "overrun_s": rec["runtime"].get("overrun_s"),
               "candidates": rec["runtime"].get("candidates"), "sequence_checks": rec["runtime"].get("sequence_checks"),
               "error": err, "discovery": (d or {}).get("_path")}
        write_json(rp, out)
        return out

    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(one, runs))
    agg = {}
    for s in strategies:
        rs = [r for r in results if r["strategy"] == s]
        vul = [r for r in rs if r["label"] == "vulnerable"]
        firsts = [r["first_correct_s"] for r in vul if r["first_correct_s"] is not None]
        n_seeds = len(random_seeds) if s == "random" else 1
        agg[s] = {"runs": len(rs), "seeds": n_seeds,
                  "defects_found": round(sum(r["cell"] == "TP" for r in vul) / n_seeds, 2),
                  "vulnerable_cases": len(vul) // n_seeds,
                  "false_hypotheses": round(sum(r["false_hypotheses"] for r in rs) / n_seeds, 2),
                  "benign_tn": round(sum(r["cell"] == "TN" for r in rs if r["label"] == "benign") / n_seeds, 2),
                  "mean_time_to_first_correct_s": round(sum(firsts) / len(firsts), 2) if firsts else None,
                  "units_checked": round(sum(r["units_checked"] or 0 for r in rs) / n_seeds, 1),
                  "verification_s": round(sum(r["verification_s"] or 0 for r in rs) / n_seeds, 1),
                  "replay_s": round(sum(r["replay_s"] or 0 for r in rs) / n_seeds, 1),
                  "candidates_timed_out": round(sum(((r["candidates"] or {}).get("timed_out") or 0) for r in rs) / n_seeds, 1),
                  "candidates_completed": round(sum(((r["candidates"] or {}).get("completed") or 0) for r in rs) / n_seeds, 1),
                  "max_overrun_s": max([r["overrun_s"] or 0 for r in rs], default=0),
                  "errors": sum(1 for r in rs if r["error"])}
    out = {"schema": ABLATION_SCHEMA, "budget_s": budget_s, "strategies": strategies, "random_seeds": list(random_seeds),
           "cases": cases, "rules_hash": fr["new"]["rules_hash"], "aggregate": agg, "runs": results,
           "note": "every number is from a live run of the frozen implementation under the same hard per-contract "
                   "budget; no cost simulation"}
    write_json(out_dir / "ablation" / "ablation31.json", out)
    return out
