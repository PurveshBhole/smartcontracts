"""Phase 3.1 audit (post-run, evaluation-side only; the frozen detector is not involved).

* ``completeness31``  every expected (case, framework) evaluation run and every expected
                      (case, strategy, seed) ablation run is accounted for: completed, hard-limit timed out,
                      failed (with its error) or missing. Nothing is silently dropped.
* ``metrics31``       per framework, tier (automatic / author-adjudicated / independently validated) and
                      subset (benign controls, seeded faults, natural out-of-scope, and the eligible
                      combinations): the six cells, precision, recall, F1 (decided cells), supported
                      coverage, unknown rate, runtime and time to the first independently confirmed
                      violation; old -> new transitions on matching cases. Confirmed violations of
                      *unresolved* hypotheses are counted apart and never as findings.
* ``export31``        a portable export: copies of the summary-level artifacts with every embedded absolute
                      repository path made repository-relative, plus an export manifest (sha256 of source
                      and copy). Raw execution evidence is never rewritten.
"""

from __future__ import annotations

import hashlib
import json
import statistics
from pathlib import Path

from patchwarden.bench.findings import FINDING_CONCLUSIONS, HYPOTHESIS_CONCLUSIONS
from patchwarden.bench.score import CELLS, add_adjudication, matrix
from patchwarden.util.jsonio import read_json, write_json
from patchwarden.util.paths import portable, portable_json, resolve

SUBSETS = {
    "benign_controls": lambda s: s == "benign_control",
    "seeded_faults": lambda s: s == "seeded_fault",
    "natural_out_of_scope": lambda s: s == "natural_out_of_scope",
    "in_scope_combined": lambda s: s in ("benign_control", "seeded_fault"),
    "all": lambda s: True,
}


def _sha(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def _load_disc(rec: dict, out_dir: Path) -> dict | None:
    ref = rec.get("discovery")
    if not ref:  # records written before the _path fix: resolve through the run markers
        runs = {"new": "new_runs", "old": "old_runs"}.get(rec.get("framework"))
        marks = sorted((Path(out_dir) / runs).glob(f"{rec['case_id']}.*.path")) if runs else []
        ref = marks[-1].read_text().strip() if marks else None
    p = resolve(ref)
    if p is None or not p.is_file():
        return None
    d = read_json(p)
    d["_resolved_path"] = str(p)
    return d


# ---------------------------------------------------------------------------------------------
# completeness
# ---------------------------------------------------------------------------------------------

def _run_status(rec: dict | None, disc: dict | None) -> tuple[str, str | None]:
    if rec is None:
        return "missing", "no record was written"
    if disc is None:
        err = ((rec.get("evidence") or {}).get("run") or {}).get("error")
        return "failed", (err or (rec.get("automatic") or {}).get("reason") or "no discovery output")[:300]
    b = (disc.get("summary") or {}).get("budget") or {}
    c = b.get("candidates") or {}
    if (c.get("timed_out") or 0) or (c.get("not_run") or 0):
        return "timed_out", (f"hard limit reached: {c.get('timed_out', 0)} candidate(s) timed out, "
                             f"{c.get('not_run', 0)} not run") if b.get("mode") == "hard" else \
            "soft limit reached: candidates were not run"
    if any(r.get("skipped_reason") for r in disc.get("records") or []):
        return "timed_out", "soft time limit reached before some candidates"
    return "completed", None


def completeness31(out_dir: Path, benchmark_dir: Path) -> dict:
    out_dir = Path(out_dir)
    manifest = read_json(Path(benchmark_dir) / "manifest.json")
    fr = read_json(out_dir / "freeze_record.json")
    cases = [c["case_id"] for c in manifest["cases"]]
    ev = []
    for cid in cases:
        for fw in ("new", "old"):
            p = out_dir / "adjudication" / f"{cid}.{fw}.json"
            rec = read_json(p) if p.is_file() else None
            disc = _load_disc(rec, out_dir) if rec else None
            st, why = _run_status(rec, disc)
            ev.append({"case_id": cid, "framework": fw, "status": st, "detail": why,
                       "cell": (rec or {}).get("automatic", {}).get("cell"),
                       "wall_s": ((disc or {}).get("summary") or {}).get("runtime_s", {}).get("total")})
    st = fr["settings"]
    in_scope = [c["case_id"] for c in manifest["cases"] if c["subset"] != "natural_out_of_scope"]
    ab = []
    for cid in in_scope:
        for s in st["ablation_strategies"]:
            for seed in (st["random_seeds"] if s == "random" else [0]):
                p = out_dir / "ablation" / "records" / f"{cid}.{s}.{seed}.json"
                r = read_json(p) if p.is_file() else None
                if r is None:
                    status, why = "missing", "no record was written"
                elif r.get("error"):
                    status, why = "failed", r["error"][:300]
                elif ((r.get("candidates") or {}).get("timed_out") or 0) or ((r.get("candidates") or {}).get("not_run") or 0):
                    status, why = "timed_out", "hard budget reached before every candidate completed"
                else:
                    status, why = "completed", None
                ab.append({"case_id": cid, "strategy": s, "seed": seed, "status": status, "detail": why,
                           "cell": (r or {}).get("cell")})

    def count(rows):
        out = {}
        for r in rows:
            out[r["status"]] = out.get(r["status"], 0) + 1
        return out
    res = {"schema": "patchwarden.completeness/1", "evaluation": {"expected": len(cases) * 2, "by_status": count(ev),
                                                              "runs": ev},
           "ablation": {"expected": len(ab), "by_status": count(ab), "runs": ab},
           "complete": not any(r["status"] == "missing" for r in ev + ab)}
    write_json(out_dir / "completeness.json", res)
    return res


# ---------------------------------------------------------------------------------------------
# metrics
# ---------------------------------------------------------------------------------------------

def _independently_confirmed(replays: list[dict] | None, sequence: list | None = None) -> bool:
    """True if a replay attempt (of ``sequence``, when given) was confirmed by Foundry AND reproduced on the
    independent local Anvil node. Foundry confirmation alone is not enough."""
    for r in replays or []:
        if sequence is not None and list(r.get("sequence") or []) != list(sequence):
            continue
        if (r.get("confirmation") or {}).get("status") == "CONFIRMED" and r.get("anvil_status") == "reproduced":
            return True
    return False


def _confirmed_times(rec: dict, disc: dict | None) -> dict:
    """Seconds from run start to the first violation confirmed by the Foundry replay AND the independent
    Anvil reproduction of the same sequence, for (a) any claimed finding and (b) a root-cause-matched (TP)
    finding. Violations of unresolved hypotheses are not findings and are ignored; Foundry-confirmed events
    without an Anvil reproduction are counted apart (``confirmed_without_anvil``) and never timed."""
    out = {"first_confirmed_finding_s": None, "first_correct_finding_s": None, "hypotheses_confirmed": 0,
           "confirmed_without_anvil": 0}
    if not disc:
        return out
    recs = disc.get("records") or []
    claimed = {r["candidate_id"] for r in recs if r.get("conclusion") in FINDING_CONCLUSIONS}
    replays = {r["candidate_id"]: ((r.get("replay") or {}).get("records") or []) for r in recs}
    out["hypotheses_confirmed"] = sum(1 for r in recs if r.get("conclusion") in HYPOTHESIS_CONCLUSIONS)
    correct = {v["finding_id"] for v in (rec.get("automatic") or {}).get("verdicts") or []
               if v.get("automatic") == "TP" and v.get("claim") == "finding"}
    x = disc.get("exploration") or {}
    if x.get("file"):
        p = resolve(x["file"])
        tl = read_json(p).get("timeline") if p and p.is_file() else []
        for e in tl or []:
            if e.get("replay") == "CONFIRMED" and e["candidate_id"] in claimed:
                if not _independently_confirmed(replays.get(e["candidate_id"]), e.get("sequence")):
                    out["confirmed_without_anvil"] += 1
                    continue
                out["first_confirmed_finding_s"] = out["first_confirmed_finding_s"] or e["end_s"]
                if e["candidate_id"] in correct and out["first_correct_finding_s"] is None:
                    out["first_correct_finding_s"] = e["end_s"]
        out["clock"] = "exploration timeline (from run start, includes analysis)"
        return out
    rt = (disc.get("summary") or {}).get("runtime_s") or {}
    t = (rt.get("analysis") or 0) + (rt.get("inference_and_ranking") or 0)
    for r in recs:  # exhaustive runs check candidates in record order
        if not r.get("checked") and not r.get("verification"):
            continue
        t += ((r.get("runtime") or {}).get("verification_s") or 0) + ((r.get("runtime") or {}).get("replay_s") or 0)
        if r["candidate_id"] in claimed and (r.get("replay") or {}).get("status") == "CONFIRMED":
            if not _independently_confirmed(replays.get(r["candidate_id"])):
                out["confirmed_without_anvil"] += 1
                continue
            out["first_confirmed_finding_s"] = out["first_confirmed_finding_s"] or round(t, 2)
            if r["candidate_id"] in correct and out["first_correct_finding_s"] is None:
                out["first_correct_finding_s"] = round(t, 2)
    out["clock"] = "cumulative analysis + per-candidate verification and replay time (exhaustive order)"
    return out


def _stats(xs: list[float]) -> dict:
    xs = [x for x in xs if x is not None]
    if not xs:
        return {"n": 0, "mean": None, "median": None, "max": None, "total": 0}
    return {"n": len(xs), "mean": round(statistics.mean(xs), 2), "median": round(statistics.median(xs), 2),
            "max": round(max(xs), 2), "total": round(sum(xs), 2)}


def _with_rates(m: dict) -> dict:
    n = m["n"] or 0
    return dict(m, unknown_rate=round(m["cells"]["UNKNOWN"] / n, 4) if n else None,
                unsupported_rate=round(m["cells"]["UNSUPPORTED"] / n, 4) if n else None)


def metrics31(out_dir: Path, benchmark_dir: Path, decisions_file: Path | None = None) -> dict:
    out_dir = Path(out_dir)
    manifest = read_json(Path(benchmark_dir) / "manifest.json")
    subset = {c["case_id"]: c["subset"] for c in manifest["cases"]}
    shares = {c["case_id"]: bool(c.get("shares_dev_code")) for c in manifest["cases"]}
    meta = read_json(decisions_file) if decisions_file else {}
    decisions = meta.get("decisions") or []
    recs: dict[str, dict[str, dict]] = {"new": {}, "old": {}}
    discs: dict[str, dict[str, dict | None]] = {"new": {}, "old": {}}
    for fw in ("new", "old"):
        for p in sorted((out_dir / "adjudication").glob(f"*.{fw}.json")):
            r = read_json(p)
            r["adjudications"] = []
            for d in decisions:
                if d["case_id"] == r["case_id"] and d.get("framework", "*") in ("*", fw):
                    add_adjudication(r, d.get("adjudicator") or meta.get("adjudicator", "author"),
                                     bool(d.get("independent", meta.get("independent", False))), d["cell"],
                                     d["rationale"], d.get("finding_decisions"), meta.get("date"))
            recs[fw][r["case_id"]] = r
            discs[fw][r["case_id"]] = _load_disc(r, out_dir)

    def author_cell(r: dict) -> str:
        auth = [a for a in r.get("adjudications") or [] if not a.get("independent")]
        return auth[-1]["cell"] if auth else r["automatic"]["cell"]

    def independent_cell(r: dict) -> str | None:
        ind = {a["cell"] for a in r.get("adjudications") or [] if a.get("independent")}
        return None if not ind else (ind.pop() if len(ind) == 1 else "UNKNOWN")

    res: dict = {"schema": "patchwarden.phase31_metrics/1", "decisions": {"file": portable(decisions_file) if decisions_file
                                                                      else None, "count": len(decisions),
                                                                      "independent": any(d.get("independent")
                                                                                         for d in decisions)},
                 "definitions": {
                     "precision/recall/F1": "over decided cells only (TP, FP, FN, TN)",
                     "supported": "(n - UNSUPPORTED) / n", "coverage_decided": "decided / n",
                     "unknown_rate": "UNKNOWN / n",
                     "independently_confirmed_violation": "replayed on Foundry AND reproduced on an independent "
                                                          "local Anvil node (not a human review)",
                     "hypotheses": "confirmed violations of unresolved hypotheses: never counted as findings"}}
    for fw in ("new", "old"):
        block = {}
        for name, pred in SUBSETS.items():
            ids = [c for c in recs[fw] if pred(subset.get(c))]
            auto = _with_rates(matrix([recs[fw][c]["automatic"]["cell"] for c in ids]))
            excluded = [c for c in ids if author_cell(recs[fw][c]) == "LABEL_INVALID"]
            author = _with_rates(matrix([author_cell(recs[fw][c]) for c in ids if c not in excluded]))
            ind_ids = [c for c in ids if independent_cell(recs[fw][c]) is not None]
            indep = _with_rates(matrix([independent_cell(recs[fw][c]) for c in ind_ids]))
            times = [_confirmed_times(recs[fw][c], discs[fw][c]) for c in ids]
            walls = [((discs[fw][c] or {}).get("summary") or {}).get("runtime_s", {}).get("total") for c in ids]
            ver = [((discs[fw][c] or {}).get("summary") or {}).get("runtime_s", {}).get("verification") for c in ids]
            rep = [((discs[fw][c] or {}).get("summary") or {}).get("runtime_s", {}).get("replay") for c in ids]
            over = [((discs[fw][c] or {}).get("summary") or {}).get("budget", {}).get("overrun_s") for c in ids]
            limit = read_json(out_dir / "freeze_record.json")["settings"]["time_limit_s"]
            pw = [recs[fw][c].get("process_wall_s") for c in ids]
            block_runtime_process = {"process_wall_incl_failed": _stats(pw),
                                     "runs_over_nominal_limit": sorted(c for c in ids
                                                                       if (recs[fw][c].get("process_wall_s") or 0) > limit + 30),
                                     "failed_runs": sorted(c for c in ids if discs[fw][c] is None)}
            block[name] = {"cases": len(ids), "automatic": auto,
                           "process_runtime_s": block_runtime_process,
                           "author_adjudicated": dict(author, label_invalid_excluded=excluded),
                           "independently_validated": dict(indep, validated=len(ind_ids), pending=len(ids) - len(ind_ids)),
                           "runtime_s": {"wall": _stats(walls), "verification": _stats(ver), "replay": _stats(rep),
                                         "runs_over_limit_by_1s": sum(1 for c in ids if _overrun(discs[fw][c]) > 1),
                                         "max_overrun_s": max([_overrun(discs[fw][c]) for c in ids], default=0)},
                           "time_to_first_confirmed_finding_s": _stats([t["first_confirmed_finding_s"] for t in times]),
                           "time_to_first_correct_finding_s": _stats([t["first_correct_finding_s"] for t in times]),
                           "confirmed_unresolved_hypotheses": sum(t["hypotheses_confirmed"] for t in times),
                           "foundry_confirmed_without_anvil_reproduction": sum(t["confirmed_without_anvil"]
                                                                               for t in times)}
        sub = [c for c in recs[fw] if subset.get(c) != "natural_out_of_scope" and not shares.get(c)]
        block["in_scope_excluding_dev_shared"] = {
            "cases": len(sub), "automatic": _with_rates(matrix([recs[fw][c]["automatic"]["cell"] for c in sub])),
            "author_adjudicated": _with_rates(matrix([author_cell(recs[fw][c]) for c in sub
                                                     if author_cell(recs[fw][c]) != "LABEL_INVALID"]))}
        fl = {"claimed_findings": 0, "automatic_TP": 0, "on_benign_automatic_FP": 0, "unmatched_on_vulnerable": 0,
              "author_decisions": {}}
        for c, r in recs[fw].items():
            fdec = {}
            for a in r.get("adjudications") or []:
                if not a.get("independent"):
                    fdec.update(a.get("finding_decisions") or {})
            for v in r["automatic"].get("verdicts") or []:
                is_claim = v.get("claim") == "finding" or (r["label"]["label"] == "benign" and v.get("automatic") == "FP")
                if not is_claim:
                    continue
                fl["claimed_findings"] += 1
                if r["label"]["label"] == "benign":
                    fl["on_benign_automatic_FP"] += 1
                elif v.get("automatic") == "TP":
                    fl["automatic_TP"] += 1
                else:
                    fl["unmatched_on_vulnerable"] += 1
                d = fdec.get(v.get("finding_id"))
                if d:
                    fl["author_decisions"][d] = fl["author_decisions"].get(d, 0) + 1
        tp_a, fp_a = fl["author_decisions"].get("TP", 0), fl["author_decisions"].get("FP", 0)
        ud = fl["author_decisions"].get("UNLABELED_DEFECT", 0)
        # finding-level precision: a finding is correct if it is the labeled defect (TP) or a real defect the
        # label does not cover (UNLABELED_DEFECT); undecided findings are excluded
        fl["author_finding_precision"] = round((tp_a + ud) / (tp_a + ud + fp_a), 4) if tp_a + ud + fp_a else None
        fl["undecided_findings"] = fl["claimed_findings"] - (tp_a + ud + fp_a)
        block["finding_level"] = fl
        res[fw] = block
    # matching cases: old -> new transitions (automatic and author tiers)
    common = sorted(set(recs["new"]) & set(recs["old"]))
    trans: dict[str, dict] = {}
    for tier in ("automatic", "author_adjudicated"):
        t: dict[str, dict] = {}
        for c in common:
            o = recs["old"][c]["automatic"]["cell"] if tier == "automatic" else author_cell(recs["old"][c])
            n = recs["new"][c]["automatic"]["cell"] if tier == "automatic" else author_cell(recs["new"][c])
            key = f"{o} -> {n}"
            t.setdefault(subset.get(c), {}).setdefault(key, []).append(c)
        trans[tier] = t
    res["matching_cases"] = {"cases": len(common), "transitions": trans}
    res["rows"] = [{"case_id": c, "subset": subset.get(c), "shares_dev_code": shares.get(c),
                    "label": recs["new"][c]["label"]["label"], "category": recs["new"][c]["label"].get("category"),
                    **{f"{fw}_{k}": v for fw in ("new", "old") if c in recs[fw]
                       for k, v in (("cell", recs[fw][c]["automatic"]["cell"]),
                                    ("code", recs[fw][c]["automatic"].get("reason_code")),
                                    ("author", author_cell(recs[fw][c])),
                                    ("wall_s", ((discs[fw][c] or {}).get("summary") or {}).get("runtime_s", {}).get("total")),
                                    ("first_confirmed_s", _confirmed_times(recs[fw][c], discs[fw][c])["first_confirmed_finding_s"]))}}
                   for c in sorted(recs["new"])]
    if (out_dir / "ablation" / "records").is_dir():
        res["ablation_independent_confirmation"] = ablation_confirmation(out_dir)
    name = "phase31_metrics.json"
    write_json(out_dir / name, res)
    return res


def _ablation_discovery(out_dir: Path, rec: dict) -> Path | None:
    """The discovery.json of an ablation record. Records written before the ``_path`` fix are resolved
    through their run marker (``ablation/runs/<strategy>/<case>.<tag>.path``, tagged as in ``run_framework``)."""
    ref = rec.get("discovery")
    if not ref:
        kw = {"time_limit_mode": "hard", "exploration": rec.get("strategy"), "seed": rec.get("seed")}
        tag = hashlib.sha1(json.dumps([rec.get("case_id"), kw], sort_keys=True).encode()).hexdigest()[:10]
        mk = Path(out_dir) / "ablation" / "runs" / str(rec.get("strategy")) / f"{rec.get('case_id')}.{tag}.path"
        ref = mk.read_text().strip() if mk.is_file() else None
    p = resolve(ref) if ref else None
    return p if p is not None and p.is_file() else None


def ablation_confirmation(out_dir: Path) -> dict:
    """For every live ablation run, check that each Foundry-CONFIRMED exploration event also has an Anvil
    reproduction of the same sequence. The driver computed the ablation records' times from Foundry
    confirmation alone; when no event lacks the Anvil reproduction, they are also times to an independently
    confirmed violation."""
    out_dir = Path(out_dir)
    runs, found, events, missing, lacking = 0, 0, 0, [], []
    for p in sorted((out_dir / "ablation" / "records").glob("*.json")):
        rec = read_json(p)
        runs += 1
        dp = _ablation_discovery(out_dir, rec)
        if dp is None:
            missing.append(p.stem)
            continue
        found += 1
        disc = read_json(dp)
        replays = {r["candidate_id"]: ((r.get("replay") or {}).get("records") or [])
                   for r in disc.get("records") or []}
        x = disc.get("exploration") or {}
        xp = resolve(x["file"]) if x.get("file") else None
        tl = (read_json(xp).get("timeline") or []) if xp is not None and xp.is_file() else []
        for e in tl:
            if e.get("replay") == "CONFIRMED":
                events += 1
                if not _independently_confirmed(replays.get(e["candidate_id"]), e.get("sequence")):
                    lacking.append(f"{p.stem}:{e['candidate_id']}")
    return {"runs": runs, "discovery_found": found, "discovery_missing": missing,
            "foundry_confirmed_events": events, "events_without_anvil_reproduction": len(lacking),
            "events_lacking": lacking[:50],
            "record_times_are_independently_confirmed": found == runs and not lacking}


def _overrun(disc: dict | None) -> float:
    return float((((disc or {}).get("summary") or {}).get("budget") or {}).get("overrun_s") or 0)


# ---------------------------------------------------------------------------------------------
# portable export
# ---------------------------------------------------------------------------------------------

EXPORT_FILES = ["freeze_record.json", "environment_manifest.json", "post_freeze_changes.json", "completeness.json",
                "phase31_evaluation.json", "phase31_evaluation_adjudicated.json", "phase31_metrics.json",
                "adjudication_decisions.json", "ablation/ablation31.json"]


def export31(out_dir: Path) -> dict:
    """Portable copies of the summary-level artifacts (and of every adjudication record) under
    ``<out>/export/``, with repository-relative references. Sources are untouched."""
    out_dir = Path(out_dir)
    ex = out_dir / "export"
    entries = []
    sources = [out_dir / f for f in EXPORT_FILES if (out_dir / f).is_file()]
    sources += sorted((out_dir / "adjudication").glob("*.json"))
    sources += sorted((out_dir / "ablation" / "records").glob("*.json"))
    for src in sources:
        rel = src.relative_to(out_dir)
        dst = ex / rel
        data = read_json(src)
        write_json(dst, portable_json(data))
        entries.append({"source": f"results/phase3_1/{rel.as_posix()}", "export": f"results/phase3_1/export/{rel.as_posix()}",
                        "source_sha256": _sha(src), "export_sha256": _sha(dst)})
    man = {"schema": "patchwarden.portable_export/1",
           "rule": "every string value that is an absolute path under the original repository root "
                   "(/home/user/patchwarden) is replaced by the repository-relative path; nothing else changes. "
                   "Raw evidence (discovery.json, witnesses, replays, run logs) is not exported or rewritten: "
                   "patchwarden.util.paths.resolve() re-roots its recorded absolute paths at read time.",
           "files": entries}
    write_json(ex / "export_manifest.json", man)
    return {"exported": len(entries), "manifest": str(ex / "export_manifest.json")}


def verify_export(out_dir: Path) -> dict:
    """Recompute every hash in the export manifest; report mismatches and leftover absolute paths."""
    out_dir = Path(out_dir)
    man = read_json(out_dir / "export" / "export_manifest.json")
    root = out_dir.parent.parent
    bad, leftovers = [], []
    for e in man["files"]:
        s, d = root / e["source"], root / e["export"]
        if not s.is_file() or _sha(s) != e["source_sha256"] or not d.is_file() or _sha(d) != e["export_sha256"]:
            bad.append(e["export"])
        elif "/home/user/patchwarden" in d.read_text():
            leftovers.append(e["export"])
    return {"files": len(man["files"]), "hash_mismatches": bad, "absolute_paths_left": leftovers}


CELLS_ORDER = CELLS
