"""Discovery pipeline (Phase 2): blind view -> Slither facts -> Semantic Dependency Graph ->
deterministic property inference -> prioritization -> Phase 1.1 Halmos verification, witness
extraction and Foundry/Anvil replay (reused unchanged) -> strict classification -> research output.

Outputs (``results/runs/<run_id>/`` or ``--output``):

  sdg.json            the Semantic Dependency Graph
  candidates.json     every candidate (proposed and rejected) with evidence, assumptions,
                      applicability conditions and the generated property spec
  ranking.json        semantic and baseline rankings with per-feature scores
  results/<id>.json   full Phase 1.1 property result per checked candidate
  replays/<id>.json   full replay records per violated candidate
  discovery.json      one research-ready record per candidate (verification status, refined
                      status, witness, replay result, provenance, conclusion and reason,
                      runtimes) and a summary

Validation reviews (explicit validation evidence for candidate properties) can be supplied with
``reviews``; they change only the provenance/conclusion, never the verification.
"""

from __future__ import annotations

import functools

import time
from pathlib import Path

from patchwarden.analysis.sdg import build_sdg, write_sdg
from patchwarden.config import Config
from patchwarden.datasets.registry import resolve_task
from patchwarden.discovery.conclude import CONCLUSIONS, conclude, refinement, verification_status
from patchwarden.discovery.infer import CANDIDATE_SCHEMA, CHECKABLE, PROPOSED, UNRESOLVED, infer_candidates
from patchwarden.discovery.prioritize import STRATEGIES, prioritize
from patchwarden.errors import PatchWardenError
from patchwarden.logging_utils import add_jsonl_handler, get_logger, remove_handler
from patchwarden.properties.model import Property, Validation
from patchwarden.provenance import provenance
from patchwarden.symbolic import classify as C
from patchwarden.util.jsonio import read_json, write_json

log = get_logger("discovery")
DISCOVERY_SCHEMA = "patchwarden.discovery/1"
REVIEWS_SCHEMA = "patchwarden.reviews/1"
MAX_REPLAY_ATTEMPTS = 3  # violating sequences replayed per candidate (shortest first) until one confirms
CONFIRMED_CONCLUSIONS = {"confirmed_violation_inferred_hypothesis", "confirmed_violation_unreviewed_user_property",
                         "confirmed_violation_unresolved_hypothesis",
                         "confirmed_violation_label_hypothesis", "confirmed_violation_rejected_property",
                         "confirmed_security_finding"}


# ---------------------------------------------------------------------------------------------
# validation reviews
# ---------------------------------------------------------------------------------------------

def load_reviews(path: str | Path | None) -> list[dict]:
    if not path:
        return []
    data = read_json(path)
    if data.get("schema") != REVIEWS_SCHEMA:
        raise PatchWardenError(f"{path}: not a reviews file (schema {data.get('schema')!r}, expected {REVIEWS_SCHEMA})")
    out = []
    for r in data.get("reviews", []):
        Validation.model_validate(r["validation"])  # explicit evidence is enforced here
        out.append(r)
    return out


def _review_view(obj: dict) -> dict:
    cid = obj.get("id") or obj.get("candidate_id")
    return {"id": cid, "candidate_id": cid, "contract": obj.get("contract"), "family": obj.get("family"),
            "template": obj.get("template"),
            "relation": obj.get("relation"), "functions": obj.get("functions"), "variables": obj.get("variables")}


def review_for(obj: dict, reviews: list[dict]) -> dict | None:
    """First review whose ``match`` fields (any of id/candidate_id, family, template, relation,
    functions, variables) all equal those of the candidate or discovery record."""
    view = _review_view(obj)
    params = (obj.get("property") or {}).get("params") or {}
    for r in reviews:
        m = r.get("match", {})
        if m and all((all(params.get(pk) == pv for pk, pv in v.items()) if k == "params" else view.get(k) == v)
                     for k, v in m.items()):
            return r
    return None


# ---------------------------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------------------------

def _safe(s: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in s)[:100]


def _sequence_summary(sc: dict) -> dict:
    cl = sc.get("classification") or {}
    return {"check_id": sc.get("check_id"), "sequence": sc.get("sequence"), "status": cl.get("status"),
            "main": cl.get("main_exitcode_name"), "reason": (cl.get("reason") or "")[:240],
            "covers": {c["id"]: c["status"] for c in cl.get("covers", [])},
            "halmos_s": (sc.get("halmos") or {}).get("duration_s"), "witness_file": sc.get("witness_file"),
            "budget": sc.get("budget")}


@functools.lru_cache(maxsize=1)
def rules_hash() -> str:
    """Content hash of the code that infers, compiles, verifies and classifies properties; recorded in
    every run so results can be tied to frozen rules (e.g. before an external validation set).

    Computed once per process (Phase 3): the hash must describe the code actually loaded, so a source
    edit made while a long evaluation is running cannot relabel the records that follow it."""
    import hashlib

    root = Path(__file__).resolve().parent.parent
    rule_files = [root / "discovery" / n for n in ("infer.py", "prioritize.py", "conclude.py", "run.py")]
    parts = sorted([*rule_files, *(root / "analysis").glob("*.py"),
                    *(root / "properties").glob("*.py"), *(root / "symbolic").glob("*.py"),
                    *(root / "replay").glob("*.py")])
    h = hashlib.sha256()
    for f in parts:
        h.update(f.relative_to(root).as_posix().encode())
        h.update(f.read_bytes())
    return h.hexdigest()[:16]


TIME_LIMIT_MODES = ("hard", "soft")


def run_discovery(cfg: Config, task_ref: str, mode: str = "blind", strategy: str = "semantic",
                  budget: int | None = None, file: str | None = None, contract_name: str | None = None,
                  out_dir: Path | None = None, replay: bool = True, reviews_file: str | None = None,
                  seed: int = 0, time_limit_s: float | None = None, time_limit_mode: str = "hard",
                  exploration: str | None = None, exploration_depth: int | None = None) -> dict:
    """Discovery run on one contract.

    ``time_limit_s`` with ``time_limit_mode="hard"`` (Phase 3.1 default) is a hard per-contract wall-clock
    limit for the whole run: every subprocess (Halmos, forge build/test, replays) is capped at the time
    remaining and nothing starts after it (``patchwarden.util.budget``). ``"soft"`` reproduces the Phase 2.1-3
    behaviour (only *new* candidates are refused once the measured verification + replay time exceeds
    the limit). ``exploration`` selects the Phase 3.1 sequence-level exploration engine
    (:mod:`patchwarden.discovery.explore`) with that strategy instead of exhaustive per-candidate checking."""
    from patchwarden.util import budget as _budget

    if time_limit_mode not in TIME_LIMIT_MODES:
        raise PatchWardenError(f"unknown time limit mode {time_limit_mode!r} (choose from {TIME_LIMIT_MODES})")
    bud = _budget.Budget(time_limit_s) if (time_limit_s is not None and time_limit_mode == "hard") else None
    with _budget.activate(bud):
        return _run_discovery(cfg, task_ref, mode, strategy, budget, file, contract_name, out_dir, replay,
                              reviews_file, seed, time_limit_s, time_limit_mode, bud, exploration,
                              exploration_depth)


def _run_discovery(cfg: Config, task_ref: str, mode: str, strategy: str, budget: int | None, file: str | None,
                   contract_name: str | None, out_dir: Path | None, replay: bool, reviews_file: str | None,
                   seed: int, time_limit_s: float | None, time_limit_mode: str, bud,
                   exploration: str | None, exploration_depth: int | None) -> dict:
    from patchwarden.util import budget as _budget
    from patchwarden.pipeline import (
        RunContext,
        _detector_source_map,
        _entry_name,
        _open_view,
        select_target,
        _replay_all,
        _target_spec,
        slither_analyze,
    )
    from patchwarden.symbolic.detect import Detector

    if strategy not in STRATEGIES:
        raise PatchWardenError(f"unknown prioritization strategy {strategy!r} (choose from {STRATEGIES})")
    t_start = time.time()
    t_mono = bud.start if bud is not None else time.monotonic()
    rc = RunContext.create(cfg, "discover", out_dir)
    handler = add_jsonl_handler(rc.run_dir / "run.log.jsonl")
    try:
        reviews = load_reviews(reviews_file)
        task_dir = resolve_task(cfg, task_ref)
        view = _open_view(cfg, task_dir, mode)
        t0 = time.time()
        record, facts = slither_analyze(cfg, view, file)
        if record.get("status") != "OK":
            raise PatchWardenError(f"analysis failed: {record.get('status')}")
        contract, selection = select_target(facts, view, contract_name)
        analysis_s = time.time() - t0

        t0 = time.time()
        sdg = build_sdg(contract)
        write_sdg(sdg, rc.run_dir / "sdg.json")
        cands = infer_candidates(contract, sdg)
        rankings = prioritize(cands, sdg, contract, seed=seed)
        inference_s = time.time() - t0
        write_json(rc.run_dir / "candidates.json", {"schema": CANDIDATE_SCHEMA + "-set", "contract": contract.name,
                                                    "candidates": [c.as_dict() for c in cands]})
        write_json(rc.run_dir / "ranking.json", {"selected_strategy": strategy, **rankings})
        log.info("discover %s: %d candidates (%d applicable, %d unresolved)", view.task_id, len(cands),
                 sum(c.status == PROPOSED for c in cands), sum(c.status == UNRESOLVED for c in cands))

        order = [r["candidate_id"] for r in rankings[strategy]]
        to_check = order if budget is None else order[:budget]
        rank_of = {s: {r["candidate_id"]: r for r in rankings[s]} for s in STRATEGIES}
        spent = 0.0  # verification + replay seconds, for the time limit
        by_id = {c.id: c for c in cands}

        src_map = _detector_source_map(view)
        spec = _target_spec(view, contract)
        target_file = "Target.sol" if view.task.detector_source.location == "task_dir" else _entry_name(view)
        det = Detector(cfg, rc.run_dir / "workspace", src_map, spec, target_file, task_id=view.task_id, mode=mode)
        witness_dir = rc.run_dir / "witnesses"
        witness_dir.mkdir(exist_ok=True)

        records: list[dict] = []
        verify_total = replay_total = 0.0
        checked = set(to_check)
        ordered = [by_id[i] for i in order] + [c for c in cands if c.status not in CHECKABLE]
        xres: dict = {}
        xprops: dict = {}
        exploration_rec = None
        if exploration:
            exploration_rec, xres, xprops = _run_exploration(
                cfg, view, task_dir, contract, sdg, rankings, by_id, to_check, reviews, det, witness_dir, rc,
                exploration, exploration_depth, seed, replay, bud, t_mono)
        for cand in ordered:
            cd = dict(cand.as_dict(), contract=contract.name)
            rev = review_for(cd, reviews)
            rec: dict = {"candidate_id": cand.id, "contract": contract.name, "family": cand.family,
                         "template": cand.template,
                         "relation": cand.relation, "title": cand.title, "candidate_status": cand.status,
                         "functions": cand.functions, "variables": cand.variables,
                         "security_relevant": cand.security_relevant, "rationale": cand.rationale,
                         "rejection_reason": cand.rejection_reason,
                         "applicability_status": cand.applicability_status,
                         "applicability_reason": cand.applicability_reason,
                         "rank": {s: (rank_of[s].get(cand.id) or {}).get("rank") for s in STRATEGIES},
                         "priority": {s: rank_of[s].get(cand.id) for s in STRATEGIES},
                         "applicability": cand.applicability, "evidence": cand.evidence,
                         "assumptions": cand.assumptions, "property": cand.property,
                         "review": rev, "checked": cand.id in checked}
            result = None
            replay_status, replays, refined, refine_reason, ref = None, [], None, None, None
            runtime = {"verification_s": None, "halmos_s": None, "replay_s": None}
            provenance_rec = None
            if bud is not None:  # hard: nothing starts once the per-contract limit is (nearly) reached
                over_time = bud.exhausted(_budget.MIN_START_S)
            else:  # soft (Phase 2.1-3): refuse new candidates once measured time exceeds the limit
                over_time = time_limit_s is not None and spent >= time_limit_s
            rec["budget_status"] = None
            if exploration and cand.status in CHECKABLE and cand.id in checked:
                xr = xres.get(cand.id)
                if xr is None or not xr["started"]:
                    rec["checked"] = False
                    rec["budget_status"] = "not_run"
                    rec["skipped_reason"] = (f"exploration ({exploration}): no sequence of this candidate was checked "
                                             "before the hard time limit" if bud is not None else
                                             f"exploration ({exploration}): no sequence of this candidate was checked")
                else:
                    provenance_rec = xprops[cand.id].evidence.provenance_record()
                    result = {k: v for k, v in xr.items() if k not in ("replays", "verification_s", "replay_s",
                                                                       "confirmed", "started")}
                    runtime = {"verification_s": xr["verification_s"],
                               "halmos_s": round(sum((sc.get("halmos") or {}).get("duration_s") or 0
                                                     for sc in xr["sequence_checks"]), 2),
                               "replay_s": xr["replay_s"] or None}
                    verify_total += xr["verification_s"]
                    replay_total += xr["replay_s"]
                    cov = xr["coverage"]
                    complete = cov["units_checked"] >= cov["pool_units"] or xr["confirmed"]
                    rec["budget_status"] = "completed" if complete else "timed_out"
                    rec["sequence_checks_cut_by_budget"] = sum(sc.get("budget") in ("cut", "not_run")
                                                               for sc in xr["sequence_checks"])
                    rec["exploration"] = {"pool_units": cov["pool_units"], "units_checked": cov["units_checked"],
                                          "pool_kind": cov["pool_kind"]}
                    ref = refinement(result)
                    refined = ref["refined_status"]
                    refine_reason = ref["claim"] if ref["applied"] else None
                    write_json(rc.run_dir / "results" / f"{_safe(cand.id)}.json", result)
                    replays = list(xr["replays"])
                    if replays:
                        write_json(rc.run_dir / "replays" / f"{_safe(cand.id)}.json", replays)
                        replay_status = ("CONFIRMED" if any(r["confirmation"]["status"] == "CONFIRMED"
                                                            for r in replays) else "UNCONFIRMED")
                    elif result["status"] == C.VIOLATED:
                        replay_status = "NOT_REPLAYED"
            elif cand.status in CHECKABLE and cand.id in checked and over_time:
                rec["checked"] = False
                rec["budget_status"] = "not_run"
                rec["skipped_reason"] = (f"hard time limit of {time_limit_s:.0f} s reached before this candidate"
                                         if bud is not None else
                                         f"time limit of {time_limit_s:.0f} s reached before this candidate")
            if not exploration and cand.status in CHECKABLE and cand.id in checked and not over_time:
                spec_d = dict(cand.property)
                if rev:
                    spec_d["evidence"] = {**spec_d["evidence"], "validation": rev["validation"]}
                prop = Property.model_validate(spec_d)
                provenance_rec = prop.evidence.provenance_record()
                t0 = time.time()
                result = det.detect_property(contract, prop, witness_dir).as_dict()
                runtime["verification_s"] = round(time.time() - t0, 2)
                runtime["halmos_s"] = round(sum((sc.get("halmos") or {}).get("duration_s") or 0
                                                for sc in result["sequence_checks"]), 2)
                verify_total += runtime["verification_s"]
                cut = [sc for sc in result["sequence_checks"] if sc.get("budget") in ("cut", "not_run")]
                rec["budget_status"] = "timed_out" if cut else "completed"
                rec["sequence_checks_cut_by_budget"] = len(cut)
                ref = refinement(result)
                refined = ref["refined_status"]
                refine_reason = ref["claim"] if ref["applied"] else None
                write_json(rc.run_dir / "results" / f"{_safe(cand.id)}.json", result)
                if result["status"] == C.VIOLATED and replay:
                    # Confirm with the shortest violating sequences first and stop at the first
                    # CONFIRMED witness (Phase 1.1 replay, unchanged, one sequence at a time).
                    t0 = time.time()
                    viol = sorted([sc for sc in result["sequence_checks"]
                                   if (sc.get("classification") or {}).get("status") == C.VIOLATED],
                                  key=lambda sc: (not sc.get("witness"), len(sc["sequence"]), sc["check_id"]))
                    for k, sc in enumerate(viol[:MAX_REPLAY_ATTEMPTS]):
                        recs = _replay_all(cfg, view, task_dir, contract, [dict(result, sequence_checks=[sc])],
                                           witness_dir, rc.run_dir / "replays" / _safe(cand.id) / f"attempt{k}")
                        replays += recs
                        if any(r["confirmation"]["status"] == "CONFIRMED" for r in recs):
                            break
                    rec["violating_sequences"] = len(viol)
                    runtime["replay_s"] = round(time.time() - t0, 2)
                    replay_total += runtime["replay_s"]
                    write_json(rc.run_dir / "replays" / f"{_safe(cand.id)}.json", replays)
                if replays:
                    replay_status = ("CONFIRMED" if any(r["confirmation"]["status"] == "CONFIRMED" for r in replays)
                                     else "UNCONFIRMED")
                elif result["status"] == C.VIOLATED:
                    replay_status = "NOT_REPLAYED"
            spent += (runtime["verification_s"] or 0) + (runtime["replay_s"] or 0)
            conclusion, reason = conclude(cd, result, refined, replay_status, provenance_rec)
            if rec.get("skipped_reason"):
                reason = rec["skipped_reason"]
            if ref and ref.get("claim") and conclusion == "holds_within_bounds":
                reason = f"{reason}; {ref['claim']}"
            violating = [sc for sc in (result or {}).get("sequence_checks", [])
                         if (sc.get("classification") or {}).get("status") == C.VIOLATED]
            rec.update({
                "verification": None if result is None else {
                    "status": result["status"], "verification_status": verification_status(result),
                    "refined_status": refined, "refinement_reason": refine_reason, "refinement": ref,
                    "effective_depth": (ref or {}).get("effective_depth"), "reason": result["reason"],
                    "unsupported": result.get("unsupported"), "coverage": result.get("coverage"),
                    "bounds": result.get("bounds"), "sequence_checks": [_sequence_summary(sc)
                                                                        for sc in result["sequence_checks"]],
                    "result_file": str(rc.run_dir / "results" / f"{_safe(cand.id)}.json")},
                "witness": violating[0].get("witness") if violating else None,
                "witness_file": violating[0].get("witness_file") if violating else None,
                "replay": None if not replays else {
                    "status": replay_status, "attempts": len(replays),
                    "policy": "shortest violating sequence first; stop at the first CONFIRMED witness (max "
                              f"{MAX_REPLAY_ATTEMPTS} attempts)",
                    "records": [{"check_id": r.get("check_id"), "sequence": r.get("sequence"),
                                 "confirmation": r.get("confirmation"),
                                 "foundry_checks": (r.get("foundry_replay") or {}).get("checks"),
                                 "foundry_reason": ((r.get("foundry_replay") or {}).get("reason") or "")[:400],
                                 "anvil_status": (r.get("anvil_replay") or {}).get("status"),
                                 "anvil_reason": ((r.get("anvil_replay") or {}).get("reason") or "")[:400]}
                                for r in replays],
                    "file": str(rc.run_dir / "replays" / f"{_safe(cand.id)}.json")},
                "provenance": provenance_rec,
                "conclusion": conclusion, "accepted_as_security_finding": conclusion == "confirmed_security_finding",
                "reason": reason, "runtime": runtime})
            records.append(rec)
            log.info("  %-60s %-16s -> %s", cand.id, (result or {}).get("status", cand.status), conclusion)

        summary = _summary(records, rankings, budget, analysis_s, inference_s, verify_total, replay_total,
                           time.time() - t_start)
        summary["budget"] = budget_record(records, time_limit_s, time_limit_mode if time_limit_s is not None else None,
                                          bud, summary["runtime_s"])
        out = {"schema": DISCOVERY_SCHEMA, "run_id": rc.run_id, "task_id": view.task_id, "mode": mode,
               "contract": contract.name, "guidance_attached": view.guidance is not None,
               "target_selection": selection,
               "strategy": strategy, "budget": budget, "seed": seed, "time_limit_s": time_limit_s,
               "time_limit_mode": time_limit_mode if time_limit_s is not None else None,
               "exploration": exploration_rec,
               "rules_hash": rules_hash(), "reviews_file": reviews_file,
               "summary": summary, "records": records,
               "artifacts": {"sdg": str(rc.run_dir / "sdg.json"), "candidates": str(rc.run_dir / "candidates.json"),
                             "ranking": str(rc.run_dir / "ranking.json")},
               "provenance": provenance(cfg, {"command": "discover", "task_ref": task_ref, "strategy": strategy,
                                              "budget": budget, "seed": seed, "time_limit_s": time_limit_s,
                                              "time_limit_mode": time_limit_mode, "exploration": exploration,
                                              "replay": replay, "reviews": reviews_file, "rules_hash": rules_hash()})}
        write_json(rc.run_dir / "discovery.json", out)
        out["_path"] = str(rc.run_dir / "discovery.json")
        out["_run_dir"] = str(rc.run_dir)
        return out
    finally:
        remove_handler(handler)


def _run_exploration(cfg, view, task_dir, contract, sdg, rankings, by_id, to_check, reviews, det, witness_dir, rc,
                     strategy, depth, seed, replay, bud, t_mono) -> tuple[dict, dict, dict]:
    """Phase 3.1 sequence-level exploration over every checkable candidate (see discovery/explore.py)."""
    import itertools as _it

    from patchwarden.discovery import explore as X
    from patchwarden.pipeline import _replay_all

    items, props = [], {}
    for cid in to_check:
        cand = by_id[cid]
        if cand.status not in CHECKABLE:
            continue
        cd0 = dict(cand.as_dict(), contract=contract.name)
        rev0 = review_for(cd0, reviews)
        spec_d = dict(cand.property)
        if rev0:
            spec_d["evidence"] = {**spec_d["evidence"], "validation": rev0["validation"]}
        prop = Property.model_validate(spec_d)
        items.append((cand, prop))
        props[cid] = prop
    d = depth or X.DEFAULT_DEPTH
    pool, pinfo = X.build_pool(cfg, contract, items, depth=d)
    order = X.order_units(strategy, pool, rankings, sdg, contract, by_id, seed=seed)
    counter = _it.count()

    def replay_fn(res: dict) -> list[dict]:
        if not replay:
            return []
        k = next(counter)
        return _replay_all(cfg, view, task_dir, contract, [res], witness_dir, rc.run_dir / "replays" / f"x{k}")

    out = X.explore(det, contract, items, order, pinfo, witness_dir, replay_fn, t0=t_mono)
    for cid, r in out["results"].items():  # refinement may only consider a fully explored pool
        cov = r["coverage"]
        cov["sequences_required"] = cov["pool_units"]
        cov["excluded_entry_points"] = [b for b in (pinfo.get(cid) or {}).get("blockers", [])
                                        if b.startswith("entry points not modeled")]
    rec = {"schema": X.EXPLORATION_SCHEMA, "strategy": strategy, "depth": d, "seed": seed, "batch": X.BATCH,
           "weights": X.W, "unit_cost": X.UNIT_COST,
           "unit_timeout": {"share_of_limit": X.UNIT_SHARE, "min_s": X.UNIT_MIN_S},
           "pool": {cid: {k: v for k, v in i.items()} for cid, i in pinfo.items()},
           "pool_units": sum(len(v) for v in pool.values()), "units_checked": out["units_checked"],
           "first_confirmed_violation_s": out["first_confirmed_s"], "timeline": out["timeline"],
           "order_head": [u.uid for u in order[:200]]}
    write_json(rc.run_dir / "exploration.json", rec)
    return {k: v for k, v in rec.items() if k not in ("timeline", "order_head")} | {
        "file": str(rc.run_dir / "exploration.json")}, out["results"], props


def budget_record(records: list[dict], time_limit_s, mode, bud, runtime_s: dict) -> dict:
    """Per-run budget accounting (Phase 3.1, task 5): what completed, what the limit cut, what never ran,
    and how the wall-clock time was spent. ``overrun_s`` > 0 only through in-process work (analysis,
    inference) that a subprocess cap cannot interrupt."""
    checkable = [r for r in records if r["candidate_status"] in CHECKABLE]
    seq = {"completed": 0, "timed_out": 0, "not_run": 0}
    for r in checkable:
        for sc in ((r.get("verification") or {}).get("sequence_checks") or []):
            b = sc.get("budget")
            seq["timed_out" if b == "cut" else "not_run" if b == "not_run" else "completed"] += 1
    total = runtime_s.get("total") or 0.0
    return {
        "time_limit_s": time_limit_s, "mode": mode,
        "wall_s": round(total, 2),
        "overrun_s": round(max(0.0, total - time_limit_s), 2) if time_limit_s is not None else None,
        "analysis_s": runtime_s.get("analysis"), "inference_s": runtime_s.get("inference_and_ranking"),
        "verification_s": runtime_s.get("verification"), "replay_s": runtime_s.get("replay"),
        "candidates": {"checkable": len(checkable),
                       "completed": sum(r.get("budget_status") == "completed" for r in checkable),
                       "timed_out": sum(r.get("budget_status") == "timed_out" for r in checkable),
                       "not_run": sum(not r.get("checked") for r in checkable)},
        "sequence_checks": seq,
        "subprocesses_cut": getattr(bud, "cut_events", 0) if bud is not None else 0,
        "subprocesses_refused": getattr(bud, "refused_events", 0) if bud is not None else 0,
    }


def _summary(records: list[dict], rankings: dict, budget, analysis_s, inference_s, verify_s, replay_s, total_s) -> dict:
    by_conclusion = {c: 0 for c in CONCLUSIONS}
    by_family: dict[str, dict] = {}
    for r in records:
        by_conclusion[r["conclusion"]] = by_conclusion.get(r["conclusion"], 0) + 1
        fam = by_family.setdefault(r["family"], {})
        fam[r["conclusion"]] = fam.get(r["conclusion"], 0) + 1
    confirmed = {r["candidate_id"] for r in records if r["conclusion"] in CONFIRMED_CONCLUSIONS}
    first = {}
    for s, ranking in rankings.items():
        if s not in STRATEGIES:
            continue
        first[s] = next((e["rank"] for e in ranking if e["candidate_id"] in confirmed), None)
    return {
        "candidates": len(records),
        "proposed": sum(r["candidate_status"] == PROPOSED for r in records),
        "unresolved": sum(r["candidate_status"] == UNRESOLVED for r in records),
        "rejected_not_applicable": sum(r["candidate_status"] not in CHECKABLE for r in records),
        "checked": sum(r["verification"] is not None for r in records),
        "by_conclusion": {k: v for k, v in by_conclusion.items() if v},
        "by_family": by_family,
        "security_findings": [r["candidate_id"] for r in records if r["accepted_as_security_finding"]],
        "confirmed_violations": sorted(confirmed),
        # Descriptive only (one contract): the rank at which each strategy reaches its first
        # replay-confirmed violation. Not a precision/recall measurement.
        "first_confirmed_violation_rank": first,
        "budget_note": None if budget is None else "ranks refer to the full ranking; only the top "
                                                   f"{budget} candidate(s) were checked",
        "runtime_s": {"analysis": round(analysis_s, 2), "inference_and_ranking": round(inference_s, 2),
                      "verification": round(verify_s, 2), "replay": round(replay_s, 2), "total": round(total_s, 2)},
    }


def apply_reviews(discovery: dict, reviews: list[dict]) -> dict:
    """Re-classify an existing discovery result with explicit validation reviews. Verification and
    replay results are reused unchanged; only provenance and conclusions change."""
    out = dict(discovery)
    recs = []
    for r in discovery["records"]:
        r = dict(r)
        rev = review_for(r, reviews)
        if rev and r.get("provenance") is not None:
            v = Validation.model_validate(rev["validation"])
            prov = dict(r["provenance"], validation_status=v.status.value, requirement_status=v.status.value,
                        established=v.status.value == "independently_established",
                        validation_evidence=[e.model_dump(mode="json") for e in v.evidence],
                        validation_reason=v.reason)
            ver = r["verification"]
            result = {"status": ver["status"], "unsupported": ver["unsupported"], "reason": ver["reason"]}
            conclusion, reason = conclude({"status": r["candidate_status"]}, result, ver.get("refined_status"),
                                          (r.get("replay") or {}).get("status"), prov)
            r.update({"review": rev, "provenance": prov, "conclusion": conclusion, "reason": reason,
                      "accepted_as_security_finding": conclusion == "confirmed_security_finding"})
        recs.append(r)
    out["records"] = recs
    out["reviews_applied"] = sum(1 for r in recs if r.get("review"))
    counts: dict[str, int] = {}
    for r in recs:
        counts[r["conclusion"]] = counts.get(r["conclusion"], 0) + 1
    out["summary"] = dict(discovery["summary"], by_conclusion=counts,
                          security_findings=[r["candidate_id"] for r in recs if r["accepted_as_security_finding"]])
    return out
