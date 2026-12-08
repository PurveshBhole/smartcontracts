"""Rules v4: scheduling (one-call pruning, a short first pass) and the modular tier.

What v3's run records showed (35 subset inputs, 840 checked units): a cheap unit takes about 4 s (median; 8 s for a
violated one), but on large contracts every unit costs 15-20 s, and v3 checked authority and isolation properties on
EVERY entry point as a one-call sequence, including entry points that cannot write the variable the property
watches (v3 pruned only the last call of longer sequences). On two inputs one such property took more than 200 s of
the 240 s limit; on others a few units ran into the 60 s per-unit cap one after another. v4:

* one-call pruning: an enumerated one-call unit whose call cannot change what its property observes (the same
  static rule v3 applies to the last call of longer sequences: no write to the observed variable, no delegatecall
  to a non-constant address, no call to the contract itself, no ether sent where ether balances are observed) is
  not checked. It cannot violate the property: nothing it observes changes.
* a short first pass: every unit is first run with a cap of ``PASS1_S`` seconds (about the 90th percentile of v3's
  conclusive units). A unit stopped by that cap (Halmos's own wall-clock timeout, not the hard budget) is put back
  in a second queue and run again with v3's full cap (25% of the limit, at least 15 s) once every unit has had its
  first pass. Order, workers, batching, replay and the hard limit are v3's.
* the modular tier (PropertyGPT's checking order: each property on one function, from an ARBITRARY state): after the
  main run, under its own budget of ``MODULAR_S`` seconds (``MODULAR_UNIT_S`` per unit), every candidate not
  confirmed by the main run is checked on one call at a time with ``svm.enableSymbolicStorage(target)`` (every
  storage slot arbitrary). A violation there may come from a state no sequence reaches; it is NOT replayed, never
  becomes a finding, and is reported separately in ``tiers.json`` (``modular``), next to v3's tiers.
"""

from __future__ import annotations

import contextvars
import hashlib
import threading
import time
from dataclasses import asdict
from pathlib import Path

from patchwarden.errors import PropertyError
from patchwarden.logging_utils import get_logger
from patchwarden.properties.harness import HarnessWriter, generate_harness
from patchwarden.properties.templates import compile_property
from patchwarden.symbolic import classify as C
from patchwarden.util import budget as _budget

log = get_logger("explore")
PASS1_S = 20.0
MODULAR_S = 60.0
MODULAR_UNIT_S = 15.0
_ORIG: dict = {}


# ------------------------------------------------------------------------------------------------ pool
def build_pool(cfg, contract, items, depth=None):
    from patchwarden.rules_v3 import explore_v3 as E3

    pool, info = _ORIG["build_pool"](cfg, contract, items, depth=depth)
    props = {cand.id: prop for cand, prop in items}
    for cid, units in pool.items():
        prop = props[cid]
        kept, pruned = [], 0
        for u in units:
            if u.kind == "enumerated" and len(u.afs) == 1 and E3.may_change(contract, prop, u.afs[0]) is False:
                pruned += 1
                continue
            kept.append(u)
        pool[cid] = kept
        rec = info.setdefault(cid, {})
        rec["units"] = len(kept)
        rec["rules_v4"] = {"pruned_single_call_cannot_change": pruned}
    return pool, info


# ------------------------------------------------------------------------------------------------ workers
def explore(det, contract, items, ordered, pool_info, witness_dir: Path, replay_fn, t0: float | None = None) -> dict:
    """v3's two-worker loop with the short first pass: units stopped by the ``PASS1_S`` cap run again with the full
    cap after every unit's first pass."""
    from patchwarden.discovery import explore as X
    from patchwarden.properties.model import dump_property
    from patchwarden.rules_v3.explore_v3 import _REPLAY_LOCK, WORKERS, _clone, _retire

    t0 = t0 if t0 is not None else time.monotonic()
    props = {cand.id: prop for cand, prop in items}
    per = {cid: {"checks": [], "violated": False, "confirmed": False, "replays": [], "verification_s": 0.0,
                 "replay_s": 0.0} for cid in props}
    shared = {"i": 0, "j": 0, "deferred": [], "active": 0, "checked": 0, "first_confirmed_s": None,
              "timeline": [], "storage": set(), "pass2": 0}
    lock = threading.Lock()

    def next_batch() -> list:
        with lock:
            batch = []
            while len(batch) < X.BATCH:
                if shared["i"] < len(ordered):
                    u, second = ordered[shared["i"]], False
                    shared["i"] += 1
                elif shared["j"] < len(shared["deferred"]):
                    u, second = shared["deferred"][shared["j"]], True
                    shared["j"] += 1
                else:
                    break
                if per[u.cand_id]["confirmed"]:
                    continue
                batch.append((u, second))
            if batch:
                shared["active"] += 1
            return batch

    def run_batch(d, batch) -> None:
        plans, files = {}, {}
        tb = time.monotonic()
        for u, second in batch:
            prop = props[u.cand_id]
            try:
                plan = compile_property(d.cfg, contract, prop, sequence=u.afs)
                plan.property_id = f"{prop.id}__x{hashlib.sha1(u.uid.encode()).hexdigest()[:8]}" + ("p2" if second else "")
                with lock:
                    sm = u.cand_id in shared["storage"]
                src = generate_harness(plan, d.harness_solc, d.target_file, storage_mode=sm)
            except PropertyError as exc:
                with lock:
                    per[u.cand_id]["checks"].append({
                        "check_id": None, "sequence": list(u.sigs), "harness_contract": None,
                        "classification": C.Classification(C.UNKNOWN, f"harness could not be generated: {exc}",
                                                           None, None).as_dict(), "unit": u.uid, "budget": None})
                continue
            name = HarnessWriter(plan, d.harness_solc, d.target_file).contract_name()
            files[f"test/{name}.t.sol"] = src
            plans[name] = (plan, u, second)
        with lock:
            all_storage = bool(plans) and all(u.cand_id in shared["storage"] for _p, u, _s in plans.values())
        mode = "storage" if all_storage else "stack"
        if files:
            d._current_spec = None
            d._build(files)
            if not d._built_ok and "Stack too deep" in (d._build_error or "") and mode == "stack":
                files = {f"test/{name}.t.sol": generate_harness(plan, d.harness_solc, d.target_file, storage_mode=True)
                         for name, (plan, _u, _s) in plans.items()}
                d._build(files)
                mode = "storage"
                with lock:
                    shared["storage"].update(u.cand_id for _p, u, _s in plans.values())
        isolated: dict[str, tuple[bool, str]] = {}
        if files and not d._built_ok and not d._build_budget_event and len(plans) > 1:
            for name, (plan, _u, _s) in plans.items():
                d._build({f"test/{name}.t.sol": generate_harness(plan, d.harness_solc, d.target_file,
                                                                  storage_mode=mode == "storage")})
                isolated[name] = (d._built_ok, d._build_error)
            d._built_ok = any(ok for ok, _e in isolated.values())
        build_s = time.monotonic() - tb
        for name, (plan, u, second) in plans.items():
            with lock:
                if per[u.cand_id]["confirmed"]:
                    continue
            prop = props[u.cand_id]
            d._current_spec = dump_property(prop)
            if name in isolated:
                d._built_ok, d._build_error = isolated[name]
            full = X.unit_timeout(plan.timeout_seconds)
            plan.timeout_seconds = full if second else min(PASS1_S, full)
            ts = time.monotonic()
            sc = d._run_one(name, plan, list(u.sigs), witness_dir)
            sc.harness_mode = mode
            dur = time.monotonic() - ts
            scd = asdict(sc)
            scd["unit"] = u.uid
            scd["worker"] = k_of.get(threading.get_ident())
            scd["pass"] = 2 if second else 1
            scd["unit_cap_s"] = plan.timeout_seconds
            defer = (not second and plan.timeout_seconds < full and bool((sc.halmos or {}).get("timed_out"))
                     and sc.budget not in ("cut", "not_run"))
            if defer:
                scd["deferred_to_pass2"] = True
            ev = {"unit": u.uid, "candidate_id": u.cand_id, "sequence": list(u.sigs), "status": sc.status,
                  "budget": sc.budget, "worker": scd["worker"], "pass": scd["pass"], "deferred": defer,
                  "start_s": round(ts - t0, 2), "end_s": round(time.monotonic() - t0, 2)}
            with lock:
                per[u.cand_id]["verification_s"] += dur + build_s / max(len(plans), 1)
                if second:
                    for c in per[u.cand_id]["checks"]:
                        if c.get("unit") == u.uid and c.get("deferred_to_pass2"):
                            c["superseded_by_pass2"] = True
                    shared["pass2"] += 1
                per[u.cand_id]["checks"].append(scd)
                if sc.budget != "not_run":
                    shared["checked"] += 1
                if defer:
                    shared["deferred"].append(u)
            if sc.status == C.VIOLATED:
                with lock:
                    per[u.cand_id]["violated"] = True
                    skip = per[u.cand_id]["confirmed"]
                reps, tr = [], time.monotonic()
                if sc.witness and not skip:
                    with _REPLAY_LOCK:
                        res = {"status": C.VIOLATED, "property_id": prop.id, "sequence_checks": [scd]}
                        reps = replay_fn(res)
                ok = any((r.get("confirmation") or {}).get("status") == "CONFIRMED" for r in reps)
                ev["replay"] = "CONFIRMED" if ok else "UNCONFIRMED"
                ev["end_s"] = round(time.monotonic() - t0, 2)
                with lock:
                    per[u.cand_id]["replays"] += reps
                    per[u.cand_id]["replay_s"] += time.monotonic() - tr
                    if ok:
                        per[u.cand_id]["confirmed"] = True
                        if shared["first_confirmed_s"] is None:
                            shared["first_confirmed_s"] = ev["end_s"]
            with lock:
                shared["timeline"].append(ev)
            if _budget.exhausted():
                break
        _retire(d, list(plans))

    k_of: dict[int, int] = {}

    def work(k: int) -> None:
        k_of[threading.get_ident()] = k
        d = _clone(det, k)
        while not _budget.exhausted():
            batch = next_batch()
            if not batch:
                with lock:
                    busy = shared["active"]
                if busy == 0:
                    return
                time.sleep(0.5)  # another worker may still defer units to the second pass
                continue
            try:
                run_batch(d, batch)
            finally:
                with lock:
                    shared["active"] -= 1

    threads = []
    for k in range(WORKERS):
        ctx = contextvars.copy_context()  # the hard budget lives in a ContextVar
        th = threading.Thread(target=ctx.run, args=(work, k), name=f"patchwarden-v4-worker{k}", daemon=True)
        threads.append(th)
        th.start()
    for th in threads:
        th.join()

    results = {}
    for cid, prop in props.items():
        p = per[cid]
        info = pool_info.get(cid) or {}
        checks = p["checks"]
        done = [c for c in checks if c.get("budget") not in ("not_run",) and not c.get("superseded_by_pass2")]
        statuses = [(" -> ".join(c["sequence"]), (c.get("classification") or {}).get("status", C.UNKNOWN))
                    for c in done]
        expected = info.get("units", 0)
        blockers = list(info.get("blockers") or [])
        if len(done) < expected and not p["violated"]:
            blockers.append(f"explored {len(done)} of {expected} sequences before the time limit")
        if expected == 0:
            status, reason = C.UNKNOWN, "; ".join(blockers) or "no sequence could be checked"
        else:
            status, reason = C.aggregate(statuses, expected=expected, blockers=blockers)
        results[cid] = {"property_id": prop.id, "status": status, "reason": reason, "sequence_checks": checks,
                        "unsupported": [], "coverage": {"pool_units": expected, "units_checked": len(done),
                                                        "pool_kind": info.get("kind"),
                                                        "truncated": info.get("truncated")},
                        "bounds": {"exploration_depth": info.get("depth"), "attacker_model": "eoa",
                                   "workers": WORKERS, "pass1_cap_s": PASS1_S},
                        "replays": p["replays"], "verification_s": round(p["verification_s"], 2),
                        "replay_s": round(p["replay_s"], 2), "confirmed": p["confirmed"],
                        "started": bool(checks)}
    timeline = sorted(shared["timeline"], key=lambda e: (e["start_s"], e["unit"]))
    return {"results": results, "timeline": timeline, "units_checked": shared["checked"],
            "first_confirmed_s": shared["first_confirmed_s"],
            "rules_v4": {"pass1_cap_s": PASS1_S, "deferred_to_pass2": len(shared["deferred"]),
                         "pass2_checked": shared["pass2"]}}


# ------------------------------------------------------------------------------------------------ modular tier
def _modular(cfg, task_ref: str, mode: str, contract, records: list[dict], run_dir: Path) -> list[dict]:
    """One call at a time from an arbitrary storage state, for every candidate the main run did not confirm."""
    from patchwarden.discovery import run as R
    from patchwarden.pipeline import _detector_source_map, _entry_name, _open_view, _target_spec
    from patchwarden.properties.model import Property, dump_property
    from patchwarden.properties.templates import enumerate_sequences
    from patchwarden.rules_v3 import explore_v3 as E3
    from patchwarden.symbolic.detect import Detector

    def rank(r: dict) -> tuple:  # the main run's semantic rank ({strategy: rank} in discovery records)
        rk = r.get("rank")
        v = rk.get("semantic") if isinstance(rk, dict) else rk
        return (not isinstance(v, int), v if isinstance(v, int) else 0)

    todo = [r for r in records if r.get("property") and not str(r.get("conclusion") or "").startswith("confirmed")]
    todo.sort(key=rank)
    if not todo:
        return []
    view = _open_view(cfg, R.resolve_task(cfg, task_ref), mode)
    target_file = "Target.sol" if view.task.detector_source.location == "task_dir" else _entry_name(view)
    det = Detector(cfg, run_dir / "workspace_modular", _detector_source_map(view), _target_spec(view, contract),
                   target_file, task_id=view.task_id, mode=mode)
    wdir = run_dir / "witnesses_modular"
    wdir.mkdir(exist_ok=True)
    plans_by_cand = []
    for r in todo:
        rec = {"tier": "modular", "candidate_id": r["candidate_id"], "template": r.get("template"),
               "family": r.get("family"), "title": r.get("title"), "functions": r.get("functions"),
               "checks": [], "status": C.UNKNOWN, "replayed": False}
        try:
            prop = Property.model_validate(r["property"])
            enum = enumerate_sequences(cfg, contract, prop)
        except Exception as exc:
            rec["reason"] = f"cannot be checked: {exc}"[:300]
            plans_by_cand.append((rec, None, []))
            continue
        focus = set(prop.params.get("focus_functions") or r.get("functions") or [])
        seqs = [s for s in enum.sequences if len(s) == 1 and E3.may_change(contract, prop, s[0]) is not False]
        seqs.sort(key=lambda s: s[0].signature not in focus)
        plans_by_cand.append((rec, prop, seqs))
    out = []
    bud = _budget.Budget(MODULAR_S)
    with _budget.activate(bud):
        # round robin over candidates: every candidate gets its first function before any gets a second
        rounds = max((len(s) for _r, _p, s in plans_by_cand), default=0)
        for i in range(rounds):
            for rec, prop, seqs in plans_by_cand:
                if prop is None or i >= len(seqs) or rec["status"] == C.VIOLATED:
                    continue
                if bud.exhausted(_budget.MIN_START_S):
                    rec.setdefault("reason", "modular-tier budget reached")
                    continue
                seq = seqs[i]
                try:
                    plan = compile_property(cfg, contract, prop, sequence=seq)
                    plan.property_id = f"{prop.id}__m{i}"
                    plan.v3_symbolic_storage = True
                    src = generate_harness(plan, det.harness_solc, det.target_file)
                except PropertyError as exc:
                    rec["checks"].append({"sequence": [a.signature for a in seq], "status": C.UNKNOWN,
                                          "reason": f"harness could not be generated: {exc}"[:300]})
                    continue
                name = HarnessWriter(plan, det.harness_solc, det.target_file).contract_name()
                det._current_spec = dump_property(prop)
                det._build({f"test/{name}.t.sol": src})
                plan.timeout_seconds = min(plan.timeout_seconds, MODULAR_UNIT_S)
                sc = det._run_one(name, plan, [a.signature for a in seq], wdir)
                E3._retire(det, [name])
                rec["checks"].append({"sequence": sc.sequence, "status": sc.status,
                                      "reason": (sc.classification or {}).get("reason"),
                                      "witness_steps": [{"function": s.get("function"), "args": s.get("args"),
                                                         "caller": s.get("caller")}
                                                        for s in ((sc.witness or {}).get("steps") or [])]})
                if sc.status == C.VIOLATED:
                    rec["status"] = C.VIOLATED
        for rec, prop, seqs in plans_by_cand:
            if rec["status"] != C.VIOLATED and seqs and len(rec["checks"]) == len(seqs) and \
                    all(c["status"] == C.PROVED_BOUNDED for c in rec["checks"]):
                rec["status"] = C.PROVED_BOUNDED
            out.append(rec)
    return out


def run_discovery(cfg, task_ref, mode="blind", strategy="semantic", budget=None, file=None, contract_name=None,
                  out_dir=None, replay=True, reviews_file=None, seed=0, time_limit_s=None, time_limit_mode="hard",
                  exploration=None, exploration_depth=None) -> dict:
    """v3's run (main run, tier 2, static tier), then the modular tier under its own budget."""
    import json

    from patchwarden.discovery import run as R
    from patchwarden.util.jsonio import write_json

    seen: dict = {}
    inner = R.infer_candidates

    def capture(contract, sdg):  # the analysed contract, for the tier (whichever arm supplies the candidates)
        seen["contract"] = contract
        return inner(contract, sdg)

    R.infer_candidates = capture
    try:
        out = _ORIG["run_discovery"](cfg, task_ref, mode, strategy, budget, file, contract_name, out_dir, replay,
                                     reviews_file, seed, time_limit_s, time_limit_mode, exploration,
                                     exploration_depth)
    finally:
        R.infer_candidates = inner
    run_dir = Path(out.get("_run_dir") or ".")
    tp = run_dir / "tiers.json"
    tiers = json.loads(tp.read_text()) if tp.is_file() else {}
    t0 = time.monotonic()
    tiers["modular"], tiers["modular_budget_s"] = [], MODULAR_S
    try:
        if seen.get("contract") is not None and seen["contract"].name == out.get("contract"):
            tiers["modular"] = _modular(cfg, task_ref, mode, seen["contract"], out.get("records") or [], run_dir)
    except Exception as exc:  # recorded, never hidden; the main result stands
        tiers["modular_error"] = f"{type(exc).__name__}: {exc}"[:500]
        log.warning("rules v4 modular tier failed: %s", exc)
    tiers["modular_wall_s"] = round(time.monotonic() - t0, 2)
    write_json(tp, tiers)
    out.setdefault("rules_v3_tiers", {})["modular"] = len(tiers["modular"])
    out["rules_v3_tiers"]["modular_violated"] = sum(r.get("status") == C.VIOLATED for r in tiers["modular"])
    return out


def install() -> None:
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R

    if _ORIG:
        return
    _ORIG.update({"build_pool": X.build_pool, "explore": X.explore, "run_discovery": R.run_discovery})
    X.build_pool = build_pool
    X.explore = explore
    R.run_discovery = run_discovery


def uninstall() -> None:
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R

    if not _ORIG:
        return
    X.build_pool = _ORIG["build_pool"]
    X.explore = _ORIG["explore"]
    R.run_discovery = _ORIG["run_discovery"]
    _ORIG.clear()
