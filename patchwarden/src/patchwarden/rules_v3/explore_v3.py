"""Rules v3: scheduling (exploration engine on by default, pruning, setup prefixes, two workers) and the
separate tiers.

Scheduling. v1 and v2 checked one candidate at a time over all of its sequences, so under the hard per-input
limit whichever candidate came first could take the whole budget (v2: four inputs of Track B and two of Track C
were cut that way, e.g. a funded isolation check took all 240 s before the labeled ``owned()`` check ran).
v3 runs the frozen Phase 3.1 exploration engine (``discovery/explore.py``, ``semantic`` strategy) by default:
one pool of (candidate, sequence) units, interleaved across candidates, each unit capped at 25% of the limit,
a violated unit replayed at once and the candidate's remaining units skipped once confirmed. On top of it:

* pruning: an enumerated unit whose LAST call cannot change what the property observes is dropped (its prefix
  is a unit too); the v2 rules plus ``check_everywhere`` (last call writes neither side of the bound) and
  ``record_integrity`` (last call does not write the records);
* setup prefixes (dependency-guided): templates measured around the last call (``no_wraparound`` as in v1,
  and ``no_free_credit``, ``config_integrity``, ``no_overflow_expr``, ``supply_consistency``) get the sequences
  of length 2..3 ending in the measured call, KEEPING only those in which every earlier call writes state a later
  call reads (static read/write sets; a payable call is also kept when a later call sends ether): a call that
  cannot influence what follows only repeats a shorter unit;
* shortest first: the frozen semantic order is kept within each sequence length, and every one-call unit comes
  before any two-call unit (iterative deepening), so a one-call violation is not delayed behind long prefixed
  sequences of other candidates;
* two workers: units are checked by two threads, each with its own Foundry workspace (one Halmos process each);
  replays are serialised; the hard budget is shared;
* workspace hygiene: a harness file leaves the build once its unit ran (Halmos rebuilds and parses every
  artifact of the workspace on each run, so a growing workspace slowed every later check).

Tiers (reported separately, never part of the main criterion):

* tier 2 (``symbolic_state``): isolation candidates whose victim no deployed state can fund are checked with
  ``svm.enableSymbolicStorage(target)`` (every storage slot arbitrary, PropertyGPT's criterion) under their own
  60 s budget after the main run; a violation there is NOT replayed (the state may be unreachable);
* static: predictable-randomness sites found by the v3 facts (no checking at all).

Both are written to ``tiers.json`` in the run directory.
"""

from __future__ import annotations

import contextvars
import hashlib
import shutil
import threading
import time
from dataclasses import asdict
from pathlib import Path

from patchwarden.errors import PropertyError
from patchwarden.logging_utils import get_logger
from patchwarden.properties.harness import HarnessWriter, generate_harness
from patchwarden.properties.templates import _facts_for, compile_property
from patchwarden.rules_v2.detect_v2 import _may_change as _may_change_v2
from patchwarden.symbolic import classify as C
from patchwarden.util import budget as _budget

log = get_logger("explore")
WORKERS = 2
EXPLORATION = "semantic"
EXPLORATION_DEPTH = 3
PREFIX_TEMPLATES_V3 = {"no_wraparound", "no_free_credit", "config_integrity", "no_overflow_expr", "supply_consistency"}
TIER2_S = 60.0
TIER2_SCHEMA = "patchwarden.rules_v3_tiers/1"
_ORIG: dict = {}
_REPLAY_LOCK = threading.Lock()


# ------------------------------------------------------------------------------------------------ pool
def may_change(contract, prop, af) -> bool | None:
    t = prop.template
    if t in ("check_everywhere", "record_integrity"):
        f = _facts_for(contract, af)
        if f is None:
            return True
        for ec in f.external_calls:
            if ec.kind in ("delegatecall", "callcode") and ec.destination_kind != "constant":
                return True
            if ec.destination_kind == "this":
                return True
        writes = set(f.state_writes or [])
        if t == "check_everywhere":
            return bool({prop.params.get("lhs"), prop.params.get("rhs")} & writes)
        return prop.params.get("records") in writes
    return _may_change_v2(contract, prop, af)


def _relevant_prefix(contract, afs) -> bool:
    """Every earlier call writes state that a later call reads (or is payable before a later call that sends
    ether)."""
    facts = [_facts_for(contract, a) for a in afs]
    if any(f is None for f in facts):
        return True
    for i, f in enumerate(facts[:-1]):
        later = facts[i + 1:]
        reads = set()
        for g in later:
            reads |= set(g.state_reads or []) | set(g.conditions_read_vars or [])
        if set(f.state_writes or []) & reads:
            continue
        if f.payable and any(g.sends_eth or any(ec.sends_value for ec in g.external_calls) for g in later):
            continue
        return False
    return True


def build_pool(cfg, contract, items, depth=None):
    from patchwarden.discovery import explore as X

    pool, info = _ORIG["build_pool"](cfg, contract, items, depth=depth or EXPLORATION_DEPTH)
    props = {cand.id: prop for cand, prop in items}
    for cid, units in pool.items():
        prop = props[cid]
        kept, pruned, irrelevant = [], 0, 0
        for u in units:
            if u.kind == "enumerated" and len(u.afs) > 1 and may_change(contract, prop, u.afs[-1]) is False:
                pruned += 1
                continue
            if u.kind == "prefixed" and not _relevant_prefix(contract, u.afs):
                irrelevant += 1
                continue
            kept.append(u)
        pool[cid] = kept
        rec = info.setdefault(cid, {})
        rec["units"] = len(kept)
        rec["rules_v3"] = {"pruned_last_call_cannot_change": pruned, "pruned_irrelevant_prefix": irrelevant,
                           "prefix_templates": sorted(X.PREFIX_TEMPLATES),
                           "order": "the frozen order, then shortest sequences first (stable)"}
    return pool, info


def order_units(strategy, pool, rankings, sdg, contract, cands, seed: int = 0):
    """The frozen order, then shortest sequences first (stable): every one-call unit is checked before any two-call
    unit, so a violation one call shows is not delayed behind long prefixed sequences of other candidates."""
    from patchwarden.discovery import explore as X  # noqa: F401  (frozen order, looked up at call time)

    out = _ORIG["order_units"](strategy, pool, rankings, sdg, contract, cands, seed=seed)
    return sorted(out, key=lambda u: len(u.sigs))


# ------------------------------------------------------------------------------------------------ workers
def _clone(det, k: int):
    from patchwarden.symbolic.detect import Detector

    if k == 0:
        return det
    return Detector(det.cfg, det.workdir.parent / f"{det.workdir.name}_w{k}", det.target_source, det.target_spec,
                    det.target_file, task_id=det.task_id, mode=det.mode)


def _retire(det, names: list[str]) -> None:
    """Move run harnesses out of the build (kept in ``done_harnesses/`` for inspection)."""
    done = det.workdir / "done_harnesses"
    done.mkdir(exist_ok=True)
    for name in names:
        src = det.workdir / "test" / f"{name}.t.sol"
        if src.exists():
            src.replace(done / src.name)
        shutil.rmtree(det.workdir / "out" / f"{name}.t.sol", ignore_errors=True)


def explore(det, contract, items, ordered, pool_info, witness_dir: Path, replay_fn, t0: float | None = None) -> dict:
    """The frozen ``explore`` loop, run by ``WORKERS`` threads that share the unit order and the budget."""
    from patchwarden.discovery import explore as X
    from patchwarden.properties.model import dump_property

    t0 = t0 if t0 is not None else time.monotonic()
    props = {cand.id: prop for cand, prop in items}
    per = {cid: {"checks": [], "violated": False, "confirmed": False, "replays": [], "verification_s": 0.0,
                 "replay_s": 0.0} for cid in props}
    shared = {"i": 0, "checked": 0, "first_confirmed_s": None, "timeline": [], "storage": set()}
    lock = threading.Lock()

    def next_batch() -> list:
        with lock:
            batch = []
            while shared["i"] < len(ordered) and len(batch) < X.BATCH:
                u = ordered[shared["i"]]
                shared["i"] += 1
                if per[u.cand_id]["confirmed"]:
                    continue
                batch.append(u)
            return batch

    def work(k: int) -> None:
        d = _clone(det, k)
        while not _budget.exhausted():
            batch = next_batch()
            if not batch:
                return
            plans, files = {}, {}
            tb = time.monotonic()
            for u in batch:
                prop = props[u.cand_id]
                try:
                    plan = compile_property(d.cfg, contract, prop, sequence=u.afs)
                    plan.property_id = f"{prop.id}__x{hashlib.sha1(u.uid.encode()).hexdigest()[:8]}"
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
                plans[name] = (plan, u)
            with lock:
                all_storage = bool(plans) and all(u.cand_id in shared["storage"] for _p, u in plans.values())
            mode = "storage" if all_storage else "stack"
            if files:
                d._current_spec = None
                d._build(files)
                if not d._built_ok and "Stack too deep" in (d._build_error or "") and mode == "stack":
                    files = {f"test/{name}.t.sol": generate_harness(plan, d.harness_solc, d.target_file,
                                                                     storage_mode=True)
                             for name, (plan, _u) in plans.items()}
                    d._build(files)
                    mode = "storage"
                    with lock:
                        shared["storage"].update(u.cand_id for _p, u in plans.values())
            isolated: dict[str, tuple[bool, str]] = {}
            if files and not d._built_ok and not d._build_budget_event and len(plans) > 1:
                for name, (plan, _u) in plans.items():
                    d._build({f"test/{name}.t.sol": generate_harness(plan, d.harness_solc, d.target_file,
                                                                      storage_mode=mode == "storage")})
                    isolated[name] = (d._built_ok, d._build_error)
                d._built_ok = any(ok for ok, _e in isolated.values())
            build_s = time.monotonic() - tb
            for name, (plan, u) in plans.items():
                with lock:
                    if per[u.cand_id]["confirmed"]:
                        continue
                prop = props[u.cand_id]
                d._current_spec = dump_property(prop)
                if name in isolated:
                    d._built_ok, d._build_error = isolated[name]
                plan.timeout_seconds = X.unit_timeout(plan.timeout_seconds)
                ts = time.monotonic()
                sc = d._run_one(name, plan, list(u.sigs), witness_dir)
                sc.harness_mode = mode
                dur = time.monotonic() - ts
                scd = asdict(sc)
                scd["unit"] = u.uid
                scd["worker"] = k
                ev = {"unit": u.uid, "candidate_id": u.cand_id, "sequence": list(u.sigs), "status": sc.status,
                      "budget": sc.budget, "worker": k, "start_s": round(ts - t0, 2),
                      "end_s": round(time.monotonic() - t0, 2)}
                with lock:
                    per[u.cand_id]["verification_s"] += dur + build_s / max(len(plans), 1)
                    per[u.cand_id]["checks"].append(scd)
                    if sc.budget != "not_run":
                        shared["checked"] += 1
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

    threads = []
    for k in range(WORKERS):
        ctx = contextvars.copy_context()  # the hard budget lives in a ContextVar
        th = threading.Thread(target=ctx.run, args=(work, k), name=f"patchwarden-v3-worker{k}", daemon=True)
        threads.append(th)
        th.start()
    for th in threads:
        th.join()

    results = {}
    for cid, prop in props.items():
        p = per[cid]
        info = pool_info.get(cid) or {}
        checks = p["checks"]
        done = [c for c in checks if c.get("budget") not in ("not_run",)]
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
                                   "workers": WORKERS},
                        "replays": p["replays"], "verification_s": round(p["verification_s"], 2),
                        "replay_s": round(p["replay_s"], 2), "confirmed": p["confirmed"],
                        "started": bool(checks)}
    timeline = sorted(shared["timeline"], key=lambda e: (e["start_s"], e["unit"]))
    return {"results": results, "timeline": timeline, "units_checked": shared["checked"],
            "first_confirmed_s": shared["first_confirmed_s"]}


# ------------------------------------------------------------------------------------------------ tiers
def _tier2(cfg, task_ref: str, mode: str, contract, cands: list, run_dir: Path) -> list[dict]:
    from patchwarden.discovery import run as R
    from patchwarden.pipeline import _detector_source_map, _entry_name, _open_view, _target_spec
    from patchwarden.properties.model import Property, dump_property
    from patchwarden.properties.templates import enumerate_sequences
    from patchwarden.symbolic.detect import Detector

    if not cands:
        return []
    view = _open_view(cfg, R.resolve_task(cfg, task_ref), mode)
    target_file = "Target.sol" if view.task.detector_source.location == "task_dir" else _entry_name(view)
    det = Detector(cfg, run_dir / "workspace_tier2", _detector_source_map(view), _target_spec(view, contract),
                   target_file, task_id=view.task_id, mode=mode)
    wdir = run_dir / "witnesses_tier2"
    wdir.mkdir(exist_ok=True)
    out = []
    bud = _budget.Budget(TIER2_S)
    with _budget.activate(bud):
        for cand in cands:
            rec = {"tier": "symbolic_state", "candidate_id": cand.id, "template": cand.template,
                   "title": cand.title, "functions": cand.functions, "variables": cand.variables,
                   "assumptions": cand.assumptions, "checks": [], "status": C.UNKNOWN, "replayed": False}
            try:
                prop = Property.model_validate(cand.property)
                enum = enumerate_sequences(cfg, contract, prop)
            except Exception as exc:
                rec["reason"] = f"cannot be checked: {exc}"[:300]
                out.append(rec)
                continue
            seqs = [s for s in enum.sequences if len(s) == 1 or may_change(contract, prop, s[-1]) is not False]
            seqs.sort(key=lambda s: (len(s), s[-1].signature not in set(prop.params.get("focus_functions") or [])))
            for k, seq in enumerate(seqs):
                if bud.exhausted(_budget.MIN_START_S):
                    rec["reason"] = "tier-2 budget reached"
                    break
                try:
                    plan = compile_property(cfg, contract, prop, sequence=seq)
                    plan.property_id = f"{prop.id}__t2q{k}"
                    plan.v3_symbolic_storage = True
                    src = generate_harness(plan, det.harness_solc, det.target_file)
                except PropertyError as exc:
                    rec["checks"].append({"sequence": [a.signature for a in seq], "status": C.UNKNOWN,
                                          "reason": f"harness could not be generated: {exc}"[:300]})
                    continue
                name = HarnessWriter(plan, det.harness_solc, det.target_file).contract_name()
                det._current_spec = dump_property(prop)
                det._build({f"test/{name}.t.sol": src})
                plan.timeout_seconds = min(plan.timeout_seconds, TIER2_S)
                sc = det._run_one(name, plan, [a.signature for a in seq], wdir)
                _retire(det, [name])
                rec["checks"].append({"sequence": sc.sequence, "status": sc.status,
                                      "reason": (sc.classification or {}).get("reason"),
                                      "witness_steps": [{"function": s.get("function"), "args": s.get("args"),
                                                         "caller": s.get("caller")}
                                                        for s in ((sc.witness or {}).get("steps") or [])]})
                if sc.status == C.VIOLATED:
                    rec["status"] = C.VIOLATED
                    break
            if rec["status"] != C.VIOLATED and rec["checks"] and all(c["status"] == C.PROVED_BOUNDED
                                                                     for c in rec["checks"]) \
                    and len(rec["checks"]) == len(seqs):
                rec["status"] = C.PROVED_BOUNDED
            out.append(rec)
    return out


def run_discovery(cfg, task_ref, mode="blind", strategy="semantic", budget=None, file=None, contract_name=None,
                  out_dir=None, replay=True, reviews_file=None, seed=0, time_limit_s=None, time_limit_mode="hard",
                  exploration=None, exploration_depth=None) -> dict:
    """The frozen run, with the v3 exploration default, then the separate tiers (own budget)."""
    from patchwarden.util.jsonio import write_json

    from . import infer_v3

    if exploration is None:
        exploration, exploration_depth = EXPLORATION, exploration_depth or EXPLORATION_DEPTH
    infer_v3.STASH.clear()
    out = _ORIG["run_discovery"](cfg, task_ref, mode, strategy, budget, file, contract_name, out_dir, replay,
                                 reviews_file, seed, time_limit_s, time_limit_mode, exploration, exploration_depth)
    run_dir = Path(out.get("_run_dir") or ".")
    st = infer_v3.STASH.get(out.get("contract") or "", {})
    t0 = time.monotonic()
    tiers = {"schema": TIER2_SCHEMA, "contract": out.get("contract"), "tier2_budget_s": TIER2_S,
             "static": st.get("static", []), "symbolic_state": [], "rule_errors": st.get("rule_errors", []),
             "environment": None}
    try:
        from . import env_v3

        tiers["environment"] = env_v3.environment_record(out.get("contract") or "")
        if st.get("tier2") and st.get("contract") is not None:
            tiers["symbolic_state"] = _tier2(cfg, task_ref, mode, st["contract"], st["tier2"], run_dir)
    except Exception as exc:  # recorded, never hidden; the main result stands
        tiers["error"] = f"{type(exc).__name__}: {exc}"[:500]
        log.warning("rules v3 tiers failed: %s", exc)
    tiers["tier_wall_s"] = round(time.monotonic() - t0, 2)
    write_json(run_dir / "tiers.json", tiers)
    out["rules_v3_tiers"] = {"file": str(run_dir / "tiers.json"), "static": len(tiers["static"]),
                             "symbolic_state": len(tiers["symbolic_state"]),
                             "symbolic_state_violated": sum(r.get("status") == C.VIOLATED
                                                            for r in tiers["symbolic_state"])}
    return out


# ------------------------------------------------------------------------------------------------ target choice
def select_target(facts, view, contract_name):
    """The frozen choice; when it finds no deployable contract, a fully implemented contract that others
    inherit is deployed instead (recorded)."""
    from patchwarden.errors import PatchWardenError

    try:
        return _ORIG["select_target"](facts, view, contract_name)
    except PatchWardenError as exc:
        if contract_name or "no deployable contract" not in str(exc):
            raise
        concrete = [c for c in facts if c.kind == "contract" and not c.deployable]
        if not concrete:
            raise
        saved = {id(c): c.deployable for c in concrete}
        for c in concrete:
            c.deployable = True
        try:
            chosen, sel = _ORIG["select_target"](facts, view, None)
        except Exception:
            for c in concrete:
                c.deployable = saved[id(c)]
            raise
        for c in concrete:
            if c is not chosen:
                c.deployable = saved[id(c)]
        sel = dict(sel, reason=f"rules v3 fallback: no leaf contract is deployable; deploying the fully "
                               f"implemented contract {chosen.name} that others inherit ({sel.get('reason')})")
        return chosen, sel


def install() -> None:
    from patchwarden import pipeline as P
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R

    if _ORIG:
        return
    _ORIG.update({"build_pool": X.build_pool, "explore": X.explore, "prefix": set(X.PREFIX_TEMPLATES),
                  "run_discovery": R.run_discovery, "select_target": P.select_target,
                  "order_units": X.order_units})
    X.build_pool = build_pool
    X.explore = explore
    X.order_units = order_units
    X.PREFIX_TEMPLATES = set(PREFIX_TEMPLATES_V3)
    R.run_discovery = run_discovery
    P.select_target = select_target


def uninstall() -> None:
    from patchwarden import pipeline as P
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R

    if not _ORIG:
        return
    X.build_pool = _ORIG["build_pool"]
    X.explore = _ORIG["explore"]
    X.order_units = _ORIG["order_units"]
    X.PREFIX_TEMPLATES = _ORIG["prefix"]
    R.run_discovery = _ORIG["run_discovery"]
    P.select_target = _ORIG["select_target"]
    _ORIG.clear()
