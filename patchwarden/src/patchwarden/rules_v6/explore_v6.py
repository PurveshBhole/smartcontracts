"""Rules v6: the probe phase, the replay of probe witnesses and the possible-wrap tier.

Main run (the same hard budget as v5, 240 s in the CGT tracks):

* ``prioritize`` / ``order_units``: v5's rankings and unit order are computed on v5's candidates alone (exactly v5's);
  the probe candidates are ranked on their own, and their units are ordered shortest sequence first.
* ``explore``: phase P runs the probe units on the instrumented copy (its own Foundry workspace) for at most
  ``PROBE_HEAD_S`` seconds; it ends early at its first confirmed probe finding (one replay-confirmed wrap already
  decides the arithmetic outcome for the contract). Then v5's exploration (v4's units, then v5's new units) runs on
  the original workspace until the hard limit. Witness replays of phase P run under the run's hard limit, not under
  the phase cap. When the copy cannot be built (or does not compile), phase P is skipped and recorded. When the
  compiler rejects the copy but names the function or modifier that holds the error (a "Stack too deep" from the
  helper calls), the copy is rebuilt without that function's sites, at most ``COPY_RETRIES`` times; the sites left
  out, and the probe candidates left without any site, are recorded (those candidates are not checked).
* ``_replay_all``: a probe witness is replayed (1) on the instrumented copy, where the counter must change, and then
  (2) on the original contract, where every transaction must succeed or fail exactly as on the copy. Only when both
  replays pass is it CONFIRMED (the copy computes the same values as the original; the probes only add stores to
  slots the contract never uses, so equal outcomes on the original show the same execution). The replay of the copy
  also reads every site slot of the measured function, which names the site(s) that wrapped.

Possible-wrap tier (replaces v4's modular tier, which v6 does not run; reported separately in ``tiers.json``
``rules_v6.possible_wrap``, never a finding of the main criterion): one call to each entry point with possible-wrap
sites, from the deployed state in which the stored unsigned values the call reads (its uint scalars, and mapping
entries under the caller, a parameter or a literal) start at SYMBOLIC values chosen by the solver. A violation is
replayed exactly like a probe witness, starting from the solver's values (written with ``vm.store`` on the copy and
on the original). It shows that some starting value makes the call wrap; it does not show that a reachable state has
that value. Excluded (not counted by this tier): additions of a literal smaller than 2^(bits-40) to a stored value
of at least 64 bits, and additions of ``msg.value`` to a stored value of at least 128 bits, unless some function
assigns that variable from a caller-supplied parameter (such a variable cannot practically reach the wrap point by
these additions alone). Budget: ``POSSIBLE_S`` seconds of checks (``POSSIBLE_UNIT_S`` per call) plus at most
``POSSIBLE_REPLAY_S`` seconds of replays; it stops at its first confirmed possible wrap.
"""

from __future__ import annotations

import copy as _copy
import time
from dataclasses import asdict
from pathlib import Path

from patchwarden.logging_utils import get_logger
from patchwarden.util import budget as _budget

log = get_logger("rules_v6")
PROBE_HEAD_S = 120.0
POSSIBLE_S = 60.0
POSSIBLE_UNIT_S = 15.0
POSSIBLE_REPLAY_S = 30.0
MAX_SITE_OBS = 40
COPY_RETRIES = 3
COPY: dict[str, dict] = {}  # this process: contract name -> instrumented copy record (+ "text", "key")
PDET: dict[str, object] = {}  # contract name -> probe detector of the main run
PHASE: dict[str, dict] = {}
POSSIBLE: dict[str, dict] = {}
_ORIG: dict = {}


def _probe_ids(name: str) -> set[str]:
    from .infer_v6 import PROBE_IDS

    return set(PROBE_IDS.get(name) or [])


# ------------------------------------------------------------------------------------------------ the copy
def possible_site_ids(contract) -> set[int]:
    """Sites the possible-wrap tier counts (see the module docstring for the exclusion)."""
    v6 = getattr(contract, "v6", None) or {}
    assigned = set()
    for f in contract.functions:
        for e in f.write_effects or []:
            if e.get("op") == "assign" and any(str(e.get(k) or "").startswith("param:") for k in ("value", "operand")):
                assigned.add(e.get("variable"))
    out = set()
    for s in v6.get("sites") or []:
        if s["op"] != "+" or s.get("stored") is None or s["stored"] in assigned:
            out.add(s["id"])
            continue
        kinds = [k for k in (s.get("left"), s.get("right")) if k and (k.startswith("constant:") or k == "msg.value")]
        if s["form"] in ("pre", "post_stmt"):
            kinds = ["constant:1"]
        if not kinds:
            out.add(s["id"])
            continue
        bits, k = int(s["bits"]), kinds[0]
        if k == "msg.value":
            excluded = bits >= 128
        else:
            c = int(k[9:]) if k[9:].isdigit() else None
            excluded = c is not None and bits >= 64 and c < (1 << (bits - 40))
        if not excluded:
            out.add(s["id"])
    return out


def _source_key(sources: dict, contract) -> str | None:
    if len(sources) == 1:
        return next(iter(sources))
    want = Path(str(getattr(contract, "file", "") or "")).name
    return next((k for k in sources if Path(k).name == want), None)


def build_copy(det, contract) -> tuple[object | None, dict]:
    """(probe detector, record). The detector's workspace holds the instrumented copy and has been built once."""
    from patchwarden.symbolic.detect import Detector

    from . import probe

    v6 = getattr(contract, "v6", None) or {}
    rec = {"sites": len(v6.get("sites") or []), "skipped_sites": len(v6.get("skipped") or []),
           "facts_error": getattr(contract, "v6_error", None), "built": False}
    if not v6.get("sites"):
        rec["reason"] = "no probe sites"
        return None, rec
    key = _source_key(det.target_source, contract)
    if key is None:
        rec["reason"] = "the analysed file is not among the detector sources"
        return None, rec
    text = det.target_source[key].encode("utf-8")
    if len(text) != int(v6.get("file_len") or -1):
        rec["reason"] = "the detector source differs from the analysed file (site offsets would not match)"
        return None, rec
    pids = possible_site_ids(contract)
    t0 = time.monotonic()
    dropped: list[dict] = []
    gone: set[int] = set()
    attempt = 0
    while True:
        cur = {**v6, "sites": [s for s in v6["sites"] if s["id"] not in gone]}
        if not cur["sites"]:
            rec["reason"] = "no probe sites left after leaving out the functions the compiler rejected"
            break
        try:
            inst, irec = probe.instrument(text, cur, pids - gone)
        except Exception as exc:
            rec["reason"] = f"instrumentation failed: {type(exc).__name__}: {exc}"[:300]
            break
        rec.update({k: v for k, v in irec.items() if k != "sites"})
        rec["sites_in_copy"] = irec["sites"]
        src = dict(det.target_source)
        src[key] = inst
        wd = det.workdir.parent / (f"{det.workdir.name}_probe" + (str(attempt) if attempt else ""))
        pdet = Detector(det.cfg, wd, src, det.target_spec, det.target_file, task_id=det.task_id, mode=det.mode)
        pdet._build({})
        if pdet._built_ok:
            rec["built"] = True
            break
        err = pdet._build_error or ""
        name = None if attempt >= COPY_RETRIES or pdet._build_budget_event else probe.failing_function(inst, err, key)
        ids = probe.sites_of_function(cur["sites"], name) if name else set()
        if not ids:
            rec["reason"] = "the instrumented copy did not compile: " + err[-600:]
            break
        dropped.append({"function": name, "site_ids": sorted(ids), "error": err[-300:]})
        gone |= ids
        attempt += 1
    rec["build_s"] = round(time.monotonic() - t0, 2)
    if dropped:
        rec["dropped_for_compilation"] = dropped
    if not rec["built"]:
        return None, rec
    COPY[contract.name] = {**rec, "key": key, "text": inst, "possible_ids": sorted(pids - gone),
                           "dropped_ids": sorted(gone)}
    return pdet, rec


def _cand_sites(cand) -> set[int]:
    return set(((getattr(cand, "property", None) or {}).get("params") or {}).get("sites") or [])


# ------------------------------------------------------------------------------------------------ ranking and order
def prioritize(cands, sdg, contract, seed: int = 0) -> dict:
    from patchwarden.rules_v5.explore_v5 import _is_ranking

    probe = _probe_ids(contract.name)
    if not any(c.id in probe for c in cands):
        return _ORIG["prioritize"](cands, sdg, contract, seed=seed)
    out = _ORIG["prioritize"]([c for c in cands if c.id not in probe], sdg, contract, seed=seed)
    tail = _ORIG["prioritize"]([c for c in cands if c.id in probe], sdg, contract, seed=seed)
    for k, v in list(out.items()):
        extra = tail.get(k)
        if _is_ranking(v) and _is_ranking(extra):
            out[k] = list(v) + [dict(r, rank=len(v) + i + 1) for i, r in enumerate(extra)]
    out["rules_v6_probe_candidates"] = sum(1 for c in cands if c.id in probe)
    return out


def order_units(strategy, pool, rankings, sdg, contract, cands, seed: int = 0):
    from patchwarden.rules_v5.explore_v5 import _split_rankings

    probe = _probe_ids(contract.name)
    if not any(cid in probe for cid in pool):
        return _ORIG["order_units"](strategy, pool, rankings, sdg, contract, cands, seed=seed)
    ra, rb = _split_rankings(rankings, probe)  # (the rest, probe rankings)
    pa = {cid: us for cid, us in pool.items() if cid not in probe}
    pb = {cid: us for cid, us in pool.items() if cid in probe}
    ca = {cid: c for cid, c in cands.items() if cid not in probe}
    cb = {cid: c for cid, c in cands.items() if cid in probe}
    head = list(_ORIG["order_units"](strategy, pa, ra, sdg, contract, ca, seed=seed)) if pa else []
    tail = list(_ORIG["order_units"](strategy, pb, rb, sdg, contract, cb, seed=seed))
    tail.sort(key=lambda u: len(u.sigs))  # stable: the ranking order within each length
    return head + tail


# ------------------------------------------------------------------------------------------------ main run
def explore(det, contract, items, ordered, pool_info, witness_dir: Path, replay_fn, t0: float | None = None) -> dict:
    from patchwarden.symbolic import classify as C

    probe = _probe_ids(contract.name)
    t0 = t0 if t0 is not None else time.monotonic()
    p_items = [(c, p) for c, p in items if c.id in probe]
    if not p_items:
        return _ORIG["explore"](det, contract, items, ordered, pool_info, witness_dir, replay_fn, t0=t0)
    h_items = [(c, p) for c, p in items if c.id not in probe]
    p_units = [u for u in ordered if u.cand_id in probe]
    h_units = [u for u in ordered if u.cand_id not in probe]
    rec = {"cap_s": PROBE_HEAD_S, "candidates": len(p_items), "units": len(p_units)}
    PHASE[contract.name] = rec
    outer = _budget.current()
    pdet, crec = build_copy(det, contract)
    rec["copy"] = crec
    left_out, out_ids = [], set()
    if pdet is not None:
        gone = set((COPY.get(contract.name) or {}).get("dropped_ids") or [])
        if gone:  # candidates whose every site was left out of the copy are not checked (recorded below)
            left_out = [(c, p) for c, p in p_items if not (_cand_sites(c) - gone)]
            out_ids = {c.id for c, _p in left_out}
            p_items = [(c, p) for c, p in p_items if c.id not in out_ids]
            p_units = [u for u in p_units if u.cand_id not in out_ids]
            rec["candidates_left_out"] = sorted(out_ids)
    if pdet is not None and not p_items:
        PDET[contract.name] = pdet
        rec["skipped"] = "no probe candidate has a site in the copy"
        a = None
    elif pdet is None:
        rec["skipped"] = crec.get("reason")
        a = None
    else:
        PDET[contract.name] = pdet
        rem = outer.remaining() if outer is not None else None
        lim = PROBE_HEAD_S if rem is None else max(0.0, min(PROBE_HEAD_S, rem))
        pbud = _budget.Budget(lim)
        rec["started_s"] = round(time.monotonic() - t0, 2)

        def p_replay(res: dict) -> list[dict]:
            with _budget.activate(outer):  # a replay is never cut by the phase cap
                reps = replay_fn(res)
            if any((r.get("confirmation") or {}).get("status") == "CONFIRMED" for r in reps):
                pbud.limit_s = max(0.0, pbud.elapsed())  # the phase ends at its first confirmed finding
                rec["ended_at_first_confirmed"] = True
            return reps

        with _budget.activate(pbud):
            a = _ORIG["explore"](pdet, contract, p_items, p_units, pool_info, witness_dir, p_replay, t0=t0)
        rec["ended_s"] = round(time.monotonic() - t0, 2)
        rec["units_checked"] = a["units_checked"]
        rec["first_confirmed_s"] = a["first_confirmed_s"]
        for ev in a["timeline"]:
            ev["rules_v6_probe"] = True
    for cand, _p in p_items:
        pool_info.setdefault(cand.id, {})["rules_v6_probe"] = True
    for cand, _p in left_out:
        pool_info.setdefault(cand.id, {})["rules_v6_probe"] = True
    if a is None:  # recorded as not explored, with the reason
        a = {"results": {}, "timeline": [], "units_checked": 0, "first_confirmed_s": None}
    for cand, prop in ([] if "units_checked" in rec else p_items) + left_out:
        units = (pool_info.get(cand.id) or {}).get("units", 0)
        why = ("every site it can execute was left out of the copy (the compiler rejected their functions)"
               if cand.id in out_ids else f"rules v6 probe phase skipped ({rec.get('skipped')})")
        # the frozen record writer gives every candidate that never started the time-limit reason; the actual
        # reason is kept with the candidate's pool entry (exploration.json) and in tiers.json (rules_v6.probe_phase)
        pool_info.setdefault(cand.id, {})["rules_v6_not_checked"] = why
        a["results"][cand.id] = {
            "property_id": prop.id, "status": C.UNKNOWN, "reason": f"not checked: {why}",
            "sequence_checks": [], "unsupported": [], "coverage": {"pool_units": units, "units_checked": 0},
            "bounds": {}, "replays": [], "verification_s": 0.0, "replay_s": 0.0, "confirmed": False,
            "started": False}
    b = _ORIG["explore"](det, contract, h_items, h_units, pool_info, witness_dir, replay_fn, t0=t0) if h_items else \
        {"results": {}, "timeline": [], "units_checked": 0, "first_confirmed_s": None}
    firsts = [x for x in (a["first_confirmed_s"], b["first_confirmed_s"]) if x is not None]
    out = dict(b)
    out.update({"results": {**a["results"], **b["results"]},
                "timeline": sorted(a["timeline"] + b["timeline"], key=lambda e: (e["start_s"], e["unit"])),
                "units_checked": a["units_checked"] + b["units_checked"],
                "first_confirmed_s": min(firsts) if firsts else None, "rules_v6": rec})
    return out


# ------------------------------------------------------------------------------------------------ replay
def _is_probe_check(sc: dict) -> bool:
    w = sc.get("witness") or {}
    return ((w.get("property_spec") or {}).get("template")) == "no_wrap_probe"


def _replay_all(cfg, view, task_dir, contract, results, witness_dir, run_dir) -> list[dict]:
    probe = [r for r in results if any(_is_probe_check(sc) for sc in r.get("sequence_checks") or [])]
    if not probe:
        return _ORIG["replay_all"](cfg, view, task_dir, contract, results, witness_dir, run_dir)
    rest = [r for r in results if r not in probe]
    out = _ORIG["replay_all"](cfg, view, task_dir, contract, rest, witness_dir, run_dir) if rest else []
    return out + replay_probe(cfg, view, task_dir, contract, probe, run_dir)


def replay_probe(cfg, view, task_dir, contract, results, run_dir) -> list[dict]:
    """Replay probe witnesses on the instrumented copy, then on the original (see the module docstring)."""
    import re

    from patchwarden import pipeline as P
    from patchwarden.errors import PatchWardenError
    from patchwarden.replay.foundry_replay import replay_witness
    from patchwarden.symbolic import classify as C

    src_map, target_file = P._replay_sources(view, task_dir)
    spec_t = P._target_spec(view, contract)
    cp = COPY.get(contract.name)
    out = []
    i = 0
    for r in results:
        if r.get("status") != C.VIOLATED:
            continue
        for sc in r.get("sequence_checks") or []:
            if (sc.get("classification") or {}).get("status") != C.VIOLATED:
                continue
            witness = sc.get("witness")
            if not witness:
                why = (sc.get("classification") or {}).get("witness_error") or "no witness was extracted"
                out.append(P.unreplayable_record(r["property_id"], sc, f"no replayable witness: {why}"))
                continue
            if cp is None:
                out.append(P.unreplayable_record(r["property_id"], sc, "no instrumented copy to replay on"))
                continue
            key = cp["key"] if cp["key"] in src_map else _source_key(src_map, contract)
            if key is None:
                out.append(P.unreplayable_record(r["property_id"], sc, "replay sources do not hold the analysed file"))
                continue
            inst_map = dict(src_map)
            inst_map[key] = cp["text"]
            spec = _copy.deepcopy(witness.get("property_spec") or {})
            spec.setdefault("params", {})["observe_sites"] = True
            try:
                plan = P._rebuild_plan(cfg, view, contract, dict(witness, property_spec=spec))
            except PatchWardenError as exc:
                out.append(P.unreplayable_record(r["property_id"], sc, f"replay plan could not be rebuilt: {exc}"))
                continue
            i += 1
            wd = Path(run_dir) / f"probe_replay_{i}"
            fr = replay_witness(cfg, wd, inst_map, spec_t, plan, witness, target_file)
            rec = {"property_id": r["property_id"], "check_id": sc.get("check_id"), "sequence": sc.get("sequence"),
                   "witness_file": sc.get("witness_file"), "foundry_replay": fr.as_dict(), "rules_v6": "probe copy"}
            er = None
            if fr.status == "CONFIRMED":
                oks = [bool(s.get("ok")) for s in fr.executed_steps]
                eq = _copy.copy(plan)
                eq.observations = list(plan.observations)
                eq.assertion_sol = "!(" + " && ".join(f"ok{j}" if ok else f"!ok{j}" for j, ok in enumerate(oks)) + ")"
                er = replay_witness(cfg, wd.parent / f"{wd.name}_original", src_map, spec_t, eq, witness, target_file)
                rec["original_replay"] = er.as_dict()
                rec["original_replay_expects_ok"] = oks
            wrapped = []
            for k, v in (fr.post_state or {}).items():
                m = re.search(r"aegisSite(\d+)", str(k))
                try:
                    if m and int(v) != 0:
                        wrapped.append(int(m.group(1)))
                except (TypeError, ValueError):
                    pass
            rec["wrapped_sites"] = sorted(set(wrapped))
            ok = fr.status == "CONFIRMED" and er is not None and er.status == "CONFIRMED"
            rec["confirmation"] = {"status": "CONFIRMED" if ok else "UNCONFIRMED", "foundry": fr.status,
                                   "original": er.status if er is not None else None, "anvil": None,
                                   "independently_reproduced": False,
                                   "method": "replayed on the instrumented copy and on the original contract"}
            if not ok:
                rec["confirmation"]["reason"] = (fr.reason if fr.status != "CONFIRMED" else
                                                 f"the original contract behaved differently: {er.reason}")[:600]
            out.append(rec)
    return out


# ------------------------------------------------------------------------------------------------ possible-wrap tier
def _seeds_for(contract, f) -> list[dict]:
    from .templates_v6 import MAX_SEEDS

    reads = (getattr(f, "v6", None) or {}).get("reads") or {}
    seeds = []
    for e in reads.get("entries") or []:
        sv = contract.var(e["var"])
        if sv is not None and sv.observable and (sv.value_abi or "").startswith("uint") \
                and len(sv.key_abis) == len(e["keys"]):
            seeds.append({"var": e["var"], "keys": e["keys"]})
    for n in reads.get("scalars") or []:
        sv = contract.var(n)
        if sv is not None and not sv.is_mapping and sv.observable and (sv.value_abi or "").startswith("uint"):
            seeds.append({"var": n, "keys": []})
    return seeds[:MAX_SEEDS]


def possible_tier(cfg, task_ref: str, mode: str, contract, records: list[dict], run_dir: Path) -> list[dict]:
    """Runs in v4's modular-tier slot; returns [] for ``tiers['modular']`` and keeps its record in ``POSSIBLE``."""
    from patchwarden.discovery import run as R
    from patchwarden.discovery.infer import _cid
    from patchwarden.pipeline import _open_view
    from patchwarden.properties.harness import HarnessWriter, generate_harness
    from patchwarden.properties.model import Property, dump_property
    from patchwarden.properties.templates import compile_property
    from patchwarden.rules_v3 import explore_v3 as E3
    from patchwarden.symbolic import classify as C

    t_start = time.monotonic()
    rec = {"budget_s": POSSIBLE_S, "unit_cap_s": POSSIBLE_UNIT_S, "replay_budget_s": POSSIBLE_REPLAY_S,
           "functions": [], "confirmed": False}
    POSSIBLE[contract.name] = rec
    cp, pdet = COPY.get(contract.name), PDET.get(contract.name)
    if cp is None or pdet is None:
        rec["reason"] = "no instrumented copy (see rules_v6.probe_phase.copy)"
        return []
    pids = set(cp["possible_ids"])
    base = {}
    for r in records:
        if r.get("template") == "no_wrap_probe" and r.get("property") and r.get("functions"):
            base[r["functions"][0]] = r["property"]
    from patchwarden.discovery.infer import _sig

    work = []
    for f in contract.mutating_entry_points():
        sig = _sig(f)
        ids = [i for i in ((getattr(f, "v6", None) or {}).get("sites") or []) if i in pids]
        if ids and sig in base:
            work.append((sig, ids, _seeds_for(contract, f)))
    rec["eligible_functions"] = len(work)
    if not work:
        rec["reason"] = "no entry point can execute a site this tier counts"
        return []
    view = _open_view(cfg, R.resolve_task(cfg, task_ref), mode)
    task_dir = R.resolve_task(cfg, task_ref)
    wdir = Path(run_dir) / "witnesses_possible"
    wdir.mkdir(exist_ok=True)
    bud = _budget.Budget(POSSIBLE_S)
    rbud = None
    with _budget.activate(bud):
        for n, (sig, ids, seeds) in enumerate(work):
            frec = {"function": sig, "sites": ids, "seeds": seeds, "status": C.UNKNOWN}
            rec["functions"].append(frec)
            if rec["confirmed"]:
                frec["reason"] = "not checked: the tier stops at its first confirmed possible wrap"
                continue
            if bud.exhausted(_budget.MIN_START_S):
                frec["reason"] = "not checked: tier budget reached"
                continue
            spec = _copy.deepcopy(base[sig])
            spec["id"] = _cid("arithmetic", "no_wrap_possible", sig)
            spec["title"] = f"possible-wrap tier: a successful call to {sig} from seeded stored values wraps nothing"
            spec["params"] = {"function": sig, "sites": ids, "counter": "possible", "seeds": seeds}
            try:
                prop = Property.model_validate(spec)
                plan = compile_property(cfg, contract, prop)
                plan.property_id = f"{prop.id}__pw"
                src = generate_harness(plan, pdet.harness_solc, pdet.target_file)
            except Exception as exc:
                frec["reason"] = f"cannot be checked: {exc}"[:300]
                continue
            frec["seeded"] = [{"var": s["var"], "keys": s["keys"], "leaf": s["leaf"]} for s in plan.v6_seeds or []]
            name = HarnessWriter(plan, pdet.harness_solc, pdet.target_file).contract_name()
            pdet._current_spec = dump_property(prop)
            pdet._build({f"test/{name}.t.sol": src})
            plan.timeout_seconds = min(plan.timeout_seconds, POSSIBLE_UNIT_S)
            sc = pdet._run_one(name, plan, [sig], wdir)
            E3._retire(pdet, [name])
            frec["status"] = sc.status
            frec["reason"] = (sc.classification or {}).get("reason")
            if sc.status != C.VIOLATED or not sc.witness:
                continue
            if rbud is None:
                rbud = _budget.Budget(POSSIBLE_REPLAY_S)
            if rbud.exhausted(_budget.MIN_START_S):
                frec["replay"] = "not replayed: replay budget reached"
                continue
            with _budget.activate(rbud):
                reps = replay_probe(cfg, view, task_dir, contract,
                                    [{"status": C.VIOLATED, "property_id": prop.id, "sequence_checks": [asdict(sc)]}],
                                    Path(run_dir) / "possible_replays" / f"f{n}")
            frec["replays"] = reps
            frec["witness_file"] = sc.witness_file
            frec["witness_leaves"] = (sc.witness or {}).get("leaves")
            if any((x.get("confirmation") or {}).get("status") == "CONFIRMED" for x in reps):
                frec["confirmed"] = True
                frec["wrapped_sites"] = sorted({s for x in reps for s in x.get("wrapped_sites") or []})
                rec["confirmed"] = True
    rec["wall_s"] = round(time.monotonic() - t_start, 2)
    return []


# ------------------------------------------------------------------------------------------------ record
def run_discovery(cfg, task_ref, mode="blind", strategy="semantic", budget=None, file=None, contract_name=None,
                  out_dir=None, replay=True, reviews_file=None, seed=0, time_limit_s=None, time_limit_mode="hard",
                  exploration=None, exploration_depth=None) -> dict:
    """v5's run (with phase P inside the main run and the possible-wrap tier in the modular slot), then the
    ``rules_v6`` record in ``tiers.json``."""
    import json

    from patchwarden.util.jsonio import write_json

    from . import infer_v6

    infer_v6.PROBE_IDS.clear()
    infer_v6.STASH.clear()
    for d in (COPY, PDET, PHASE, POSSIBLE):
        d.clear()
    out = _ORIG["run_discovery"](cfg, task_ref, mode, strategy, budget, file, contract_name, out_dir, replay,
                                 reviews_file, seed, time_limit_s, time_limit_mode, exploration, exploration_depth)
    name = out.get("contract") or ""
    rec = {"schema": "patchwarden.rules_v6_tiers/1", "probe_candidates": infer_v6.STASH.get(name),
           "probe_phase": PHASE.get(name), "possible_wrap": POSSIBLE.get(name),
           "possible_site_ids": (COPY.get(name) or {}).get("possible_ids"),
           "modular_tier": "not run in v6 (its slot runs the possible-wrap tier)"}
    try:
        tp = Path(out.get("_run_dir") or ".") / "tiers.json"
        tiers = json.loads(tp.read_text()) if tp.is_file() else {}
        tiers["rules_v6"] = rec
        write_json(tp, tiers)
    except Exception as exc:  # recorded, never hidden; the main result stands
        log.warning("rules v6: could not record the v6 tier entry: %s", exc)
        rec["record_error"] = f"{type(exc).__name__}: {exc}"[:300]
    pw = POSSIBLE.get(name) or {}
    out["rules_v6"] = {"probe_candidates": len((infer_v6.STASH.get(name) or {}).get("probe_candidates") or []),
                       "probe_phase": {k: v for k, v in (PHASE.get(name) or {}).items() if k != "copy"},
                       "possible_wrap_confirmed": bool(pw.get("confirmed"))}
    return out


def install() -> None:
    from patchwarden import pipeline as P
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R
    from patchwarden.rules_v4 import explore_v4 as E4

    if _ORIG:
        return
    _ORIG.update({"prioritize": R.prioritize, "order_units": X.order_units, "explore": X.explore,
                  "modular": E4._modular, "run_discovery": R.run_discovery, "replay_all": P._replay_all,
                  "prefix": set(X.PREFIX_TEMPLATES)})
    R.prioritize = prioritize
    X.order_units = order_units
    X.explore = explore
    E4._modular = possible_tier
    R.run_discovery = run_discovery
    P._replay_all = _replay_all
    X.PREFIX_TEMPLATES = set(X.PREFIX_TEMPLATES) | {"no_wrap_probe"}


def uninstall() -> None:
    from patchwarden import pipeline as P
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R
    from patchwarden.rules_v4 import explore_v4 as E4

    if not _ORIG:
        return
    R.prioritize = _ORIG["prioritize"]
    X.order_units = _ORIG["order_units"]
    X.explore = _ORIG["explore"]
    E4._modular = _ORIG["modular"]
    R.run_discovery = _ORIG["run_discovery"]
    P._replay_all = _ORIG["replay_all"]
    X.PREFIX_TEMPLATES = _ORIG["prefix"]
    _ORIG.clear()
    for d in (COPY, PDET, PHASE, POSSIBLE):
        d.clear()
