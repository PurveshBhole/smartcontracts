"""Semantic-guided transaction exploration (Phase 3.1, task 4).

Exhaustive checking (Phases 1-3) verifies one candidate at a time over every call sequence up to its
depth. Under a hard per-contract time limit that spends the whole budget on whichever candidate comes
first. The explorer instead works on a single pool of **units** — (candidate property, call sequence)
pairs — and a *strategy* decides the order in which units are checked. Every strategy draws from the
same pool, uses the same Halmos/Foundry machinery (no new EVM executor), the same batch size and the
same hard budget, so strategies differ only in the order of the work.

Pool (strategy-independent):
  * contract-wide properties: every sequence of length 1..d over the property's entry points, with d the
    depth inference chose for the property (the strategies reorder the same sequences exhaustive
    checking would run);
  * pinned relational properties: their pinned sequence; templates that measure around the LAST call
    (``PREFIX_TEMPLATES``) also get every sequence of length 1..D that ends with the measured call, so
    other functions can put the contract into the state the last call needs (e.g. ``init(); run()``).

Strategies:
  * ``semantic``        candidate priority (Phase 2 semantic score) + sequence relevance from the semantic
                        dependency graph: consecutive calls linked by an ``enables`` edge (state
                        transition), shared storage (``data_flow``), asset flow (a call that brings value
                        in followed by one that takes value out) or authorization (a call that writes a
                        variable another call's authorization guard reads); a call to the property's own
                        functions last; a penalty per unrelated adjacent pair and per extra step;
  * ``semantic_cost``   the same score per expected second (hand-set unit-cost model, not fitted);
  * ``semantic_no_sdg`` ablation: semantic candidate priority, sequences in deterministic order (no
                        dependency-graph relevance);
  * ``deterministic``   baseline candidate order, sequences by length then declaration order (what
                        exhaustive checking does);
  * ``random``          seeded shuffle of the pool;
  * ``coverage``        greedy static coverage: next the unit covering the most not-yet-covered functions,
                        adjacent function pairs and candidates.

A candidate whose unit is violated is replayed at once (Foundry + independent Anvil); once confirmed its
remaining units are skipped. A candidate is ``PROVED_BOUNDED`` only if every unit of its pool was checked
and proved with complete coverage; partial exploration is ``UNKNOWN`` (never a negative).
"""

from __future__ import annotations

import hashlib
import itertools
import random
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from patchwarden.errors import PropertyError
from patchwarden.logging_utils import get_logger
from patchwarden.properties.harness import HarnessWriter, generate_harness
from patchwarden.properties.templates import TemplateCompiler, compile_property, entry_points
from patchwarden.symbolic import classify as C
from patchwarden.util import budget as _budget

log = get_logger("explore")
EXPLORATION_SCHEMA = "patchwarden.exploration/1"
STRATEGIES = ("semantic", "semantic_cost", "semantic_no_sdg", "deterministic", "random", "coverage")
PREFIX_TEMPLATES = {"no_wraparound"}
DEFAULT_DEPTH = 3
MAX_UNITS_PER_CANDIDATE = 400
BATCH = 6
# Hand-set weights (chosen on development contracts only; never fitted on test data).
W = {"cand": 2.0, "enables": 1.0, "auth": 1.0, "asset": 0.8, "flow": 0.5, "repeat": 0.1, "target_last": 0.6,
     "unrelated": -0.4, "per_extra_step": -0.5,
     # each further unit of the same candidate is pushed back, so a hard budget reaches every candidate
     # before it exhausts one candidate's sequences (interleaving; tuned on development contracts)
     "rank_decay": 0.6}
UNIT_COST = {"base": 1.0, "per_step": 0.6}  # relative units of expected Halmos time (hand-set)
# Under a hard budget one unit may use at most this share of the per-contract limit (and never less than
# UNIT_MIN_S): one exploding unit must not starve every other candidate. Units stopped by this cap are
# inconclusive, never negative.
UNIT_SHARE = 0.25
UNIT_MIN_S = 15.0


def unit_timeout(plan_timeout: float) -> float:
    b = _budget.current()
    if b is None or b.limit_s is None:
        return plan_timeout
    return min(plan_timeout, max(UNIT_MIN_S, UNIT_SHARE * b.limit_s))


@dataclass
class Unit:
    uid: str
    cand_id: str
    sigs: tuple[str, ...]
    afs: list = field(repr=False)
    kind: str  # pinned | prefixed | enumerated | fixed


# ---------------------------------------------------------------------------------------------
# pool
# ---------------------------------------------------------------------------------------------

def build_pool(cfg, contract, items: list[tuple], depth: int = DEFAULT_DEPTH) -> tuple[dict[str, list[Unit]], dict]:
    """items: [(candidate, Property)]. Returns ({cand_id: [Unit]}, {cand_id: pool info})."""
    pool: dict[str, list[Unit]] = {}
    info: dict[str, dict] = {}
    for cand, prop in items:
        tc = TemplateCompiler(cfg, contract)
        units: list[Unit] = []
        blockers: list[str] = []
        try:
            pinned = tc.fixed_sequence(prop)
            fixed = tc.fixed_function(prop)
        except PropertyError as exc:
            info[cand.id] = {"units": 0, "blockers": [str(exc)], "kind": "unsupported", "truncated": False}
            pool[cand.id] = []
            continue

        def add(afs, kind):
            sigs = tuple(a.signature for a in afs)
            units.append(Unit(f"{cand.id}::{'>'.join(sigs)}", cand.id, sigs, list(afs), kind))

        truncated = False
        if pinned is not None:
            add(pinned, "pinned")
            if prop.template in PREFIX_TEMPLATES:
                entries, excluded, _ = entry_points(contract, prop.model_copy(update={"target": prop.target.model_copy(
                    update={"functions": ["*"], "exclude_functions": [], "sequence": None})}))
                tail = [pinned[-1]]
                seen = {tuple(a.signature for a in pinned)}
                for n in range(1, depth + 1):
                    for combo in itertools.product(entries, repeat=n - 1):
                        seq = list(combo) + tail
                        key = tuple(a.signature for a in seq)
                        if key in seen:
                            continue
                        if len(units) >= MAX_UNITS_PER_CANDIDATE:
                            truncated = True
                            break
                        seen.add(key)
                        add(seq, "prefixed")
                if excluded:
                    blockers.append("entry points not modeled: " + ", ".join(e["signature"] for e in excluded))
            kind = "pinned"
        elif fixed is not None:
            add([fixed], "fixed")
            kind = "fixed"
        else:
            entries, excluded, _ = entry_points(contract, prop)
            # contract-wide properties keep the depth inference chose (deeper harnesses grow past solc's
            # stack limit); the exploration depth governs prefix extension of pinned properties
            d = tc.depth_for(prop)
            for n in range(1, d + 1):
                for combo in itertools.product(entries, repeat=n):
                    if len(units) >= MAX_UNITS_PER_CANDIDATE:
                        truncated = True
                        break
                    add(list(combo), "enumerated")
            if excluded:
                blockers.append("entry points not modeled: " + ", ".join(e["signature"] for e in excluded))
            kind = "enumerated"
        if truncated:
            blockers.append(f"pool truncated at {MAX_UNITS_PER_CANDIDATE} sequences")
        pool[cand.id] = units
        info[cand.id] = {"units": len(units), "blockers": blockers, "kind": kind, "truncated": truncated,
                         "depth": depth}
    return pool, info


# ---------------------------------------------------------------------------------------------
# relations from the semantic dependency graph
# ---------------------------------------------------------------------------------------------

class Relations:
    def __init__(self, sdg: dict, contract):
        self.enables, self.flow, self.auth, self.asset = set(), set(), set(), set()
        edges = sdg.get("edges") or []
        writes: dict[str, set[str]] = {}
        for e in edges:
            src, dst, k = e["src"], e["dst"], e["kind"]
            if k == "enables":
                self.enables.add((src[3:], dst[3:]))
            elif k == "data_flow":
                self.flow.add((src[3:], dst[3:]))
            elif k == "writes":
                writes.setdefault(src[3:], set()).add(dst[4:])
        auth_vars: dict[str, set[str]] = {}  # auth node -> vars
        for e in edges:
            if e["kind"] == "auth_reads":
                auth_vars.setdefault(e["src"], set()).add(e["dst"][4:])
        guarded: dict[str, set[str]] = {}
        for e in edges:
            if e["kind"] == "guarded_by":
                guarded.setdefault(e["src"][3:], set()).update(auth_vars.get(e["dst"], set()))
        for a, wv in writes.items():
            for b, gv in guarded.items():
                if wv & gv:
                    self.auth.add((a, b))
        sources, sinks = set(), set()
        for f in contract.functions:
            if not f.is_entry_point:
                continue
            sig = f.signature
            effs = getattr(f, "write_effects", None) or []
            if f.payable or any(e.get("op") == "rmw" and e.get("operator") == "+" for e in effs):
                sources.add(sig)
            if f.sends_eth or any(e.get("op") == "rmw" and e.get("operator") == "-" for e in effs):
                sinks.add(sig)
        self.asset = {(a, b) for a in sources for b in sinks}
        self.targets: dict[str, set[str]] = {}

    def pair(self, a: str, b: str) -> float:
        s = 0.0
        if (a, b) in self.enables:
            s = max(s, W["enables"])
        if (a, b) in self.auth:
            s = max(s, W["auth"])
        if (a, b) in self.asset:
            s = max(s, W["asset"])
        if (a, b) in self.flow:
            s = max(s, W["flow"])
        if a == b and s == 0.0:
            s = W["repeat"]
        return s if s else W["unrelated"]


def _cand_priority(rankings: dict, key: str) -> dict[str, float]:
    order = [e["candidate_id"] for e in rankings.get(key) or []]
    n = max(len(order), 1)
    return {cid: 1.0 - i / n for i, cid in enumerate(order)}


def seq_score(u: Unit, rel: Relations, cand_functions: set[str]) -> float:
    s = 0.0
    for a, b in zip(u.sigs, u.sigs[1:]):
        s += rel.pair(a, b)
    if u.sigs and u.sigs[-1] in cand_functions:
        s += W["target_last"]
    s += W["per_extra_step"] * (len(u.sigs) - 1)
    return s


def unit_cost(u: Unit) -> float:
    return UNIT_COST["base"] + UNIT_COST["per_step"] * len(u.sigs)


def order_units(strategy: str, pool: dict[str, list[Unit]], rankings: dict, sdg: dict, contract, cands: dict,
                seed: int = 0) -> list[Unit]:
    """Order the whole pool for ``strategy`` (deterministic given the seed)."""
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown exploration strategy {strategy!r} (choose from {STRATEGIES})")
    units = [u for us in pool.values() for u in us]
    decl = {f.signature: i for i, f in enumerate(contract.functions)}

    def lex(u: Unit) -> tuple:
        return (len(u.sigs), tuple(decl.get(s, 999) for s in u.sigs), u.uid)

    if strategy == "random":
        out = sorted(units, key=lambda u: u.uid)
        random.Random(seed).shuffle(out)
        return out
    if strategy == "deterministic":
        base = _cand_priority(rankings, "baseline")
        return sorted(units, key=lambda u: (len(u.sigs), -base.get(u.cand_id, 0.0), lex(u)))
    if strategy == "coverage":
        remaining = sorted(units, key=lex)
        covered: set = set()
        out = []

        def feats(u: Unit) -> set:
            f = {("fn", s) for s in u.sigs} | {("pair", a, b) for a, b in zip(u.sigs, u.sigs[1:])}
            return f | {("cand", u.cand_id)}

        fs = {u.uid: feats(u) for u in remaining}
        while remaining:
            best = max(remaining, key=lambda u: (len(fs[u.uid] - covered), -len(u.sigs)))
            gain = len(fs[best.uid] - covered)
            if gain == 0:  # everything covered: continue in deterministic order
                out.extend(remaining)
                break
            out.append(best)
            covered |= fs[best.uid]
            remaining.remove(best)
        return out
    prio = _cand_priority(rankings, "semantic")
    rel = Relations(sdg, contract)
    fns = {cid: set(c.functions or []) for cid, c in cands.items()}

    def base(u: Unit) -> float:
        if strategy == "semantic_no_sdg":  # ablation: same candidate priority, no dependency-graph relevance
            return W["cand"] * prio.get(u.cand_id, 0.0)
        return W["cand"] * prio.get(u.cand_id, 0.0) + seq_score(u, rel, fns.get(u.cand_id, set()))

    if strategy == "semantic_cost":
        lo = min((base(u) for u in units), default=0.0)

        def value(u: Unit) -> float:
            return (base(u) - lo + 0.1) / unit_cost(u)
    else:
        value = base
    # rank of each unit within its candidate (by value, then deterministic order) -> interleaving decay
    rank: dict[str, int] = {}
    by_cand: dict[str, list[Unit]] = {}
    for u in units:
        by_cand.setdefault(u.cand_id, []).append(u)
    for us in by_cand.values():
        for r, u in enumerate(sorted(us, key=lambda u: (-value(u), lex(u)))):
            rank[u.uid] = r
    decay = W["rank_decay"] if strategy != "semantic_cost" else W["rank_decay"] / 2.0
    return sorted(units, key=lambda u: (-(value(u) - decay * rank[u.uid]), lex(u)))


# ---------------------------------------------------------------------------------------------
# execution
# ---------------------------------------------------------------------------------------------

def explore(det, contract, items: list[tuple], ordered: list[Unit], pool_info: dict, witness_dir: Path,
            replay_fn, t0: float | None = None) -> dict:
    """Check units in ``ordered`` under the active hard budget.

    ``det``: a :class:`patchwarden.symbolic.detect.Detector`; ``replay_fn(result_dict) -> list[replay records]``.
    Returns per-candidate results (PropertyResult-like dicts), replay records and a timeline."""
    from patchwarden.properties.model import dump_property

    t0 = t0 if t0 is not None else time.monotonic()
    props = {cand.id: prop for cand, prop in items}
    per: dict[str, dict] = {cid: {"checks": [], "violated": False, "confirmed": False, "replays": [],
                                  "verification_s": 0.0, "replay_s": 0.0} for cid in props}
    timeline: list[dict] = []
    first_confirmed_s = None
    storage_cands: set[str] = set()  # candidates whose harnesses need storage mode (stack too deep)
    i = 0
    checked_units = 0
    while i < len(ordered):
        if _budget.exhausted():
            break
        batch: list[Unit] = []
        while i < len(ordered) and len(batch) < BATCH:
            u = ordered[i]
            i += 1
            if per[u.cand_id]["confirmed"]:
                continue
            batch.append(u)
        if not batch:
            continue
        plans, files = {}, {}
        tb = time.monotonic()
        for u in batch:
            prop = props[u.cand_id]
            try:
                plan = compile_property(det.cfg, contract, prop, sequence=u.afs)
                plan.property_id = f"{prop.id}__x{hashlib.sha1(u.uid.encode()).hexdigest()[:8]}"
                src = generate_harness(plan, det.harness_solc, det.target_file,
                                       storage_mode=u.cand_id in storage_cands)
            except PropertyError as exc:
                per[u.cand_id]["checks"].append({"check_id": None, "sequence": list(u.sigs), "harness_contract": None,
                                                 "classification": C.Classification(
                                                     C.UNKNOWN, f"harness could not be generated: {exc}",
                                                     None, None).as_dict(), "unit": u.uid, "budget": None})
                continue
            name = HarnessWriter(plan, det.harness_solc, det.target_file).contract_name()
            files[f"test/{name}.t.sol"] = src
            plans[name] = (plan, u)
        harness_mode = "storage" if plans and all(u.cand_id in storage_cands for _p, u in plans.values()) else "stack"
        if files:
            det._current_spec = None
            det._build(files)
            if not det._built_ok and "Stack too deep" in (det._build_error or "") and harness_mode == "stack":
                # same fallback as Detector.detect_property: storage-backed inputs/observations
                files = {f"test/{name}.t.sol": generate_harness(plan, det.harness_solc, det.target_file,
                                                                 storage_mode=True)
                         for name, (plan, _u) in plans.items()}
                det._build(files)
                harness_mode = "storage"
                storage_cands.update(u.cand_id for _p, u in plans.values())  # remember: skip the stack attempt
        isolated: dict[str, tuple[bool, str]] = {}
        if files and not det._built_ok and not det._build_budget_event and len(plans) > 1:
            # one oversized harness must not fail the whole batch: build each unit alone (the failing
            # ones are moved out of the workspace by Detector._build) and record per-unit outcomes
            for name, (plan, _u) in plans.items():
                det._build({f"test/{name}.t.sol": generate_harness(plan, det.harness_solc, det.target_file,
                                                                    storage_mode=harness_mode == "storage")})
                isolated[name] = (det._built_ok, det._build_error)
            det._built_ok = any(ok for ok, _e in isolated.values())
        build_s = time.monotonic() - tb
        for name, (plan, u) in plans.items():
            if per[u.cand_id]["confirmed"]:
                continue
            prop = props[u.cand_id]
            det._current_spec = dump_property(prop)
            if name in isolated:
                det._built_ok, det._build_error = isolated[name]
            plan.timeout_seconds = unit_timeout(plan.timeout_seconds)
            ts = time.monotonic()
            sc = det._run_one(name, plan, list(u.sigs), witness_dir)
            sc.harness_mode = harness_mode
            dur = time.monotonic() - ts
            per[u.cand_id]["verification_s"] += dur + build_s / max(len(plans), 1)
            scd = asdict(sc)
            scd["unit"] = u.uid
            per[u.cand_id]["checks"].append(scd)
            if sc.budget != "not_run":
                checked_units += 1
            ev = {"unit": u.uid, "candidate_id": u.cand_id, "sequence": list(u.sigs), "status": sc.status,
                  "budget": sc.budget, "start_s": round(ts - t0, 2), "end_s": round(time.monotonic() - t0, 2)}
            if sc.status == C.VIOLATED:
                per[u.cand_id]["violated"] = True
                tr = time.monotonic()
                res = {"status": C.VIOLATED, "property_id": prop.id, "sequence_checks": [scd]}
                reps = replay_fn(res) if sc.witness else []
                per[u.cand_id]["replays"] += reps
                per[u.cand_id]["replay_s"] += time.monotonic() - tr
                ok = any((r.get("confirmation") or {}).get("status") == "CONFIRMED" for r in reps)
                ev["replay"] = "CONFIRMED" if ok else "UNCONFIRMED"
                ev["end_s"] = round(time.monotonic() - t0, 2)
                if ok:
                    per[u.cand_id]["confirmed"] = True
                    if first_confirmed_s is None:
                        first_confirmed_s = ev["end_s"]
            timeline.append(ev)
            if _budget.exhausted():
                break
    # aggregate per candidate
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
                                                        "pool_kind": info.get("kind"), "truncated": info.get("truncated")},
                        "bounds": {"exploration_depth": info.get("depth"), "attacker_model": "eoa"},
                        "replays": p["replays"], "verification_s": round(p["verification_s"], 2),
                        "replay_s": round(p["replay_s"], 2), "confirmed": p["confirmed"],
                        "started": bool(checks)}
    return {"results": results, "timeline": timeline, "units_checked": checked_units,
            "first_confirmed_s": first_confirmed_s}
