"""Rules v5: the new candidates run only in time v4 leaves unused.

* ``prioritize`` (``discovery.run``): v4's rankings are computed on v4's candidates alone, so they are exactly v4's
  (the semantic ranking is relative: a new candidate ranked in between would change v4's order); the new
  candidates are ranked on their own and appended to every strategy's list (ranks continue after v4's).
* ``order_units`` (``discovery.explore``): v4's unit order is computed on v4's pool alone (exactly v4's), then the new
  candidates' units follow in their own order.
* ``explore`` (``discovery.explore``): v4's exploration (short first pass, then the deferred second pass) runs over
  v4's units, then the same exploration runs over the new units, from the same start time and under the same hard
  budget. When v4's units use up the budget, the new candidates are recorded as not explored ("explored 0 of N
  sequences before the time limit"), never as holding. The second phase reuses the first phase's worker
  workspaces. Timeline events of the second phase and the pool records of the new candidates carry
  ``rules_v5_tail``.
* ``_modular`` (rules v4's modular tier, never counted): v4's candidates only, as in the v4 arm.
* ``run_discovery`` (``discovery.run``): v4's run; afterwards ``tiers.json`` gets a ``rules_v5`` record (the new
  candidates, the rule that proposed each, the second phase's start and units).
"""

from __future__ import annotations

import time
from pathlib import Path

from patchwarden.logging_utils import get_logger

log = get_logger("rules_v5")
TAIL: dict[str, dict] = {}  # this process: contract name -> second-phase record
_ORIG: dict = {}


def _new(name: str) -> set[str]:
    from .infer_v5 import NEW_IDS

    return set(NEW_IDS.get(name) or [])


def _is_ranking(v) -> bool:
    return isinstance(v, list) and all(isinstance(r, dict) and "candidate_id" in r for r in v)


def _split_rankings(rankings: dict, new: set[str]) -> tuple[dict, dict]:
    a, b = {}, {}
    for k, v in rankings.items():
        if _is_ranking(v):
            a[k] = [r for r in v if r["candidate_id"] not in new]
            b[k] = [r for r in v if r["candidate_id"] in new]
        else:
            a[k] = b[k] = v
    return a, b


# ------------------------------------------------------------------------------------------------ ranking and order
def prioritize(cands, sdg, contract, seed: int = 0) -> dict:
    new = _new(contract.name)
    if not any(c.id in new for c in cands):
        return _ORIG["prioritize"](cands, sdg, contract, seed=seed)
    out = _ORIG["prioritize"]([c for c in cands if c.id not in new], sdg, contract, seed=seed)
    tail = _ORIG["prioritize"]([c for c in cands if c.id in new], sdg, contract, seed=seed)
    for k, v in list(out.items()):
        extra = tail.get(k)
        if _is_ranking(v) and _is_ranking(extra):
            out[k] = list(v) + [dict(r, rank=len(v) + i + 1) for i, r in enumerate(extra)]
    out["rules_v5_tail_candidates"] = sum(1 for c in cands if c.id in new)
    return out


def order_units(strategy, pool, rankings, sdg, contract, cands, seed: int = 0):
    new = _new(contract.name)
    if not any(cid in new for cid in pool):
        return _ORIG["order_units"](strategy, pool, rankings, sdg, contract, cands, seed=seed)
    ra, rb = _split_rankings(rankings, new)
    pa = {cid: us for cid, us in pool.items() if cid not in new}
    pb = {cid: us for cid, us in pool.items() if cid in new}
    ca = {cid: c for cid, c in cands.items() if cid not in new}
    cb = {cid: c for cid, c in cands.items() if cid in new}
    return (list(_ORIG["order_units"](strategy, pa, ra, sdg, contract, ca, seed=seed))
            + list(_ORIG["order_units"](strategy, pb, rb, sdg, contract, cb, seed=seed)))


# ------------------------------------------------------------------------------------------------ two-phase exploration
def explore(det, contract, items, ordered, pool_info, witness_dir: Path, replay_fn, t0: float | None = None) -> dict:
    from patchwarden.rules_v3 import explore_v3 as E3

    new = _new(contract.name)
    t0 = t0 if t0 is not None else time.monotonic()
    tail_items = [(c, p) for c, p in items if c.id in new]
    if not tail_items:
        return _ORIG["explore"](det, contract, items, ordered, pool_info, witness_dir, replay_fn, t0=t0)
    head_items = [(c, p) for c, p in items if c.id not in new]
    head_units = [u for u in ordered if u.cand_id not in new]
    tail_units = [u for u in ordered if u.cand_id in new]
    clones: dict[int, object] = {}
    orig_clone = E3._clone

    def clone(d, k: int):  # one workspace per worker for both phases (a new Detector would wipe it)
        if k not in clones:
            clones[k] = orig_clone(d, k)
        return clones[k]

    E3._clone = clone
    try:
        a = _ORIG["explore"](det, contract, head_items, head_units, pool_info, witness_dir, replay_fn, t0=t0)
        tail_start = round(time.monotonic() - t0, 2)
        b = _ORIG["explore"](det, contract, tail_items, tail_units, pool_info, witness_dir, replay_fn, t0=t0)
    finally:
        E3._clone = orig_clone
    for ev in b["timeline"]:
        ev["rules_v5_tail"] = True
    for cand, _p in tail_items:
        pool_info.setdefault(cand.id, {})["rules_v5_tail"] = True
    rec = {"tail_candidates": len(tail_items), "tail_units": len(tail_units), "tail_started_s": tail_start,
           "tail_units_checked": b["units_checked"], "head_units_checked": a["units_checked"],
           "tail_first_confirmed_s": b["first_confirmed_s"]}
    TAIL[contract.name] = rec
    firsts = [x for x in (a["first_confirmed_s"], b["first_confirmed_s"]) if x is not None]
    s4a, s4b = a.get("rules_v4") or {}, b.get("rules_v4") or {}
    return {"results": {**a["results"], **b["results"]},
            "timeline": sorted(a["timeline"] + b["timeline"], key=lambda e: (e["start_s"], e["unit"])),
            "units_checked": a["units_checked"] + b["units_checked"],
            "first_confirmed_s": min(firsts) if firsts else None,
            "rules_v4": {"pass1_cap_s": s4a.get("pass1_cap_s", s4b.get("pass1_cap_s")),
                         "deferred_to_pass2": s4a.get("deferred_to_pass2", 0) + s4b.get("deferred_to_pass2", 0),
                         "pass2_checked": s4a.get("pass2_checked", 0) + s4b.get("pass2_checked", 0)},
            "rules_v5": rec}


# ------------------------------------------------------------------------------------------------ tier and record
def _modular(cfg, task_ref: str, mode: str, contract, records: list[dict], run_dir: Path) -> list[dict]:
    new = _new(contract.name)
    return _ORIG["modular"](cfg, task_ref, mode, contract,
                            [r for r in records if r.get("candidate_id") not in new], run_dir)


def run_discovery(cfg, task_ref, mode="blind", strategy="semantic", budget=None, file=None, contract_name=None,
                  out_dir=None, replay=True, reviews_file=None, seed=0, time_limit_s=None, time_limit_mode="hard",
                  exploration=None, exploration_depth=None) -> dict:
    """v4's run, then the ``rules_v5`` record in ``tiers.json``."""
    import json

    from patchwarden.util.jsonio import write_json

    from . import infer_v5

    infer_v5.NEW_IDS.clear()
    infer_v5.STASH.clear()
    TAIL.clear()
    out = _ORIG["run_discovery"](cfg, task_ref, mode, strategy, budget, file, contract_name, out_dir, replay,
                                 reviews_file, seed, time_limit_s, time_limit_mode, exploration, exploration_depth)
    name = out.get("contract") or ""
    rec = {"new_candidates": (infer_v5.STASH.get(name) or {}).get("new", []),
           "dropped_as_v4_duplicates": (infer_v5.STASH.get(name) or {}).get("dropped_as_v4_duplicates", 0),
           "rule_errors": (infer_v5.STASH.get(name) or {}).get("rule_errors", []),
           "tail": TAIL.get(name),
           "modular_tier": "v4's candidates only"}
    try:
        tp = Path(out.get("_run_dir") or ".") / "tiers.json"
        tiers = json.loads(tp.read_text()) if tp.is_file() else {}
        tiers["rules_v5"] = rec
        write_json(tp, tiers)
    except Exception as exc:  # recorded, never hidden; the main result stands
        log.warning("rules v5: could not record the v5 tier entry: %s", exc)
        rec["record_error"] = f"{type(exc).__name__}: {exc}"[:300]
    out["rules_v5"] = {"new_candidates": len(rec["new_candidates"]), "tail": rec["tail"]}
    return out


def install() -> None:
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R
    from patchwarden.rules_v4 import explore_v4 as E4

    if _ORIG:
        return
    _ORIG.update({"prioritize": R.prioritize, "order_units": X.order_units, "explore": X.explore,
                  "modular": E4._modular, "run_discovery": R.run_discovery})
    R.prioritize = prioritize
    X.order_units = order_units
    X.explore = explore
    E4._modular = _modular
    R.run_discovery = run_discovery


def uninstall() -> None:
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
    _ORIG.clear()
    TAIL.clear()
