#!/usr/bin/env python3
"""Exploratory check, NOT pre-registered: does the v4 plateau come from the size of the time budget or from how v4
splits it? (Written after the v4 run's interim results showed that most postponed checks never got their second pass;
the units are chosen from those results, so nothing here is a confirmatory or held-out result.)

It re-checks units with v4's own code and the v4 proposals (no model calls), changing ONE setting:

* ``A`` (more time): hard budget 960 s instead of 240 s. The per-check caps stay as in v4 (20 s in the first pass,
  60 s in the second), so only the total time changes. Run on units an arm missed after using its whole 240 s:
  with the same order and caps, extra time can only add checks.
* ``B`` (reserved second pass): hard budget 240 s as in v4, but once a third of the budget is left, checks postponed
  by the 20 s first-pass cap run before any first-pass check that has not started (v4 starts them only after every
  first-pass check, which on large inputs never happens). Run on every unit that used its whole 240 s, detected or
  not, because this can lose detections as well as gain them. Amendment 1
  (``results/propertygpt_v4_explore/plan_amendment_1.json``): a worker takes up to six checks at a time (v4's build
  batching), so a batch taken just before the reserve point kept running first-pass checks to the end of the budget
  and the first version of B barely differed from v4. Since amendment 1 a worker hands back the first-pass checks of
  its batch that have not started once the reserve point is reached and postponed checks are waiting; the handed-back
  checks keep their place at the head of the first-pass queue.

Everything else (rules v4, candidates, order, two workers, batching, replay, tier 2, the modular tier, process
limits) is v4's, loaded from the files hashed in ``bench/propertygpt/protocol_v4.json``, which this script does not
change. Records go to ``results/propertygpt_v4_explore/<setting>/`` and carry an ``exploratory`` field; v4's results
are only read. The plan is ``results/propertygpt_v4_explore/plan.json`` (written before the first run).

Usage, from the repository root (``plan`` once, before any run; it selects the units from v4's final records):
  .venv/bin/python -I scripts/pgpt_v4_explore_budget.py plan
  .venv/bin/python -I scripts/pgpt_v4_explore_budget.py detect --setting B --mat MAT --work WORK --only U1,U2
  .venv/bin/python -I scripts/pgpt_v4_explore_budget.py check --setting B --mat MAT --work WORK --arm ARM --only U1,U2
  .venv/bin/python -I scripts/pgpt_v4_explore_budget.py score --setting B --mat MAT
(``detect`` is the rules arm, ``check`` a model arm; ``run-one`` is the per-unit child they start.)
"""
from __future__ import annotations

import hashlib
import importlib.util
import inspect
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAN = "results/propertygpt_v4_explore/plan.json"
AMENDMENTS = {"B": ["results/propertygpt_v4_explore/plan_amendment_1.json"]}  # setting B runs only with these
SETTINGS = {
    "A": {"name": "more time", "budget_s": 960.0, "pass1_cap_s": 20.0, "full_cap_s": 60.0, "reserve_share": None},
    "B": {"name": "reserved second pass", "budget_s": 240.0, "pass1_cap_s": 20.0, "full_cap_s": 60.0,
          "reserve_share": 1 / 3},
}

# v4's queue choice in explore_v4.explore (first-pass units first, postponed units only after all of them) ...
_V4_CHOICE = '''                if shared["i"] < len(ordered):
                    u, second = ordered[shared["i"]], False
                    shared["i"] += 1
                elif shared["j"] < len(shared["deferred"]):
                    u, second = shared["deferred"][shared["j"]], True
                    shared["j"] += 1
                else:
                    break
'''
# ... and setting B's: once RESERVE_SHARE of the budget is left, postponed units first. Units a worker handed back
# (amendment 1) keep their place: first-pass ones ("back") before the rest of the ordered list, postponed ones
# ("back2") before the rest of the postponed list.
_B_CHOICE = '''                _reserve = _reserve_now()
                _back = shared.setdefault("back", [])
                _back2 = shared.setdefault("back2", [])
                _second_now = _reserve or (shared["i"] >= len(ordered) and not _back)
                if _back2 and _second_now:
                    u, second = _back2.pop(0), True
                elif shared["j"] < len(shared["deferred"]) and _second_now:
                    u, second = shared["deferred"][shared["j"]], True
                    shared["j"] += 1
                elif _back:
                    u, second = _back.pop(0), False
                elif shared["i"] < len(ordered):
                    u, second = ordered[shared["i"]], False
                    shared["i"] += 1
                else:
                    break
'''
# Amendment 1: the head of run_batch's loop over the batch's checks in v4 ...
_V4_RUN = '''        for name, (plan, u, second) in plans.items():
            with lock:
                if per[u.cand_id]["confirmed"]:
                    continue
'''
# ... and setting B's: before a first-pass check starts, if the reserve point is reached and postponed checks are
# waiting, this check and the rest of the batch go back to their queues and the worker takes a new batch.
_B_RUN = '''        _items = list(plans.items())
        for _k, (name, (plan, u, second)) in enumerate(_items):
            if not second and _reserve_now():
                with lock:
                    _give_back = shared["j"] < len(shared["deferred"]) or bool(shared.get("back2"))
                    if _give_back:
                        for _n, (_p, _u, _s) in _items[_k:]:
                            shared.setdefault("back2" if _s else "back", []).append(_u)
                        shared["handed_back"] = shared.get("handed_back", 0) + len(_items) - _k
                if _give_back:
                    break
            with lock:
                if per[u.cand_id]["confirmed"]:
                    continue
'''


def _load_v4():
    spec = importlib.util.spec_from_file_location("pgpt_v4", ROOT / "scripts" / "pgpt_v4.py")
    m = importlib.util.module_from_spec(spec)
    sys.modules["pgpt_v4"] = m
    spec.loader.exec_module(m)
    return m


def _reserved_explore(e4, share: float):
    """explore_v4.explore with setting B's queue choice and (amendment 1) the hand-back in run_batch; nothing else
    differs (checked: each replaced text occurs exactly once)."""
    src = inspect.getsource(e4.explore)
    for old, what in ((_V4_CHOICE, "queue choice"), (_V4_RUN, "loop over a batch")):
        if src.count(old) != 1:
            raise SystemExit(f"explore_v4.explore no longer has the expected {what}; setting B cannot be applied")
    budget = e4._budget

    def _reserve_now() -> bool:  # runs in the workers, whose copied context holds the run's hard budget
        b = budget.current()
        return b is not None and b.limit_s is not None and b.remaining() <= share * b.limit_s

    g = dict(vars(e4))
    g["RESERVE_SHARE"] = share
    g["_reserve_now"] = _reserve_now
    new = src.replace(_V4_CHOICE, _B_CHOICE).replace(_V4_RUN, _B_RUN)
    exec(compile(new, f"{e4.__file__} (explore, exploratory setting B)", "exec"), g)
    return g["explore"]


def _apply(m, s: dict) -> None:
    """Inside the per-unit child, before rules v4 are installed."""
    from patchwarden.discovery import explore as X
    from patchwarden.rules_v4 import explore_v4 as E4

    if E4.PASS1_S != s["pass1_cap_s"]:
        raise SystemExit(f"v4's first-pass cap is {E4.PASS1_S}, the plan says {s['pass1_cap_s']}")
    m.BUDGET_S = s["budget_s"]
    X.UNIT_SHARE = s["full_cap_s"] / s["budget_s"]  # keeps v4's 60 s second-pass cap under a larger budget
    if s["reserve_share"]:
        E4.explore = _reserved_explore(E4, s["reserve_share"])  # install() binds the module attribute


ARMS_X = ("patchwarden_v4", "patchwarden_v4_rag_glm")  # the rules arm and the primary model arm
USED_WHOLE_BUDGET_S = 235.0  # a v4 run whose last check ended this late used its whole 240 s


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def cmd_plan() -> int:
    """Selects the units from v4's final score and run records and writes the plan, once, before any run."""
    plan = ROOT / PLAN
    if plan.exists():
        raise SystemExit(f"{PLAN} exists: the plan is written once, before the first run")
    v4 = ROOT / "results" / "propertygpt_v4"
    score = v4 / "score.json"
    rows = json.loads(score.read_text())["rows"]
    units = {}
    for arm in ARMS_X:
        used, missed = [], []
        for r in rows:
            uid, t = r["unit_id"], r.get(arm) or {}
            ex = v4 / "detection" / arm / "raw" / uid / "discovery" / "exploration.json"
            if t.get("status") == "NOT_RUN" or not ex.is_file():
                continue
            tl = json.loads(ex.read_text()).get("timeline") or []
            if max((x["end_s"] for x in tl), default=0.0) >= USED_WHOLE_BUDGET_S:
                used.append(uid)
                if not t.get("primary"):
                    missed.append(uid)
        units[arm] = {"A": missed, "B": used}
    doc = {
        "schema": "patchwarden.pgpt_v4_explore_plan/1",
        "written_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "nature": "exploratory, NOT pre-registered: written after the v4 results (interim and final) were seen, on "
                  "the development subset; the units are chosen from v4's own results. It informs the design of a "
                  "later pre-registered version; it does not change or replace any v4 number.",
        "question": "Do the v4 misses that ran out of time come from the size of the 240 s budget (setting A) or "
                    "from how v4 splits it between the 20 s first pass and the postponed checks (setting B)?",
        "settings": SETTINGS,
        "setting_details": {
            "A": "hard budget 960 s; per-check caps unchanged (20 s first pass, 60 s second pass: UNIT_SHARE is "
                 "set to 60/960); everything else as v4",
            "B": "hard budget 240 s; explore_v4.explore with one change in its queue choice: once a third of the "
                 "budget is left, postponed checks run before new first-pass checks; everything else as v4",
        },
        "arms": list(ARMS_X),
        "unit_selection": {
            "used_whole_budget": f"the arm's v4 run's last check ended at or after {USED_WHOLE_BUDGET_S} s",
            "A": "units the arm did not detect (primary criterion) whose v4 run used its whole budget",
            "B": "every unit whose v4 run used its whole budget, detected or not",
        },
        "units": units,
        "order": "setting B (rules arm, then the model arm), then setting A (same order); one unit at a time, as v4",
        "compared": "per unit, detected or not (primary / corrected / lenient, v4's scorer) in v4 and in the setting; "
                    "units gained and lost; checks postponed and retried; wall time; solver out-of-memory kills",
        "inputs": {"v4_score_sha256": _sha(score), "script_sha256": _sha(Path(__file__).resolve()),
                   "protocol_v4_sha256": _sha(ROOT / "bench" / "propertygpt" / "protocol_v4.json")},
    }
    plan.parent.mkdir(parents=True, exist_ok=True)
    plan.write_text(json.dumps(doc, indent=1) + "\n")
    print(json.dumps(units, indent=1))
    return 0


def main() -> int:
    argv = sys.argv[1:]
    if argv[:1] == ["plan"]:
        return cmd_plan()
    if "--setting" in argv:
        i = argv.index("--setting")
        os.environ["patchwarden_V4X_SETTING"] = argv[i + 1]
        del argv[i:i + 2]
    key = os.environ.get("patchwarden_V4X_SETTING")
    if key not in SETTINGS:
        raise SystemExit(f"--setting must be one of {sorted(SETTINGS)}")
    if not argv or argv[0] not in ("detect", "check", "score", "run-one"):
        raise SystemExit("command must be plan, detect, check, score or run-one")
    if argv[0] != "run-one" and not (ROOT / PLAN).is_file():
        raise SystemExit(f"write the plan first ({PLAN})")
    amendments = AMENDMENTS.get(key, [])
    missing = [a for a in amendments if not (ROOT / a).is_file()]
    if missing:
        raise SystemExit(f"setting {key} runs only with its recorded plan amendments; missing: {missing}")
    s = SETTINGS[key]
    os.environ["patchwarden_PGPT_V4_OUT"] = str(ROOT / "results" / "propertygpt_v4_explore" / key)
    m = _load_v4()  # OUT (and the v4 tools' paths) now point to the exploratory folder
    real = ROOT / "results" / "propertygpt_v4"
    m._proposal_file = lambda arm, uid: real / "llm" / arm / "proposals" / f"{uid}.json"  # v4's proposals, read only
    m.__file__ = str(Path(__file__).resolve())  # the per-unit children run this script (and get the same setting)
    base = m._base
    m._base = lambda proto, arm, uid, bi: {**base(proto, arm, uid, bi),
                                           "exploratory": {"setting": key, **s, "plan": PLAN,
                                                           "amendments": amendments}}
    if argv[0] == "run-one":
        _apply(m, s)
    sys.argv = [sys.argv[0], *argv]
    return m.main()


if __name__ == "__main__":
    sys.exit(main())
