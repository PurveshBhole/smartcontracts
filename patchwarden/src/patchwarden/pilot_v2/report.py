"""Pilot report: results per arm against the hidden grader, the secondary measures, contamination, and the
pre-registered decision rule. Read-only over results/pilot_v2/; the sb-heists attacker contracts are read here
(after every run) and nowhere else in the pilot."""

from __future__ import annotations

import json
import re
import statistics
import time
from pathlib import Path

from patchwarden.pilot_v2.cases import SUB, Case, git_show
from patchwarden.pilot_v2.solidity import _strip_comments, changed_lines

ARMS = ["patchwarden_v2", "control_direct", "control_compiler", "coding_agent", "sguard_plus", "patchwarden_v2_rev3",
        "patchwarden_v2_rev4"]
EXPLORATORY = {"patchwarden_v2_rev3": "revision 3, designed after seeing patchwarden_v2's pilot results "
                                  "(bench/pilot_v2/protocol_addendum_rev3.json)",
               "patchwarden_v2_rev4": "revision 4 (revision 3 plus a validated fixture step and overflow guidance)"}
CONTROLS = ("control_direct", "control_compiler")
KTH_REFERENCE = {"source": "ASSERT-KTH/RepairComp mitigated_exploits_contract_per_tool.csv (IEEE TSE 2025), same "
                           "grading, on these 20 cases", "file": "results/pilot_v2/grader_validation.json"}
_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+|\S")


def _load(d: Path) -> dict[str, dict]:
    return {p.stem: json.loads(p.read_text()) for p in sorted(d.glob("*.json"))} if d.is_dir() else {}


def tokens(src: str) -> list[str]:
    return _TOKEN.findall(_strip_comments(src, keep_strings=True))


def ngrams(toks: list[str], n: int = 8) -> set[tuple[str, ...]]:
    return {tuple(toks[i:i + n]) for i in range(len(toks) - n + 1)}


def overlap(model_src: str, attack_src: str, n: int = 8) -> float | None:
    """Share of the attacker contract's token n-grams that also occur in the model-written code."""
    ref = ngrams(tokens(attack_src), n)
    if not ref:
        return None
    return round(len(ref & ngrams(tokens(model_src), n)) / len(ref), 4)


def attack_source(case: Case, revision: str) -> str | None:
    rel = f"{SUB}/contracts/{case.path[:-4]}_attack.sol"
    try:
        return git_show(revision, rel).decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 -- no attacker contract for this case
        return None


def model_written_code(out: Path, arm: str, key: str) -> dict[str, str]:
    """Test or attack code a model wrote for this case (patchwarden v2 properties and fresh attacks; any file the coding
    agent left besides the contract)."""
    base = out / "candidates" / arm / key
    files = {}
    if arm == "coding_agent":
        base = out / "agent_files" / key
    if base.is_dir():
        for p in sorted(base.rglob("*")):
            if p.is_file() and (p.name.endswith(".t.sol") or (arm == "coding_agent" and p.suffix in (".sol", ".js",
                                                                                                   ".ts", ".py"))):
                files[str(p.relative_to(out))] = p.read_text(errors="replace")
    return files


def decision(repaired: dict[str, int | None]) -> dict:
    need = ["patchwarden_v2", "coding_agent", *CONTROLS]
    missing = [a for a in need if repaired.get(a) is None]
    if missing:
        return {"evaluable": False, "missing_arms": missing, "action": None,
                "rule": "needs complete results for patchwarden_v2, coding_agent and both controls"}
    v2, agent = repaired["patchwarden_v2"], repaired["coding_agent"]
    if v2 >= agent + 3 and all(v2 >= repaired[c] for c in CONTROLS):
        action = "build the EVMbench whole-project mode"
    elif agent >= v2:
        action = "test patchwarden's checks as tools for the coding agent instead"
    else:
        action = "neither pre-registered condition holds; no pre-registered action"
    return {"evaluable": True, "action": action, "margin_over_agent": v2 - agent,
            "margins_over_controls": {c: v2 - repaired[c] for c in CONTROLS},
            "note": "20 cases, one run: directional, not a significance test"}


def hard_criterion(repaired: dict, wrong: dict) -> dict:
    """The hard-case run's criterion, stated in its pre-registration."""
    need = ["patchwarden_v2_rev4", "control_direct", "control_compiler"]
    missing = [a for a in need if repaired.get(a) is None]
    if missing:
        return {"evaluable": False, "missing_arms": missing}
    r4, cd, cc = repaired["patchwarden_v2_rev4"], repaired["control_direct"], repaired["control_compiler"]
    a = r4 >= cc
    b = wrong["patchwarden_v2_rev4"] < wrong["control_compiler"] and r4 >= cd
    return {"evaluable": True, "repairs_at_least_control_compiler": a,
            "fewer_wrong_than_control_compiler_and_at_least_control_direct": b, "adds_value": a or b,
            "note": "16 cases, one run: directional, not a significance test"}


def build(out: Path, cases: list[Case], revision: str, case_set: str = "pilot") -> dict:
    keys = [c.key for c in cases]
    arms: dict[str, dict] = {}
    for arm in ARMS:
        grades, runs = _load(out / "grades" / arm), _load(out / "runs" / arm)
        if not grades and not runs:
            continue
        graded = [k for k in keys if k in grades]
        complete = len(graded) == len(keys)
        statuses = [grades[k].get("status") for k in graded]
        src = {c.key: c.source for c in cases}
        sizes = [changed_lines(src[k], (out / "patches" / arm / f"{k}.sol").read_text()) for k in keys
                 if (out / "patches" / arm / f"{k}.sol").is_file()]
        submitted = [k for k in graded if grades[k].get("status") in ("GRADED", "NOT_COMPILED", "GRADER_ERROR")]
        n_rep = sum(1 for k in graded if grades[k].get("repaired"))
        a = {"runs": len(runs), "graded": len(graded), "complete": complete,
             "repaired": n_rep, "submitted": len(submitted), "wrong_submitted": len(submitted) - n_rep,
             "precision": round(n_rep / len(submitted), 3) if submitted else None,
             "compiled": sum(1 for s in statuses if s == "GRADED"),
             "not_compiled": sum(1 for s in statuses if s == "NOT_COMPILED"),
             "no_patch": sum(1 for s in statuses if s == "NO_PATCH"),
             "grader_errors": sum(1 for s in statuses if s == "GRADER_ERROR"),
             "outcomes": _count(runs[k].get("outcome") for k in keys if k in runs),
             "patch_changed_lines_median": statistics.median(sizes) if sizes else None}
        if any("model_calls" in r for r in runs.values()):
            for f in ("model_calls", "prompt_tokens", "output_tokens", "wall_s", "truncated_replies"):
                vals = [float(r.get(f) or 0) for r in runs.values()]
                a[f] = {"total": round(sum(vals), 1), "median": statistics.median(vals) if vals else None}
        arms[arm] = a
    per_case = []
    for c in cases:
        row = {"case": c.key, "category": c.category}
        for arm in arms:
            g = _load(out / "grades" / arm).get(c.key)
            row[arm] = None if g is None else bool(g.get("repaired"))
        per_case.append(row)
    contamination = []
    for c in cases:
        att = attack_source(c, revision)
        for arm in ("patchwarden_v2", "patchwarden_v2_rev3", "patchwarden_v2_rev4", "coding_agent"):
            for name, src in model_written_code(out, arm, c.key).items():
                contamination.append({"case": c.key, "arm": arm, "file": name,
                                      "attack_8gram_overlap": overlap(src, att) if att else None,
                                      "attacker_contract": att is not None})
    repaired = {a: (arms[a]["repaired"] if a in arms and arms[a]["complete"] else None) for a in ARMS}
    wrong = {a: (arms[a]["wrong_submitted"] if a in arms and arms[a]["complete"] else None) for a in ARMS}
    verdict = hard_criterion(repaired, wrong) if case_set == "hard" else decision(repaired)
    return {"schema": "patchwarden.pilot_v2_report/1", "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "case_set": case_set, "cases": len(cases), "arms": arms, "per_case": per_case, "decision": verdict,
            "contamination": {"measure": "share of the sb-heists *_attack.sol token 8-grams found in model-written "
                                         "code (comments removed)", "rows": contamination,
                              "max": max((r["attack_8gram_overlap"] or 0 for r in contamination), default=None)},
            "gate_vs_grader": {arm: gate_vs_grader(out, arm) for arm in ("patchwarden_v2", "patchwarden_v2_rev3",
                                                                          "patchwarden_v2_rev4")},
            "exploratory_arms": {a: EXPLORATORY[a] for a in arms if a in EXPLORATORY},
            "kth_reference": KTH_REFERENCE}


def gate_vs_grader(out: Path, arm: str = "patchwarden_v2") -> dict:
    """Exploratory (declared before any model run): every candidate of an patchwarden v2 arm graded by the hidden grader,
    against the gate's verdict. Present only after `pilot_v2_run.py grade-candidates --arm <arm>`."""
    base = out / "candidate_grades" / arm
    runs = _load(out / "runs" / arm)
    if not base.is_dir():
        return {"available": False}
    cells = {"gate_pass_repaired": 0, "gate_pass_not_repaired": 0, "gate_fail_repaired": 0,
             "gate_fail_not_repaired": 0}
    rows = []
    for key, run in runs.items():
        for rnd in run.get("rounds") or []:
            for cand in rnd.get("candidates") or []:
                g = base / key / "candidates" / f"{cand['label']}.json"
                if not g.is_file():
                    continue
                rep = bool(json.loads(g.read_text()).get("repaired"))
                passed = bool(cand.get("passed")) or cand.get("stage") == "reattack"
                cells[f"gate_{'pass' if passed else 'fail'}_{'repaired' if rep else 'not_repaired'}"] += 1
                rows.append({"case": key, "candidate": cand["label"], "gate_stage": cand.get("stage"),
                             "gate_passed_before_fresh_attack": passed, "final_gate": bool(cand.get("passed")),
                             "grader_repaired": rep})
    return {"available": True, "cells": cells, "rows": rows,
            "note": "gate_pass counts candidates that passed the property gate (before the fresh attack)"}


def _count(it) -> dict:
    out: dict = {}
    for x in it:
        out[x] = out.get(x, 0) + 1
    return out


def markdown(rep: dict) -> str:
    lines = ["| arm | repaired | wrong patches | compiled | not compiled | no patch | median changed lines | model calls "
             "| wall s |", "|---|---|---|---|---|---|---|---|---|"]
    for arm, a in rep["arms"].items():
        mc = a.get("model_calls", {}).get("total", "–") if isinstance(a.get("model_calls"), dict) else "–"
        ws = a.get("wall_s", {}).get("total", "–") if isinstance(a.get("wall_s"), dict) else "–"
        tag = " (exploratory)" if arm in EXPLORATORY else ""
        lines.append(f"| {arm}{tag}{'' if a['complete'] else ' (incomplete)'} | {a['repaired']}/{rep['cases']} | "
                     f"{a['wrong_submitted']} | "
                     f"{a['compiled']} | {a['not_compiled']} | {a['no_patch']} | "
                     f"{a['patch_changed_lines_median'] if a['patch_changed_lines_median'] is not None else '–'} | "
                     f"{mc} | {ws} |")
    d = rep["decision"]
    if rep.get("case_set") == "hard":
        lines += ["", "Pre-registered criterion (rev4 adds value): " +
                  (str(d["adds_value"]) if d["evaluable"] else "not evaluable (missing: " +
                   ", ".join(d["missing_arms"]) + ")")]
    else:
        lines += ["", "Decision rule: " + (d["action"] if d["evaluable"] else
                                           "not evaluable yet (missing: " + ", ".join(d["missing_arms"]) + ")")]
    return "\n".join(lines)
