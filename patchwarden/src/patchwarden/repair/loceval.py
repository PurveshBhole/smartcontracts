"""Localization evaluation on the authored development fixtures (Phase 4.1, Task 6).

Independent fault-location annotations. For every vulnerable/corrected pair of ``examples/phase2`` the annotation
is derived MECHANICALLY from the code diff between the two files (comments and whitespace ignored): the vulnerable
lines that the corrected twin replaces or deletes, and, for an insertion, the vulnerable line before which the
corrected twin inserts code. The annotations depend only on the two fixture files: not on the localizer, its
scores, the Phase 4 labels, or any model. They are read only after localization has run, to score it.

The evaluation runs blind discovery on each vulnerable fixture, takes every replay-confirmed violation, builds its
repair task (research mode where the requirement is unreviewed: eligibility is irrelevant to localization) and runs
the heuristic localizer in the ``static``, ``counterexample`` and ``combined`` modes (no model). It reports top-1 and
top-3 accuracy at function level (a candidate's function region contains an annotated line) and statement level
(a candidate's focus lines contain one). ``combined_rerank`` needs a model and is reported NOT EXECUTED without one.

These are development fixtures written by the patchwarden authors (Phase 2/3.1), with one seeded defect each: the
metrics are descriptive and not evidence of performance on real contracts.
"""

from __future__ import annotations

import difflib
import hashlib
import re
import time
from pathlib import Path

from patchwarden.config import Config
from patchwarden.util.jsonio import read_json, write_json

LOCEVAL_SCHEMA = "patchwarden.localization_eval/1"
ANNOTATION_SCHEMA = "patchwarden.fault_annotations/1"
MODES = ("static", "counterexample", "combined")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def code_lines(text: str) -> list[tuple[int, str]]:
    """(1-based line number, normalized code) of every line that carries code: comments removed, whitespace
    collapsed; blank and comment-only lines dropped."""
    out = []
    in_block = False
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw
        if in_block:
            if "*/" not in line:
                continue
            line = line.split("*/", 1)[1]
            in_block = False
        line = re.sub(r"/\*.*?\*/", "", line)
        if "/*" in line:
            line, in_block = line.split("/*", 1)[0], True
        line = re.sub(r"//.*$", "", line)
        norm = " ".join(line.split())
        if norm:
            out.append((n, norm))
    return out


def diff_annotations(vulnerable: str, corrected: str) -> dict:
    """Fault-location annotation of ``vulnerable`` from its corrected twin (see the module docstring)."""
    a, b = code_lines(vulnerable), code_lines(corrected)
    sm = difflib.SequenceMatcher(a=[x[1] for x in a], b=[x[1] for x in b], autojunk=False)
    hunks, lines = [], set()
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            continue
        if op in ("replace", "delete"):
            vl = [a[i][0] for i in range(i1, i2)]
        else:  # insert: the vulnerable line before which the corrected twin inserts code
            vl = [a[i1][0]] if i1 < len(a) else [a[-1][0]]
        lines.update(vl)
        hunks.append({"op": op, "vulnerable_lines": vl, "vulnerable_code": [a[i][1] for i in range(i1, i2)],
                      "corrected_code": [b[j][1] for j in range(j1, j2)]})
    return {"lines": sorted(lines), "hunks": hunks}


def build_annotations(repo: Path) -> dict:
    """{vulnerable example id: annotation} for every vulnerable/corrected pair in ``examples/phase2``."""
    ex = read_json(repo / "examples" / "phase2" / "examples.json")["examples"]
    by_pair: dict[str, dict] = {}
    for e in ex:
        if e.get("pair"):
            by_pair.setdefault(e["pair"], {})[e["variant"]] = e
    out = {"schema": ANNOTATION_SCHEMA,
           "note": "EVALUATION-ONLY fault-location annotations, derived mechanically from the code diff between each "
                   "vulnerable fixture and its corrected twin (comments/whitespace ignored). Read only after "
                   "localization has run; never by the localizer, a prompt or a model.",
           "annotations": {}}
    for pair, v in sorted(by_pair.items()):
        if "vulnerable" not in v or "corrected" not in v:
            continue
        vt = (repo / "examples" / "phase2" / v["vulnerable"]["file"]).read_text(encoding="utf-8")
        ct = (repo / "examples" / "phase2" / v["corrected"]["file"]).read_text(encoding="utf-8")
        ann = diff_annotations(vt, ct)
        out["annotations"][v["vulnerable"]["id"]] = {
            "pair": pair, "vulnerable_file": v["vulnerable"]["file"], "corrected_file": v["corrected"]["file"],
            "vulnerable_sha256": _sha(vt), "corrected_sha256": _sha(ct), "family": v["vulnerable"].get("family"),
            "seeded_defect": v["vulnerable"].get("seeded_defect"), **ann}
    return out


def score(candidates: list[dict], lines: list[int], functions: list[str]) -> dict:
    """Top-1/top-3 hits (function and statement level) and the first hit rank."""
    lab = set(lines)

    def fn_hit(c):
        a, b = c["lines"]
        return any(a <= x <= b for x in lab) or (c.get("function") in functions)

    def st_hit(c):
        return bool(lab & set(c.get("focus_lines") or []))
    out = {"candidates": len(candidates)}
    for k in (1, 3):
        out[f"top{k}_function"] = any(fn_hit(c) for c in candidates[:k])
        out[f"top{k}_statement"] = any(st_hit(c) for c in candidates[:k])
    ranks = [i + 1 for i, c in enumerate(candidates) if fn_hit(c)]
    out["first_function_hit_rank"] = ranks[0] if ranks else None
    return out


def _functions_at(contract, lines: list[int]) -> list[str]:
    return sorted({f.signature or f.name for f in contract.functions if f.lines
                   for x in lines if min(f.lines) <= x <= max(f.lines)})


def evaluate(cfg: Config, out_dir: Path, *, fixtures: list[str] | None = None, time_limit_s: float = 420,
             reviews_file: str | None = None) -> dict:
    from patchwarden.discovery.run import run_discovery
    from patchwarden.repair.localize import FaultLocalizer
    from patchwarden.repair.task import RepairTaskError, build_repair_task
    from patchwarden.repair.workspace import analyze_text

    repo = Path(__file__).resolve().parents[3]
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    ann = build_annotations(repo)
    write_json(out_dir / "fault_annotations.json", ann)
    rows, fixtures_out = [], []
    for ex_id, a in ann["annotations"].items():
        if fixtures and ex_id not in fixtures:
            continue
        t0 = time.monotonic()
        fx = {"fixture": ex_id, "family": a["family"], "annotation_lines": a["lines"], "violations": []}
        try:
            d = run_discovery(cfg, f"phase2-examples:{ex_id}", "blind", out_dir=out_dir / "discovery",
                              reviews_file=reviews_file, time_limit_s=time_limit_s)
        except Exception as exc:  # recorded, never hidden
            fx.update(status="discovery_error", error=f"{type(exc).__name__}: {exc}"[:400])
            fixtures_out.append(fx)
            continue
        dpath = d.get("_path") or (d.get("artifacts") or {}).get("discovery")
        recs = [r for r in d.get("records") or [] if str(r.get("conclusion", "")).startswith("confirmed_")]
        fx["discovery"] = str(dpath)
        if not recs:
            fx.update(status="no_confirmed_violation", note="nothing to localize (the seeded defect was not "
                      "confirmed by blind discovery)")
        for rec in recs:
            try:
                task = build_repair_task(cfg, dpath, rec["candidate_id"], research_unreviewed=True,
                                         require_eligible=False)
            except (RepairTaskError, Exception) as exc:
                fx["violations"].append({"candidate_id": rec["candidate_id"], "status": "task_error",
                                         "error": str(exc)[:300]})
                continue
            contract, sdg, _v, _t = analyze_text(cfg, out_dir / "ws" / ex_id, task.task_id, task.source_file,
                                                 task.source_text, task.contract)
            fns = _functions_at(contract, a["lines"])
            vrow = {"candidate_id": rec["candidate_id"], "template": rec.get("template"),
                    "variables": rec.get("variables"), "conclusion": rec.get("conclusion"),
                    "annotated_functions": fns, "modes": {}}
            for mode in MODES:
                loc = FaultLocalizer(contract, sdg, task.source_text, task.source_file, mode).localize(task, None)
                cands = [{"id": c.id, "class": c.fault_class, "function": c.function,
                          "lines": [c.function_region.start_line, c.function_region.end_line],
                          "focus_lines": c.focus_lines, "score": c.score} for c in loc.candidates]
                s = score(cands, a["lines"], fns)
                vrow["modes"][mode] = {**s, "top3": cands[:3]}
                rows.append({"fixture": ex_id, "family": a["family"], "candidate_id": rec["candidate_id"],
                             "template": rec.get("template"), "mode": mode, **s})
            vrow["modes"]["combined_rerank"] = {"status": "NOT EXECUTED", "reason": "needs a user-selected model"}
            fx["violations"].append(vrow)
        fx.setdefault("status", "evaluated")
        fx["wall_s"] = round(time.monotonic() - t0, 1)
        fixtures_out.append(fx)
        write_json(out_dir / "localization_eval.json", _report(ann, fixtures_out, rows))
    rep = _report(ann, fixtures_out, rows)
    write_json(out_dir / "localization_eval.json", rep)
    return rep


def _agg(rs: list[dict]) -> dict:
    n = len(rs)
    if not n:
        return {"n": 0}
    return {"n": n, **{k: round(sum(1 for r in rs if r[k]) / n, 4) for k in
                       ("top1_function", "top3_function", "top1_statement", "top3_statement")},
            **{f"{k}_count": sum(1 for r in rs if r[k]) for k in ("top1_function", "top3_function", "top1_statement",
                                                                  "top3_statement")}}


def _report(ann: dict, fixtures: list[dict], rows: list[dict]) -> dict:
    per_mode = {m: _agg([r for r in rows if r["mode"] == m]) for m in MODES}
    # one violation per fixture (the first confirmed one, in discovery order): every fixture weighs the same
    first = {}
    for r in rows:
        first.setdefault((r["fixture"], r["mode"]), r)
    per_fixture = {m: _agg([r for (f, mm), r in first.items() if mm == m]) for m in MODES}
    return {"schema": LOCEVAL_SCHEMA, "annotations": "fault_annotations.json (derived from vulnerable/corrected diffs)",
            "modes": list(MODES), "per_violation": per_mode, "per_fixture_first_violation": per_fixture,
            "combined_rerank": "NOT EXECUTED (needs a user-selected Ollama model)", "fixtures": fixtures, "rows": rows,
            "note": "development fixtures authored with one seeded defect each; descriptive metrics only"}
