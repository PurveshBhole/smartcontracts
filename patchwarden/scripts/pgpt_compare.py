"""PropertyGPT comparison: pre-registration, detection runs and scoring on PropertyGPT's RQ2 benchmark.

    python -I scripts/pgpt_compare.py prereg --mat DIR             # writes bench/propertygpt/protocol.json (once)
    python -I scripts/pgpt_compare.py detect --mat DIR --work DIR  # every unit, patchwarden then slither, sequential
    python -I scripts/pgpt_compare.py score  --mat DIR             # results/propertygpt/{score.json,tables.md}

Inputs come from ``scripts/pgpt_build.py`` (blind task directories under ``--mat``, outside the repository; the
repository holds their hashes in ``bench/propertygpt/detector_inputs.json``). Every input is re-verified against those
hashes right before each run (fail closed), exactly as in the Phase 6.1 pilot.

What runs: the frozen patchwarden detector (rules hash f0acc0e40298cddf, blind mode, Phase 6.1 adapter) and Slither
0.11.6 (High/Medium impact findings) as a calibration check of the paper's Slither column. PropertyGPT itself cannot
run: its repository releases benchmark contracts, properties and results, but no tool code. Its numbers are the
paper's published ones (Tables IV and V), reported as published and never re-scored.

Execution: one run at a time, each in its own child process pinned to CPUs 0-1 with an 8 GiB address-space limit,
240 s budget (the Phase 6.1 constraints).

Scoring: the frozen Phase 6 common scoring (:func:`patchwarden.bench.phase6.scoring.cells_for`: requirement-family
compatibility and a statement or header match against the pre-registered labels). A unit whose defect is absent from
its input (``presence == absent`` in ``bench/propertygpt/labels.json``) is NOT_GRADABLE. "Detected" = conventional TP.
UNKNOWN and UNSUPPORTED never count as detected.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.util.jsonio import read_json, write_json  # noqa: E402

# The overrides exist only for the plumbing smoke test on a non-benchmark contract (never for a scored run).
BENCH = Path(os.environ.get("patchwarden_PGPT_BENCH") or ROOT / "bench" / "propertygpt")
OUT = Path(os.environ.get("patchwarden_PGPT_OUT") or ROOT / "results" / "propertygpt")
BUDGET_S = 240.0
CPUS = "0,1"
AS_LIMIT = 8 * 1024 ** 3
TOOLS = ("patchwarden", "slither")
FROZEN_RULES_HASH = "f0acc0e40298cddf"
CONSTRAINTS = {"sequential": True, "cpus": CPUS, "address_space_limit_bytes": AS_LIMIT, "budget_s": BUDGET_S}
CODE = ["scripts/pgpt_build.py", "scripts/pgpt_compare.py", "src/patchwarden/bench/phase6/scoring.py",
        "src/patchwarden/bench/rootcause.py", "src/patchwarden/bench/score.py", "src/patchwarden/bench/findings.py",
        "src/patchwarden/bench/codemap.py", "src/patchwarden/bench/phase6/adapters.py", "src/patchwarden/bench/phase61/blind.py",
        "src/patchwarden/bench/phase61/materialize.py", "src/patchwarden/datasets/sanitize.py"]
DATA = ["bench/propertygpt/units.json", "bench/propertygpt/detector_inputs.json", "bench/propertygpt/labels.json"]
TRACKS = {"A": "the 13 CVEs as PropertyGPT verified them (its 0.6.12 ports where it made one) - the paper's Table IV",
          "B": "the 13 CVEs as released in RQ2 cve/CVEs/ (the original contracts); no published PropertyGPT result",
          "C": "the 24 attack incidents (RQ2 smartInv/smartInv_RQ1/) - the paper's Table V"}


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "missing"


def _rel(p: Path) -> str:
    try:
        return str(Path(p).resolve().relative_to(ROOT))
    except ValueError:
        return str(Path(p).resolve())


def _units() -> list[dict]:
    return read_json(BENCH / "units.json")["units"]


def _labels() -> dict:
    return read_json(BENCH / "labels.json")["units"]


def _blind(unit: dict, mat: Path):
    from patchwarden.bench.phase61.blind import BlindInput

    return BlindInput.from_projection(read_json(BENCH / "detector_inputs.json"), unit["blind_id"], mat)


def _label_record(lab: dict) -> dict:
    return {"label": "vulnerable", "category": lab["category"], "lines": lab.get("lines") or [], "families": [],
            "scope_required": True}


# ------------------------------------------------------------------------------------------ pre-registration
def cmd_prereg(a) -> int:
    from patchwarden.discovery.run import rules_hash

    if (BENCH / "protocol.json").is_file() and not a.force:
        raise SystemExit("protocol.json already exists: a pre-registration is written once")
    if any((OUT / "detection").glob("*/*.json")):
        raise SystemExit("detection results already exist: pre-registration must precede every run")
    if rules_hash() != FROZEN_RULES_HASH:
        raise SystemExit(f"detector rules hash {rules_hash()} != frozen {FROZEN_RULES_HASH}")
    units, labels = _units(), _labels()
    missing = [u["unit_id"] for u in units if u["unit_id"] not in labels]
    if missing:
        raise SystemExit(f"units without a label: {missing}")
    for u in units:  # every input present and exact before anything is registered
        _blind(u, a.mat)
    slither_v = subprocess.run(["slither", "--version"], capture_output=True, text=True).stdout.strip()
    proto = {
        "schema": "patchwarden.propertygpt_protocol/1", "written_utc": _utc(),
        "benchmark": read_json(BENCH / "units.json")["benchmark"],
        "question": "On PropertyGPT's own RQ2 vulnerability-detection benchmark (13 CVEs, 24 attack incidents), how "
                    "many of the known vulnerabilities does the frozen patchwarden detector find, next to the numbers the "
                    "PropertyGPT paper publishes for PropertyGPT, GPTScan+, Slither, Manticore and Mythril?",
        "tracks": {k: {"meaning": v, "units": [u["unit_id"] for u in units if k in u["tracks"]]}
                   for k, v in TRACKS.items()},
        "held_out_overlap_check": "contract names of all 257 frozen detection-benchmark cases "
                                  "(bench/phase6/manifest.json) searched for every unit's project and contract names: "
                                  "the only match is BecToken (sbh-63c4287850, sbh-7b56127073), both in the development "
                                  "split; no unit overlaps the held-out split",
        "inputs": {"projection_sha256": _sha(BENCH / "detector_inputs.json"),
                   "rule": "Phase 6.1 blind single-file inputs: comments blanked (line numbers kept), file Target.sol, "
                           "opaque blind id, compiler per scripts/pgpt_build.py"},
        "labels": {"sha256": _sha(BENCH / "labels.json"),
                   "rules": read_json(BENCH / "labels.json")["rules"],
                   "presence_counts": dict(Counter(lab["presence"] for lab in labels.values()))},
        "tools": {"patchwarden": {"version": f"rules {rules_hash()} (frozen at Phase 3.1)", "mode": "blind",
                              "time_limit_mode": "hard",
                              "claimed_finding": "replay-confirmed violation of an applicable inferred requirement "
                                                 "(patchwarden.bench.findings FINDING_CONCLUSIONS)"},
                  "slither": {"version": slither_v, "claimed_finding": "High/Medium impact detector result"},
                  "propertygpt": {"status": "NOT_EXECUTED", "reason": "no tool code is released; the paper's "
                                  "published per-unit results are used as published"}},
        "constraints": CONSTRAINTS,
        "detection_criterion": {
            "per_unit": "the frozen Phase 6 conventional cell (src/patchwarden/bench/phase6/scoring.py cells_for) against "
                        "the pre-registered label: TP needs a claimed finding whose requirement family is compatible "
                        "with the labeled category and whose sites or witness hit a labeled statement or the header "
                        "of a labeled function; the strict cell is reported beside it",
            "not_gradable": "presence == absent: the input lacks the described defect; no cell, reported separately",
            "detected": "conventional TP only; UNKNOWN (incl. a same-function finding pending human review) and "
                        "UNSUPPORTED never count",
            "propertygpt_side": "the paper's own criterion: a generated property violated by its prover, with the "
                                "counterexample manually confirmed by the authors (bounded model checking, depth 3); "
                                "taken from Tables IV and V as published",
        },
        "metrics": {
            "headline": "units detected out of all units of a track (the paper's denominators: 13 CVEs, 24 incidents)",
            "secondary": ["detected out of units whose defect is present and reachable (presence == present)",
                          "detected out of present units in the tool's declared scope",
                          "claimed findings that do not match the label (additional findings, pending adjudication)",
                          "wall time, CPU time"],
            "paired": "per unit, patchwarden vs PropertyGPT (published) on Track A and Track C: both / only one / neither; "
                      "no significance claim (13 and 24 units)",
            "propertygpt_incident_variants": "17/24 as published; 9/24 without the 8 incidents the repository records "
                                             "as detected only after new knowledge was added",
        },
        "reporting_rules": ["no claim of superiority or equivalence", "UNKNOWN is never counted as correct",
                            "any deviation from this protocol is recorded in bench/propertygpt/deviations.json",
                            "superseded results are kept"],
        "code_sha256": {p: _sha(ROOT / p) for p in CODE + DATA},
    }
    proto["protocol_sha256"] = hashlib.sha256(json.dumps(proto, sort_keys=True).encode()).hexdigest()
    write_json(BENCH / "protocol.json", proto)
    print(f"pre-registered: {BENCH / 'protocol.json'} ({proto['protocol_sha256'][:16]}) at {proto['written_utc']}")
    return 0


def _check_prereg() -> dict:
    p = BENCH / "protocol.json"
    if not p.is_file():
        raise SystemExit("no pre-registration (run prereg first)")
    proto = read_json(p)
    changed = [k for k, v in proto["code_sha256"].items() if _sha(ROOT / k) != v]
    if changed:
        raise SystemExit(f"files changed after pre-registration: {changed} (record a deviation first)")
    return proto


# ------------------------------------------------------------------------------------------ detection
def cmd_run_one(a) -> int:
    """One tool on one unit, inside the constrained child process."""
    from patchwarden.bench.phase6.adapters import registry
    from patchwarden.config import load_config

    unit = next(u for u in _units() if u["unit_id"] == a.unit)
    bi = _blind(unit, a.mat)
    inp = bi.tool_inputs()  # the only thing an adapter receives
    ad = registry()[a.tool]
    work = Path(a.work) / a.tool / unit["blind_id"]
    shutil.rmtree(work, ignore_errors=True)
    t0 = time.monotonic()
    try:
        rec = (ad.detect(inp, ROOT, work, BUDGET_S, cfg=load_config(ROOT / "patchwarden.toml")) if a.tool == "patchwarden"
               else ad.detect(inp, ROOT, work, BUDGET_S))
    except Exception as exc:  # recorded, never hidden
        rec = {"run": {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]}, "findings": []}
    raw = []
    rdir = OUT / "detection" / a.tool / "raw" / a.unit
    if a.tool == "patchwarden" and rec.get("discovery_path"):
        src = Path(rec["discovery_path"]).parent
        dst = rdir / "discovery"
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("workspace", "workspaces", "out", "cache", "lib"))
        rec["discovery_path"] = _rel(dst / Path(rec["discovery_path"]).name)
        raw.append(_rel(dst))
    if a.tool == "slither" and (work / "slither.json").is_file():
        rdir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(work / "slither.json", rdir / "slither.json")
        raw.append(_rel(rdir / "slither.json"))
    out = {"findings_record": rec, "raw": raw, "child_wall_s": round(time.monotonic() - t0, 2)}
    rs, rc = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    out["child_peak_rss_kb"] = max(rs.ru_maxrss, rc.ru_maxrss)
    write_json(Path(a.out), out)
    shutil.rmtree(work, ignore_errors=True)
    return 0


def _spawn(tool: str, unit: dict, mat: Path, work: Path) -> dict:
    tmp = work / "child" / f"{tool}-{unit['unit_id']}.json"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.unlink(missing_ok=True)
    argv = ["taskset", "-c", CPUS, "prlimit", f"--as={AS_LIMIT}", "--", sys.executable, "-I",
            str(Path(__file__).resolve()), "run-one", "--tool", tool, "--unit", unit["unit_id"], "--out", str(tmp),
            "--mat", str(mat), "--work", str(work)]
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.monotonic()
    p = subprocess.run(argv, capture_output=True, text=True, timeout=BUDGET_S * 4 + 600)
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    out = read_json(tmp) if tmp.is_file() else {"child_error": (p.stderr or p.stdout)[-800:]}
    usage = {"wall_s": round(time.monotonic() - t0, 2),
             "cpu_s": round((r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime), 2),
             "max_rss_kb": out.get("child_peak_rss_kb"), "returncode": p.returncode}
    return {**out, "usage": usage}


def cmd_detect(a) -> int:
    from patchwarden.bench.phase6.adapters import registry

    proto = _check_prereg()
    reg = registry()
    for tool in a.tools.split(","):
        ad = reg[tool]
        av = ad.availability()
        for unit in _units():
            if a.only and unit["unit_id"] not in a.only.split(","):
                continue
            f = OUT / "detection" / tool / f"{unit['unit_id']}.json"
            if f.is_file() and not a.force:
                continue
            bi = _blind(unit, a.mat)  # hashes re-verified before every run
            base = {"schema": "patchwarden.propertygpt_tool_run/1", "protocol_sha256": proto["protocol_sha256"],
                    "tool": tool, "tool_info": ad.info.__dict__, "unit_id": unit["unit_id"],
                    "inputs_given": {"blind_id": bi.blind_id, "files": [list(x) for x in bi.files],
                                     "entry_file": bi.entry_file, "compiler": dict(bi.compiler),
                                     "contract_candidates": list(bi.contract_candidates)},
                    "constraints": CONSTRAINTS, "started_utc": _utc()}
            if av["status"] != "EXECUTED":
                write_json(f, {**base, **ad.not_executed(unit["unit_id"], av.get("reason"))})
                continue
            res = _spawn(tool, unit, a.mat, a.work)
            fr = res.get("findings_record") or {"run": {"status": "error", "error": res.get("child_error")},
                                                "findings": []}
            write_json(f, {**base, "status": "EXECUTED", "finished_utc": _utc(), "findings_record": fr,
                           "raw": res.get("raw") or [], "usage": res["usage"]})
            print(f"{tool:<8} {unit['unit_id']:<28} {fr['run'].get('status'):<12} claimed "
                  f"{sum(1 for x in fr.get('findings') or [] if x.get('claim') == 'finding')} "
                  f"[{res['usage']['wall_s']} s, rss {res['usage']['max_rss_kb']} kB]", flush=True)
    return 0


# ------------------------------------------------------------------------------------------ scoring
def _md_mark(v) -> str:
    return {True: "✓", False: "✗", None: "–"}.get(v, str(v))


def cmd_score(a) -> int:
    from patchwarden.bench.codemap import build_codemap
    from patchwarden.bench.phase6.adapters import registry
    from patchwarden.bench.phase6.scoring import cells_for, metrics
    from patchwarden.config import load_config

    proto = _check_prereg()
    cfg = load_config(ROOT / "patchwarden.toml")
    reg = registry()
    units, labels = _units(), _labels()
    rows = []
    for unit in units:
        uid, lab = unit["unit_id"], labels[unit["unit_id"]]
        cpath = OUT / "codemaps" / f"{uid}.json"
        if cpath.is_file():
            cmap = read_json(cpath)
        else:
            try:
                cmap = dict(build_codemap(cfg, _blind(unit, a.mat).task_dir, None), task_id=uid)
                write_json(cpath, cmap)
            except Exception:
                cmap = None
        for tool in TOOLS:
            f = OUT / "detection" / tool / f"{uid}.json"
            if not f.is_file():
                continue
            r = read_json(f)
            if r.get("status") != "EXECUTED":
                continue
            fr = r["findings_record"]
            claimed = [x for x in fr.get("findings") or [] if x.get("claim") == "finding"]
            if lab["presence"] == "absent":
                cells = {"strict": {"cell": "NOT_GRADABLE", "reason_code": "defect_absent"},
                         "conventional": {"cell": "NOT_GRADABLE", "reason_code": "defect_absent",
                                          "reason": lab.get("note")}}
                matched = set()
            else:
                cells = cells_for(_label_record(lab), fr, cmap, set(reg[tool].info.scope))
                matched = {v.get("finding_id") for v in cells["conventional"].get("verdicts") or []
                           if v.get("automatic") == "TP"}
            rows.append({
                "unit_id": uid, "tool": tool, "tracks": unit["tracks"], "group": unit["group"], "name": unit["name"],
                "presence": lab["presence"], "category": lab["category"], "cells": cells,
                "detected": cells["conventional"]["cell"] == "TP", "run_status": (fr.get("run") or {}).get("status"),
                "run_error": (fr.get("run") or {}).get("error"),
                "claimed": [{"id": x.get("id"), "family": x.get("family"), "functions": x.get("functions"),
                             "sites": [s.get("line") for s in x.get("sites") or []]} for x in claimed],
                "additional_findings": [x.get("id") for x in claimed if x.get("id") not in matched],
                "hypotheses": sum(1 for x in fr.get("findings") or [] if x.get("claim") == "hypothesis"),
                "wall_s": (r.get("usage") or {}).get("wall_s"), "cpu_s": (r.get("usage") or {}).get("cpu_s"),
                "max_rss_kb": (r.get("usage") or {}).get("max_rss_kb"),
            })
    by = {(r["tool"], r["unit_id"]): r for r in rows}
    summary = {}
    for track in ("A", "B", "C"):
        tunits = [u for u in units if track in u["tracks"]]
        s = {"units": len(tunits)}
        for tool in TOOLS:
            rr = [by[(tool, u["unit_id"])] for u in tunits if (tool, u["unit_id"]) in by]
            present = [r for r in rr if r["presence"] == "present"]
            scope = set(reg[tool].info.scope)
            s[tool] = {"ran": len(rr), "detected": sum(r["detected"] for r in rr),
                       "present_units": len(present), "detected_present": sum(r["detected"] for r in present),
                       "present_in_scope": sum(1 for r in present if r["category"] in scope),
                       "detected_present_in_scope": sum(r["detected"] for r in present if r["category"] in scope),
                       "conventional": metrics([r["cells"]["conventional"]["cell"] for r in rr
                                                if r["cells"]["conventional"]["cell"] != "NOT_GRADABLE"]),
                       "strict": metrics([r["cells"]["strict"]["cell"] for r in rr
                                          if r["cells"]["strict"]["cell"] != "NOT_GRADABLE"]),
                       "not_gradable": sum(1 for r in rr if r["cells"]["conventional"]["cell"] == "NOT_GRADABLE"),
                       "additional_findings": sum(len(r["additional_findings"]) for r in rr),
                       "run_status": dict(Counter(r["run_status"] for r in rr)),
                       "wall_s_total": round(sum(r["wall_s"] or 0 for r in rr), 1)}
        if track in ("A", "C"):
            pg = [bool(u["paper"]["propertygpt"]) for u in tunits]
            s["propertygpt_published"] = sum(pg)
            if track == "A":
                for t in ("gptscan_plus", "slither", "manticore", "mythril"):
                    s[f"{t}_published"] = sum(bool(u["paper"][t]) for u in tunits)
            else:
                s["propertygpt_published_without_added_knowledge"] = sum(
                    bool(u["paper"]["propertygpt"]) and not u["paper"].get("propertygpt_after_added_knowledge")
                    for u in tunits)
            pair = Counter()
            for u in tunits:
                r = by.get(("patchwarden", u["unit_id"]))
                if r is None:
                    continue
                pair[("both" if r["detected"] and u["paper"]["propertygpt"] else
                      "patchwarden_only" if r["detected"] else
                      "propertygpt_only" if u["paper"]["propertygpt"] else "neither")] += 1
            s["paired_patchwarden_vs_propertygpt"] = dict(pair)
        summary[track] = s
    write_json(OUT / "score.json", {"schema": "patchwarden.propertygpt_score/1", "scored_utc": _utc(),
                                    "protocol_sha256": proto["protocol_sha256"], "summary": summary, "rows": rows})
    (OUT / "tables.md").write_text(_tables(units, labels, by, summary))
    print(json.dumps(summary, indent=1))
    return 0


def _cell(by, tool, uid) -> str:
    r = by.get((tool, uid))
    if r is None:
        return "not run"
    c = r["cells"]["conventional"]
    return c["cell"] + (f" ({c['reason_code']})" if c["cell"] in ("UNKNOWN", "UNSUPPORTED", "FN") else "")


def _tables(units, labels, by, summary) -> str:
    L = ["# patchwarden on PropertyGPT's RQ2 benchmark", "",
         "Generated by `scripts/pgpt_compare.py score` from `results/propertygpt/detection/`. PropertyGPT, GPTScan+, "
         "Manticore and Mythril columns are the paper's published results (Tables IV and V), not re-run; "
         "'Slither (paper)' is the paper's column, 'Slither (ours)' our run of Slither 0.11.6 on the same input, "
         "scored by the same frozen matcher as patchwarden.", ""]
    L += ["## Track A: the 13 CVEs as PropertyGPT verified them (paper Table IV)", "",
          "| CVE | type | defect in this input | PropertyGPT | GPTScan+ | Slither (paper) | Manticore | Mythril | "
          "Slither (ours) | patchwarden |", "|---|---|---|---|---|---|---|---|---|---|"]
    for u in units:
        if "A" not in u["tracks"]:
            continue
        p = u["paper"]
        L.append(f"| {u['name']} | {p['type']} | {labels[u['unit_id']]['presence']} | {_md_mark(p['propertygpt'])} | "
                 f"{_md_mark(p['gptscan_plus'])} | {_md_mark(p['slither'])} | {_md_mark(p['manticore'])} | "
                 f"{_md_mark(p['mythril'])} | {_cell(by, 'slither', u['unit_id'])} | {_cell(by, 'patchwarden', u['unit_id'])} |")
    s = summary["A"]
    L += [f"| **detected** | | | **{s['propertygpt_published']}/13** | {s['gptscan_plus_published']}/13 | "
          f"{s['slither_published']}/13 | {s['manticore_published']}/13 | {s['mythril_published']}/13 | "
          f"{s['slither']['detected']}/13 | **{s['patchwarden']['detected']}/13** |", ""]
    L += ["## Track B: the 13 CVEs as released (original contracts)", "",
          "| CVE | type | defect in this input | Slither (ours) | patchwarden |", "|---|---|---|---|---|"]
    for u in units:
        if "B" not in u["tracks"]:
            continue
        L.append(f"| {u['name']} | {u['paper']['type']} | {labels[u['unit_id']]['presence']} | "
                 f"{_cell(by, 'slither', u['unit_id'])} | {_cell(by, 'patchwarden', u['unit_id'])} |")
    s = summary["B"]
    L += [f"| **detected** | | | {s['slither']['detected']}/13 | **{s['patchwarden']['detected']}/13** |", ""]
    L += ["## Track C: the 24 attack incidents (paper Table V)", "",
          "| project | defect in this input | PropertyGPT (paper) | Slither (ours) | patchwarden |", "|---|---|---|---|---|"]
    for u in units:
        if "C" not in u["tracks"]:
            continue
        p = u["paper"]
        mark = _md_mark(p["propertygpt"]) + (" (after added knowledge)" if p.get("propertygpt_after_added_knowledge")
                                             else "")
        L.append(f"| {u['name']} | {labels[u['unit_id']]['presence']} | {mark} | "
                 f"{_cell(by, 'slither', u['unit_id'])} | {_cell(by, 'patchwarden', u['unit_id'])} |")
    s = summary["C"]
    L += [f"| **detected** | | **{s['propertygpt_published']}/24** "
          f"({s['propertygpt_published_without_added_knowledge']}/24 without added knowledge) | "
          f"{s['slither']['detected']}/24 | **{s['patchwarden']['detected']}/24** |", ""]
    return "\n".join(L) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prereg")
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--force", action="store_true")
    p = sub.add_parser("detect")
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--tools", default=",".join(TOOLS))
    p.add_argument("--only", default="")
    p.add_argument("--force", action="store_true")
    p = sub.add_parser("run-one")
    p.add_argument("--tool", required=True)
    p.add_argument("--unit", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--work", required=True, type=Path)
    p = sub.add_parser("score")
    p.add_argument("--mat", required=True, type=Path)
    a = ap.parse_args()
    return {"prereg": cmd_prereg, "detect": cmd_detect, "run-one": cmd_run_one, "score": cmd_score}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())
