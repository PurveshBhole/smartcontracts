"""Phase 6.1, Task 7: the pilot rerun on reconstructed, hash-verified blind inputs under the corrected protocol.

    python scripts/phase61_pilot.py detect [--tools patchwarden,slither,ityfuzz,ityfuzz_all,symgpt,smartinv,propertygpt]
    python scripts/phase61_pilot.py repair [--tools sguard,sguard_plus,smartfix,...] [--model MODEL]
    python scripts/phase61_pilot.py score
    python scripts/phase61_pilot.py {detect,repair,score} --split final_heldout --confirm-final   # gated, see below

Protocol (the corrections of Phase 6.1):

* inputs: only :class:`patchwarden.bench.phase61.blind.BlindInput` objects built from the versioned blind projection and
  the materialized files, whose hashes are re-verified right before every run (fail closed). A detection adapter never
  receives a case id, a dataset name or any evaluation metadata;
* execution: one tool run at a time (strictly sequential), each in its own child process pinned to CPUs 0-1 with an
  8 GiB address-space limit (``taskset``/``prlimit``; Docker: ``--cpus 2 --cpuset-cpus 0,1 --memory 8g``), with the
  same 240 s wall-clock budget as before;
* repair evaluation: every patch from every tool is judged by the case's FROZEN independent oracle (its hash is
  checked first) with the same obligations; patchwarden detection plays no part;
* scoring: the Phase 6 common scoring, plus apparent false positives and additional findings kept as pending
  adjudication rather than labelled false.

The Phase 6 pilot records (``results/phase6/pilot``) are never touched; this run writes ``results/phase6_1/pilot``.

``--split final_heldout`` runs the same stages on the held-out cases (minus any a benchmark maintainer excluded) into
``results/phase6_1/final_heldout``. Every process of that run, the per-run children included, first runs the readiness
gate (:mod:`patchwarden.bench.phase61.readiness`) and refuses to start unless every obligation is met and
``--confirm-final`` is given.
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
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.util.jsonio import read_json, write_json  # noqa: E402

OUT = ROOT / "results" / "phase6_1" / "pilot"
MAT = ROOT / "data" / "materialized" / "phase6_1"
WORK = Path(os.environ.get("patchwarden_P61_WORK", "/tmp/patchwarden-p61-work"))
PROJECTION = ROOT / "bench" / "phase6_1" / "detector_inputs.v1.json"
INDEX = ROOT / "bench" / "phase6_1" / "evaluation_index.v1.json"
BUDGET_S = 240.0
CPUS = "0,1"
AS_LIMIT = 8 * 1024 ** 3
DOCKER_LIMITS = "--cpus 2 --cpuset-cpus 0,1 --memory 8g --memory-swap 8g"
SPLIT = "pilot"  # "final_heldout" only after the readiness gate (see _select_final)
PILOT = ["p2x-3c9e7696cb", "p2x-98adc37b06", "p2x-b95a034dfc", "p2x-24630fd60e", "p2x-9fe31be514", "p2x-18cc5d569a",
         "p2x-4bf49cdbab", "p2x-8d2fdb5677", "p2x-cde0fb0dec", "sbh-2919a2f1b2", "sbh-63c4287850", "sbh-65e595ee2c",
         "sbh-8b477a5b38", "bx-69b7ed3b71", "sbh-18c0257da0", "sbh-00c938451f"]
DETECT_TOOLS = "patchwarden,slither,ityfuzz,ityfuzz_all,symgpt,smartinv,propertygpt"
REPAIR_TOOLS = ("sguard,sguard_plus,smartfix,definery,contracttinker,acfix,ollama_direct,ollama_compiler_tests,"
                "patchwarden_none,patchwarden_static,patchwarden_counterexample,patchwarden_combined")
CONSTRAINTS = {"sequential": True, "cpus": CPUS, "address_space_limit_bytes": AS_LIMIT, "docker": DOCKER_LIMITS,
               "budget_s": BUDGET_S}


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _blind(cid: str):
    from patchwarden.bench.phase61.blind import BlindInput

    idx = read_json(INDEX)["cases"][cid]
    if not idx.get("materialized"):
        raise SystemExit(f"{cid}: no verified materialized input (fail closed)")
    return BlindInput.from_projection(read_json(PROJECTION), idx["blind_id"], MAT)


def _keep(src: Path, dst: Path, patterns: tuple) -> list[str]:
    out = []
    for pat in patterns:
        for p in sorted(src.glob(pat)) if src.exists() else []:
            if p.is_file():
                dst.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dst / p.name)
                out.append(str((dst / p.name).relative_to(ROOT)))
    return out


RAW = {"slither": ("slither.json",), "ityfuzz": ("ityfuzz-work/vuln_info.jsonl", "ityfuzz-work/vulnerabilities/*.sol"),
       "ityfuzz_all": ("ityfuzz-work/vuln_info.jsonl", "ityfuzz-work/vulnerabilities/*.sol"),
       "symgpt": ("symgpt-out/*.json", "symgpt-out/*.log")}


# ------------------------------------------------------------------------------------------ the child run
def cmd_run_one(a) -> int:
    """One tool on one case, inside the constrained child process. Writes the tool-run record."""
    from patchwarden.bench.phase6.adapters import OllamaRepairAdapter, registry
    from patchwarden.config import load_config

    bi = _blind(a.case)
    inp = bi.tool_inputs()  # the ONLY thing a detection adapter receives
    reg = registry(a.model)
    ad = reg[a.tool]
    work = WORK / a.kind / a.tool / a.case
    shutil.rmtree(work, ignore_errors=True)
    t0 = time.monotonic()
    if a.kind == "detect":
        try:
            rec = ad.detect(inp, ROOT, work, BUDGET_S, cfg=load_config(ROOT / "patchwarden.toml")) \
                if a.tool == "patchwarden" else ad.detect(inp, ROOT, work, BUDGET_S)
        except Exception as exc:  # recorded, never hidden
            rec = {"run": {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]}, "findings": []}
        out = {"findings_record": rec, "raw": _keep(work, OUT / "detection" / a.tool / "raw" / a.case,
                                                    RAW.get(a.tool, ()))}
        if a.tool == "patchwarden" and rec.get("discovery_path"):
            src = Path(rec["discovery_path"]).parent
            dst = OUT / "detection" / "patchwarden" / "raw" / a.case / "discovery"
            shutil.rmtree(dst, ignore_errors=True)
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("workspace", "workspaces", "out", "cache", "lib"))
            rec["discovery_path"] = str((dst / Path(rec["discovery_path"]).name).relative_to(ROOT))
    else:
        info = read_json(ROOT / "bench" / "phase6" / "repair_only" / "repair_info.json")["cases"][a.case]
        if isinstance(ad, OllamaRepairAdapter):
            run = ad.repair(inp, info, ROOT, work, BUDGET_S, task=None, cfg=load_config(ROOT / "patchwarden.toml"))
        else:
            run = ad.repair(inp, info, ROOT, work, BUDGET_S)
        out = {"run": run}
    out["child_wall_s"] = round(time.monotonic() - t0, 2)
    rs, rc = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    out["child_peak_rss_kb"] = max(rs.ru_maxrss, rc.ru_maxrss)  # this run only: the child and its tool processes
    write_json(Path(a.out), out)
    shutil.rmtree(work, ignore_errors=True)
    return 0


def _spawn(kind: str, tool: str, cid: str, model: str | None) -> dict:
    """Run one (tool, case) in a child pinned to CPUS with the address-space limit; return its output and usage."""
    tmp = WORK / "child" / f"{kind}-{tool}-{cid}.json"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.unlink(missing_ok=True)
    argv = ["taskset", "-c", CPUS, "prlimit", f"--as={AS_LIMIT}", "--", sys.executable, str(Path(__file__).resolve()),
            "run-one", "--kind", kind, "--tool", tool, "--case", cid, "--out", str(tmp), "--split", SPLIT] + \
        (["--confirm-final"] if SPLIT == "final_heldout" else []) + (["--model", model] if model else [])
    env = {**os.environ, "patchwarden_DOCKER_RESOURCE_ARGS": DOCKER_LIMITS}
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.monotonic()
    p = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=BUDGET_S * 4 + 600)
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    out = read_json(tmp) if tmp.is_file() else {"child_error": (p.stderr or p.stdout)[-800:]}
    usage = {"wall_s": round(time.monotonic() - t0, 2),
             "cpu_s": round((r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime), 2),
             "max_rss_kb": out.get("child_peak_rss_kb"), "returncode": p.returncode,
             "note": "the child process tree of this run (tool included); max_rss_kb is its largest single process; "
                     "for Docker tools the container is not included"}
    return {**out, "usage": usage}


# ------------------------------------------------------------------------------------------ stages
def _base(tool: str, cid: str, ad, av, bi) -> dict:
    return {"schema": "patchwarden.phase6_tool_run/1", "protocol": "phase6.1", "tool": tool, "tool_info": ad.info.__dict__,
            "availability": {k: v for k, v in av.items() if k != "server_check"}, "case_id": cid,
            "inputs_given": {"blind_id": bi.blind_id, "files": [list(f) for f in bi.files], "entry_file": bi.entry_file,
                             "compiler": dict(bi.compiler), "contract_candidates": list(bi.contract_candidates)},
            "constraints": CONSTRAINTS, "started_utc": _utc()}


def cmd_detect(a) -> int:
    from patchwarden.bench.phase6.adapters import registry

    reg = registry()
    for tool in a.tools.split(","):
        ad = reg[tool]
        av = ad.availability()
        for cid in PILOT:
            f = OUT / "detection" / tool / f"{cid}.json"
            if f.is_file() and not a.force:
                continue
            bi = _blind(cid)  # hashes re-verified before every run
            base = _base(tool, cid, ad, av, bi)
            if av["status"] != "EXECUTED":
                write_json(f, {**base, **ad.not_executed(cid, av.get("reason"))})
                continue
            res = _spawn("detect", tool, cid, None)
            fr = res.get("findings_record") or {"run": {"status": "error", "error": res.get("child_error")},
                                                "findings": []}
            write_json(f, {**base, "status": "EXECUTED", "finished_utc": _utc(), "findings_record": fr,
                           "raw": res.get("raw") or [], "usage": res["usage"]})
            print(f"{tool:<12} {cid:<16} {fr['run'].get('status'):<12} claimed "
                  f"{sum(1 for x in fr.get('findings') or [] if x.get('claim') == 'finding')} "
                  f"[{res['usage']['wall_s']} s, rss {res['usage']['max_rss_kb']} kB]", flush=True)
    return 0


def _oracle_verify(cid: str, text: str, tool: str) -> dict | None:
    from patchwarden.bench.phase61 import oracle as O
    from patchwarden.config import load_config

    odir = ROOT / "bench" / "phase6_1" / "oracles" / cid
    if not (odir / "oracle.json").is_file():
        return None
    o = O.load_oracle(odir)
    fz = read_json(ROOT / "bench" / "phase6_1" / "oracles" / "FREEZE.json")
    if fz["oracles"].get(cid) != O.oracle_sha(o):
        raise SystemExit(f"{cid}: the oracle differs from its frozen hash (fail closed)")
    val = read_json(ROOT / "results" / "phase6_1" / "oracles" / "validation.json")["oracles"][cid]["validation"]
    if val.get("oracle_sha256") != O.oracle_sha(o):
        raise SystemExit(f"{cid}: the oracle validation is stale (fail closed)")
    comp = dict(_blind(cid).compiler)
    work = WORK / "oracle" / tool / cid
    try:
        return O.verify_patch(load_config(ROOT / "patchwarden.toml"), o, val, text, comp, work,
                              provenance=f"baseline:{tool}")
    finally:
        shutil.rmtree(work, ignore_errors=True)  # bounded disk use; the record keeps the verdicts


def cmd_repair(a) -> int:
    from patchwarden.bench.phase6.adapters import registry

    reg = registry(a.model)
    idx = read_json(INDEX)["cases"]
    labels = read_json(ROOT / "bench" / "phase6" / "ground_truth" / "labels.json")["labels"]
    cases = [c for c in PILOT if idx[c]["repair_eligible"]]
    for tool in a.tools.split(","):
        ad = reg[tool]
        av = ad.availability()
        for cid in cases:
            f = OUT / "repair" / tool / f"{cid}.json"
            if f.is_file() and not a.force:
                continue
            bi = _blind(cid)
            base = {**_base(tool, cid, ad, av, bi),
                    "authorized_info": read_json(ROOT / "bench/phase6/repair_only/repair_info.json")["cases"][cid]}
            if av["status"] != "EXECUTED":
                write_json(f, {**base, **ad.not_executed(cid, av.get("reason"))})
                continue
            if labels[cid].get("category") not in ad.info.scope:
                write_json(f, {**base, "status": "EXECUTED", "outcome": "OUT_OF_SCOPE",
                               "reason": f"category {labels[cid].get('category')!r} is outside the tool's declared "
                                         f"scope {ad.info.scope}"})
                continue
            res = _spawn("repair", tool, cid, a.model)
            run = res.get("run") or {"outcome": "ERROR", "reason": res.get("child_error")}
            # the record's identity fields win: the tool only ever saw the blind id, kept here as tool_case_ref
            rec = {**{k: v for k, v in run.items() if k != "patched_text"}, **base, "tool_case_ref": run.get("case_id"),
                   "finished_utc": _utc(), "usage": res["usage"]}
            if run.get("outcome") == "PATCHED" and run.get("patched_text"):
                pdir = OUT / "repair" / tool / "patches"
                pdir.mkdir(parents=True, exist_ok=True)
                (pdir / f"{cid}.sol").write_text(run["patched_text"])
                rec["patched_file"] = str((pdir / f"{cid}.sol").relative_to(ROOT))
                rec["patched_sha256"] = hashlib.sha256(run["patched_text"].encode()).hexdigest()
                vr = _oracle_verify(cid, run["patched_text"], tool)
                if vr is not None:
                    vdir = OUT / "oracle_verification" / tool
                    vdir.mkdir(parents=True, exist_ok=True)
                    write_json(vdir / f"{cid}.json", vr)
                    rec["oracle_verification"] = str((vdir / f"{cid}.json").relative_to(ROOT))
                    rec["oracle_label"] = vr["classification"]["label"]
                else:
                    rec["oracle_label"] = None
                    rec["oracle_verification"] = "no independent oracle for this case (unavailable)"
            write_json(f, rec)
            print(f"{tool:<12} {cid:<16} {run.get('outcome')} -> {rec.get('oracle_label')}", flush=True)
    return 0


def cmd_score(a) -> int:
    from patchwarden.bench.codemap import build_codemap
    from patchwarden.bench.phase6.adapters import registry
    from patchwarden.bench.phase6.scoring import cells_for, detection_report, erc_applicability, metrics
    from patchwarden.config import load_config

    cfg = load_config(ROOT / "patchwarden.toml")
    labels = read_json(ROOT / "bench" / "phase6" / "ground_truth" / "labels.json")["labels"]
    info = read_json(ROOT / "bench" / "phase6" / "repair_only" / "repair_info.json")["cases"]
    reg = registry()
    rows, not_exec, cmaps, extra = [], {}, {}, []
    for d in sorted((OUT / "detection").glob("*")):
        for f in sorted(d.glob("*.json")):
            r = read_json(f)
            if r.get("status") != "EXECUTED":
                not_exec.setdefault(r["tool"], r.get("reason"))
                continue
            cid = r["case_id"]
            if cid not in cmaps:  # evaluation side, cached under the pilot results (never next to the inputs)
                cpath = OUT / "codemaps" / f"{cid}.json"
                try:
                    if cpath.is_file():
                        cmaps[cid] = read_json(cpath)
                    else:
                        cmaps[cid] = dict(build_codemap(cfg, _blind(cid).task_dir, None), task_id=cid)
                        write_json(cpath, cmaps[cid])
                except Exception:
                    cmaps[cid] = None
            fr = r["findings_record"]
            scope = set(reg[r["tool"]].info.scope) if r["tool"] in reg else set()
            appl = (erc_applicability(labels[cid], (info.get(cid) or {}).get("functions") or [], fr)
                    if r["tool"] == "symgpt" else None)
            cells = cells_for(labels[cid], fr, cmaps[cid], scope, applicable=appl)
            conv = cells["conventional"]
            # Task 5: an apparent false positive or an additional finding is pending adjudication, never false by default
            pending_fp = conv["cell"] == "FP"
            claimed = [x for x in fr.get("findings") or [] if x.get("claim") == "finding"]
            if labels[cid]["label"] == "vulnerable" and claimed:
                matched = {v.get("finding_id") for v in conv.get("verdicts") or [] if v.get("automatic") == "TP"}
                for x in claimed:
                    if x.get("id") not in matched:
                        extra.append({"tool": r["tool"], "case_id": cid, "finding": x.get("id"),
                                      "family": x.get("family"), "status": "pending_adjudication"})
            rows.append({"tool": r["tool"], "case_id": cid, "cells": cells, "pending_fp": pending_fp,
                         "wall_s": (r.get("usage") or {}).get("wall_s"), "cpu_s": (r.get("usage") or {}).get("cpu_s"),
                         "max_rss_kb": (r.get("usage") or {}).get("max_rss_kb"),
                         "run_status": (fr.get("run") or {}).get("status")})
    scopes = {t: set(reg[t].info.scope) for t in {r["tool"] for r in rows} if t in reg}
    det = detection_report(rows, scopes, labels)
    for t, x in det["per_tool"].items():  # the same cells with apparent FPs held back until adjudicated
        mine = [r for r in rows if r["tool"] == t]
        x["conventional_fp_pending"] = metrics([("UNKNOWN" if r["pending_fp"] else r["cells"]["conventional"]["cell"])
                                                for r in mine])
        x["apparent_fp_pending_adjudication"] = sum(r["pending_fp"] for r in mine)
        x["additional_findings_pending_adjudication"] = sum(1 for e in extra if e["tool"] == t)
        x["peak_rss_kb_max"] = max([r.get("max_rss_kb") or 0 for r in mine] or [0])
    rrows, rnot = [], {}
    for d in sorted((OUT / "repair").glob("*")):
        for f in sorted(d.glob("*.json")):
            r = read_json(f)
            if r.get("status") != "EXECUTED":
                rnot.setdefault(r["tool"], r.get("reason"))
                continue
            vr = read_json(ROOT / r["oracle_verification"]) if str(r.get("oracle_verification", "")).endswith(".json") \
                else None
            rrows.append({"tool": r["tool"], "case_id": r["case_id"], "tool_outcome": r.get("outcome"),
                          "patch_produced": r.get("outcome") == "PATCHED",
                          "oracle_label": (vr or {}).get("classification", {}).get("label"),
                          "security_fixed": (vr or {}).get("classification", {}).get("security_fixed"),
                          "preservation_kept": (vr or {}).get("classification", {}).get("preservation_kept"),
                          "obligations": {k: v.get("status") for k, v in ((vr or {}).get("obligations") or {}).items()},
                          "verification_s": (vr or {}).get("runtime_s"), "tool_wall_s": (r.get("usage") or {}).get("wall_s"),
                          "patch_lines": _patch_lines(r), "reason": r.get("reason")})
    rep = {"schema": "patchwarden.phase61_pilot_report/1", "created_utc": _utc(), "pilot_cases": PILOT,
           "constraints": CONSTRAINTS, "detection": det, "detection_cells": rows,
           "additional_findings": extra, "detection_not_executed": not_exec, "repair": _repair_report(rrows),
           "repair_rows": rrows, "repair_not_executed": rnot,
           "split": SPLIT,
           "notes": (["final held-out run, started only after the readiness gate reported every obligation met",
                      "apparent false positives and additional findings are pending blinded adjudication",
                      "repair labels come from the frozen, independently reviewed oracles"] if SPLIT == "final_heldout"
                     else ["protocol test on development/calibration cases only; never a held-out result",
                           "apparent false positives and additional findings are pending blinded adjudication",
                           "repair labels come from the frozen independent oracles; none is a verified correct repair "
                           "until two independent reviewers accept the oracle requirement"])}
    write_json(OUT / "pilot_report.json", rep)
    for t, x in det["per_tool"].items():
        c = x["conventional"]["complete_eligible"]
        print(f"{t:<12} conventional {[c[k] for k in ('TP', 'FP', 'FN', 'TN', 'UNKNOWN', 'UNSUPPORTED')]} "
              f"(apparent FP pending {x['apparent_fp_pending_adjudication']})")
    print(json.dumps(rep["repair"], indent=1)[:1500])
    return 0


def _patch_lines(r: dict) -> int | None:
    if not r.get("patched_file"):
        return None
    import difflib

    orig = (MAT / r["inputs_given"]["blind_id"] / "src" / "Target.sol").read_text().splitlines()
    new = (ROOT / r["patched_file"]).read_text().splitlines()
    return sum(1 for ln in difflib.unified_diff(orig, new, lineterm="", n=0)
               if ln[:1] in "+-" and not ln.startswith(("+++", "---")))


def _repair_report(rows: list[dict]) -> dict:
    from collections import Counter

    out = {}
    for t in sorted({r["tool"] for r in rows}):
        mine = [r for r in rows if r["tool"] == t]
        lab = Counter(r["oracle_label"] for r in mine if r["patch_produced"])
        out[t] = {"cases": len(mine), "tool_outcomes": dict(Counter(r["tool_outcome"] for r in mine)),
                  "patches_produced": sum(r["patch_produced"] for r in mine),
                  "evaluated_by_oracle": sum(1 for r in mine if r["oracle_label"]),
                  "compiles": sum(1 for r in mine if r["obligations"].get("oracle.compile") == "PASS"),
                  "security_fixed": sum(1 for r in mine if r["security_fixed"] is True),
                  "preservation_kept": sum(1 for r in mine if r["preservation_kept"] is True),
                  "verified_correct_repair": lab.get("oracle_verified_repair", 0),
                  "passed_unreviewed_provisional": lab.get("oracle_passed_unreviewed", 0),
                  "incorrect": lab.get("oracle_incorrect_repair", 0),
                  "inconclusive": lab.get("oracle_inconclusive", 0),
                  "unsupported_oracle": lab.get("oracle_unsupported", 0),
                  "unavailable_oracle": sum(1 for r in mine if r["patch_produced"] and not r["oracle_label"]),
                  "labels": dict(lab),
                  "verification_s_total": round(sum(r.get("verification_s") or 0 for r in mine), 1),
                  "patch_lines_median": sorted(x for x in (r.get("patch_lines") for r in mine) if x is not None)[
                      len([x for x in (r.get("patch_lines") for r in mine) if x is not None]) // 2]
                  if any(r.get("patch_lines") is not None for r in mine) else None}
    return out


def _select_final(confirm: bool) -> None:
    """The held-out run: refused unless the readiness gate reports every obligation met and the run is confirmed."""
    global SPLIT, PILOT, OUT
    from patchwarden.bench.phase61.readiness import exclusions, require_ready

    require_ready(ROOT, confirm=confirm)  # SystemExit with the unmet obligations otherwise
    excluded = exclusions(ROOT)
    SPLIT = "final_heldout"
    PILOT = sorted(c for c, e in read_json(INDEX)["cases"].items()
                   if e["split"] == "final_heldout" and c not in excluded)
    OUT = ROOT / "results" / "phase6_1" / "final_heldout"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage", choices=["detect", "repair", "score", "run-one"])
    ap.add_argument("--tools")
    ap.add_argument("--model")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--kind")
    ap.add_argument("--tool")
    ap.add_argument("--case")
    ap.add_argument("--out")
    ap.add_argument("--split", choices=["pilot", "final_heldout"], default="pilot")
    ap.add_argument("--confirm-final", action="store_true")
    a = ap.parse_args()
    if a.split == "final_heldout":
        _select_final(a.confirm_final)
    if a.stage != "run-one":
        a.tools = a.tools or (DETECT_TOOLS if a.stage == "detect" else REPAIR_TOOLS)
    OUT.mkdir(parents=True, exist_ok=True)
    return {"detect": cmd_detect, "repair": cmd_repair, "score": cmd_score, "run-one": cmd_run_one}[a.stage](a)


if __name__ == "__main__":
    raise SystemExit(main())
