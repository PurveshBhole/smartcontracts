"""Phase 6, Part F: the controlled pilot (protocol test, NOT a result on the held-out benchmark), and the same
driver for the final held-out run.

    python scripts/phase6_pilot.py env                           # exact tool versions, binaries, hashes
    python scripts/phase6_pilot.py tools                         # tool table: facts + availability
    python scripts/phase6_pilot.py detect --tools patchwarden        # detection runs (resumable)
    python scripts/phase6_pilot.py detect --tools slither,ityfuzz_all
    python scripts/phase6_pilot.py repair --tools sguard         # repair runs + independent verification
    python scripts/phase6_pilot.py score                         # common scoring -> pilot_report.json

    # the final held-out run (only after the protocol is settled; never used for tuning)
    python scripts/phase6_pilot.py detect --split final_heldout --confirm-final --tools patchwarden,slither,ityfuzz_all

The pilot uses ONLY development and calibration cases (``PILOT``; the script refuses any other case). The
``final_heldout`` split needs ``--confirm-final``, checks every frozen benchmark hash first and writes to
results/phase6/heldout; cases without a single-compilation-unit input (FORGE-Curated and EVMbench projects, whose
screening is pending) are recorded NOT_EXECUTED with that reason. Budgets:
patchwarden 240 s hard per contract (the frozen Phase 3.1 protocol), ItyFuzz the same 240 s wall clock, Slither to
completion (cap 240 s). Every record stores: the tool and its pinned version, the exact inputs given (paths and
sha256), the tool's exit / timeout / errors, its findings or patch, wall and CPU time and peak child RSS. Tools that
cannot run here are recorded as NOT_EXECUTED with the reason and never scored. Results go to results/phase6/pilot.
Set patchwarden_P6_TOOLS to the directory holding the external tools (ityfuzz/bin/ityfuzz, sguard/).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.util.jsonio import read_json, write_json  # noqa: E402

OUT = ROOT / "results" / "phase6" / "pilot"
WORK = Path(os.environ.get("patchwarden_P6_WORK", "/tmp/patchwarden-p6-work"))
BUDGET_S = 240.0
PILOT = ["p2x-3c9e7696cb", "p2x-98adc37b06", "p2x-b95a034dfc", "p2x-24630fd60e", "p2x-9fe31be514", "p2x-18cc5d569a",
         "p2x-4bf49cdbab", "p2x-8d2fdb5677", "p2x-cde0fb0dec", "sbh-2919a2f1b2", "sbh-63c4287850", "sbh-65e595ee2c",
         "sbh-8b477a5b38", "bx-69b7ed3b71", "sbh-18c0257da0", "sbh-00c938451f"]
# Phase 5 repair tasks with independently established requirements (reviews), for the authored fixtures
PHASE5_TASKS = {"p2x-3c9e7696cb": "access-control", "p2x-b95a034dfc": "accounting", "p2x-9fe31be514": "arithmetic",
                "p2x-4bf49cdbab": "multi-transaction-state"}


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


CASES = list(PILOT)  # the cases of this invocation (main() sets them from --split)
SPLIT = "pilot"


def _manifest():
    m = read_json(ROOT / "bench/phase6/manifest.json")
    if SPLIT == "pilot":
        allowed = set(m["splits"]["development"]) | set(m["splits"]["calibration"])
        bad = [c for c in CASES if c not in allowed]
        if bad:
            sys.exit(f"pilot cases outside development/calibration: {bad}")
    else:
        from patchwarden.bench.phase6.benchmark import sha_json

        fz = read_json(ROOT / "bench/phase6/FREEZE.json")
        changed = [rel for rel, h in fz["files"].items() if sha_json(read_json(ROOT / rel)) != h]
        if changed:
            sys.exit(f"the frozen benchmark changed ({changed}): refusing the final run")
        bad = [c for c in CASES if c not in set(m["splits"][SPLIT])]
        if bad:
            sys.exit(f"cases outside {SPLIT}: {bad[:5]}")
    return m


def _runnable(inp: dict) -> str | None:
    """Why a case cannot be given to the single-compilation-unit adapters (None when it can)."""
    if not inp.get("source_dir"):
        return ("screening pending: a multi-file project (FORGE-Curated / EVMbench); the adapters take a single "
                "compilation unit")
    return None


def _inputs_record(inp: dict) -> dict:
    if _runnable(inp):
        return {k: inp.get(k) for k in inp}
    d = ROOT / inp["source_dir"]
    return {**{k: inp.get(k) for k in ("case_id", "task_id", "entry_file", "compiler", "contract_candidates")},
            "source_dir": inp["source_dir"], "files_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                                              for p in sorted(d.glob("*.sol"))}}


def cmd_tools(a) -> int:
    from patchwarden.bench.phase6.adapters import tool_table

    t = tool_table(a.model)
    write_json(OUT / "tools.json", {"schema": "patchwarden.phase6_tools/1", "checked_utc": _utc(), "tools": t})
    for x in t:
        print(f"{x['key']:<26} {x['kind']:<9} {x['availability']['status']:<13} {x['availability'].get('reason') or ''}")
    return 0


def cmd_detect(a) -> int:
    from patchwarden.bench.phase6.adapters import registry
    from patchwarden.bench.phase6.benchmark import tool_inputs
    from patchwarden.config import load_config

    m = _manifest()
    cfg = load_config(ROOT / "patchwarden.toml")
    reg = registry()
    for tool in a.tools.split(","):
        ad = reg[tool]
        av = ad.availability()
        for cid in CASES:
            f = OUT / "detection" / tool / f"{cid}.json"
            if f.is_file() and not a.force:
                continue
            inp = tool_inputs(m, cid)
            base = {"schema": "patchwarden.phase6_tool_run/1", "tool": tool, "tool_info": ad.info.__dict__,
                    "availability": {k: v for k, v in av.items() if k != "server_check"}, "case_id": cid,
                    "inputs_given": _inputs_record(inp), "started_utc": _utc(), "budget_s": BUDGET_S}
            if av["status"] != "EXECUTED" or _runnable(inp):
                write_json(f, {**base, **ad.not_executed(cid, av.get("reason") or _runnable(inp))})
                continue
            work = WORK / "detection" / tool / cid
            shutil.rmtree(work, ignore_errors=True)
            try:
                rec = ad.detect(inp, ROOT, work, BUDGET_S, cfg=cfg) if tool == "patchwarden" else \
                    ad.detect(inp, ROOT, work, BUDGET_S)
            except Exception as exc:  # recorded, never hidden
                rec = {"run": {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]}, "findings": []}
            raw = _keep_raw(tool, work, OUT / "detection" / tool / "raw" / cid)
            if tool == "patchwarden" and rec.get("discovery_path"):
                rec["discovery_path"] = _keep_discovery(Path(rec["discovery_path"]),
                                                        OUT / "detection" / tool / "raw" / cid / "discovery")
            write_json(f, {**base, "status": "EXECUTED", "finished_utc": _utc(), "findings_record": rec, "raw": raw})
            print(f"{tool:<12} {cid:<16} {rec['run']['status']:<12} claimed "
                  f"{sum(1 for x in rec.get('findings') or [] if x.get('claim') == 'finding')} "
                  f"[{(rec.get('process') or {}).get('wall_s') or rec['run'].get('wall_s')} s]", flush=True)
            shutil.rmtree(work, ignore_errors=True)
    return 0


def _keep_raw(tool: str, work: Path, dst: Path) -> list[str]:
    keep = {"slither": ["slither.json"], "ityfuzz": ["ityfuzz-work/vuln_info.jsonl", "ityfuzz-work/vulnerabilities"],
            "ityfuzz_all": ["ityfuzz-work/vuln_info.jsonl", "ityfuzz-work/vulnerabilities"],
            "symgpt": ["symgpt-out"]}.get(tool, [])
    out = []
    for rel in keep:
        p = work / rel
        if p.is_file():
            dst.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst / p.name)
            out.append(str((dst / p.name).relative_to(ROOT)))
        elif p.is_dir():
            for q in [*p.glob("*.sol"), *p.glob("*.json"), *p.glob("*.log")]:
                dst.mkdir(parents=True, exist_ok=True)
                shutil.copy2(q, dst / q.name)
                out.append(str((dst / q.name).relative_to(ROOT)))
    return out


def _keep_discovery(path: Path, dst: Path) -> str:
    """Keep an patchwarden discovery run (without derived Foundry/Halmos workspaces) and return its new path."""
    src = path.parent
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("workspace", "workspaces", "out", "cache", "lib"))
    return str((dst / path.name).relative_to(ROOT))


def _repair_task(cid: str):
    """The repair task the independent verifier checks a patch against (identical for every tool): the Phase 5 task
    of an authored fixture (independently established requirement), else one built from the patchwarden pilot discovery
    record whose claimed violation is in a function named by the authorized repair information (unreviewed
    requirement: research mode), else None."""
    from patchwarden.repair.task import build_repair_task, load_repair_task

    if cid in PHASE5_TASKS:
        p = ROOT / "results/phase5/demo" / PHASE5_TASKS[cid] / "repair_task.json"
        return (load_repair_task(p), str(p.relative_to(ROOT))) if p.is_file() else (None, "phase 5 task missing")
    det = OUT / "detection" / "patchwarden" / f"{cid}.json"
    if not det.is_file():
        return None, "no patchwarden pilot discovery for this case"
    fr = read_json(det).get("findings_record") or {}
    info = read_json(ROOT / "bench/phase6/repair_only/repair_info.json")["cases"][cid]
    want = {x.split("(")[0] for x in info.get("functions") or []}
    for f in fr.get("findings") or []:
        got = {x.split("(")[0] for x in f.get("functions") or []}
        if f.get("claim") == "finding" and got & want and fr.get("discovery_path"):
            from patchwarden.config import load_config

            disc = ROOT / fr["discovery_path"]
            t = build_repair_task(load_config(ROOT / "patchwarden.toml"), disc, f["id"], require_eligible=False,
                                  research_unreviewed=True)
            return t, f"built from {fr['discovery_path']} ({f['id']}; unreviewed requirement: research mode)"
    return None, "patchwarden claimed no violation in the named function(s): no requirement to verify against"


def cmd_repair(a) -> int:
    from patchwarden.bench.phase6.adapters import OllamaRepairAdapter, registry
    from patchwarden.bench.phase6.benchmark import tool_inputs
    from patchwarden.config import load_config
    from patchwarden.repair.loop import RepairBudget
    from patchwarden.verification.verifier import IndependentVerifier, VerifierOptions

    m = _manifest()
    cfg = load_config(ROOT / "patchwarden.toml")
    labels = read_json(ROOT / "bench/phase6/ground_truth/labels.json")["labels"]
    info = read_json(ROOT / "bench/phase6/repair_only/repair_info.json")["cases"]
    reg = registry(a.model)
    # the SAME attempt limit and inference deadline for every SLM arm
    slm_budget = RepairBudget(max_attempts=a.slm_max_attempts, inference_s=a.slm_inference_s,
                              total_s=a.slm_total_s, validation_s=a.slm_total_s)
    cases = [c for c in CASES if c in info]
    for tool in a.tools.split(","):
        ad = reg[tool]
        av = ad.availability()
        for cid in cases:
            f = OUT / "repair" / tool / f"{cid}.json"
            if f.is_file() and not a.force:
                continue
            inp = tool_inputs(m, cid)
            base = {"schema": "patchwarden.phase6_tool_run/1", "tool": tool, "tool_info": ad.info.__dict__, "case_id": cid,
                    "availability": {k: v for k, v in av.items() if k != "server_check"},
                    "inputs_given": _inputs_record(inp), "authorized_info": info[cid], "started_utc": _utc()}
            if av["status"] != "EXECUTED" or _runnable(inp):
                write_json(f, {**base, **ad.not_executed(cid, av.get("reason") or _runnable(inp))})
                continue
            if labels[cid].get("category") not in ad.info.scope:
                write_json(f, {**base, "status": "EXECUTED", "outcome": "OUT_OF_SCOPE",
                               "reason": f"category {labels[cid].get('category')!r} is outside the tool's declared "
                                         f"scope {ad.info.scope}"})
                continue
            task, why = _repair_task(cid)
            if isinstance(ad, OllamaRepairAdapter):  # the loop record (every prompt and response) is kept
                work = OUT / "repair" / tool / "slm" / cid
                run = ad.repair(inp, info[cid], ROOT, work, BUDGET_S, task=task, cfg=cfg,
                                manifest=_manifest_for(cid, task) if task is not None else None, budget=slm_budget,
                                seed=a.seed)
            else:
                work = WORK / "repair" / tool / cid
                shutil.rmtree(work, ignore_errors=True)
                run = ad.repair(inp, info[cid], ROOT, work, BUDGET_S)
            rec = {**base, **run, "finished_utc": _utc(), "verification_task": why}
            if run.get("outcome") == "PATCHED":
                pdir = OUT / "repair" / tool / "patches"
                pdir.mkdir(parents=True, exist_ok=True)
                (pdir / f"{cid}.sol").write_text(run["patched_text"])
                rec["patched_file"] = str((pdir / f"{cid}.sol").relative_to(ROOT))
                if task is not None:  # the SAME verifier and obligation manifest for every tool's patch
                    v = IndependentVerifier(cfg, task, OUT / "verification" / cid, VerifierOptions(),
                                            obligation_manifest=_manifest_for(cid, task))
                    vr = v.verify(run["patched_text"], provenance=f"baseline:{tool}", label=f"pilot/{tool}/{cid}")
                    rec["verification_record"] = str(Path(vr["_path"]).relative_to(ROOT))
                    rec["verification_label"] = vr["classification"]["label"]
            rec.pop("patched_text", None)
            write_json(f, rec)
            print(f"{tool:<14} {cid:<16} {run.get('outcome')} -> {rec.get('verification_label')} "
                  f"({rec.get('verification_task')})", flush=True)
            if not isinstance(ad, OllamaRepairAdapter):
                shutil.rmtree(work, ignore_errors=True)
    return 0


def _manifest_for(cid: str, task):
    """The case's obligation manifest, fixed (written) before the first patch of any tool is verified."""
    from patchwarden.verification import manifest as MF
    from patchwarden.verification.verifier import load_discovery

    mpath = OUT / "obligation_manifests" / f"{cid}.json"
    if not mpath.is_file():
        write_json(mpath, dict(MF.derive(task, load_discovery(task)), source="explicit"))
    return MF.load(mpath, task)


def cmd_score(a) -> int:
    from patchwarden.bench.codemap import build_codemap
    from patchwarden.bench.phase6.adapters import registry
    from patchwarden.bench.phase6.scoring import (cells_for, detection_report, erc_applicability, repair_report,
                                              repair_row)
    from patchwarden.config import load_config

    cfg = load_config(ROOT / "patchwarden.toml")
    labels = read_json(ROOT / "bench/phase6/ground_truth/labels.json")["labels"]
    info = read_json(ROOT / "bench/phase6/repair_only/repair_info.json")["cases"]
    reg = registry()
    rows, not_exec, cmaps = [], {}, {}
    for d in sorted((OUT / "detection").glob("*")):
        for f in sorted(d.glob("*.json")):
            r = read_json(f)
            if r.get("status") != "EXECUTED":
                not_exec.setdefault(r["tool"], r.get("reason"))
                continue
            cid = r["case_id"]
            if cid not in cmaps:
                try:
                    cmaps[cid] = build_codemap(cfg, cid, OUT / "codemaps")
                except Exception:
                    cmaps[cid] = None
            fr = r["findings_record"]
            scope = set(reg[r["tool"]].info.scope) if r["tool"] in reg else set()
            appl = (erc_applicability(labels[cid], (info.get(cid) or {}).get("functions") or [], fr)
                    if r["tool"] == "symgpt" else None)
            rows.append({"tool": r["tool"], "case_id": cid,
                         "cells": cells_for(labels[cid], fr, cmaps[cid], scope, applicable=appl),
                         "wall_s": (fr.get("process") or {}).get("wall_s") or (fr.get("run") or {}).get("wall_s"),
                         "cpu_s": (fr.get("process") or {}).get("cpu_s"), "run_status": (fr.get("run") or {}).get("status")})
    scopes = {t: set(reg[t].info.scope) for t in {r["tool"] for r in rows} if t in reg}
    det = detection_report(rows, scopes, labels)
    rrows, rnot = [], {}
    for d in sorted((OUT / "repair").glob("*")):
        for f in sorted(d.glob("*.json")):
            r = read_json(f)
            if r.get("status") != "EXECUTED":
                rnot.setdefault(r["tool"], r.get("reason"))
                continue
            vr = read_json(ROOT / r["verification_record"]) if r.get("verification_record") else None
            if vr is not None:
                vr["_path"] = r["verification_record"]
            rrows.append(repair_row(r["tool"], r["case_id"], r, vr))
    rep = {"schema": "patchwarden.phase6_pilot_report/1", "created_utc": _utc(), "split": SPLIT, "pilot_cases": CASES,
           "budget_s": BUDGET_S, "detection": det, "detection_cells": rows, "detection_not_executed": not_exec,
           "repair": repair_report(rrows), "repair_rows": rrows, "repair_not_executed": rnot,
           "notes": ["pilot = protocol test on development/calibration cases only; never a held-out result",
                     "UNKNOWN / UNSUPPORTED never count as TP/TN; NOT_EXECUTED tools are listed, never scored"]}
    write_json(OUT / ("pilot_report.json" if SPLIT == "pilot" else "heldout_report.json"), rep)
    for t, x in det["per_tool"].items():
        c = x["conventional"]["complete_eligible"]
        s = x["strict"]["complete_eligible"]
        print(f"{t:<12} conventional {[c[k] for k in ('TP','FP','FN','TN','UNKNOWN','UNSUPPORTED')]} "
              f"P={c['precision']} R={c['recall']} | strict {[s[k] for k in ('TP','FP','FN','TN','UNKNOWN','UNSUPPORTED')]}")
    print(json.dumps(rep["repair"], indent=1)[:1500])
    return 0


def _cmd_out(argv: list[str], cwd: Path | None = None) -> str | None:
    import subprocess

    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=60, cwd=cwd)
        return (r.stdout or r.stderr).strip().splitlines()[0][:200] if (r.stdout or r.stderr).strip() else None
    except (OSError, subprocess.TimeoutExpired, IndexError):
        return None


def _sha(p: Path) -> str | None:
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None


def cmd_env(a) -> int:
    """The exact environment of this invocation: tool versions, binaries, images, benchmark hashes, rules hash."""
    import platform

    from patchwarden.bench.phase6.adapters import SGuardPlusAdapter, _ext
    from patchwarden.discovery.run import rules_hash

    sym = _ext("symgpt")
    sympy = sym / ".venv" / "bin" / "python"
    m = read_json(ROOT / "bench/phase6/manifest.json")
    vers = sorted({(c.get("inputs") or {}).get("compiler", {}).get("version") for c in m["cases"]
                   if c["case_id"] in set(CASES) and isinstance((c.get("inputs") or {}).get("compiler"), dict)} - {None})
    try:
        from patchwarden.bench.phase6.adapters import solc_path

        solcs = {v: {"path": str(solc_path(v)), "sha256": _sha(solc_path(v))} for v in vers}
    except Exception as exc:  # recorded, never hidden
        solcs = {"error": str(exc)}
    fz = read_json(ROOT / "bench/phase6/FREEZE.json")
    env = {
        "schema": "patchwarden.phase6_environment/1", "recorded_utc": _utc(), "split": SPLIT, "cases": CASES,
        "platform": platform.platform(), "cpus": os.cpu_count(), "python": sys.version.split()[0],
        "patchwarden": {"rules_hash": rules_hash(), "budget_s": BUDGET_S},
        "tools": {
            "forge": _cmd_out(["forge", "--version"]), "anvil": _cmd_out(["anvil", "--version"]),
            "halmos": _cmd_out(["halmos", "--version"]), "slither": _cmd_out(["slither", "--version"]),
            "z3_python": _cmd_out([sys.executable, "-c", "import z3; print(z3.get_version_string())"]),
            "node": _cmd_out(["node", "--version"]), "docker": _cmd_out(["docker", "--version"]),
            "ityfuzz": {"binary_sha256": _sha(_ext("ityfuzz") / "bin" / "ityfuzz")},
            "sguard": {"commit": _cmd_out(["git", "rev-parse", "HEAD"], cwd=_ext("sguard")),
                       "index_smartfix_sha256": _sha(_ext("sguard") / "src" / "index_smartfix.js")},
            "sguard_plus": {"image": SGuardPlusAdapter.IMAGE,
                            "image_id": _cmd_out(["docker", "image", "inspect", "-f", "{{.Id}}",
                                                  SGuardPlusAdapter.IMAGE]),
                            "word2vec_sha256": _sha(SGuardPlusAdapter.model_path())},
            "symgpt": {"commit": _cmd_out(["git", "rev-parse", "HEAD"], cwd=sym / "src") if (sym / "src").is_dir()
                       else None,
                       "python": _cmd_out([str(sympy), "-I", "-c", "import sys; print(sys.version.split()[0])"]),
                       "packages": _cmd_out([str(sympy), "-I", "-c", "import importlib.metadata as m; print(', '.join("
                                             "f'{p} {m.version(p)}' for p in ('slither-analyzer', 'z3-solver', "
                                             "'solc-select', 'crytic-compile')))"])},
        },
        "solc": solcs,
        "benchmark": {"freeze": fz["files"], "amendments": len(fz.get("amendments") or [])},
    }
    write_json(OUT / "environment.json", env)
    print(json.dumps(env, indent=1)[:3000])
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage", choices=["env", "tools", "detect", "repair", "score"])
    ap.add_argument("--tools", default="patchwarden,slither,ityfuzz_all")
    ap.add_argument("--model", help="the researcher-selected Ollama model (for the SLM arms)")
    ap.add_argument("--slm-max-attempts", type=int, default=3)
    ap.add_argument("--slm-inference-s", type=float, default=1800.0)
    ap.add_argument("--slm-total-s", type=float, default=3600.0)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--split", choices=["pilot", "final_heldout"], default="pilot")
    ap.add_argument("--subsets", help="final_heldout only: comma-separated subsets (default: all)")
    ap.add_argument("--confirm-final", action="store_true",
                    help="required for --split final_heldout: the protocol is settled and nothing will be tuned on it")
    a = ap.parse_args()
    global OUT, CASES, SPLIT
    if a.split == "final_heldout":
        if not a.confirm_final:
            sys.exit("--split final_heldout needs --confirm-final (run it once, after the protocol is settled)")
        m = read_json(ROOT / "bench/phase6/manifest.json")
        subs = set(a.subsets.split(",")) if a.subsets else None
        SPLIT, OUT = "final_heldout", ROOT / "results" / "phase6" / "heldout"
        CASES = [c["case_id"] for c in m["cases"] if c["split"] == "final_heldout" and (not subs or c["subset"] in subs)]
    OUT.mkdir(parents=True, exist_ok=True)
    return {"env": cmd_env, "tools": cmd_tools, "detect": cmd_detect, "repair": cmd_repair,
            "score": cmd_score}[a.stage](a)


if __name__ == "__main__":
    raise SystemExit(main())
