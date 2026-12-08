#!/usr/bin/env python3
"""Run the patchwarden detector, with one rules version, on one Solidity file of your own.

    .venv/bin/python -I scripts/detect_file.py path/to/Token.sol [--contract Token] [--solc 0.4.26]
                                              [--rules v6] [--budget 240] [--out DIR]

This is the per-contract path the benchmark runners take (scripts/pgpt_v4.py, scripts/cgt3_track.py), without a
benchmark around it:

1. the source gets the blind treatment of every benchmark run: comments blanked with line numbers kept, the file
   renamed ``Target.sol``, an opaque id, and only the compiler settings and the contract candidates next to it;
2. the chosen rules overlay is installed in this process (v1 is the frozen detector, rules hash
   ``f0acc0e40298cddf``; v2 to v6 are overlays on it, each installing the earlier ones first);
3. the Phase 6 patchwarden adapter runs the detector under a hard time budget: Slither facts, inferred properties,
   Halmos/Z3 checks of call sequences, and a concrete Foundry replay of every violation;
4. the record is written to ``<out>/findings.json`` and summarised on stdout. A claimed finding is a violation that
   the concrete replay reproduced. Tier results (v3 to v6: symbolic-state, static, modular, possible-wrap) are
   printed separately and are never findings.

Run it in a fresh process for each rules version (the overlays patch the loaded modules of this process). The
benchmark runs also capped each run at 8 GiB of address space on 4 CPUs; to do the same:

    taskset -c 0-3 prlimit --as=8589934592 -- .venv/bin/python -I scripts/detect_file.py ...

A finding is a replay-confirmed violation of a property the rules INFERRED from the code: it is a lead to review,
not an established vulnerability (see docs/DETECTION_PIPELINE.md).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

RULES = ("v1", "v2", "v3", "v4", "v5", "v6")


def _path_with_tools() -> None:
    """Halmos starts ``forge`` from PATH, and the adapters start ``slither``/``solc-select`` from PATH: put the
    virtualenv and Foundry first, as the benchmark drivers do (deviation CGT-D1 in docs/CGT_TRACK.md)."""
    extra = [str(Path(sys.executable).parent), str(Path.home() / ".foundry" / "bin")]
    os.environ["PATH"] = os.pathsep.join([*extra, os.environ.get("PATH", "")])


def _install(rules: str) -> dict | None:
    if rules == "v1":
        return None  # the frozen detector, nothing to install
    mod = __import__(f"patchwarden.rules_{rules}", fromlist=["install"])
    return mod.install()  # refuses to run if the frozen v1 files changed


def _compiler(text: str, solc: str | None) -> tuple[str, str]:
    from patchwarden.toolchain.pragma import extract_pragmas
    from patchwarden.toolchain.solc import resolve_version

    if solc:
        return solc, "given with --solc"
    pragmas = sorted({"".join(p.split()) for p in extract_pragmas(text)})
    if not pragmas:
        return "0.4.25", "no pragma: 0.4.25 (the CGT tracks' rule)"
    ver, rule = resolve_version(pragmas)
    return str(ver), rule


def _blind_input(src: Path, contract: str | None, solc: str | None, out: Path):
    """Writes ``<out>/input/<blind id>/{task.json, src/Target.sol, original.json}`` and returns the adapter input."""
    from patchwarden.bench.phase61.blind import BlindInput
    from patchwarden.bench.phase61.materialize import sha256_bytes, write_case
    from patchwarden.datasets.base import contract_declarations, deployment_candidates
    from patchwarden.datasets.sanitize import sanitize_for_blind
    from patchwarden.toolchain.solc import ensure_solc

    text = sanitize_for_blind(src.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")).text
    declared = {d.name for d in contract_declarations(text) if d.kind == "contract"}
    if contract and contract not in declared:
        raise SystemExit(f"{src}: no contract named {contract!r} (declared: {', '.join(sorted(declared)) or 'none'})")
    cands = [contract] if contract else deployment_candidates(text)
    if not cands:
        raise SystemExit(f"{src}: no deployable contract found; name one with --contract")
    version, rule = _compiler(text, solc)
    ensure_solc(version)  # installs the official binary through solc-select when it is missing
    data = text.encode("utf-8")
    bid = "in-" + hashlib.sha256(data + version.encode()).hexdigest()[:12]
    rec = {"blind_id": bid, "case_id": bid, "kind": "single_file",
           "files": [{"path": "Target.sol", "sha256": sha256_bytes(data)}], "entry_file": "Target.sol",
           "compiler": {"version": version, "optimizer": False, "optimizer_runs": 200, "evm_version": None},
           "contract_candidates": cands}
    (out / "input").mkdir(parents=True, exist_ok=True)
    write_case(out / "input", rec, {"Target.sol": data})
    projection = {"inputs": {bid: {k: rec[k] for k in ("blind_id", "kind", "files", "entry_file", "compiler",
                                                       "contract_candidates")}}}
    return BlindInput.from_projection(projection, bid, out / "input"), {"solc": version, "solc_rule": rule,
                                                                        "contract_candidates": cands}


def _tiers(rec: dict) -> dict:
    p = Path(rec["discovery_path"]).parent / "tiers.json" if rec.get("discovery_path") else None
    return json.loads(p.read_text()) if p and p.is_file() else {}


def _summary(rec: dict, tiers: dict) -> list[str]:
    run = rec.get("run") or {}
    lines = [f"rules: {(rec.get('tool') or {}).get('version')}",
             f"run: {run.get('status')} in {run.get('wall_s')} s" + (f" ({run.get('error')})" if run.get("error")
                                                                     else "")]
    claimed = [f for f in rec.get("findings") or [] if f.get("claim") == "finding"]
    lines.append(f"claimed findings (replay-confirmed violations of inferred properties): {len(claimed)}")
    for f in claimed:
        steps = " -> ".join(s["function"] for s in (f.get("evidence") or {}).get("witness_steps") or [])
        lines.append(f"  [{f.get('family')}] {f.get('template')}: {f.get('requirement')}")
        lines.append(f"      witness: {steps or '(see the discovery record)'}")
    other = [f for f in rec.get("findings") or [] if f.get("claim") != "finding"]
    if other:
        lines.append(f"not claimed (unconfirmed or unresolved): {len(other)}")
    checks = rec.get("checks") or []
    if checks:
        from collections import Counter

        lines.append("checks by status: " + ", ".join(f"{k} {v}" for k, v in
                                                      sorted(Counter(c.get("status") for c in checks).items())))
    if tiers:
        lines.append("tiers (reported separately, never counted as findings):")
        for name, what in (("symbolic_state", "violations from an arbitrary storage state (not replayed)"),
                           ("static", "static notes"),
                           ("modular", "violations with external calls abstracted (not replayed)")):
            entries = tiers.get(name)
            if not isinstance(entries, list):
                continue
            hits = [e for e in entries if e.get("tier") == "static" or e.get("status") == "VIOLATED"
                    or any(c.get("status") == "VIOLATED" for c in e.get("checks") or [])]
            lines.append(f"  {name}: {len(hits)} {what}")
            for e in hits[:5]:
                lines.append(f"      {e.get('template')}: {e.get('statement') or e.get('title')}")
        v6 = tiers.get("rules_v6") or {}
        probe = v6.get("probe_phase") or {}
        if probe:
            lines.append(f"  rules v6 wrap probes: {probe.get('candidates', 0)} probe properties, "
                         f"{probe.get('units_checked', 0)} checks in the probe phase"
                         + (f" (skipped: {probe['skipped']})" if probe.get("skipped") else "")
                         + "; a confirmed probe is a finding above")
        pw = v6.get("possible_wrap") or {}
        if pw:
            hit = [f["function"] for f in pw.get("functions") or [] if f.get("status") == "VIOLATED"
                   and any((r.get("foundry_replay") or {}).get("status") == "CONFIRMED" for r in f.get("replays") or [])]
            lines.append(f"  rules v6 possible-wrap tier: {', '.join(hit) if hit else 'no wrap'} "
                         f"({pw.get('eligible_functions', 0)} eligible functions; a wrap here assumes a stored "
                         f"starting value that some reachable state may hold)")
    if rec.get("discovery_path"):
        lines.append(f"discovery record (witnesses, replays, every check): {rec['discovery_path']}")
    return lines


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("source", type=Path, help="a single Solidity file (imports are not resolved)")
    ap.add_argument("--contract", help="the contract to deploy (default: every contract no other contract inherits)")
    ap.add_argument("--solc", help="compiler version (default: the highest released version the pragma allows)")
    ap.add_argument("--rules", choices=RULES, default="v6", help="rules version (default v6)")
    ap.add_argument("--budget", type=float, default=240.0, help="hard time budget in seconds (benchmarks: 240)")
    ap.add_argument("--out", type=Path, help="output directory (default results/runs/detect-<time>-<file>)")
    a = ap.parse_args()
    if not a.source.is_file():
        raise SystemExit(f"{a.source}: not a file")
    _path_with_tools()
    out = (a.out or ROOT / "results" / "runs" /
           f"detect-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{a.source.stem}").resolve()
    out.mkdir(parents=True, exist_ok=True)
    installed = _install(a.rules)
    from patchwarden.bench.phase6.adapters import registry
    from patchwarden.config import load_config

    inp, meta = _blind_input(a.source.resolve(), a.contract, a.solc, out)
    print(f"{a.source}: rules {a.rules}, solc {meta['solc']} ({meta['solc_rule']}), "
          f"contract candidates {meta['contract_candidates']}, budget {a.budget:g} s", file=sys.stderr, flush=True)
    t0 = time.monotonic()
    try:
        rec = registry()["patchwarden"].detect(inp.tool_inputs(), ROOT, out / "work", a.budget,
                                           cfg=load_config(ROOT / "patchwarden.toml"))
    except Exception as exc:  # recorded, never hidden
        rec = {"run": {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]}, "findings": []}
    tiers = _tiers(rec)
    record = {"schema": "patchwarden.detect_file/1", "source": str(a.source), "rules_version": a.rules,
              "rules_installed": installed, "input": meta, "budget_s": a.budget,
              "wall_s": round(time.monotonic() - t0, 2), "findings_record": rec, "tiers": tiers}
    (out / "findings.json").write_text(json.dumps(record, indent=1, default=str) + "\n")
    print("\n".join(_summary(rec, tiers)))
    print(f"record: {out / 'findings.json'}")
    return 0 if (rec.get("run") or {}).get("status") != "error" else 1


if __name__ == "__main__":
    raise SystemExit(main())
