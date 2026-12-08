"""Phase 6.1, Task 1: validate, self-check and freeze the independent repair oracles.

    python scripts/phase61_oracles.py validate      # every oracle on its original + discriminative self-checks
    python scripts/phase61_oracles.py freeze        # record the oracle hashes (refused unless validate is clean)
    python scripts/phase61_oracles.py coverage      # which repair-eligible cases have an oracle

``validate`` runs, for every oracle under ``bench/phase6_1/oracles/<case>``:

* the oracle on the ORIGINAL (:func:`patchwarden.bench.phase61.oracle.validate_oracle`): its security tests must fail
  there (they demonstrate the vulnerability) and its legitimate-behaviour tests must pass;
* three self-checks of its discriminative power, with sources written by the oracle authors (``controls/``): a
  minimal fix (expected: every technical obligation PASSes), the unchanged original (expected: security FAILs) and an
  over-restrictive patch that disables the function (expected: an obligation FAILs).

The controls are not reference fixes and are never shown to a repair tool. ``freeze`` writes
``bench/phase6_1/oracles/FREEZE.json`` with each oracle's content hash; patch evaluation refuses an oracle whose
hash differs from the frozen one, so an oracle can never be adjusted after seeing a tool's patch.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.util.jsonio import read_json, write_json  # noqa: E402

OR = ROOT / "bench" / "phase6_1" / "oracles"
OUT = ROOT / "results" / "phase6_1" / "oracles"
MAT = ROOT / "data" / "materialized" / "phase6_1"
EXPECT = {"positive_fix.sol": "oracle_passed_unreviewed", "original": "oracle_incorrect_repair",
          "over_restrictive.sol": "oracle_incorrect_repair"}


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _cases() -> list[str]:
    return sorted(p.parent.name for p in OR.glob("*/oracle.json"))


def cmd_validate(a) -> int:
    from patchwarden.bench.phase61 import oracle as O
    from patchwarden.config import load_config

    cfg = load_config(ROOT / "patchwarden.toml")
    mat = read_json(ROOT / "bench" / "phase6_1" / "materialization.v1.json")["cases"]
    work = Path(a.work)
    rep = {"schema": "patchwarden.phase61_oracle_validation_report/1", "created_utc": _utc(), "fuzz": {
        "seed": O.FUZZ_SEED, "runs": O.FUZZ_RUNS}, "oracles": {}}
    bad = 0
    for cid in a.cases or _cases():
        o = O.load_oracle(OR / cid)
        m = mat[cid]
        if m.get("status") != "VERIFIED":
            sys.exit(f"{cid}: input not materialized")
        src = (MAT / m["blind_id"] / "src" / "Target.sol").read_text(encoding="utf-8")
        v = O.validate_oracle(cfg, o, src, m["compiler"], work / cid / "validation")
        entry = {"oracle_sha256": O.oracle_sha(o), "validation": v, "controls": {}}
        if v["valid"]:
            for name, expected in EXPECT.items():
                text = src if name == "original" else (OR / cid / "controls" / name).read_text(encoding="utf-8")
                r = O.verify_patch(cfg, o, v, text, m["compiler"], work / cid / name.replace(".sol", ""),
                                   provenance=f"oracle-self-check:{name}")
                got = r["classification"]["label"]
                entry["controls"][name] = {"expected": expected, "label": got, "as_expected": got == expected,
                                           "obligations": {k: x.get("status") for k, x in r["obligations"].items()}}
        ok = v["valid"] and all(c["as_expected"] for c in entry["controls"].values())
        entry["clean"] = ok
        bad += 0 if ok else 1
        rep["oracles"][cid] = entry
        ctl = ", ".join(f"{k.replace('.sol', '')}={c['label']}{'' if c['as_expected'] else ' (UNEXPECTED)'}"
                        for k, c in entry["controls"].items())
        print(f"{cid:<16} {'valid' if v['valid'] else 'INVALID'}; vacuous {v.get('security', {}).get('vacuous')}; "
              f"{ctl or v['problems']}", flush=True)
    OUT.mkdir(parents=True, exist_ok=True)
    write_json(OUT / "validation.json", rep)
    print(f"{len(rep['oracles']) - bad} / {len(rep['oracles'])} oracles valid with every self-check as expected")
    return 1 if bad else 0


def cmd_freeze(a) -> int:
    from patchwarden.bench.phase61 import oracle as O

    rep = read_json(OUT / "validation.json")
    unclean = [c for c, e in rep["oracles"].items() if not e["clean"]]
    if unclean:
        sys.exit(f"refusing to freeze: oracles not clean: {unclean}")
    cur = {c: O.oracle_sha(O.load_oracle(OR / c)) for c in _cases()}
    stale = [c for c in cur if (rep["oracles"].get(c) or {}).get("oracle_sha256") != cur[c]]
    if stale:
        sys.exit(f"refusing to freeze: oracles changed since validation: {stale}")
    fz = {"schema": "patchwarden.phase61_oracle_freeze/1", "frozen_utc": _utc(), "oracles": cur,
          "validation_report": str((OUT / "validation.json").relative_to(ROOT)),
          "note": "frozen before any repair tool's patch was evaluated against these oracles; an oracle whose hash "
                  "differs is refused by the evaluation (fail closed)"}
    write_json(OR / "FREEZE.json", fz)
    print(json.dumps({"frozen": len(cur)}))
    return 0


def cmd_coverage(a) -> int:
    idx = read_json(ROOT / "bench" / "phase6_1" / "evaluation_index.v1.json")["cases"]
    have = set(_cases())
    rows = {}
    for cid, e in idx.items():
        if not e["repair_eligible"]:
            continue
        rows.setdefault(e["split"], {"eligible": 0, "with_oracle": 0, "materialized": 0})
        rows[e["split"]]["eligible"] += 1
        rows[e["split"]]["with_oracle"] += cid in have
        rows[e["split"]]["materialized"] += bool(e["materialized"])
    # executable starting points for the oracles still to be written (evaluation side only)
    import subprocess

    sb = ROOT / "data" / "datasets" / "sb-heists"
    rev = "ac0fbc21196e98f5f074a646e23b6d159a7451e3"
    try:
        tests = subprocess.run(["git", "-C", str(sb), "ls-tree", "-r", "--name-only", rev, "--",
                                "smartbugs-curated"], capture_output=True, text=True, timeout=120).stdout.splitlines()
    except (OSError, subprocess.TimeoutExpired):
        tests = []
    tests = [t for t in tests if t.endswith("_test.js")]
    start = {}
    for cid, e in idx.items():
        if e["split"] != "final_heldout" or not e["repair_eligible"] or cid in have:
            continue
        entry = {"dataset": e["dataset"], "subset": e["subset"], "starting_point": None}
        if e["dataset"] in ("sb-heists",):
            gt = read_json(ROOT / "data" / "tasks" / "sb-heists" / cid / "ground_truth.json")
            stem = Path((gt.get("dataset_relative_paths") or [""])[0]).stem
            hit = [t for t in tests if Path(t).name == f"{stem}_test.js"]
            entry["starting_point"] = (f"sb-heists exploit test {hit[0]}" if hit else None)
        elif e["dataset"] == "heldout31":
            entry["starting_point"] = "seeded fault with a documented requirement (Phase 3.1 label review)"
        start[cid] = entry
    rep_start = {"with_executable_starting_point": sum(1 for v in start.values() if v["starting_point"]),
                 "without": sum(1 for v in start.values() if not v["starting_point"]), "cases": start}
    rep = {"schema": "patchwarden.phase61_oracle_coverage/1", "created_utc": _utc(), "by_split": rows,
           "cases_with_oracle": sorted(have), "heldout_oracle_starting_points": rep_start}
    OUT.mkdir(parents=True, exist_ok=True)
    write_json(OUT / "coverage.json", rep)
    print(json.dumps(rows, indent=1))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage", choices=["validate", "freeze", "coverage"])
    ap.add_argument("--cases", nargs="*")
    ap.add_argument("--work", default="/tmp/patchwarden-p61-oracles")
    a = ap.parse_args()
    return {"validate": cmd_validate, "freeze": cmd_freeze, "coverage": cmd_coverage}[a.stage](a)


if __name__ == "__main__":
    raise SystemExit(main())
