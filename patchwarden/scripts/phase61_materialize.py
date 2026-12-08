"""Phase 6.1, Task 3: reconstruct benchmark inputs from pinned source revisions and verify them (fail closed).

    python scripts/phase61_materialize.py [--split pilot|development|calibration|final_heldout|all]
        [--cases ID ...] [--out data/materialized/phase6_1] [--allow-network]
    python scripts/phase61_materialize.py --verify-only      # re-check the inputs already on disk

Every case is rebuilt from its pinned origin and checked against the frozen records (``original.json``,
``task.json``, the Phase 6 manifest) BEFORE it is written; see :mod:`patchwarden.bench.phase61.materialize`. A case that
cannot be reproduced exactly is not written and is listed with its reason, and the script exits 1. The record of
every materialized case (origin, revision, hashes, transformation) is ``bench/phase6_1/materialization.v1.json``,
kept apart from the frozen benchmark, which is only read. EVMbench repositories are fetched only with
``--allow-network``.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.bench.phase61 import materialize as M  # noqa: E402
from patchwarden.util.jsonio import read_json, write_json  # noqa: E402

RECORD = ROOT / "bench" / "phase6_1" / "materialization.v1.json"
PILOT = ["p2x-3c9e7696cb", "p2x-98adc37b06", "p2x-b95a034dfc", "p2x-24630fd60e", "p2x-9fe31be514", "p2x-18cc5d569a",
         "p2x-4bf49cdbab", "p2x-8d2fdb5677", "p2x-cde0fb0dec", "sbh-2919a2f1b2", "sbh-63c4287850", "sbh-65e595ee2c",
         "sbh-8b477a5b38", "bx-69b7ed3b71", "sbh-18c0257da0", "sbh-00c938451f"]


def selected(manifest: dict, split: str, cases: list[str] | None) -> list[dict]:
    by = {c["case_id"]: c for c in manifest["cases"]}
    if cases:
        missing = [c for c in cases if c not in by]
        if missing:
            sys.exit(f"unknown case ids: {missing}")
        return [by[c] for c in cases]
    if split == "pilot":
        return [by[c] for c in PILOT]
    return [c for c in manifest["cases"] if split == "all" or c["split"] == split]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", default="pilot", choices=["pilot", "development", "calibration", "final_heldout", "all"])
    ap.add_argument("--cases", nargs="*")
    ap.add_argument("--out", default=str(ROOT / "data" / "materialized" / "phase6_1"))
    ap.add_argument("--remote-cache", default=str(ROOT / "data" / "materialized" / "remote"))
    ap.add_argument("--allow-network", action="store_true")
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    out = Path(a.out)
    manifest = read_json(ROOT / "bench" / "phase6" / "manifest.json")
    fz = read_json(ROOT / "bench" / "phase6" / "FREEZE.json")
    if M.sha_json(manifest) != fz["files"]["bench/phase6/manifest.json"]:
        sys.exit("bench/phase6/manifest.json differs from its frozen hash: refusing to materialize")
    cfg = tomllib.loads((ROOT / "patchwarden.toml").read_text())
    dsets = cfg.get("datasets") or {}
    record = read_json(RECORD) if RECORD.is_file() else {"schema": M.SCHEMA, "cases": {}}
    cases = selected(manifest, a.split, a.cases)
    failures = []
    if a.verify_only:
        checked, skipped = 0, {}
        for c in cases:
            rec = (record.get("cases") or {}).get(c["case_id"])
            if not rec or rec.get("status") != "VERIFIED" or rec.get("kind") == "remote_repository":
                why = "not materialized" if not rec or rec.get("status") != "VERIFIED" else \
                    "remote repository (not kept on disk; re-fetched and re-verified with --allow-network)"
                skipped[why] = skipped.get(why, 0) + 1
                continue
            checked += 1
            probs = M.verify_materialized(out / rec["blind_id"], rec)
            if probs:
                failures.append((c["case_id"], "; ".join(probs[:5])))
        for cid, why in failures:
            print(f"FAILED {cid}: {why}")
        print(f"re-verified {checked - len(failures)} / {checked} materialized inputs on disk against their recorded "
              f"hashes; not checked: " + ("; ".join(f"{why} ({n})" for why, n in skipped.items()) or "none"))
        return 1 if failures else 0
    out.mkdir(parents=True, exist_ok=True)
    for c in cases:
        cid = c["case_id"]
        try:
            if c["dataset"] == "evmbench":
                rec, files = M.materialize_remote(c, Path(a.remote_cache), allow_network=a.allow_network)
            elif (c.get("inputs") or {}).get("source_dir"):
                rec, files = M.materialize_single_file(ROOT, dsets, c)
            else:
                rec, files = M.materialize_project(ROOT, dsets, c)
            if files:
                M.write_case(out, rec, files)
            rec.update(status="VERIFIED", verified_utc=M.utc())
            print(f"VERIFIED {cid:<16} -> {rec['blind_id']} ({rec['kind']}, {len(rec.get('files') or [])} file(s))")
        except M.MaterializationError as exc:
            rec = {"case_id": cid, "blind_id": M.blind_id(cid), "status": "FAILED", "reason": str(exc)[:500],
                   "checked_utc": M.utc()}
            failures.append((cid, str(exc)))
            print(f"FAILED   {cid:<16} {str(exc)[:200]}")
        record.setdefault("cases", {})[cid] = rec
    record.update(schema=M.SCHEMA, updated_utc=M.utc(), salt=M.SALT,
                  frozen_inputs={"bench/phase6/manifest.json": fz["files"]["bench/phase6/manifest.json"]},
                  note="materialization metadata only; the frozen benchmark (bench/phase6) is unchanged")
    RECORD.parent.mkdir(parents=True, exist_ok=True)
    write_json(RECORD, record)
    print(json.dumps({"requested": len(cases), "verified": len(cases) - len(failures), "failed": len(failures)}))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
