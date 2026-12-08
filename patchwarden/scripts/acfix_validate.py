#!/usr/bin/env python3
"""Validate the ACFix units (results/acfix/validation/<row>.json): the exploit on the deployed code, on the
recompiled original, the legitimate checks on the recompiled original, and the reference fix. A unit is valid when
all four hold (bench/acfix/protocol.json, "unit_validity")."""

from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.adapters import acfix_harness as H  # noqa: E402

OUT = ROOT / "results" / "acfix" / "validation"


def apply_fix(text: str, edits: list) -> str:
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(f"reference edit does not apply once: {old[:60]!r}")
        text = text.replace(old, new)
    return text


def validate(case: dict, fixes: dict, refresh: bool) -> dict:
    t0 = time.monotonic()
    out: dict = {"row": case["row"], "name": case["name"], "legit_file": str(H.legit_path(case).relative_to(ROOT))}
    base = H.baseline(case, refresh=refresh)
    out["baseline"] = {"bytecode_match": base["bytecode_match"], "source_origin": base["source_origin"],
                       "solc": base["solc"],
                       "deployed": {k: base["deployed"].get(k) for k in ("ok", "reverted", "exploited", "measures")},
                       "recompiled": {k: base["recompiled"].get(k) for k in ("ok", "reverted", "exploited", "measures",
                                                                             "etch_verified")},
                       "checks": {t: {k: r.get(k) for k in ("ok", "nlogs", "error")}
                                  for t, r in base["checks"].items() if not t.startswith("_")},
                       "vacuous_checks": base["vacuous_checks"], "valid_checks": base["valid_checks"]}
    reasons = []
    if not base["deployed"].get("exploited"):
        reasons.append("the exploit does not succeed on the deployed code")
    if not (base["recompiled"].get("exploited") and base["recompiled"].get("etch_verified")):
        reasons.append("the exploit does not succeed on the recompiled original")
    if not base["valid_checks"]:
        reasons.append("no legitimate check passes on the recompiled original and runs the code under repair")
    edits = fixes.get(str(case["row"]))
    if edits is None:
        reasons.append("no reference fix")
    elif not reasons:
        b = H.bundle_for(case)
        fixed = apply_fix(b.sources[b.target_path], edits)
        g = H.grade(case, fixed, base=base)
        out["reference_fix"] = g
        if g["verdict"] != "FIXED":
            reasons.append(f"the reference fix is {g['verdict']}")
    out["valid"] = not reasons
    out["reasons"] = reasons
    out["wall_s"] = round(time.monotonic() - t0, 1)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rows", type=int, nargs="*")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--only-with-legit", action="store_true")
    ap.add_argument("--skip-done", action="store_true", help="skip units that already have a validation record")
    a = ap.parse_args(argv)
    proto = json.loads((ROOT / "bench" / "acfix" / "protocol.json").read_text())
    excluded = {e["row"] for e in proto["excluded_before_runs"]}
    fixes = json.loads((ROOT / "bench" / "acfix" / "reference_fixes.json").read_text())["fixes"]
    cases = [c for c in H.load_cases() if c["row"] not in excluded and (not a.rows or c["row"] in a.rows)]
    if a.only_with_legit:
        cases = [c for c in cases if H.legit_path(c).is_file()]
    if a.skip_done:
        cases = [c for c in cases if not (OUT / f"{c['row']}.json").is_file()]
    OUT.mkdir(parents=True, exist_ok=True)

    def run(c):
        try:
            v = validate(c, fixes, a.refresh)
        except Exception as exc:  # noqa: BLE001
            v = {"row": c["row"], "name": c["name"], "valid": False, "error": f"{type(exc).__name__}: {exc}",
                 "trace": traceback.format_exc()[-2000:]}
        (OUT / f"{c['row']}.json").write_text(json.dumps(v, indent=1, default=str) + "\n")
        return v

    with ThreadPoolExecutor(a.workers) as pool:
        for f in as_completed([pool.submit(run, c) for c in cases]):
            v = f.result()
            ref = (v.get("reference_fix") or {}).get("verdict")
            print(f"{v['row']} {v['name']}: valid={v['valid']} reasons={v.get('reasons') or v.get('error')} "
                  f"checks={len((v.get('baseline') or {}).get('valid_checks', []))} ref={ref} "
                  f"wall={v.get('wall_s')}s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
