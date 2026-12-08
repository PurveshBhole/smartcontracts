#!/usr/bin/env python3
"""Grade every submission on the valid ACFix units (results/acfix/grades/<approach>/<row>.json).

Approaches: our arms (results/acfix/<agent>/files/acfix-<row>/submitted.sol) and ACFix's published patches
(integrated by patchwarden.adapters.acfix_baseline). Only units validated by scripts/acfix_validate.py are graded.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.adapters import acfix as AC  # noqa: E402
from patchwarden.adapters import acfix_baseline as B  # noqa: E402
from patchwarden.adapters import acfix_harness as H  # noqa: E402

RES = ROOT / "results" / "acfix"
ARMS = list(AC.AGENTS)
BASELINES = ["acfix_gpt4", "vanilla_gpt4"]
EXPLORATORY = ["acfix_gpt35", "acfix_llama3", "acfix_mistral"]


def valid_rows() -> list[int]:
    out = []
    for p in sorted((RES / "validation").glob("*.json")):
        v = json.loads(p.read_text())
        if v.get("valid"):
            out.append(v["row"])
    return out


def submission(approach: str, case: dict, rows_csv: list[dict]) -> tuple[str | None, dict]:
    if approach in ARMS:
        rec_p = RES / approach / f"acfix-{case['row']}.json"
        if not rec_p.is_file():
            return None, {"status": "NOT_RUN"}
        rec = json.loads(rec_p.read_text())
        f = RES / approach / "files" / f"acfix-{case['row']}" / "submitted.sol"
        if not rec.get("submitted") or not f.is_file():
            return None, {"status": "NO_SUBMISSION", "outcome": rec.get("outcome")}
        return f.read_text(), {"status": "SUBMITTED", "outcome": rec.get("outcome")}
    frag = B.load_patch(approach, case["row"])
    if frag is None:
        return None, {"status": "NO_SUBMISSION", "outcome": "no published patch"}
    b = H.bundle_for(case)
    row = rows_csv[case["row"]]
    text, info = B.integrate(b.sources[b.target_path], frag, row["function"].strip(),
                             (row.get("contract name") or "").strip(), b.sources)
    meta = {"status": "SUBMITTED", "integration": info,
            "fragment_sha256": hashlib.sha256(frag.encode()).hexdigest()}
    if text is None:
        meta["integration_failed"] = True
        return "", meta
    return text, meta


def grade_one(approach: str, case: dict, rows_csv: list[dict], force: bool) -> str:
    out = RES / "grades" / approach / f"{case['row']}.json"
    if out.is_file() and not force:
        return f"{approach} {case['row']}: kept"
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        text, meta = submission(approach, case, rows_csv)
        rec = {"approach": approach, "row": case["row"], "name": case["name"], **meta}
        if meta["status"] != "SUBMITTED":
            rec["verdict"] = None
        elif meta.get("integration_failed"):
            rec["verdict"] = "BUILD_FAIL"
            rec["why"] = "the fragment could not be integrated"
        else:
            g = H.grade(case, text)
            if g["verdict"] == "HARNESS_ERROR":         # pre-registered: re-run once
                g = H.grade(case, text)
            rec.update(g)
    except Exception as exc:  # noqa: BLE001
        rec = {"approach": approach, "row": case["row"], "name": case["name"], "verdict": "HARNESS_ERROR",
               "error": f"{type(exc).__name__}: {exc}", "trace": traceback.format_exc()[-2000:]}
    out.write_text(json.dumps(rec, indent=1, default=str) + "\n")
    return f"{approach} {case['row']} {case['name']}: {rec.get('status')} {rec.get('verdict')}"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--approaches", nargs="+", default=ARMS + BASELINES + EXPLORATORY)
    ap.add_argument("--rows", type=int, nargs="*")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    rows_csv = AC.csv_rows()
    rows = [r for r in valid_rows() if not a.rows or r in a.rows]
    jobs = [(ap_, H.case_by_row(r)) for r in rows for ap_ in a.approaches]
    print(f"{len(jobs)} gradings over {len(rows)} valid units", flush=True)
    with ThreadPoolExecutor(a.workers) as pool:
        for f in as_completed([pool.submit(grade_one, ap_, c, rows_csv, a.force) for ap_, c in jobs]):
            print(f.result(), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
