"""patchwarden v2 repair pilot: select the 20 sb-heists cases and write the pre-registration (before any run).

    python scripts/pilot_v2_select.py            # writes bench/pilot_v2/{cases,preregistration}.json and the
                                                 # held-out carve-out in bench/phase6_1/decisions/exclusions.json

Selection (deterministic, decided before any tool runs): 5 exploit cases per category (access control, arithmetic,
reentrancy, unchecked low-level calls) from sb-heists at the pinned revision. A case's cost is the most valuable
split of the Phase 6 benchmark cases built from the same file; cheaper cases are taken first:

    0 not in the Phase 6 benchmark   1 calibration   2 development (patchwarden was tuned there; disclosed)
    3 held-out, already evaluated once (Phase 3.1)   4 held-out, fresh

Ties are broken by sha256("patchwarden-pilot-v2:" + path). Held-out cases that the pilot uses are carved out of the
held-out set by the researcher's recorded decision, so the final comparison never sees them.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SB = ROOT / "data" / "datasets" / "sb-heists"
REV = "ac0fbc21196e98f5f074a646e23b6d159a7451e3"
SUB = "smartbugs-curated/0.4.x"
CATEGORIES = ("access_control", "arithmetic", "reentrancy", "unchecked_low_level_calls")
PER_CATEGORY = 5
OUT = ROOT / "bench" / "pilot_v2"
EXCLUSIONS = ROOT / "bench" / "phase6_1" / "decisions" / "exclusions.json"
TIER_NAME = ["not in the Phase 6 benchmark", "calibration", "development", "held-out, evaluated once",
             "held-out, fresh"]


def git_show(path: str) -> bytes:
    return subprocess.run(["git", "-C", str(SB), "show", f"{REV}:{path}"], capture_output=True, check=True).stdout


def tier(splits: list[tuple[str, str]]) -> int:
    t = 0
    for split, subset in splits:
        if split == "calibration":
            t = max(t, 1)
        elif split == "development":
            t = max(t, 2)
        elif split == "final_heldout":
            t = max(t, 3 if subset == "p31_evaluated_once" else 4)
    return t


def main() -> int:
    head = subprocess.run(["git", "-C", str(SB), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != REV:
        sys.exit(f"sb-heists clone is at {head}, expected the pinned revision {REV}")
    idx = json.loads((ROOT / "bench/phase6_1/evaluation_index.v1.json").read_text())["cases"]
    mapped: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    for cid, e in idx.items():
        if e["dataset"] != "sb-heists":
            continue
        gt = json.loads((ROOT / "data/tasks/sb-heists" / cid / "ground_truth.json").read_text())
        rel = (gt.get("dataset_relative_paths") or [""])[0]
        m = re.search(r"dataset/(.+\.sol)$", rel)
        mapped[m.group(1) if m else rel].append((cid, e["split"], e["subset"]))
    exploits = [ln.strip() for ln in git_show(f"{SUB}/contracts_w_exploits.csv").decode().splitlines() if ln.strip()]
    chosen = []
    for cat in CATEGORIES:
        pool = []
        for path in exploits:
            if path.split("/")[0] != cat:
                continue
            cases = mapped.get(path, [])
            pool.append((tier([(s, u) for _, s, u in cases]),
                         hashlib.sha256(f"patchwarden-pilot-v2:{path}".encode()).hexdigest(), path, cases))
        pool.sort()
        for t, h, path, cases in pool[:PER_CATEGORY]:
            src = git_show(f"{SUB}/contracts/dataset/{path}")
            test_rel = f"{SUB}/test/{path[:-4]}_test.js"
            test = git_show(test_rel)
            header = re.search(rb"@vulnerable_at_lines:\s*([0-9, ]+)", src)
            chosen.append({"path": path, "category": cat, "tier": t, "tier_name": TIER_NAME[t], "order_key": h,
                           "benchmark_cases": [{"case_id": c, "split": s, "subset": u} for c, s, u in cases],
                           "contract_sha256": hashlib.sha256(src).hexdigest(),
                           "exploit_test": test_rel, "exploit_test_sha256": hashlib.sha256(test).hexdigest(),
                           "vulnerable_lines": [int(x) for x in re.findall(rb"\d+", header.group(1))] if header else [],
                           "pragma": (re.search(rb"pragma solidity\s+([^;]+);", src).group(1).decode().strip()
                                      if re.search(rb"pragma solidity\s+([^;]+);", src) else None)})
    utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "cases.json").write_text(json.dumps({
        "schema": "patchwarden.pilot_v2_cases/1", "created_utc": utc, "dataset": "sb-heists",
        "revision": REV, "selection": __doc__.split("Selection")[1].strip(), "cases": chosen}, indent=1) + "\n")
    carved = sorted({b["case_id"] for c in chosen for b in c["benchmark_cases"] if b["split"] == "final_heldout"})
    ex = json.loads(EXCLUSIONS.read_text()) if EXCLUSIONS.is_file() else {"cases": {}}
    ex.update({"schema": "patchwarden.phase61_exclusions/1",
               "decided_by": "the researcher, answering the pilot set-up question in the session on 2026-11-27",
               "updated_utc": utc})
    for cid in carved:
        ex["cases"].setdefault(cid, "carved out of the held-out set for the patchwarden v2 20-case repair pilot "
                                    "(bench/pilot_v2/cases.json), recorded before any pilot run")
    EXCLUSIONS.parent.mkdir(parents=True, exist_ok=True)
    EXCLUSIONS.write_text(json.dumps(ex, indent=1) + "\n")
    for c in chosen:
        print(f"{c['category']:<26} {c['tier_name']:<28} {c['path']}")
    print(f"held-out cases carved out: {len(carved)} {carved}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
