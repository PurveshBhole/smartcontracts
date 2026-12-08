"""Hard-case set for the patchwarden v2 repair work: every sb-heists exploit case in the five categories the 20-case pilot
did not have (bad randomness, denial of service, front-running, time manipulation, other): 16 cases.

    python scripts/pilot_v2_select_hard.py      # writes bench/pilot_v2/hard/cases.json and records the carve-out

All 16 are in the Phase 6.1 final held-out set. The researcher decided (session, 2026-11-28) to carve them out of the
held-out set for this run; the decision is recorded in bench/phase6_1/decisions/exclusions.json before any run.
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
CATEGORIES = ("bad_randomness", "denial_of_service", "front_running", "time_manipulation", "other")
OUT = ROOT / "bench" / "pilot_v2" / "hard"
EXCLUSIONS = ROOT / "bench" / "phase6_1" / "decisions" / "exclusions.json"
DECIDED = "the researcher, answering the harder-cases question in the session on 2026-11-28"


def git_show(path: str) -> bytes:
    return subprocess.run(["git", "-C", str(SB), "show", f"{REV}:{path}"], capture_output=True, check=True).stdout


def main() -> int:
    if (OUT / "cases.json").is_file() and "--force" not in sys.argv:
        sys.exit("bench/pilot_v2/hard/cases.json already exists")
    idx = json.loads((ROOT / "bench/phase6_1/evaluation_index.v1.json").read_text())["cases"]
    mapped: dict[str, list] = defaultdict(list)
    for cid, e in idx.items():
        if e["dataset"] != "sb-heists":
            continue
        gt = json.loads((ROOT / "data/tasks/sb-heists" / cid / "ground_truth.json").read_text())
        rel = (gt.get("dataset_relative_paths") or [""])[0]
        m = re.search(r"dataset/(.+\.sol)$", rel)
        mapped[m.group(1) if m else rel].append((cid, e["split"], e["subset"]))
    rows = [ln.strip() for ln in git_show(f"{SUB}/contracts_w_exploits.csv").decode().splitlines() if ln.strip()]
    chosen = []
    for path in rows:
        if path.split("/")[0] not in CATEGORIES:
            continue
        src = git_show(f"{SUB}/contracts/dataset/{path}")
        test_rel = f"{SUB}/test/{path[:-4]}_test.js"
        header = re.search(rb"@vulnerable_at_lines:\s*([0-9, ]+)", src)
        pragma = re.search(rb"pragma solidity\s+([^;]+);", src)
        chosen.append({"path": path, "category": path.split("/")[0],
                       "benchmark_cases": [{"case_id": c, "split": s, "subset": u} for c, s, u in mapped.get(path, [])],
                       "contract_sha256": hashlib.sha256(src).hexdigest(), "exploit_test": test_rel,
                       "exploit_test_sha256": hashlib.sha256(git_show(test_rel)).hexdigest(),
                       "vulnerable_lines": [int(x) for x in re.findall(rb"\d+", header.group(1))] if header else [],
                       "pragma": pragma.group(1).decode().strip() if pragma else None})
    utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "cases.json").write_text(json.dumps({
        "schema": "patchwarden.pilot_v2_cases/1", "set": "hard", "created_utc": utc, "dataset": "sb-heists",
        "revision": REV, "selection": __doc__.strip().split("\n\n")[0], "cases": chosen}, indent=1) + "\n")
    carved = sorted({b["case_id"] for c in chosen for b in c["benchmark_cases"] if b["split"] == "final_heldout"})
    ex = json.loads(EXCLUSIONS.read_text())
    for cid in carved:
        ex["cases"].setdefault(cid, "carved out of the held-out set for the patchwarden v2 hard-case run "
                                    "(bench/pilot_v2/hard/cases.json), recorded before any run on these cases; "
                                    f"decided by {DECIDED}")
    ex["updated_utc"] = utc
    EXCLUSIONS.write_text(json.dumps(ex, indent=1) + "\n")
    for c in chosen:
        print(f"{c['category']:<20} {c['path']:<50} {[b['case_id'] for b in c['benchmark_cases']]}")
    print(f"{len(chosen)} cases; held-out cases carved out: {len(carved)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
