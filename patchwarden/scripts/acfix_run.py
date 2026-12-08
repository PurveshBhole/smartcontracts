#!/usr/bin/env python3
"""Run our arms on the ACFix units (records: results/acfix/<agent>/acfix-<row>.json).

    python scripts/acfix_run.py --agents patchwarden_direct patchwarden_compiler patchwarden_v2 --workers 4

Cases excluded in the pre-registration are skipped. A case whose model service fails is re-run from the start, up
to 3 times. Existing records are kept unless --force.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.adapters import acfix as AC  # noqa: E402
from patchwarden.adapters import acfix_harness as H  # noqa: E402
from patchwarden.pilot_v2.model import InfrastructureError  # noqa: E402

RETRIES = 3


def one(agent: str, row: int, out_dir: str) -> str:
    case = H.case_by_row(row)
    for attempt in range(1, RETRIES + 1):
        try:
            r = AC.run_case(agent, case, out_dir=Path(out_dir))
            rec = r["record"]
            return (f"{agent} row {row} {case['name']}: {rec.get('outcome')} submitted={rec.get('submitted')} "
                    f"calls={rec.get('run', {}).get('calls_made', rec.get('run', {}).get('n_calls', '?'))} "
                    f"wall={rec.get('wall_s')}s")
        except InfrastructureError as exc:
            if attempt == RETRIES:
                return f"{agent} row {row} {case['name']}: INFRASTRUCTURE_ERROR after {RETRIES} attempts: {exc}"
            time.sleep(30 * attempt)
        except Exception as exc:  # noqa: BLE001 - recorded, the batch goes on
            return f"{agent} row {row} {case['name']}: CRASH {type(exc).__name__}: {exc}\n{traceback.format_exc()[-1500:]}"
    return f"{agent} row {row}: unreachable"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--agents", nargs="+", default=list(AC.AGENTS))
    ap.add_argument("--rows", type=int, nargs="*")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", default=str(ROOT / "results" / "acfix"))
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    proto = json.loads((ROOT / "bench" / "acfix" / "protocol.json").read_text())
    excluded = {e["row"] for e in proto["excluded_before_runs"]}
    rows = [r for r in proto["candidate_cases"] if r not in excluded and (not a.rows or r in a.rows)]
    jobs = []
    for agent in a.agents:
        for r in rows:
            if not a.force and (Path(a.out) / agent / f"acfix-{r}.json").is_file():
                continue
            jobs.append((agent, r))
    print(f"{len(jobs)} runs ({len(rows)} cases x {a.agents})", flush=True)
    with ProcessPoolExecutor(a.workers) as pool:
        futs = [pool.submit(one, ag, r, a.out) for ag, r in jobs]
        for f in as_completed(futs):
            print(f.result(), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
