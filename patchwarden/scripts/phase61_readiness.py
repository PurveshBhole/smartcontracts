"""Phase 6.1, Task 7: check the readiness gate for the final held-out run.

    python scripts/phase61_readiness.py        # writes results/phase6_1/readiness.json; exit 0 only when ready

Every obligation is listed as met or unmet, with its evidence and, if unmet, what is needed. See
:mod:`patchwarden.bench.phase61.readiness`. The held-out run (``scripts/phase61_pilot.py --split final_heldout``) runs the
same gate and refuses to start unless every obligation is met.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.bench.phase61.readiness import gate  # noqa: E402
from patchwarden.util.jsonio import write_json  # noqa: E402


def main() -> int:
    g = gate(ROOT)
    write_json(ROOT / "results" / "phase6_1" / "readiness.json", g)
    for o in g["obligations"]:
        print(f"{'met  ' if o['met'] else 'UNMET'} {o['obligation']:<30} {o['evidence']}")
    print("READY" if g["ready"] else f"NOT READY: {len(g['unmet'])} unmet obligation(s)")
    return 0 if g["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
