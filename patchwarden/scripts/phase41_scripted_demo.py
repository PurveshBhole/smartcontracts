"""Phase 4.1 scripted (NOT model) demonstration: examples/phase4_1/demo_cases.json -> results/phase4_1/scripted_demo.

Scripted proposals are pre-written; their outcomes demonstrate the validation, never a real-SLM repair rate."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.config import load_config  # noqa: E402
from patchwarden.repair.demo import run_demo  # noqa: E402
from patchwarden.repair.loop import RepairBudget  # noqa: E402


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results" / "phase4_1" / "scripted_demo"
    cases = sys.argv[2:] or None
    rep = run_demo(load_config(ROOT / "patchwarden.toml"), out, cases=cases, budget=RepairBudget(max_attempts=3),
                   cases_file=ROOT / "examples" / "phase4_1" / "demo_cases.json")
    print(json.dumps([{"case": c["case"], "outcome": c.get("outcome")} for c in rep["cases"]], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
