"""Phase 4.1, Task 6 (model-free part): localization accuracy of the heuristic modes on the development fixtures.

    python scripts/phase41_localization_eval.py [--output results/phase4_1/localization] [--fixtures ID ...]

Annotations come from the vulnerable/corrected diffs (patchwarden.repair.loceval); combined_rerank needs a model and is
reported NOT EXECUTED here (see scripts/phase41_real_ollama.py).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.config import load_config  # noqa: E402
from patchwarden.repair.loceval import evaluate  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", default=str(ROOT / "results" / "phase4_1" / "localization"))
    ap.add_argument("--fixtures", nargs="*")
    ap.add_argument("--time-limit", type=float, default=420)
    a = ap.parse_args()
    rep = evaluate(load_config(ROOT / "patchwarden.toml"), Path(a.output), fixtures=a.fixtures, time_limit_s=a.time_limit,
                   reviews_file=str(ROOT / "examples" / "phase4" / "reviews.json"))
    print(json.dumps({"per_violation": rep["per_violation"], "per_fixture_first_violation":
                      rep["per_fixture_first_violation"],
                      "fixtures": [(f["fixture"], f.get("status"), len(f.get("violations") or []))
                                   for f in rep["fixtures"]]}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
