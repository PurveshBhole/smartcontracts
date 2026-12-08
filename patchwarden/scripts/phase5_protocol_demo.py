"""Phase 5, Tasks 6 and 8: the verification protocol on the demonstration records.

    python scripts/phase5_protocol_demo.py

Exports the blinded adjudication package with two SEPARATE evaluator forms (results/phase5/protocol/blinded_package;
the key is kept separately in results/phase5/protocol/blinded_key.json) and the score (results/phase5/protocol/
score.json), which keeps automated verification, independently adjudicated correctness and unresolved cases apart.
No independent reviewer took part in this build: no review decision is fabricated, so every candidate is reported
as ``insufficient_reviews`` (unresolved). The package is the hand-off point: each evaluator fills in their own form
and `patchwarden repair verify-import-reviews` merges it as a separate evaluator record.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.util.jsonio import write_json  # noqa: E402
from patchwarden.verification.protocol import export_blinded, load_records, score  # noqa: E402


def main() -> int:
    out = ROOT / "results" / "phase5" / "protocol"
    if (out / "blinded_package").exists():
        shutil.rmtree(out / "blinded_package")
    out.mkdir(parents=True, exist_ok=True)
    recs = load_records([ROOT / "results" / "phase5" / "demo"])
    exp = export_blinded(recs, out / "blinded_package", out / "blinded_key.json", seed=5, evaluators=2)
    s = score(recs)
    write_json(out / "score.json", s)
    print(json.dumps({"exported": {k: v for k, v in exp.items() if k != "review_forms"},
                      "review_forms": [str(Path(f).relative_to(ROOT)) for f in exp["review_forms"]],
                      "automated_verification": s["automated_verification"], "unresolved": s["unresolved"],
                      "adjudicated_correctness": s["adjudicated_correctness"]}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
