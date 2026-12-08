"""List every case that needs an author decision after the Phase 3.1 evaluation (read-only).

    python scripts/phase31_review_queue.py [results/phase3_1]

A case is queued when the automatic record says ``review_required`` (claimed TP, FP on a benign control,
same-function finding, unmatched claimed finding) or when a claimed finding appears on an out-of-scope
case (finding-level precision). For each finding it prints the template, witness functions, effect sites
with source text, replay status and the label, so that a decision can cite the evidence."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> None:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "results/phase3_1")
    for p in sorted((root / "adjudication").glob("*.json")):
        r = json.loads(p.read_text())
        claimed = [f for f in (r.get("evidence") or {}).get("findings") or [] if f.get("claim") == "finding"]
        if not r.get("review_required") and not claimed:
            continue
        lab = r.get("label") or {}
        print(f"== {p.stem}  auto={r['automatic']['cell']} ({r['automatic'].get('reason_code')})  "
              f"label={lab.get('label')}/{lab.get('category')} lines={lab.get('lines')}")
        print(f"   reasons: {r.get('review_reasons')}")
        verdicts = {v.get('finding_id'): v for v in r['automatic'].get('verdicts') or []}
        for f in claimed:
            v = verdicts.get(f["id"]) or {}
            sites = [(s.get("line"), s.get("function"), s.get("role"), (s.get("expression") or "")[:60])
                     for s in f.get("sites") or []]
            print(f"   * {f['id']} [{f.get('template') or f.get('family')}] verdict={v.get('verdict')}/"
                  f"{v.get('automatic')} replay={(f.get('evidence') or {}).get('replay')}")
            print(f"     requirement: {f.get('requirement')}")
            print(f"     witness: {[s.get('function') for s in (f.get('evidence') or {}).get('witness_steps') or []]}")
            print(f"     sites: {sites[:6]}")


if __name__ == "__main__":
    main()
