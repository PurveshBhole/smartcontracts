"""Phase 6.1, Task 4: build the strictly blind detector-input projection and the evaluation-side index.

    python scripts/phase61_build_projection.py [--version 1]

Writes ``bench/phase6_1/detector_inputs.v<N>.json`` (detector inputs only; see :mod:`patchwarden.bench.phase61.blind`)
and ``bench/phase6_1/evaluation_index.v<N>.json`` (case -> input id, split, subset, dataset, revision group, repair
eligibility). Both are built from the verified materialization record and the frozen Phase 6 manifest, which is only
read. An existing version is never overwritten with different content: pass a new ``--version``. The sha256 of each
artifact is recorded in ``bench/phase6_1/ARTIFACTS.json``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.bench.phase61 import blind as B  # noqa: E402
from patchwarden.bench.phase61.materialize import sha_json, utc  # noqa: E402
from patchwarden.util.jsonio import read_json, write_json  # noqa: E402

OUT = ROOT / "bench" / "phase6_1"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", type=int, default=1)
    a = ap.parse_args()
    manifest = read_json(ROOT / "bench" / "phase6" / "manifest.json")
    mat = read_json(OUT / "materialization.v1.json")
    proj = B.project(mat)
    proj["version"] = a.version
    idx = B.evaluation_index(manifest, mat)
    idx["version"] = a.version
    case_ids = [c["case_id"] for c in manifest["cases"]] + [c.get("task_id") for c in manifest["cases"]
                                                             if c.get("task_id")]
    B.check_blind(proj, case_ids=case_ids)
    arts = read_json(OUT / "ARTIFACTS.json") if (OUT / "ARTIFACTS.json").is_file() else {
        "schema": "patchwarden.phase61_artifacts/1", "artifacts": {}}
    for name, obj in ((f"detector_inputs.v{a.version}.json", proj), (f"evaluation_index.v{a.version}.json", idx)):
        p = OUT / name
        if p.is_file() and sha_json(read_json(p)) != sha_json(obj):
            sys.exit(f"{p.relative_to(ROOT)} exists with different content: build a new --version instead")
        write_json(p, obj)
        arts["artifacts"][f"bench/phase6_1/{name}"] = {"sha256": sha_json(obj), "created_utc": utc()}
    write_json(OUT / "ARTIFACTS.json", arts)
    print(json.dumps({"inputs": len(proj["inputs"]), "cases": len(idx["cases"]),
                      "materialized": sum(v["materialized"] for v in idx["cases"].values())}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
