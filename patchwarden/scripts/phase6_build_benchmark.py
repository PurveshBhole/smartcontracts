"""Phase 6, Part C: build and freeze the ground-truth benchmark.

    python scripts/phase6_build_benchmark.py [--evmbench-configs DIR --evmbench-commit SHA] [--force]
    python scripts/phase6_build_benchmark.py --amend-repair-info --reason TEXT

Writes (once; refuses to overwrite a frozen benchmark unless --force):

* ``bench/phase6/manifest.json``                   tool inputs, splits, subsets, compatibility (NO labels)
* ``bench/phase6/ground_truth/labels.json``        the labels: never given to a blind detector
* ``bench/phase6/ground_truth/evmbench_configs.json``  parsed EVMbench configs (vulnerability titles = labels)
* ``bench/phase6/repair_only/repair_info.json``    authorized vulnerability information for repair-only runs
* ``bench/phase6/prior_use.json``                  every dataset task id found in earlier patchwarden records
* ``bench/phase6/FREEZE.json``                     hashes of the four files and the build parameters

``--amend-repair-info`` recomputes ONLY ``repair_only/repair_info.json`` of the frozen benchmark (same repair-eligible
cases; ``manifest.json`` and ``labels.json`` are only read and their frozen hashes are checked first). It refuses once
any repair record exists, keeps the previous file next to the new one, and appends the amendment (time, reason, old
and new sha256) to ``FREEZE.json``.

``--evmbench-configs`` is a directory holding ``<audit>.yaml`` (``project/evmbench/audits/<audit>/config.yaml``
of openai/frontier-evals) and ``split_<name>.txt`` files. Without it, EVMbench is listed as not imported.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.bench.phase6.benchmark import amend_repair_info, build, parse_evmbench_config, sha_json  # noqa: E402
from patchwarden.util.jsonio import read_json, write_json  # noqa: E402

OUT = ROOT / "bench" / "phase6"
SKIP = {"workspace", "workspaces", "out", "cache", "lib", "node_modules", "ws", "harness", "witnesses"}


def prior_use() -> dict:
    """Every sb-heists / FORGE-Curated task id mentioned in any earlier record (results, bench, docs, examples,
    tests, scripts): considered = used."""
    pat = re.compile(rb"(?:sbh|frg)-[0-9a-f]{10}")
    used, files = {}, 0
    for base in ("results", "bench", "docs", "examples", "tests", "scripts"):
        for root, dirs, fs in os.walk(ROOT / base):
            dirs[:] = [d for d in dirs if d not in SKIP and not (Path(root) / d).is_relative_to(OUT)]
            for f in fs:
                p = Path(root) / f
                if p.suffix not in (".json", ".jsonl", ".md", ".py", ".txt", ".log") or p.is_relative_to(OUT):
                    continue
                try:
                    if p.stat().st_size > 20_000_000:
                        continue
                    data = p.read_bytes()
                except OSError:
                    continue
                files += 1
                for m in set(pat.findall(data)):
                    used.setdefault(m.decode(), set()).add(str(p.relative_to(ROOT)).split("/")[0])
    return {"schema": "patchwarden.phase6_prior_use/1", "scanned_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "files_scanned": files, "rule": "an id mentioned anywhere in earlier records counts as used",
            "sbh": sorted(k for k in used if k.startswith("sbh-")), "frg": sorted(k for k in used if k.startswith("frg-"))}


REPAIR_RECORDS = ("results/phase6/pilot/repair", "results/phase6/ollama/runs", "results/phase6/repair")


def amend(reason: str) -> int:
    """Amend the repair-only information of the frozen benchmark (see the module docstring)."""
    fz = read_json(OUT / "FREEZE.json")
    for rel in ("bench/phase6/manifest.json", "bench/phase6/ground_truth/labels.json"):
        if sha_json(read_json(ROOT / rel)) != fz["files"][rel]:
            sys.exit(f"{rel} differs from its frozen hash: refusing to amend")
    ran = [r for r in REPAIR_RECORDS if (ROOT / r).is_dir() and any((ROOT / r).rglob("*.json"))]
    if ran:
        sys.exit(f"repair records already exist ({ran}): the repair-only information can no longer be amended")
    rel = "bench/phase6/repair_only/repair_info.json"
    old = read_json(ROOT / rel)
    new = amend_repair_info(ROOT, read_json(OUT / "manifest.json"), read_json(OUT / "ground_truth" / "labels.json"))
    if sha_json(new) == sha_json(old):
        print("repair_info.json is already current; nothing to amend")
        return 0
    if set(new["cases"]) != set(old["cases"]):
        sys.exit("the repair-eligible case set would change: refusing")
    n = len(fz.get("amendments") or []) + 1
    keep = OUT / "repair_only" / f"repair_info.v{n}.json"
    write_json(keep, old)
    write_json(ROOT / rel, new)
    changed = sorted(k for k in new["cases"] if new["cases"][k] != old["cases"][k])
    fz.setdefault("amendments", []).append({
        "n": n, "amended_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "file": rel,
        "previous_sha256": fz["files"][rel], "new_sha256": sha_json(new), "previous_copy": str(keep.relative_to(ROOT)),
        "reason": reason, "cases_changed": len(changed), "cases_total": len(new["cases"]),
        "unchanged": {"bench/phase6/manifest.json": fz["files"]["bench/phase6/manifest.json"],
                      "bench/phase6/ground_truth/labels.json": fz["files"]["bench/phase6/ground_truth/labels.json"]},
        "precondition": "no repair tool had run on any case (no record under " + ", ".join(REPAIR_RECORDS) + ")",
        "note": "manifest.json embeds freeze.repair_info_sha256 of the previous file; it is left unchanged so the "
                "manifest hash stays frozen"})
    fz["files"][rel] = sha_json(new)
    write_json(OUT / "FREEZE.json", fz)
    print(json.dumps(fz["amendments"][-1], indent=1))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evmbench-configs")
    ap.add_argument("--evmbench-commit")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--amend-repair-info", action="store_true")
    ap.add_argument("--reason")
    a = ap.parse_args()
    if a.amend_repair_info:
        if not a.reason:
            sys.exit("--amend-repair-info needs --reason")
        return amend(a.reason)
    if (OUT / "FREEZE.json").is_file() and not a.force:
        sys.exit("bench/phase6 is frozen (FREEZE.json exists); pass --force only to rebuild BEFORE any tool ran on it")
    pu = prior_use()
    evm = None
    if a.evmbench_configs:
        d = Path(a.evmbench_configs)
        audits = {p.stem: parse_evmbench_config(p.read_text()) for p in sorted(d.glob("*.yaml"))}
        splits = {p.stem.removeprefix("split_"): [x.strip() for x in p.read_text().split() if x.strip()]
                  for p in sorted(d.glob("split_*.txt"))}
        evm = {"commit": a.evmbench_commit, "audits": audits, "splits": splits}
    manifest, labels, repair = build(ROOT, pu, evm)
    (OUT / "ground_truth").mkdir(parents=True, exist_ok=True)
    (OUT / "repair_only").mkdir(parents=True, exist_ok=True)
    write_json(OUT / "prior_use.json", pu)
    write_json(OUT / "manifest.json", manifest)
    write_json(OUT / "ground_truth" / "labels.json", labels)
    write_json(OUT / "repair_only" / "repair_info.json", repair)
    if evm:
        write_json(OUT / "ground_truth" / "evmbench_configs.json", evm)
    freeze = {"schema": "patchwarden.phase6_freeze/1", "frozen_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "note": "frozen before any baseline or patchwarden run on final_heldout; labels may not change afterwards",
              "files": {str(p.relative_to(ROOT)): sha_json(json.loads(p.read_text())) for p in
                        [OUT / "manifest.json", OUT / "ground_truth" / "labels.json",
                         OUT / "repair_only" / "repair_info.json", OUT / "prior_use.json"] +
                        ([OUT / "ground_truth" / "evmbench_configs.json"] if evm else [])},
              "evmbench_commit": a.evmbench_commit, "seed": manifest["seed"]}
    write_json(OUT / "FREEZE.json", freeze)
    print(json.dumps({"subsets": manifest["subsets"], "splits": {k: len(v) for k, v in manifest["splits"].items()},
                      "labels": len(labels["labels"]), "repair_eligible": len(repair["cases"]),
                      "prior_use": {"sbh": len(pu["sbh"]), "frg": len(pu["frg"])}}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
