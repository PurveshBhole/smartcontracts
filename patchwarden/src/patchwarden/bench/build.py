"""Build the frozen Phase 3 external benchmark: manifest (no labels) + labels (separate file).

Deterministic selection rule (fixed before any run):

* **Vulnerable, in-model:** every ``arithmetic`` SmartBugs-curated task (0.4.x and 0.8.x) whose
  ``category/file`` is not in the development registry. These exercise the new arithmetic and
  asset-conservation templates and the existing ones.
* **Vulnerable, out-of-model (kept to preserve UNSUPPORTED):** the first ``OUT_OF_MODEL_PER_CAT``
  tasks by dataset path in ``reentrancy`` and ``unchecked_low_level_calls`` whose file is not in the
  development registry.
* **Benign controls:** the independent OpenZeppelin-based contracts in ``bench/external`` (ingested
  as the ``bench-external`` dataset).

Cases are deduplicated (exact + near) and revisions across compiler trees are grouped; a group that
contains any development contract is forced to the ``dev`` split, so no revision of a seen contract
can enter TEST. The builder asserts every vulnerable TEST case is in the ``test`` split.
"""

from __future__ import annotations

from pathlib import Path

from patchwarden.bench.manifest import (
    LABELS_SCHEMA,
    MANIFEST_SCHEMA,
    assign_splits,
    group_cases,
    norm_hash,
    rel_key,
)
from patchwarden.bench.rootcause import PROTOCOL_VERSION
from patchwarden.config import Config
from patchwarden.datasets.registry import resolve_task
from patchwarden.util.jsonio import read_json, write_json

IN_MODEL_CATEGORIES = ("arithmetic",)
OUT_OF_MODEL_SAMPLE = {"reentrancy": 2, "unchecked_low_level_calls": 2}
TOOL_SCOPE = ["access_control", "arithmetic"]  # the families patchwarden's templates target in-model


def _sbheists_cases(cfg: Config) -> list[dict]:
    root = cfg.tasks_dir / "sb-heists"
    index = read_json(root / "ground_truth_index.json")["tasks"]
    rows = []
    for tid, entry in index.items():
        path = entry.get("dataset_path") or ""
        cat = entry.get("category")
        rows.append({"task_id": tid, "dataset_path": path, "category": cat, "rel": rel_key(path),
                     "tree": "0.8.x" if "/0.8.x/" in path else "0.4.x"})
    rows.sort(key=lambda r: r["dataset_path"])
    chosen = []
    for r in rows:
        if r["category"] in IN_MODEL_CATEGORIES:
            chosen.append(r)
    for cat, n in OUT_OF_MODEL_SAMPLE.items():
        grp = [r for r in rows if r["category"] == cat]
        chosen += grp[:n]
    return chosen


def _source_of(cfg: Config, task_id: str) -> str:
    tdir = resolve_task(cfg, task_id)
    return (tdir / "detector" / "Target.sol").read_text(encoding="utf-8")


def build(cfg: Config, out_dir: Path) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cases, labels, sources = [], {}, {}

    for r in _sbheists_cases(cfg):
        tid = r["task_id"]
        gt = read_json(resolve_task(cfg, tid) / "ground_truth.json")
        src = _source_of(cfg, tid)
        sources[tid] = src
        cases.append({"case_id": tid, "task_id": tid, "dataset": "sb-heists",
                      "dataset_path": r["dataset_path"], "category": r["category"], "tree": r["tree"],
                      "revision_key": r["rel"], "normalized_sha256": norm_hash(src),
                      "entry_file": "Target.sol"})
        labels[tid] = {"case_id": tid, "task_id": tid, "label": "vulnerable", "category": r["category"],
                       "lines": sorted(gt.get("vulnerable_lines") or []),
                       "annotations": gt.get("annotations") or [],
                       "exploitability": gt.get("exploitability"),
                       "label_source": "smartbugs-curated",
                       "justification": f"SmartBugs-curated DASP category '{r['category']}' with annotated "
                                        f"vulnerable line(s) {sorted(gt.get('vulnerable_lines') or [])}"}

    bx_index = read_json(cfg.tasks_dir / "bench-external" / "ground_truth_index.json")["tasks"]
    for tid in sorted(bx_index):
        gt = read_json(resolve_task(cfg, tid) / "ground_truth.json")
        meta = gt.get("metadata") or {}
        src = _source_of(cfg, tid)
        sources[tid] = src
        cases.append({"case_id": tid, "task_id": tid, "dataset": "bench-external",
                      "dataset_path": f"bench/external/{meta.get('example_id')}", "category": None, "tree": "0.8.x",
                      "revision_key": None, "normalized_sha256": norm_hash(src), "entry_file": "Target.sol",
                      "forced_split": "test"})
        labels[tid] = {"case_id": tid, "task_id": tid, "label": "benign",
                       "category": None,  # benign controls carry no vulnerability category
                       "families": meta.get("benign_for") or [], "annotations": meta.get("annotations") or [],
                       "scope_required": False, "label_source": (meta.get("provenance") or {}).get("basis"),
                       "justification": "independent OpenZeppelin-based benign control; no defect in the tested "
                                        "families (see bench/external/benign/PROVENANCE.md)",
                       "provenance": meta.get("provenance")}

    links = group_cases(cases, sources)
    assign_splits(cases)
    for c in cases:
        bad = labels[c["case_id"]]["label"] == "vulnerable" and c["split"] == "test" \
            and c["revision_key"] in __import__("patchwarden.bench.manifest", fromlist=["DEV_REGISTRY"]).DEV_REGISTRY
        assert not bad, f"{c['case_id']} leaked a dev contract into TEST"

    manifest = {"schema": MANIFEST_SCHEMA, "protocol": PROTOCOL_VERSION, "tool_scope": TOOL_SCOPE,
                "selection_rule": {"in_model_categories": list(IN_MODEL_CATEGORIES),
                                   "out_of_model_sample": OUT_OF_MODEL_SAMPLE,
                                   "benign": "bench-external OpenZeppelin controls"},
                "near_duplicate_threshold": 0.9, "links": links,
                "cases": [{k: v for k, v in c.items()} for c in sorted(cases, key=lambda c: c["case_id"])]}
    labels_doc = {"schema": LABELS_SCHEMA, "protocol": PROTOCOL_VERSION,
                  "labels": [labels[c["case_id"]] for c in sorted(cases, key=lambda c: c["case_id"])]}
    write_json(out_dir / "manifest.json", manifest)
    write_json(out_dir / "labels.json", labels_doc)
    splits = {}
    for c in cases:
        splits.setdefault((labels[c["case_id"]]["label"], c["split"]), 0)
        splits[(labels[c["case_id"]]["label"], c["split"])] += 1
    summary = {"cases": len(cases), "groups": len({c["group_id"] for c in cases}),
               "by_split_label": {f"{k[0]}/{k[1]}": v for k, v in sorted(splits.items())},
               "test_cases": sum(1 for c in cases if c["split"] == "test"),
               "manifest": str(out_dir / "manifest.json"), "labels": str(out_dir / "labels.json")}
    write_json(out_dir / "build_summary.json", summary)
    return summary
