"""External validation set (Phase 2.1, task 6): previously unseen SmartBugs-curated contracts from
the public sb-heists benchmark, evaluated against the benchmark's own labels.

Protocol (fixed before any run; recorded in the output):

* rules are frozen: every result carries ``rules_hash`` (inference/compilation/verification/
  classification code); evaluation code is not part of it;
* selection is a deterministic function of the dataset *layout* (category directory, path order)
  and of prior use; no vulnerable lines, comments or labels are read to select, and inference rules
  were not developed against these contracts;
* discovery runs in blind mode (sanitized source, no ground truth) with a per-contract time limit;
* only afterwards does :func:`evaluate_external` read the benchmark labels; unsupported,
  inconclusive and crashed cases are kept as such.
"""

from __future__ import annotations

import copy
import time
from pathlib import Path

from patchwarden.config import Config
from patchwarden.discovery.evaluate import CELLS, OUT_OF_MODEL, evaluate_external
from patchwarden.discovery.run import rules_hash, run_discovery
from patchwarden.util.jsonio import read_json, write_json

EXTERNAL_SCHEMA = "patchwarden.external_validation/1"
# Contracts used in any earlier development, test or demo (Phase 1-2); never part of the set.
PREVIOUSLY_USED = {"access_control/unprotected0.sol", "access_control/wallet_04_confused_sign.sol",
                   "access_control/multiowned_vulnerable.sol", "access_control/simple_suicide.sol",
                   "access_control/phishable.sol"}
SELECTION_RULE = ("sb-heists SmartBugs-curated 0.4.x tasks compiled with solc 0.4.25, excluding previously used "
                  "contracts; all access_control contracts; the first 2 arithmetic contracts and the first "
                  "reentrancy and unchecked_low_level_calls contracts by dataset path (out-of-model categories, "
                  "kept to preserve unsupported cases)")


def select(cfg: Config) -> list[dict]:
    """Deterministic selection from the dataset layout (no labels are read)."""
    root = cfg.tasks_dir / "sb-heists"
    index = read_json(root / "ground_truth_index.json")["tasks"]
    rows = []
    for tid, entry in index.items():
        path = entry.get("dataset_path") or ""
        rel = "/".join(path.split("/")[-2:])
        if "/0.4.x/" not in path or rel in PREVIOUSLY_USED:
            continue
        if read_json(root / tid / "task.json")["compiler"]["version"] != "0.4.25":
            continue
        rows.append({"task_id": tid, "path": rel, "directory": rel.split("/")[0]})
    rows.sort(key=lambda r: r["path"])
    take = {"access_control": None, "arithmetic": 2, "reentrancy": 1, "unchecked_low_level_calls": 1}
    chosen = []
    for d, n in take.items():
        group = [r for r in rows if r["directory"] == d]
        chosen += group if n is None else group[:n]
    return chosen


def run_external_set(cfg: Config, out_dir: Path, time_limit_s: float = 120, halmos_timeout_s: int = 60,
                     limit: int | None = None) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    data = copy.deepcopy(cfg.data)
    data.setdefault("symbolic", {})["timeout_seconds"] = halmos_timeout_s
    xcfg = Config(root=cfg.root, data=data, source=cfg.source)
    frozen = rules_hash()
    chosen = select(cfg)[:limit] if limit else select(cfg)
    rows = []
    for item in chosen:
        t0 = time.time()
        disc, error = None, None
        try:
            disc = run_discovery(xcfg, item["task_id"], out_dir=out_dir / "runs", time_limit_s=time_limit_s)
        except Exception as exc:  # recorded, never dropped
            error = f"{type(exc).__name__}: {exc}"
        ev = evaluate_external(cfg, item["task_id"], disc, error)
        ev.update({"path": item["path"], "wall_s": round(time.time() - t0, 1), "error": error,
                   "discovery": disc.get("_path") if disc else None,
                   "rules_hash": disc.get("rules_hash") if disc else frozen})
        rows.append(ev)
        write_json(out_dir / "external_partial.json", {"rows": rows})
    out = _assemble(rows, frozen, time_limit_s, halmos_timeout_s)
    path = write_json(out_dir / "external.json", out)
    out["_path"] = str(path)
    return out


def _assemble(rows: list[dict], frozen: str, time_limit_s, halmos_timeout_s) -> dict:
    confusion = {k: 0 for k in CELLS}
    for r in rows:
        confusion[r["cell"]] += 1
    return {"schema": EXTERNAL_SCHEMA, "rules_hash": frozen, "selection_rule": SELECTION_RULE,
            "previously_used_excluded": sorted(PREVIOUSLY_USED), "time_limit_s": time_limit_s,
            "halmos_timeout_s": halmos_timeout_s, "contracts": len(rows), "confusion": confusion,
            "unmatched_confirmed_violations": sum(len(r["unmatched_confirmed"]) for r in rows),
            "out_of_model_categories": sorted(OUT_OF_MODEL), "rows": rows,
            "note": "All selected contracts are labeled vulnerable by the benchmark (no negatives): TN/FP are not "
                    "measurable here; confirmed violations outside labeled functions are reported as unmatched "
                    "(unlabeled defect or false alarm; not decidable without further labels)."}


def reevaluate_external(cfg: Config, external: dict, note: str, out_path: Path) -> dict:
    """Re-run only the evaluation (current evaluation code) on the saved discovery results of an
    external run: no rediscovery, no re-verification. The original cells are kept per row and in
    ``original_confusion``; every changed row is listed."""
    rows, changed = [], []
    for r in external["rows"]:
        disc = read_json(r["discovery"]) if r.get("discovery") else None
        if disc is not None:
            disc["_path"] = r["discovery"]
        ev = evaluate_external(cfg, r["task_id"], disc, r.get("error"))
        ev.update({k: r.get(k) for k in ("path", "wall_s", "error", "discovery", "rules_hash")})
        ev["original_outcome"], ev["original_cell"] = r["outcome"], r["cell"]
        if (ev["outcome"], ev["cell"]) != (r["outcome"], r["cell"]):
            changed.append({"path": r.get("path"), "from": f"{r['outcome']} ({r['cell']})",
                            "to": f"{ev['outcome']} ({ev['cell']})", "reason": ev["reason"]})
        rows.append(ev)
    out = _assemble(rows, external["rules_hash"], external.get("time_limit_s"), external.get("halmos_timeout_s"))
    out.update({"original_confusion": external["confusion"], "original_file": external.get("_path"),
                "reevaluation": {"note": note, "changed": changed, "discovery_rerun": False}})
    path = write_json(out_path, out)
    out["_path"] = str(path)
    return out


def complete_nonexhaustive(cfg: Config, external: dict, out_dir: Path, halmos_timeout_s: int | None = None,
                           only: list[str] | None = None) -> dict:
    """Prioritization supplement: re-run, WITHOUT a time limit and with the same frozen rules and
    Halmos timeout, the contracts whose time-limited run left checkable candidates unverified, so
    that every ordering can be replayed on them. The protocol run (and its confusion matrix) is not
    replaced: supplement rows are marked and used only for the prioritization comparison."""
    from patchwarden.discovery.prioritization_eval import CHECKABLE

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    data = copy.deepcopy(cfg.data)
    data.setdefault("symbolic", {})["timeout_seconds"] = halmos_timeout_s or external.get("halmos_timeout_s") or 60
    xcfg = Config(root=cfg.root, data=data, source=cfg.source)
    rows = []
    for r in external["rows"]:
        disc = read_json(r["discovery"]) if r.get("discovery") else None
        incomplete = disc is not None and any(x.get("candidate_status") in CHECKABLE and x.get("verification") is None
                                              for x in disc["records"])
        if not incomplete or (only and r.get("path") not in only):
            rows.append(dict(r, supplement=False))
            continue
        t0 = time.time()
        new, error = None, None
        try:
            new = run_discovery(xcfg, r["task_id"], out_dir=out_dir / "runs", time_limit_s=None)
        except Exception as exc:  # recorded, never dropped
            error = f"{type(exc).__name__}: {exc}"
        ev = evaluate_external(cfg, r["task_id"], new, error)
        ev.update({"path": r.get("path"), "wall_s": round(time.time() - t0, 1), "error": error,
                   "discovery": new.get("_path") if new else None,
                   "rules_hash": new.get("rules_hash") if new else rules_hash(), "supplement": True,
                   "protocol_outcome": r["outcome"], "protocol_cell": r["cell"]})
        rows.append(ev)
        write_json(out_dir / "external_exhaustive_partial.json", {"rows": rows})
    out = _assemble(rows, external["rules_hash"], None, data["symbolic"]["timeout_seconds"])
    out["note"] = ("Prioritization supplement only: rows with supplement=true were re-run without a time limit "
                   "(same frozen rules); the protocol confusion matrix is in external(_reevaluated).json.")
    path = write_json(out_dir / "external_exhaustive.json", out)
    out["_path"] = str(path)
    return out
