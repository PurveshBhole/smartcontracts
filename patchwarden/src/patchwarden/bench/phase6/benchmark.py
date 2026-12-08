"""The Phase 6 ground-truth benchmark (Part C): splits, tool inputs, labels and authorized repair information.

Three files, written once and frozen (``bench/phase6/``):

``manifest.json``     ``patchwarden.phase6_benchmark/1``: one record per case with ONLY what a tool may see. The inputs
                      are the sanitized source directory (comments removed, line numbers kept, neutral file name),
                      the compiler and the candidate contracts, or a pinned repository/commit for EVMbench. The
                      record also has the split, the subset, the revision group, the compatibility screen and repair
                      eligibility. No label, category, defect description, reference patch or label-bearing path
                      is present (:func:`check_no_leakage`).
``labels.json``       ``patchwarden.phase6_labels/1``: the ground truth, NEVER given to a blind detector. It holds the
                      label (vulnerable / benign), category, requirement families, labeled lines and functions,
                      label source, exploitability, and the EVMbench vulnerability ids/titles.
``repair_info.json``  ``patchwarden.phase6_repair_info/1``: for repair-only experiments, the SAME authorized
                      vulnerability information for every compatible repair tool. It holds the contract, the
                      vulnerability class, the vulnerable function(s) and a neutral statement. It never includes
                      a reference patch.

Splits (no case, and no revision group, is in two splits):

``development``    the authored Phase 2 fixtures (vulnerable / corrected twins, negative controls), the local
                   examples and controls, and the Phase 3 DEV cases: patchwarden was developed on these;
``calibration``    the Phase 3 TEST cases: already evaluated once (Phase 3); used to configure baselines (time
                   budgets, detector sets) and to test the protocol, never for final claims;
``final_heldout``  four subsets, reported separately:
                   * ``p31_evaluated_once``: the frozen Phase 3.1 held-out set (the frozen patchwarden detector was
                     evaluated on it once; baselines never were);
                   * ``fresh_sbh``: every sb-heists case not used or considered in any earlier phase, with whole
                     revision groups (the 0.4.x / 0.8.x copies of one contract) excluded;
                   * ``fresh_forge``: a seeded sample of small FORGE-Curated projects (screening pending);
                   * ``fresh_evmbench``: the EVMbench detect audits (pinned repositories; screening pending).

The pilot (Part F) may only use ``development`` and ``calibration`` cases.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
from collections import Counter
from pathlib import Path

MANIFEST_SCHEMA = "patchwarden.phase6_benchmark/1"
LABELS_SCHEMA = "patchwarden.phase6_labels/1"
REPAIR_SCHEMA = "patchwarden.phase6_repair_info/1"
SEED = 6
SPLITS = ("development", "calibration", "final_heldout")
# keys that carry ground truth: they must never appear in a tool-input record
LEAKY_KEYS = {"label", "labels", "category", "families", "lines", "vulnerable_lines", "annotations", "findings",
              "reference_fixes", "reference_patch", "exploitability", "seeded_defect", "description", "title",
              "variant", "intended_requirement", "statement", "vulnerabilities"}
PATH_KEYS = ("_dir", "dir", "path", "file", "root", "repository", "source")
CATEGORY_WORDS = ("access_control", "arithmetic", "reentrancy", "unchecked_low_level_calls", "denial_of_service",
                  "bad_randomness", "front_running", "time_manipulation", "short_addresses", "vulnerable",
                  "corrected", "benign", "overflow")
STATEMENTS = {
    "access_control": "a caller can perform an action it is not authorized to perform",
    "arithmetic": "an arithmetic operation can wrap around (integer overflow or underflow)",
    "reentrancy": "an external call allows re-entering the contract before its state is updated",
    "unchecked_low_level_calls": "the result of a low-level call is not checked",
    "denial_of_service": "a caller can make a function permanently unusable for others",
    "bad_randomness": "the contract derives randomness from predictable values",
    "front_running": "the outcome depends on transaction ordering that an observer can exploit",
    "time_manipulation": "the outcome depends on a manipulable block timestamp",
    "short_addresses": "short address arguments are not rejected",
    "state_transition": "a required state or phase check is missing",
    "accounting": "balances or credits are updated incorrectly",
    "multi_transaction": "a multi-step workflow can be completed out of order or repeated",
}
FAMILY_TO_CATEGORY = {"authorization": "access_control", "access_control": "access_control",
                      "arithmetic": "arithmetic", "asset_conservation": "accounting", "accounting": "accounting",
                      "single_use": "multi_transaction", "state_transition": "state_transition",
                      "multi_transaction": "multi_transaction", "account_isolation": "access_control"}


def _rj(p: Path):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def sha_json(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


# ------------------------------------------------------------------------------------------ source helpers
_FN = re.compile(r"\b(function\s+([A-Za-z_]\w*)|constructor|fallback|receive)\s*\(")


def functions_at_lines(source: str, lines: list[int]) -> list[str]:
    """Names of the functions whose bodies contain ``lines`` (a light-weight brace scanner; the names, not the
    labels, are what repair tools are told)."""
    text = source.splitlines()
    spans, i = [], 0
    while i < len(text):
        m = _FN.search(text[i])
        if not m:
            i += 1
            continue
        name = m.group(2) or m.group(1)
        depth, start, j, opened = 0, i, i, False
        while j < len(text):
            depth += text[j].count("{") - text[j].count("}")
            opened = opened or "{" in text[j]
            if opened and depth <= 0:
                break
            if not opened and text[j].rstrip().endswith(";"):
                break  # declaration without a body
            j += 1
        spans.append((name, start + 1, j + 1))
        i = start + 1
    out = []
    for ln in lines or []:
        for name, a, b in spans:
            if a <= ln <= b and name not in out:
                out.append(name)
    return out


def _detector_dir(root: Path, ds: str, tid: str) -> Path:
    return root / "data" / "tasks" / ds / tid / "detector"


def _task(root: Path, ds: str, tid: str) -> dict:
    return _rj(root / "data" / "tasks" / ds / tid / "task.json")


def _gt(root: Path, ds: str, tid: str) -> dict:
    return _rj(root / "data" / "tasks" / ds / tid / "ground_truth.json")


def _inputs(root: Path, ds: str, tid: str) -> dict:
    t = _task(root, ds, tid)
    src = t.get("detector_source") or {}
    rel = (Path("data") / "tasks" / ds / tid / (src.get("root") or "detector")).as_posix()
    files = src.get("files") or []
    return {"source_dir": rel if src.get("location", "task_dir") == "task_dir" else None,
            "entry_file": src.get("entry_file"), "files": len(files),
            "sources_sha256": sha_json([(f.get("path"), f.get("sha256")) for f in files]),
            "compiler": {k: (t.get("compiler") or {}).get(k) for k in ("version", "optimizer", "optimizer_runs",
                                                                       "evm_version")},
            "contract_candidates": list(t.get("deployment_candidates") or [])}


# ------------------------------------------------------------------------------------------ evmbench
def parse_evmbench_config(text: str) -> dict:
    """The fields of an EVMbench ``config.yaml`` used here (id, framework, base_commit, vulnerabilities with id,
    title, award, exploit task, test and patch presence). A small parser for that fixed structure."""
    top, vulns, cur = {}, [], None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("#"):
            continue
        m = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
        if m and not raw.startswith(" "):
            top[m.group(1)] = m.group(2).strip().strip('"')
            continue
        m = re.match(r"^\s*-\s*id:\s*\"?([^\"]+)\"?\s*$", line)
        if m:
            cur = {"id": m.group(1).strip()}
            vulns.append(cur)
            continue
        m = re.match(r"^\s+(title|award|exploit_task|test):\s*(.*)$", line)
        if m and cur is not None:
            cur[m.group(1)] = m.group(2).strip().strip('"')
        if re.match(r"^\s+patch_path_mapping:", line) and cur is not None:
            cur["has_patch"] = True
    return {"id": top.get("id"), "framework": top.get("framework"), "base_commit": top.get("base_commit"),
            "vulnerabilities": vulns}


# ------------------------------------------------------------------------------------------ build
def build(root: Path, used_ids: dict, evmbench: dict | None = None, *, seed: int = SEED,
          forge_sample: int = 24) -> tuple[dict, dict, dict]:
    """(manifest, labels, repair_info). ``used_ids``: ``{"sbh": [...], "frg": [...]}`` - every dataset task id that
    appears in any earlier patchwarden result/record (considered = used). ``evmbench``: ``{"commit", "audits": {id:
    parsed config}, "splits": {...}}`` or None."""
    root = Path(root)
    cases, labels, repair = [], {}, {}
    rng = random.Random(seed)

    def add(case: dict, label: dict | None):
        cases.append(case)
        if label is not None:
            labels[case["case_id"]] = label

    # --- frozen Phase 3 / 3.1 benchmarks (their labels are the frozen ones)
    p3 = _rj(root / "results/phase3/benchmark/manifest.json")
    l3 = {x["case_id"]: x for x in _rj(root / "results/phase3/benchmark/labels.json")["labels"]}
    p31 = _rj(root / "results/phase3_1/benchmark/manifest.json")
    l31 = {x["case_id"]: x for x in _rj(root / "results/phase3_1/benchmark/labels.json")["labels"]}
    seen_tasks = set()
    for c, split, subset, lab in ([(c, "development" if c["split"] == "dev" else "calibration",
                                    "p3_dev" if c["split"] == "dev" else "p3_test", l3[c["case_id"]])
                                   for c in p3["cases"]] +
                                  [(c, "final_heldout", "p31_evaluated_once", l31[c["case_id"]]) for c in p31["cases"]]):
        ds = c["dataset"]
        add({"case_id": c["case_id"], "task_id": c["task_id"], "dataset": ds, "split": split, "subset": subset,
             "group_id": c.get("group_id") or f"g:{c['case_id']}", "inputs": _inputs(root, ds, c["task_id"]),
             "compatibility": {"line_labels": bool(lab.get("lines")), "single_compilation_unit": True}},
            _label_from_frozen(lab))
        seen_tasks.add(c["task_id"])
    # --- authored development fixtures and controls
    ann = _diff_annotations(root)
    for ds in ("phase2-examples", "local-examples", "controls"):
        for tdir in sorted((root / "data" / "tasks" / ds).glob("*/task.json")):
            tid = tdir.parent.name
            if tid in seen_tasks:
                continue
            g = _gt(root, ds, tid)
            add({"case_id": tid, "task_id": tid, "dataset": ds, "split": "development", "subset": f"dev_{ds}",
                 "group_id": f"g:{((g.get('metadata') or {}).get('pair')) or tid}", "inputs": _inputs(root, ds, tid),
                 "compatibility": {"line_labels": False, "single_compilation_unit": True}},
                _label_from_gt(g, ann, root, ds, tid))
            seen_tasks.add(tid)
    # --- fresh sb-heists (never used, revision-group disjoint)
    gti = _rj(root / "data/tasks/sb-heists/ground_truth_index.json")["tasks"]
    used = set(used_ids.get("sbh") or []) | {c["task_id"] for c in cases}
    key = lambda v: v["dataset_path"].split("/")[-1].lower()  # noqa: E731 - same contract in 0.4.x / 0.8.x trees
    used_groups = {key(gti[k]) for k in used if k in gti}
    for tid, v in sorted(gti.items()):
        if tid in used or key(v) in used_groups:
            continue
        g = _gt(root, "sb-heists", tid)
        add({"case_id": tid, "task_id": tid, "dataset": "sb-heists", "split": "final_heldout", "subset": "fresh_sbh",
             "group_id": "g:sbh:" + hashlib.sha256(key(v).encode()).hexdigest()[:10],
             "inputs": _inputs(root, "sb-heists", tid),
             "compatibility": {"line_labels": bool(g.get("vulnerable_lines")), "single_compilation_unit": True}},
            _label_from_gt(g, ann, root, "sb-heists", tid))
    # --- FORGE-Curated: never used; seeded sample of small projects, screening pending
    pool = []
    for tdir in sorted((root / "data/tasks/forge-curated").glob("*/task.json")):
        tid = tdir.parent.name
        if tid in set(used_ids.get("frg") or []):
            continue
        t = _rj(tdir)
        n = len((t.get("detector_source") or {}).get("files") or [])
        g = _gt(root, "forge-curated", tid)
        sev = Counter(lb.get("severity") for lb in g.get("labels") or [])
        if n <= 25 and (sev.get("High") or sev.get("Medium")):
            pool.append((tid, n, g))
    rng.shuffle(pool)
    for tid, n, g in sorted(pool[:forge_sample]):
        t = _task(root, "forge-curated", tid)
        src = t.get("detector_source") or {}
        add({"case_id": tid, "task_id": tid, "dataset": "forge-curated", "split": "final_heldout",
             "subset": "fresh_forge", "group_id": f"g:frg:{tid}",
             "inputs": {"dataset_root": src.get("root"), "files": n, "compiler": t.get("compiler", {}).get("version"),
                        "dataset_revision": (t.get("dataset") or {}).get("revision")},
             "compatibility": {"line_labels": False, "single_compilation_unit": False,
                               "screening": "pending: multi-file project; findings have no line labels "
                                            "(function/finding-level human adjudication)"}},
            {"label": "vulnerable", "category": None, "families": [], "lines": [], "functions": [],
             "label_source": "FORGE-Curated audit findings (CWE tree)",
             "findings": [{"id": f.get("id"), "title": f.get("title"), "severity": (lb or {}).get("severity"),
                           "cwe": (lb or {}).get("category")}
                          for f, lb in zip(g.get("findings") or [], (g.get("labels") or []) + [None] * 99)]})
    # --- EVMbench (pinned audited repositories), screening pending
    if evmbench:
        detect = set((evmbench.get("splits") or {}).get("detect-tasks") or [])
        patch = set((evmbench.get("splits") or {}).get("patch-tasks") or [])
        for aid, cfg in sorted((evmbench.get("audits") or {}).items()):
            if aid not in detect:
                continue
            add({"case_id": f"evm-{aid}", "task_id": None, "dataset": "evmbench", "split": "final_heldout",
                 "subset": "fresh_evmbench", "group_id": f"g:evm:{aid}",
                 "inputs": {"repository": f"https://github.com/evmbench-org/{aid}.git",
                            "commit": cfg.get("base_commit"), "framework": cfg.get("framework"),
                            "benchmark_source": f"openai/frontier-evals@{evmbench.get('commit')}:project/evmbench"},
                 "compatibility": {"line_labels": False, "single_compilation_unit": False,
                                   "screening": "pending: multi-file Hardhat/Foundry project",
                                   "patch_task": aid in patch}},
                {"label": "vulnerable", "category": None, "families": [], "lines": [], "functions": [],
                 "label_source": "EVMbench gold audit (Code4rena high-severity findings)",
                 "vulnerabilities": [{"id": v.get("id"), "title": v.get("title"), "has_patch": bool(v.get("has_patch")),
                                      "exploit_task": str(v.get("exploit_task")).lower() == "true"}
                                     for v in cfg.get("vulnerabilities") or []]})
    # --- repair-only authorized information (identical for every compatible repair tool)
    for c in cases:
        lab = labels.get(c["case_id"]) or {}
        if lab.get("label") != "vulnerable" or not (lab.get("functions") or lab.get("lines")):
            c["repair_eligible"] = False
            continue
        c["repair_eligible"] = True
        repair[c["case_id"]] = repair_information(root, c, lab)
    manifest = {"schema": MANIFEST_SCHEMA, "seed": seed, "selection_rules": _rules(forge_sample),
                "splits": {s: sorted(c["case_id"] for c in cases if c["split"] == s) for s in SPLITS},
                "subsets": dict(Counter(c["subset"] for c in cases)), "cases": cases}
    check_no_leakage(manifest)
    check_split_disjoint(manifest)
    manifest["freeze"] = {"manifest_sha256": sha_json({k: v for k, v in manifest.items() if k != "freeze"}),
                          "labels_sha256": sha_json(labels), "repair_info_sha256": sha_json(repair)}
    return manifest, {"schema": LABELS_SCHEMA, "warning": "GROUND TRUTH: never give to a blind detector",
                      "labels": labels}, {"schema": REPAIR_SCHEMA, "note": "the same authorized information for every "
                                          "compatible repair tool; no reference patch", "cases": repair}


def repair_information(root: Path, case: dict, lab: dict) -> dict:
    """The authorized vulnerability information every compatible repair tool receives for one case: the contract,
    the vulnerability class, the vulnerable function(s), the labeled line(s) and a neutral statement. Never a reference
    patch. When the label names no function, the functions are derived from the labeled lines of the very source the
    tools receive; the contract is the label's, else the case's single deployment candidate."""
    cat = lab.get("category")
    lines = [int(x) for x in lab.get("lines") or []]
    fns = list(lab.get("functions") or [])
    inp = case.get("inputs") or {}
    if not fns and lines and inp.get("source_dir"):
        d = Path(root) / inp["source_dir"]
        entry = d / inp["entry_file"] if inp.get("entry_file") else None
        entry = entry if entry is not None and entry.is_file() else next(iter(sorted(d.glob("*.sol"))), None)
        if entry is not None:
            fns = functions_at_lines(entry.read_text(encoding="utf-8"), lines)
    cands = list(inp.get("contract_candidates") or [])
    return {"contract": lab.get("contract") or (cands[0] if len(cands) == 1 else None), "vulnerability_class": cat,
            "functions": fns, "lines": lines,
            "statement": f"{STATEMENTS.get(cat, 'a security requirement is violated')} "
                         f"(function(s): {', '.join(fns) or 'see lines'})",
            "exploit_available": bool(lab.get("exploit_available"))}


def amend_repair_info(root: Path, manifest: dict, labels: dict) -> dict:
    """Recompute ``repair_info.json`` for the SAME repair-eligible cases of a frozen manifest with
    :func:`repair_information` (manifest and labels are only read)."""
    lab = labels.get("labels", labels)
    cases = {c["case_id"]: repair_information(root, c, lab[c["case_id"]]) for c in manifest["cases"]
             if c.get("repair_eligible")}
    return {"schema": REPAIR_SCHEMA, "note": "the same authorized information for every compatible repair tool; no "
                                             "reference patch", "cases": cases}


def _rules(forge_sample: int) -> dict:
    return {"development": "Phase 2 fixtures + local examples + controls + Phase 3 DEV (patchwarden was developed on them)",
            "calibration": "Phase 3 TEST (evaluated once in Phase 3); baseline configuration and protocol tests only",
            "p31_evaluated_once": "the frozen Phase 3.1 held-out set (frozen patchwarden evaluated once; baselines never)",
            "fresh_sbh": "every sb-heists task id absent from all earlier patchwarden records, excluding revision groups "
                         "(same contract file name in another tree) of any used task",
            "fresh_forge": f"FORGE-Curated projects with <= 25 source files and a High/Medium finding, never used; "
                           f"seeded sample of {forge_sample} (seed {SEED})",
            "fresh_evmbench": "EVMbench detect-task audits (openai/frontier-evals project/evmbench splits)",
            "pilot": "development and calibration cases only"}


def _label_from_frozen(lab: dict) -> dict:
    out = {k: lab.get(k) for k in ("label", "category", "families", "lines", "annotations", "label_source",
                                   "scope_required")}
    out["functions"] = []
    return out


def _diff_annotations(root: Path) -> dict:
    try:
        from patchwarden.repair.loceval import build_annotations

        return {v["vulnerable_sha256"]: v for v in build_annotations(root)["annotations"].values()}
    except Exception:  # pragma: no cover - annotations are optional
        return {}


def _label_from_gt(g: dict, ann: dict, root: Path, ds: str, tid: str) -> dict:
    md = g.get("metadata") or {}
    variant = md.get("variant")
    cat = None
    for lb in g.get("labels") or []:
        c = lb.get("category")
        if isinstance(c, dict):
            cat = c.get("category") or c.get("family")
        elif isinstance(c, str) and c not in ("phase2", "phase2.1", "benign-control"):
            cat = cat or c
    benign = variant in ("corrected", "negative_control") or any(
        (lb.get("category") == "benign-control") for lb in g.get("labels") or [])
    src_dir = _detector_dir(root, ds, tid)
    entry = next(iter(sorted(src_dir.glob("*.sol"))), None)
    text = entry.read_text(encoding="utf-8") if entry else ""
    lines = list(g.get("vulnerable_lines") or [])
    if not lines and not benign:  # authored fixtures: the diff-derived fault lines of the vulnerable twin
        h = hashlib.sha256(text.encode("utf-8")).hexdigest()
        lines = list((ann.get(h) or {}).get("lines") or [])
        for a in ann.values():
            if not lines and a.get("vulnerable_file") and a["vulnerable_file"] in json.dumps(g.get(
                    "dataset_relative_paths")):
                lines = list(a.get("lines") or [])
    ex = g.get("exploitability") or {}
    return {"label": "benign" if benign else "vulnerable", "category": None if benign else
            FAMILY_TO_CATEGORY.get(cat, cat), "families": [], "lines": lines,
            "functions": functions_at_lines(text, lines), "contract": md.get("main_contract") or None,
            "label_source": f"{ds} ground truth ({(g.get('labels') or [{}])[0].get('scheme')})",
            "exploit_available": bool(ex.get("has_working_exploit")) or bool(g.get("exploit_tests")),
            "variant": variant}


# ------------------------------------------------------------------------------------------ checks
def check_no_leakage(manifest: dict) -> None:
    """Refuse a manifest whose tool-input records carry ground truth: a label-bearing key, or a path / file name
    that names a category or variant (e.g. sb-heists dataset directories, ``*Vulnerable.sol``)."""
    bad = []
    for c in manifest["cases"]:
        def walk(x, path):
            if isinstance(x, dict):
                for k, v in x.items():
                    if k in LEAKY_KEYS:
                        bad.append(f"{c['case_id']}: key {path}{k}")
                    walk(v, f"{path}{k}.")
            elif isinstance(x, list):
                for v in x:
                    walk(v, path)
            elif isinstance(x, str) and path.rstrip(".").split(".")[-1].endswith(PATH_KEYS) and \
                    any(w in x.lower() for w in CATEGORY_WORDS):
                # a path or file name that names a category or variant (identifiers inside the source, e.g.
                # contract names, are part of the code every tool reads and are not checked here)
                bad.append(f"{c['case_id']}: {path[:-1]} = {x[:80]}")
        walk(c.get("inputs") or {}, "inputs.")
        for k in c:
            if k in LEAKY_KEYS:
                bad.append(f"{c['case_id']}: top-level key {k}")
    if bad:
        raise ValueError("ground truth would leak into tool inputs: " + "; ".join(bad[:10]))


def check_split_disjoint(manifest: dict) -> None:
    by = {}
    for c in manifest["cases"]:
        by.setdefault(c["case_id"], set()).add(c["split"])
    dup = [k for k, v in by.items() if len(v) > 1]
    groups = {}
    for c in manifest["cases"]:
        groups.setdefault(c["group_id"], set()).add(c["split"])
    cross = [g for g, v in groups.items() if len(v) > 1]
    if dup or cross:
        raise ValueError(f"split overlap: cases {dup[:5]}, revision groups {cross[:5]}")


def tool_inputs(manifest: dict, case_id: str) -> dict:
    """What a BLIND detector receives for one case (inputs only; never the labels file)."""
    c = next(x for x in manifest["cases"] if x["case_id"] == case_id)
    return {"case_id": c["case_id"], "task_id": c.get("task_id"), **(c.get("inputs") or {})}
