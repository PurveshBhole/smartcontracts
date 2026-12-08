"""Phase 6.1, Task 2: screen the frozen FORGE-Curated and EVMbench projects.

    python scripts/phase61_screen.py [--allow-network] [--evmbench-repo DIR]

Reads the frozen benchmark (labels and membership are only read), the materialization record and the materialized
sources; for EVMbench it reads each audit's raw ``config.yaml`` from the pinned openai/frontier-evals commit (a local
clone, ``--evmbench-repo``), checks it against the frozen parsed config, and with ``--allow-network`` fetches every
audit repository at its pinned commit (shallow, blob-less, then only the source directories). Writes
``bench/phase6_1/screening/{forge_curated,evmbench}.v1.json`` and a summary; see
:mod:`patchwarden.bench.phase61.screening`. The Phase 3.1 subset is not part of this screening (its single-file cases were
screened and labelled in Phase 3.1) and stays separate from the fresh subsets in every report.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.bench.phase61 import materialize as M  # noqa: E402
from patchwarden.bench.phase61 import screening as SC  # noqa: E402
from patchwarden.util.jsonio import read_json, write_json  # noqa: E402

OUT = ROOT / "bench" / "phase6_1" / "screening"
MAT = ROOT / "data" / "materialized" / "phase6_1"
REMOTE = ROOT / "data" / "materialized" / "remote"


def _git(repo: Path, *args: str, check: bool = True) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=900)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:3])}: {r.stderr.strip()[:200]}")
    return r.stdout


def forge(manifest: dict, mat: dict) -> list[dict]:
    rows = []
    fc = ROOT / "data" / "datasets" / "FORGE-Curated"
    for c in [x for x in manifest["cases"] if x["subset"] == "fresh_forge"]:
        tdir = ROOT / "data" / "tasks" / "forge-curated" / c["task_id"]
        task, gt = read_json(tdir / "task.json"), read_json(tdir / "ground_truth.json")
        m = dict(mat.get(c["case_id"]) or {})
        src = MAT / m.get("blind_id", "-") / "src"
        files = {str(p.relative_to(src)): p.read_text(encoding="utf-8", errors="replace")
                 for p in sorted(src.rglob("*.sol"))} if src.is_dir() else {}
        m["_tree"] = str(src) if src.is_dir() else ""
        root_ = task["detector_source"]["root"]
        rev = task["dataset"]["pinned_revision"]
        listed = _git(fc, "ls-tree", "-r", "--name-only", rev, "--", root_.rstrip("/") + "/").splitlines()
        project_files = [p[len(root_.rstrip("/")) + 1:] for p in listed]
        rows.append(SC.screen_forge(c, task, gt, m, files, project_files))
        print(f"forge  {c['case_id']:<16} files {len(files):>3}  candidates {rows[-1]['candidate_in_scope_findings']}"
              f"  features {sorted(rows[-1]['unsupported_features'])}", flush=True)
    return rows


def _free_mb() -> int:
    import shutil as _sh

    return _sh.disk_usage(ROOT).free // (1024 * 1024)


def _remote_observe(cid: str, case: dict, allow_network: bool, affected: list[str]) -> tuple[dict | None, dict]:
    """Fetch the pinned commit (shallow, blob-less), list its tree, read the build configuration and ONLY the files the
    vulnerabilities affect, then delete the clone (the record keeps the commit and tree ids)."""
    import shutil as _sh

    inp = case.get("inputs") or {}
    if not inp.get("commit"):
        return None, {}
    if _free_mb() < 600:
        raise SystemExit(f"refusing to fetch {cid}: only {_free_mb()} MB free")
    rec, _ = M.materialize_remote(case, REMOTE, allow_network=allow_network)
    repo, commit = REMOTE / cid, inp["commit"]
    tree = _git(repo, "ls-tree", "-r", commit)
    paths, gitlinks = [], []
    for ln in tree.splitlines():
        meta, path = ln.split("\t", 1)
        mode, kind, oid = meta.split()
        if kind == "commit":
            gitlinks.append({"path": path, "commit": oid})
        else:
            paths.append(path)
    configs = [p for p in paths if re.search(r"(^|/)(foundry\.toml|hardhat\.config\.(js|ts)|remappings\.txt|"
                                             r"package\.json)$", p) and "/lib/" not in f"/{p}"]
    locks = [p for p in paths if re.search(r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$", p)
             and "node_modules" not in p]
    sol = [p for p in paths if p.endswith(".sol")]
    srcs = [p for p in sol if not re.search(r"(^|/)(lib|node_modules|test|tests|script|scripts|mock|mocks)/", p)
            and not p.endswith(".t.sol")]
    solc = None
    for cf in configs:
        if cf.endswith("foundry.toml") or cf.startswith("hardhat.config"):
            try:
                text = _git(repo, "cat-file", "blob", f"{commit}:{cf}")
            except RuntimeError:
                continue
            m = re.search(r"solc(?:_version)?\s*=\s*[\"']([^\"']+)[\"']", text) or \
                re.search(r"version\s*:\s*[\"'](\d+\.\d+\.\d+)[\"']", text)
            if m:
                solc = m.group(1)
                break
    files = {}
    for p in [x for x in affected if x in set(paths)][:20]:  # each blob is fetched on demand, nothing else
        try:
            files[p] = _git(repo, "cat-file", "blob", f"{commit}:{p}")
        except RuntimeError:
            pass
    _sh.rmtree(repo, ignore_errors=True)
    obs = {"commit": commit, "tree": rec["origin"]["tree"], "paths": paths, "sol_files": len(sol),
           "source_files": len(srcs), "submodules": gitlinks, "lock_files": locks, "config_files": configs,
           "solc": solc, "test_files": len([p for p in sol if p.endswith(".t.sol") or "/test/" in f"/{p}"]),
           "needs_dependencies": any("import" in t and ("@" in t or "lib/" in t) for t in files.values()),
           "feature_scan_scope": "the files the vulnerabilities affect, plus tree-path hints"}
    return obs, files


def evmbench(manifest: dict, fe_repo: Path, fe_commit: str, allow_network: bool) -> list[dict]:
    from patchwarden.bench.phase6.benchmark import parse_evmbench_config

    frozen = read_json(ROOT / "bench" / "phase6" / "ground_truth" / "evmbench_configs.json")
    rows = []
    for c in [x for x in manifest["cases"] if x["subset"] == "fresh_evmbench"]:
        aid = c["case_id"].removeprefix("evm-")
        text = _git(fe_repo, "cat-file", "blob", f"{fe_commit}:project/evmbench/audits/{aid}/config.yaml")
        if parse_evmbench_config(text) != frozen["audits"][aid]:
            raise SystemExit(f"{aid}: the raw config differs from the frozen parsed config (fail closed)")
        cfg = SC.parse_evmbench_full(text)
        affected = sorted({p for v in cfg.get("vulnerabilities") or [] for p in (v.get("patch_path_mapping") or {}).values()})
        try:
            repo, files = _remote_observe(c["case_id"], c, allow_network, affected)
        except M.MaterializationError as exc:
            repo, files = None, {}
            print(f"evm    {c['case_id']:<30} fetch failed: {exc}", flush=True)
        row = SC.screen_evmbench(c, cfg, repo, files)
        row["config_source"] = f"openai/frontier-evals@{fe_commit[:12]}:project/evmbench/audits/{aid}/config.yaml"
        if repo:
            row["reconstructible"].pop("paths", None)
        rows.append(row)
        print(f"evm    {c['case_id']:<30} {'commit ok' if repo else 'NO COMMIT'}  vulns {len(row['findings'])}  "
              f"candidates {row['candidate_in_scope_findings']}  features {sorted(row['unsupported_features'])}",
              flush=True)
    return rows


def summary(forge_rows: list[dict], evm_rows: list[dict]) -> dict:
    def agg(rows):
        cats = Counter(f["category"] for r in rows for f in r["findings"])
        return {"projects": len(rows),
                "source_level_reconstructible": sum(bool(r["reconstructible"].get("source_level")) for r in rows),
                "with_candidate_in_scope_findings": sum(1 for r in rows if r["candidate_in_scope_findings"]),
                "findings": sum(len(r["findings"]) for r in rows),
                "candidate_in_scope_findings": sum(r["candidate_in_scope_findings"] for r in rows),
                "finding_categories": dict(cats.most_common()),
                "unsupported_features": dict(Counter(f for r in rows for f in r["unsupported_features"]).most_common()),
                "evaluable_now": {"detection": sum(r["evaluable"]["detection_single_target"] for r in rows),
                                  "repair": sum(r["evaluable"]["repair_with_independent_oracle"] for r in rows)}}
    return {"schema": SC.SCHEMA + "-summary", "created_utc": M.utc(), "fresh_forge": agg(forge_rows),
            "fresh_evmbench": agg(evm_rows),
            "p31_evaluated_once": "not screened here: single-file cases labelled and screened in Phase 3.1; kept "
                                  "separate from the fresh subsets in every report",
            "note": "automated screening; every category mapping and 'candidate genuine' flag needs two independent "
                    "evaluators; labels and membership of the frozen benchmark are unchanged"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--allow-network", action="store_true")
    ap.add_argument("--evmbench-repo", required=True, help="local clone of openai/frontier-evals")
    a = ap.parse_args()
    manifest = read_json(ROOT / "bench" / "phase6" / "manifest.json")
    fz = read_json(ROOT / "bench" / "phase6" / "FREEZE.json")
    mat = read_json(ROOT / "bench" / "phase6_1" / "materialization.v1.json")["cases"]
    fr = forge(manifest, mat)
    er = evmbench(manifest, Path(a.evmbench_repo), fz["evmbench_commit"], a.allow_network)
    OUT.mkdir(parents=True, exist_ok=True)
    write_json(OUT / "forge_curated.v1.json", {"schema": SC.SCHEMA, "created_utc": M.utc(), "projects": fr})
    write_json(OUT / "evmbench.v1.json", {"schema": SC.SCHEMA, "created_utc": M.utc(), "projects": er})
    s = summary(fr, er)
    write_json(OUT / "summary.v1.json", s)
    print(json.dumps({k: (v if not isinstance(v, dict) else {kk: vv for kk, vv in v.items()
                                                            if kk not in ("finding_categories", "unsupported_features")})
                      for k, v in s.items() if k in ("fresh_forge", "fresh_evmbench")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
