"""Write results/phase3_1/environment_manifest.json and post_freeze_changes.json (Phase 3.1 audit).

Both are NEW files. The original freeze record (results/phase3_1/freeze_record.json) is never rewritten;
the manifest references it by sha256 and re-verifies every hash it recorded.

    python scripts/phase31_environment_manifest.py
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "results" / "phase3_1"
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.bench.evaluate_phase31 import _sha, _tree_hash  # noqa: E402


def run(argv: list[str]) -> str:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=60,
                           env={**os.environ, "PATH": "/root/.foundry/bin:" + os.environ.get("PATH", "")})
        return (p.stdout or p.stderr).strip()
    except Exception as exc:  # recorded, never hidden
        return f"unavailable: {type(exc).__name__}: {exc}"


def git_rev(path: Path) -> str | None:
    out = run(["git", "-C", str(path), "rev-parse", "HEAD"])
    return out if len(out) == 40 else None


def main() -> None:
    fr_path = R / "freeze_record.json"
    fr = json.loads(fr_path.read_text())
    venv = ROOT / ".venv" / "bin"
    solc_dirs = [Path.home() / ".solc-select" / "artifacts", Path.home() / ".local" / "share" / "svm"]
    solc_installed = {}
    for d in solc_dirs:
        if d.is_dir():
            for v in sorted(d.iterdir()):
                cand = [x for x in v.rglob("solc*") if x.is_file()] if v.is_dir() else []
                if cand:
                    solc_installed[f"{d.name}/{v.name}"] = run([str(cand[0]), "--version"]).splitlines()[-1]
    # compiler versions the 39 benchmark cases declare (task metadata, evaluation-side)
    manifest = json.loads((R / "benchmark" / "manifest.json").read_text())
    used = {}
    for c in manifest["cases"]:
        tj = None
        for base in (ROOT / "data" / "tasks").iterdir():
            p = base / c["task_id"] / "task.json"
            if p.is_file():
                tj = json.loads(p.read_text())
                break
        v = ((tj or {}).get("compiler") or {}).get("version") if tj else None
        used[v] = used.get(v, 0) + 1
    checks = {
        "frozen_src_tree": (_tree_hash(Path(fr["new"]["src_copy"])), fr["new"]["src_tree_sha256"]),
        "frozen_config_copy": (_sha(R / "frozen" / "patchwarden.toml"), fr["new"]["config_sha256"]),
        "repository_config_used_by_runs": (_sha(ROOT / "patchwarden.toml"), fr["new"]["config_sha256"]),
        "old_src_tree": (_tree_hash(Path(fr["old"]["src"])), fr["old"]["src_tree_sha256"]),
        "benchmark_manifest": (_sha(R / "benchmark" / "manifest.json"), fr["benchmark"]["manifest_sha256"]),
        "benchmark_labels": (_sha(R / "benchmark" / "labels.json"), fr["benchmark"]["labels_sha256"]),
        "heldout_sources": (_tree_hash(ROOT / "bench" / "heldout31", "*.sol"),
                            fr["benchmark"]["heldout_sources_sha256"]),
    }
    rules_repo = run([str(venv / "python"), "-c", "from patchwarden.discovery.run import rules_hash; print(rules_hash())"])
    rules_frozen = subprocess.run([str(venv / "python"), "-c",
                                   "from patchwarden.discovery.run import rules_hash; print(rules_hash())"],
                                  capture_output=True, text=True,
                                  env={**os.environ, "PYTHONPATH": fr["new"]["src_copy"]}).stdout.strip()
    env = {
        "schema": "patchwarden.environment_manifest/1",
        "note": "written after the runs; complements (never replaces) freeze_record.json",
        "freeze_record": {"path": "results/phase3_1/freeze_record.json", "sha256": _sha(fr_path),
                          "frozen_at": fr["frozen_at"]},
        "hash_verification": {k: {"now": a, "recorded": b, "ok": a == b} for k, (a, b) in checks.items()},
        "rules_hash": {"frozen_copy": rules_frozen, "repository": rules_repo,
                       "recorded": fr["new"]["rules_hash"], "old_phase3": fr["old"]["rules_hash"]},
        "python": {"version": sys.version, "executable_in_runs": str(venv / "python"),
                   # the venv was created by uv and has no pip; distributions are read with importlib.metadata
                   "distributions": run([str(venv / "python"), "-c",
                                         "import importlib.metadata as m; print('\\n'.join(sorted("
                                         "f\"{d.metadata['Name']}=={d.version}\" for d in m.distributions())))"
                                         ]).splitlines(),
                   "uv": run(["uv", "--version"]),
                   "freeze_record_pip_freeze_entries": len(fr.get("pip_freeze") or []),
                   "gap": "freeze_record.json recorded an empty pip_freeze (the venv has no pip); this list was "
                          "captured after the runs from the same venv, with no package installed in between"},
        "foundry": {"forge": run(["forge", "--version"]), "anvil": run(["anvil", "--version"]),
                    "cast": run(["cast", "--version"])},
        "halmos": run([str(venv / "halmos"), "--version"]),
        "z3": {"binary": run([str(venv / "z3"), "--version"]),
               "python": run([str(venv / "python"), "-c", "import z3; print(z3.get_version_string())"])},
        "slither": run([str(venv / "slither"), "--version"]),
        "solc": {"installed": solc_installed,
                 "harness_compiler": "0.8.28 (tools.harness_solc)",
                 "benchmark_case_compilers": used},
        "datasets": {"sb-heists": git_rev(ROOT / "data" / "datasets" / "sb-heists"),
                     "FORGE-Curated": git_rev(ROOT / "data" / "datasets" / "FORGE-Curated")},
        "vendor": {name: git_rev(ROOT / "vendor" / name) for name in ("forge-std", "halmos-cheatcodes")},
        "configuration": {"patchwarden.toml_sha256": _sha(ROOT / "patchwarden.toml"),
                          "frozen_copy_sha256": _sha(R / "frozen" / "patchwarden.toml")},
        "host": {"platform": platform.platform(), "machine": platform.machine(), "cpus": os.cpu_count()},
        "settings": fr["settings"],
    }
    (R / "environment_manifest.json").write_text(json.dumps(env, indent=1))
    # post-freeze changes: every source file that differs from the frozen copy
    frozen, repo = Path(fr["new"]["src_copy"]), ROOT / "src"
    def files(root: Path) -> dict:
        return {p.relative_to(root).as_posix(): p for p in root.rglob("*.py") if "__pycache__" not in p.parts}
    F, Rp = files(frozen), files(repo)
    changed = sorted(k for k in F.keys() & Rp.keys() if F[k].read_bytes() != Rp[k].read_bytes())
    why = {
        "patchwarden/bench/evaluate_phase31.py": [
            "run with the repository configuration after checking it is byte-identical to the frozen copy "
            "(the copy resolved relative data paths against its own directory; the first launch failed at task "
            "lookup before any analysis, and its records were discarded)",
            "store the discovery path in each record (the in-memory _path key is not part of discovery.json); "
            "records written by the already-running driver are repaired from the run markers at summary time",
            "audit additions after the runs (completeness check, portable exports, extended metrics)",
            "summaries read discovery files through patchwarden.util.paths.resolve() and record repository-relative "
            "references (freeze record, decisions file) instead of absolute ones"],
        "patchwarden/bench/annotations.py": [
            "root-cause annotation sheets read replay files through patchwarden.util.paths.resolve() and record a "
            "repository-relative replay reference (portability only; no cell, decision or metric depends on it)"],
        "patchwarden/cli.py": ["pass the configuration path to the ablation driver; `bench31 audit` action"],
        "patchwarden/bench/audit31.py": ["new: completeness check, subset metrics, portable export (post-run audit)",
                                     "time to an independently confirmed violation requires a Foundry-confirmed AND "
                                     "Anvil-reproduced replay of the same sequence; the ablation times are checked "
                                     "the same way through the run markers"],
        "patchwarden/util/paths.py": ["new: portable result references (resolve / portable / portable_json); "
                                  "patchwarden_RESOLVE_ROOT forces every reference into one checkout so an extracted "
                                  "copy can be verified without reading the original files"],
    }
    # the files hashed into rules_hash() (patchwarden/discovery/run.py): the detector proper
    rule_prefixes = ("patchwarden/analysis/", "patchwarden/properties/", "patchwarden/symbolic/", "patchwarden/replay/")
    rule_files = {f"patchwarden/discovery/{n}" for n in ("infer.py", "prioritize.py", "conclude.py", "run.py")}

    def in_rules(k: str) -> bool:
        return k in rule_files or (k.startswith(rule_prefixes) and k.count("/") == 2)

    role = {"patchwarden/bench/annotations.py": "evaluation-side reporting: root-cause annotation sheets",
            "patchwarden/cli.py": "command-line interface"}
    pf = {"schema": "patchwarden.post_freeze_changes/1", "frozen_at": fr["frozen_at"],
          "detector_unchanged": rules_frozen == rules_repo == fr["new"]["rules_hash"],
          "rules_hash_covers": sorted(rule_files) + [f"{x}*.py" for x in rule_prefixes],
          "changed_files": [{"file": f"src/{k}", "frozen_sha256": hashlib.sha256(F[k].read_bytes()).hexdigest(),
                             "repository_sha256": hashlib.sha256(Rp[k].read_bytes()).hexdigest(),
                             "role": role.get(k, "evaluation orchestration"), "in_rules_hash": in_rules(k),
                             "reasons": why.get(k, ["(no reason recorded)"])} for k in changed],
          "only_in_frozen": sorted(F.keys() - Rp.keys()), "only_in_repository": sorted(Rp.keys() - F.keys()),
          "only_in_repository_sha256": {k: hashlib.sha256(Rp[k].read_bytes()).hexdigest()
                                        for k in sorted(Rp.keys() - F.keys())},
          "only_in_repository_in_rules_hash": {k: in_rules(k) for k in sorted(Rp.keys() - F.keys())},
          "only_in_repository_reasons": {k: why.get(k, ["(no reason recorded)"]) for k in sorted(Rp.keys() - F.keys())},
          "diff": "results/phase3_1/frozen_vs_repo_diff.txt",
          "rule": "the frozen copy executed every new-framework run; it was never edited"}
    (R / "post_freeze_changes.json").write_text(json.dumps(pf, indent=1))
    # the full text diff, regenerated with the manifest so it always matches post_freeze_changes.json
    import difflib
    chunks = []
    for k in changed:
        chunks += difflib.unified_diff(F[k].read_text().splitlines(keepends=True),
                                       Rp[k].read_text().splitlines(keepends=True),
                                       f"frozen/src/{k}", f"src/{k}")
    for k in sorted(Rp.keys() - F.keys()):
        chunks += difflib.unified_diff([], Rp[k].read_text().splitlines(keepends=True),
                                       "/dev/null", f"src/{k} (new, orchestration only)")
    for k in sorted(F.keys() - Rp.keys()):
        chunks += difflib.unified_diff(F[k].read_text().splitlines(keepends=True), [],
                                       f"frozen/src/{k}", "/dev/null")
    (R / "frozen_vs_repo_diff.txt").write_text("".join(chunks))
    bad = [k for k, v in env["hash_verification"].items() if not v["ok"]]
    print("environment_manifest.json written; hash mismatches:", bad or "none", "| detector unchanged:",
          pf["detector_unchanged"], "| changed files:", [c["file"] for c in pf["changed_files"]])


if __name__ == "__main__":
    main()
