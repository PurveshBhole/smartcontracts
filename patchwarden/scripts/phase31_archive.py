"""Build and verify the Phase 3.1 archive (Phase 3.1 audit).

    python scripts/phase31_archive.py changes        # results/phase3_1/files_changed_placeholder.md
    python scripts/phase31_archive.py build          # patchwarden-phase3_1.zip
    python scripts/phase31_archive.py verify [WORK]  # extract into WORK, test, re-run the audit there
    python scripts/phase31_archive.py check          # compare the archive with the verified members

* ``changes`` compares the source tree with ``patchwarden-phase3.zip`` by content hash.
* ``build`` packs the source, tests, docs, examples, benchmark sources, every earlier phase's result files
  (the ones shipped in ``patchwarden-phase3.zip``) and the Phase 3.1 result JSON and logs. It leaves out build
  workspaces, Foundry replay projects and caches, and the dataset-derived task sources (``data/``).
* ``verify`` extracts the archive into an empty directory and checks it there:
  * the CRC of every member;
  * the unit tests, importing the copy's ``src/``;
  * the freeze record's hashes (frozen source tree, configuration, benchmark manifest and labels, held-out
    sources) and the rules hash of the frozen copy and of ``src/``, recomputed from the archive alone;
  * ``bench31 audit`` re-run inside the copy with ``patchwarden_RESOLVE_ROOT``, so that every recorded
    reference is read from the copy, with each regenerated derived artifact compared with the shipped one;
  * the export manifest.

  It writes ``results/phase3_1/zip_verification.json``.
* ``check`` lists the members of the current archive whose content differs from the verified one. After a
  rebuild that adds the verification record, these should be the record itself and the documents that
  quote it.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "results" / "phase3_1"
OUT = ROOT / "patchwarden-phase3_1.zip"
PREV = ROOT / "patchwarden-phase3.zip"
TOP_FILES = ["pyproject.toml", "patchwarden.toml", "README.md", ".gitignore"]
TOP_DIRS = ["src", "tests", "examples", "properties", "controls", "docs", "scripts", "schemas", "bench"]
SKIP_PARTS = {"__pycache__", ".pytest_cache", "workspace", "out", "cache", "broadcast", "node_modules"}
RUN_FILES = {"discovery.json", "candidates.json", "ranking.json", "sdg.json", "run.log.jsonl", "exploration.json"}
P31_TOP = {"freeze_record.json", "phase31_evaluation.json", "phase31_evaluation_adjudicated.json",
           "adjudication_decisions.json", "progress.json", "eval.log", "ablation.log", "ablation31.json",
           "pytest_full_run.log", "manifest.json", "labels.json", "build_summary.json", "patchwarden.toml",
           "frozen_vs_repo_diff.txt", "completeness.json", "phase31_metrics.json", "environment_manifest.json",
           "post_freeze_changes.json", "disclosures.json", "export_manifest.json", "ablation_tail.log",
           "files_changed_placeholder.md", "tests_placeholder.md", "zip_verification.json"}
STRATEGY_DIRS = {"semantic", "semantic_cost", "semantic_no_sdg", "deterministic", "random", "coverage"}
DERIVED = ["completeness.json", "phase31_evaluation.json", "phase31_evaluation_adjudicated.json",
           "phase31_metrics.json", "export/export_manifest.json"]


def sha(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def tree(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): sha(p) for p in sorted(root.rglob("*")) if p.is_file()}


def source_files() -> list[Path]:
    files = [Path(f) for f in TOP_FILES if (ROOT / f).is_file()]
    for d in TOP_DIRS:
        for p in sorted((ROOT / d).rglob("*")):
            rel = p.relative_to(ROOT)
            if p.is_file() and not any(x in SKIP_PARTS or x.endswith(".egg-info") for x in rel.parts) \
                    and p.suffix != ".pyc":
                files.append(rel)
    return files


def keep_p31(rel: Path) -> bool:
    parts = rel.parts
    if any(p in SKIP_PARTS for p in parts):
        return False
    if "old_src" in parts:  # identical to patchwarden-phase3.zip src/ (tree hash in freeze_record.json)
        return False
    if "frozen" in parts and "src" in parts:  # the evaluated copy of the implementation: its sources
        return rel.suffix == ".py"
    name, parent = rel.name, rel.parent.name
    if "ablation" in parts and "runs" in parts:  # discovery outputs and the run markers that locate them
        return name in ("discovery.json", "exploration.json") or (parent in STRATEGY_DIRS and name.endswith(".path"))
    if name in RUN_FILES or name in P31_TOP:
        return True
    if parent in ("results", "replays", "witnesses", "adjudication", "codemaps", "records") and name.endswith(".json"):
        return True
    if parent == "annotations" and name.endswith((".json", ".md")):
        return True
    return parent in ("new_runs", "old_runs") and name.endswith(".path")


# ---------------------------------------------------------------------------------------------
def changes() -> None:
    z = zipfile.ZipFile(PREV)
    old = {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist()
           if not n.endswith("/") and not n.startswith("results/")}
    cur = {f.as_posix(): sha(ROOT / f) for f in source_files()}
    new = sorted(set(cur) - set(old))
    mod = sorted(k for k in set(cur) & set(old) if cur[k] != old[k])
    rem = sorted(set(old) - set(cur))
    new_src = [f for f in new if f.startswith("src/")]
    mod_src = [f for f in mod if f.startswith("src/") or f in ("patchwarden.toml", "pyproject.toml")]
    new_tests = [f for f in new if f.startswith("tests/")]
    held = [f for f in new if f.startswith("bench/heldout31/sources/")]
    other_new = [f for f in new if f not in new_src + new_tests + held]
    other_mod = [f for f in mod if f not in mod_src]
    tests_touched = [f for f in mod + rem if f.startswith("tests/")]
    q = lambda xs: ", ".join(f"`{x}`" for x in xs) or "none"  # noqa: E731
    L = [f"Computed by content hash against `{PREV.name}` (`scripts/phase31_archive.py changes`): "
         f"**{len(new)} new files, {len(mod)} modified, {len(rem)} removed**.", "",
         f"* **New source** ({len(new_src)}): {q(new_src)}.",
         f"* **Modified source and configuration** ({len(mod_src)}): {q(mod_src)}.",
         f"* **New tests** ({len(new_tests)}): {q(new_tests)}.",
         f"* **Benchmark, examples, docs and scripts:** {len(held)} held-out sources under "
         f"`bench/heldout31/sources/`; {q(other_new)}.",
         f"* **Other modified files:** {q(other_mod)}." + (f" **Removed:** {q(rem)}." if rem else ""), "",
         ("No Phase 1–3 test was deleted or changed in this phase." if not tests_touched else
          f"Phase 1–3 tests changed or removed: {q(tests_touched)}.")
         + " The post-freeze subset of these changes is evaluation-side only (orchestration, annotation "
           "reporting and CLI; none is hashed into the detector's rules hash). It is listed in "
           "`results/phase3_1/post_freeze_changes.json`."]
    (R / "files_changed_placeholder.md").write_text("\n".join(L) + "\n")
    print(L[0])


def build() -> None:
    files = source_files()
    prev = [n for n in zipfile.ZipFile(PREV).namelist() if n.startswith("results/") and not n.endswith("/")]
    files += [Path(n) for n in sorted(prev) if (ROOT / n).is_file()]
    for p in sorted(R.rglob("*")):
        rel = p.relative_to(ROOT)
        if p.is_file() and keep_p31(rel):
            files.append(rel)
    seen, uniq = set(), []
    for f in files:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    tmp = OUT.with_suffix(".zip.tmp")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in uniq:
            z.write(ROOT / rel, rel.as_posix())
    tmp.replace(OUT)
    total = sum((ROOT / f).stat().st_size for f in uniq)
    print(f"{OUT.name}: {len(uniq)} files, {total / 1e6:.1f} MB uncompressed, {OUT.stat().st_size / 1e6:.1f} MB "
          f"zipped, sha256 {sha(OUT)}")
    c = Counter("/".join(f.parts[:3]) if f.parts[0] == "results" else f.parts[0] for f in uniq)
    for k, v in sorted(c.items()):
        print(f"  {v:5d} {k}")


def verify(work: Path) -> None:
    py = sys.executable
    if work.exists() and any(work.iterdir()):
        sys.exit(f"{work} is not empty; pass a new or empty directory")
    x = work / "x"
    x.mkdir(parents=True)
    rep: dict = {"schema": "patchwarden.zip_verification/1", "zip": OUT.name, "zip_sha256": sha(OUT),
                 "verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 "note": "this record is added to the archive after the verification, so the archive that carries "
                         "it differs from the verified one; `phase31_archive.py check` lists the differing members"}
    with zipfile.ZipFile(OUT) as z:
        bad = z.testzip()
        rep["integrity"] = {"members": len([n for n in z.namelist() if not n.endswith("/")]),
                            "first_bad_member": bad, "ok": bad is None}
        z.extractall(x)
    rep["member_sha256"] = tree(x)
    env = {**os.environ, "PYTHONPATH": str(x / "src"), "PYTHONDONTWRITEBYTECODE": "1",
           "PATH": "/root/.foundry/bin:" + os.environ.get("PATH", "/usr/bin:/bin")}
    env.pop("patchwarden_RESOLVE_ROOT", None)
    where = subprocess.run([py, "-c", "import patchwarden; print(patchwarden.__file__)"], cwd=x, env=env,
                           capture_output=True, text=True).stdout.strip()
    rep["import_location"] = {"patchwarden.__file__": where.replace(str(x), "<copy>"),
                              "from_copy": where.startswith(str(x / "src"))}
    t0 = time.time()
    ut = subprocess.run([py, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", "tests/unit"], cwd=x, env=env,
                        capture_output=True, text=True)
    lines = [ln for ln in ut.stdout.strip().splitlines() if ln.strip()]
    rep["unit_tests"] = {"command": "PYTHONPATH=<copy>/src python -m pytest -q -rs -p no:cacheprovider tests/unit",
                         "exit_code": ut.returncode, "wall_s": round(time.time() - t0, 1),
                         "summary": lines[-1].strip("= ") if lines else None,
                         "skips": [ln.replace(str(x), "<copy>") for ln in lines if ln.startswith("SKIPPED")]}
    # the freeze record's hashes and the rules hash, recomputed from the archive alone
    RX = x / "results" / "phase3_1"
    fr = json.loads((RX / "freeze_record.json").read_text())

    def tree_hash(root: Path, pattern: str = "*.py") -> str:  # the algorithm of evaluate_phase31._tree_hash
        h = hashlib.sha256()
        for f in sorted(Path(root).rglob(pattern)):
            if "__pycache__" not in f.parts:
                h.update(f.relative_to(root).as_posix().encode())
                h.update(f.read_bytes())
        return h.hexdigest()

    checks = {"frozen_src_tree": (tree_hash(RX / "frozen" / "src"), fr["new"]["src_tree_sha256"]),
              "frozen_config_copy": (sha(RX / "frozen" / "patchwarden.toml"), fr["new"]["config_sha256"]),
              "repository_config": (sha(x / "patchwarden.toml"), fr["new"]["config_sha256"]),
              "benchmark_manifest": (sha(RX / "benchmark" / "manifest.json"), fr["benchmark"]["manifest_sha256"]),
              "benchmark_labels": (sha(RX / "benchmark" / "labels.json"), fr["benchmark"]["labels_sha256"]),
              "heldout_sources": (tree_hash(x / "bench" / "heldout31", "*.sol"),
                                  fr["benchmark"]["heldout_sources_sha256"])}
    rep["freeze_hashes_from_archive"] = {k: {"ok": a == b, "recomputed": a} for k, (a, b) in checks.items()}
    rules = {}
    for name, path in (("frozen_copy", RX / "frozen" / "src"), ("archive_src", x / "src")):
        out = subprocess.run([py, "-c", "from patchwarden.discovery.run import rules_hash; print(rules_hash())"],
                             cwd=work, env={**env, "PYTHONPATH": str(path)}, capture_output=True, text=True)
        rules[name] = out.stdout.strip()
    rep["rules_hash_from_archive"] = {**rules, "recorded_at_freeze": fr["new"]["rules_hash"],
                                      "ok": all(v == fr["new"]["rules_hash"] for v in rules.values())}
    rep["not_in_archive"] = {"old_src": "the prior implementation's source is patchwarden-phase3.zip src/ "
                                        "(tree hash in freeze_record.json); it is not repeated here",
                             "data": "dataset-derived task sources (re-create with `patchwarden ingest`)",
                             "workspaces": "build workspaces, Foundry replay projects and caches"}
    # portability: regenerate the derived artifacts inside the copy, reading results only from the copy
    shipped = tree(RX)
    renv = {**env, "patchwarden_RESOLVE_ROOT": str(x)}
    t0 = time.time()
    au = subprocess.run([py, "-m", "patchwarden", "bench31", "audit"], cwd=x, env=renv, capture_output=True, text=True)
    try:
        res = json.loads(au.stdout[au.stdout.index("{"):])
    except ValueError:
        res = None
    rep["audit_rerun"] = {
        "command": "patchwarden_RESOLVE_ROOT=<copy> PYTHONPATH=<copy>/src python -m patchwarden bench31 audit",
        "exit_code": au.returncode, "wall_s": round(time.time() - t0, 1),
        "stderr_tail": [ln.replace(str(x), "<copy>") for ln in au.stderr.strip().splitlines()[-5:]],
        "result": json.loads(json.dumps(res).replace(str(x), "<copy>")) if res else None}
    after = tree(RX)
    changed = sorted(k for k in shipped if k in after and after[k] != shipped[k])
    groups = Counter(k.split("/")[0] for k in changed)
    ann_extra = []
    with zipfile.ZipFile(OUT) as z:
        for k in (c for c in changed if c.startswith("annotations/") and c.endswith(".json")):
            def strip(v):  # the copy has no task sources, so source excerpts ("code") are empty there
                if isinstance(v, dict):
                    return {kk: strip(vv) for kk, vv in v.items() if kk != "code"}
                return [strip(vv) for vv in v] if isinstance(v, list) else v
            if strip(json.loads((RX / k).read_text())) != strip(json.loads(z.read(f"results/phase3_1/{k}"))):
                ann_extra.append(k)
    md_changed = [k for k in changed if k.startswith("annotations/") and k.endswith(".md")]
    rep["portability"] = {
        "rule": "patchwarden_RESOLVE_ROOT re-roots every recorded absolute reference into the copy; no result is "
                "read from outside the copy",
        "derived_identical": {k: (k in after and after.get(k) == shipped.get(k)) for k in DERIVED},
        "files_changed_by_rerun": dict(sorted(groups.items())),
        "files_added": sorted(set(after) - set(shipped))[:20], "files_removed": sorted(set(shipped) - set(after))[:20],
        "annotation_sheets_changed": {"json": len([k for k in changed if k.startswith("annotations/")
                                                   and k.endswith(".json")]), "md": len(md_changed)},
        "annotation_json_differences_beyond_source_excerpts": ann_extra,
        "explanation": "data/ (dataset-derived task sources) is not shipped, so annotation sheets regenerated in "
                       "the copy carry no source excerpts; every other field must match"}
    ev = subprocess.run([py, "-c", "import json; from pathlib import Path; from patchwarden.bench.audit31 import "
                         "verify_export; print(json.dumps(verify_export(Path('results/phase3_1'))))"],
                        cwd=x, env=renv, capture_output=True, text=True)
    rep["export_verification_in_copy"] = json.loads(ev.stdout) if ev.returncode == 0 else {"error": ev.stderr[-800:]}
    (R / "zip_verification.json").write_text(json.dumps(rep, indent=1))
    show = {k: v for k, v in rep.items() if k not in ("member_sha256", "audit_rerun")}
    show["audit_rerun"] = {k: v for k, v in rep["audit_rerun"].items() if k != "result"}
    print(json.dumps(show, indent=1))


def check() -> None:
    rep = json.loads((R / "zip_verification.json").read_text())
    ver = rep["member_sha256"]
    with zipfile.ZipFile(OUT) as z:
        cur = {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if not n.endswith("/")}
    diff = sorted(k for k in cur if k in ver and cur[k] != ver[k])
    print(json.dumps({"archive_sha256": sha(OUT), "verified_archive_sha256": rep["zip_sha256"],
                      "members": len(cur), "verified_members": len(ver),
                      "added_since_verification": sorted(set(cur) - set(ver)),
                      "removed_since_verification": sorted(set(ver) - set(cur)),
                      "changed_since_verification": diff}, indent=1))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "build"
    if cmd == "changes":
        changes()
    elif cmd == "build":
        build()
    elif cmd == "verify":
        verify(Path(sys.argv[2]) if len(sys.argv) > 2 else Path(tempfile.mkdtemp(prefix="patchwarden-zipcheck-")))
    elif cmd == "check":
        check()
    else:
        sys.exit(__doc__)
