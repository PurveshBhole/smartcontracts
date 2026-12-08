"""Build and verify the Phase 5 archive.

    python scripts/phase5_archive.py build          # patchwarden-phase5.zip
    python scripts/phase5_archive.py verify WORK    # extract into an empty WORK dir and check it there
    python scripts/phase5_archive.py check          # members changed since the verification

``build`` packs the source, tests, docs, examples, scripts and benchmark sources, every result file of the Phase 4.1
archive (``patchwarden-phase4_1.zip``, which already carries Phase 4, Phase 3.1 and all earlier phases; they must be
byte-identical on disk), the Phase 4.1 verification record written after that archive, and the Phase 5 results
(verification records, reports, logs, patched sources), without build workspaces, Foundry projects or caches.

``verify`` checks:

* the CRC of every member;
* that every ``results/`` member of the Phase 4.1, Phase 4 and Phase 3.1 archives is byte-identical in this archive
  (frozen artifacts preserved);
* that the frozen Phase 3.1 detector copy and the archive's source both still have the rules hash recorded at the
  Phase 3.1 freeze (the detection rules are unchanged);
* the unit tests, and the Phase 4, Phase 4.1, Phase 5 and Phase 5 finalization unit tests separately, from the copy.

It writes ``results/phase5/zip_verification.json``.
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
R4 = ROOT / "results" / "phase4"
R41 = ROOT / "results" / "phase4_1"
R5 = ROOT / "results" / "phase5"
OUT = ROOT / "patchwarden-phase5.zip"
PREV = ROOT / "patchwarden-phase4_1.zip"
PREV4 = ROOT / "patchwarden-phase4.zip"
PREV31 = ROOT / "patchwarden-phase3_1.zip"
TOP_FILES = ["pyproject.toml", "patchwarden.toml", "README.md", ".gitignore"]
TOP_DIRS = ["src", "tests", "examples", "properties", "controls", "docs", "scripts", "schemas", "bench"]
SKIP_PARTS = {"__pycache__", ".pytest_cache", "workspace", "out", "cache", "broadcast", "node_modules", "lib", "ws"}
P4_SUFFIXES = {".json", ".jsonl", ".log", ".diff", ".sol", ".md", ".txt"}


def sha(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def tree(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): sha(p) for p in sorted(root.rglob("*")) if p.is_file()}


def source_files() -> list[Path]:
    files = [Path(f) for f in TOP_FILES if (ROOT / f).is_file()]
    for d in TOP_DIRS:
        for p in sorted((ROOT / d).rglob("*")):
            rel = p.relative_to(ROOT)
            if p.is_file() and not any(x in {"__pycache__", ".pytest_cache"} or x.endswith(".egg-info")
                                       for x in rel.parts) and p.suffix != ".pyc":
                files.append(rel)
    return files


def keep_p4(rel: Path) -> bool:  # also used for results/phase4_1 (same layout)
    """Phase 4 result files worth shipping: JSON records, logs, diffs, patched sources and test files. Foundry/Halmos
    projects that validation and replay create (``attempts/NN/validation/``, a run's ``original/`` analysis task,
    ``replays/<candidate>/attempt*/`` projects, discovery workspaces) are derived and left out; their verdicts are in
    ``validation.json``, ``replays/*.json`` and ``discovery.json``."""
    parts = rel.parts[2:]  # below results/phase4
    dirs = parts[:-1]
    if any(p in SKIP_PARTS for p in dirs):
        return False
    if "validation" in dirs:
        return False
    if "original" in dirs and "runs" in dirs:
        return False
    if "replays" in dirs and rel.parent.name != "replays":
        return False
    return rel.suffix in P4_SUFFIXES


def build() -> None:
    files = source_files()
    prev = [n for n in zipfile.ZipFile(PREV).namelist() if n.startswith("results/") and not n.endswith("/")]
    files += [Path(n) for n in sorted(prev) if (ROOT / n).is_file()]
    for base in (R41, R5):  # the Phase 4.1 record written after its archive, and Phase 5
        if base.is_dir():
            for p in sorted(base.rglob("*")):
                rel = p.relative_to(ROOT)
                # Phase 5 also ships the blinded package's diff.patch items (Phase 4.1 selection unchanged)
                keep = keep_p4(rel) or (base == R5 and rel.suffix == ".patch" and "blinded_package" in rel.parts)
                if p.is_file() and keep and p != R5 / "zip_verification.json":  # it describes this archive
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
    print(f"{OUT.name}: {len(uniq)} files, {total / 1e6:.1f} MB uncompressed, {OUT.stat().st_size / 1e6:.1f} MB zipped, "
          f"sha256 {sha(OUT)}")
    c = Counter("/".join(f.parts[:2]) if f.parts[0] == "results" else f.parts[0] for f in uniq)
    for k, v in sorted(c.items()):
        print(f"  {v:5d} {k}")


def verify(work: Path) -> None:
    py = sys.executable
    if work.exists() and any(work.iterdir()):
        sys.exit(f"{work} is not empty; pass a new or empty directory")
    x = work / "x"
    x.mkdir(parents=True)
    rep: dict = {"schema": "patchwarden.zip_verification/1", "zip": OUT.name, "zip_sha256": sha(OUT),
                 "verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    with zipfile.ZipFile(OUT) as z:
        bad = z.testzip()
        rep["integrity"] = {"members": len([n for n in z.namelist() if not n.endswith("/")]), "first_bad_member": bad,
                            "ok": bad is None}
        z.extractall(x)
    rep["member_sha256"] = tree(x)
    for key, ref in (("phase4_1_artifacts_preserved", PREV), ("phase4_artifacts_preserved", PREV4),
                     ("phase3_1_artifacts_preserved", PREV31)):
        with zipfile.ZipFile(ref) as z:
            prev = {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist()
                    if n.startswith("results/") and not n.endswith("/")}
        missing = sorted(n for n in prev if n not in rep["member_sha256"])
        changed = sorted(n for n in prev if n in rep["member_sha256"] and rep["member_sha256"][n] != prev[n])
        rep[key] = {"reference": ref.name, "reference_sha256": sha(ref), "members": len(prev), "missing": missing,
                    "changed": changed, "ok": not missing and not changed}
    env = {**os.environ, "PYTHONPATH": str(x / "src"), "PYTHONDONTWRITEBYTECODE": "1",
           "PATH": "/root/.foundry/bin:" + os.environ.get("PATH", "/usr/bin:/bin")}
    fr = json.loads((x / "results" / "phase3_1" / "freeze_record.json").read_text())
    rh = subprocess.run([py, "-c", "from patchwarden.discovery.run import rules_hash; print(rules_hash())"], cwd=work,
                        env={**env, "PYTHONPATH": str(x / "results" / "phase3_1" / "frozen" / "src")},
                        capture_output=True, text=True).stdout.strip()
    rh_src = subprocess.run([py, "-c", "from patchwarden.discovery.run import rules_hash; print(rules_hash())"], cwd=work,
                            env=env, capture_output=True, text=True).stdout.strip()
    rep["rules_hash"] = {"frozen_phase3_1_copy": rh, "archive_src": rh_src, "recorded_at_phase3_1_freeze":
                         fr["new"]["rules_hash"], "ok": rh == rh_src == fr["new"]["rules_hash"]}
    where = subprocess.run([py, "-c", "import patchwarden; print(patchwarden.__file__)"], cwd=x, env=env, capture_output=True,
                           text=True).stdout.strip()
    rep["import_location"] = {"from_copy": where.startswith(str(x / "src"))}
    for name, target in (("unit_tests", "tests/unit"), ("phase4_unit_tests", "tests/unit/test_phase4_*.py"),
                         ("phase4_1_unit_tests", "tests/unit/test_phase41_*.py"),
                         ("phase5_unit_tests", "tests/unit/test_phase5_*.py"),
                         ("phase5_finalization_unit_tests", "tests/unit/test_phase5f_*.py")):
        args = sorted(str(p.relative_to(x)) for p in x.glob(target)) if "*" in target else [target]
        t0 = time.time()
        ut = subprocess.run([py, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", *args], cwd=x, env=env,
                            capture_output=True, text=True)
        lines = [ln for ln in ut.stdout.strip().splitlines() if ln.strip()]
        rep[name] = {"command": f"PYTHONPATH=<copy>/src python -m pytest -q -rs {' '.join(args)}",
                     "exit_code": ut.returncode, "wall_s": round(time.time() - t0, 1),
                     "summary": lines[-1].strip("= ") if lines else None,
                     "skips": [ln.replace(str(x), "<copy>") for ln in lines if ln.startswith("SKIPPED")]}
    R5.mkdir(parents=True, exist_ok=True)
    (R5 / "zip_verification.json").write_text(json.dumps(rep, indent=1))
    print(json.dumps({k: v for k, v in rep.items() if k != "member_sha256"}, indent=1))


def check() -> None:
    rep = json.loads((R5 / "zip_verification.json").read_text())
    ver = rep["member_sha256"]
    with zipfile.ZipFile(OUT) as z:
        cur = {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if not n.endswith("/")}
    print(json.dumps({"archive_sha256": sha(OUT), "verified_archive_sha256": rep["zip_sha256"], "members": len(cur),
                      "added_since_verification": sorted(set(cur) - set(ver)),
                      "removed_since_verification": sorted(set(ver) - set(cur)),
                      "changed_since_verification": sorted(k for k in cur if k in ver and cur[k] != ver[k])}, indent=1))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "build"
    if cmd == "build":
        build()
    elif cmd == "verify":
        verify(Path(sys.argv[2]) if len(sys.argv) > 2 else Path(tempfile.mkdtemp(prefix="patchwarden-p5-zipcheck-")))
    elif cmd == "check":
        check()
    else:
        sys.exit(__doc__)
