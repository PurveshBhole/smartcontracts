"""Build and verify the Phase 6.1 archive.

    python scripts/phase61_archive.py build          # patchwarden-phase6_1.zip
    python scripts/phase61_archive.py verify WORK    # extract into an empty WORK dir and check it there
    python scripts/phase61_archive.py check          # members changed since the verification

Phase 6.1 additions to the Phase 6 preparation contents: ``bench/phase6_1`` (materialization record, blind projection,
evaluation index, oracles with their tests, controls and freeze, screening) and ``results/phase6_1`` (oracle
validation, pilot rerun, review package and key, Ollama status, logs). The materialized inputs themselves
(``data/materialized``) are not shipped: ``scripts/phase61_materialize.py`` rebuilds and verifies them from the pinned
origins. The Phase 6 preparation archive's results are checked byte for byte, and ``verify`` also checks every oracle
against ``bench/phase6_1/oracles/FREEZE.json``.

The Phase 6 preparation notes follow.

``build`` packs the source, tests, docs, examples, scripts and benchmark files (``bench/phase6``: manifest, labels,
repair-only information, freeze record, the sGuard+ Dockerfile), every result file of the Phase 5 archive
(``patchwarden-phase5.zip``, which already carries every earlier phase; they must be byte-identical on disk), the Phase 5
verification record written after that archive, and the Phase 6 results (pilot records, raw tool outputs, patchwarden
discovery records, patches, verification records, obligation manifests, logs, the Ollama status), without build
workspaces, Foundry projects or caches. No third-party tool, binary, Docker image or proxy certificate is included.

``verify`` checks:

* the CRC of every member;
* that every ``results/`` member of the Phase 5, Phase 4.1, Phase 4 and Phase 3.1 archives is byte-identical in this
  archive (frozen artifacts preserved);
* that the frozen Phase 3.1 detector copy and the archive's source both still have the rules hash recorded at the
  Phase 3.1 freeze (the detection rules are unchanged);
* that the frozen Phase 6 benchmark files match ``bench/phase6/FREEZE.json``;
* the unit tests, and the Phase 5, Phase 5 finalization and Phase 6 unit tests separately, from the copy.

It writes ``results/phase6_1/zip_verification.json``.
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
R5 = ROOT / "results" / "phase5"
R6 = ROOT / "results" / "phase6"
R61 = ROOT / "results" / "phase6_1"
OUT = ROOT / "patchwarden-phase6_1.zip"
PREV = ROOT / "patchwarden-phase6-prep.zip"
REFS = [("phase6_prep", PREV), ("phase5", ROOT / "patchwarden-phase5.zip"), ("phase4_1", ROOT / "patchwarden-phase4_1.zip"), ("phase4", ROOT / "patchwarden-phase4.zip"),
        ("phase3_1", ROOT / "patchwarden-phase3_1.zip")]
TOP_FILES = ["pyproject.toml", "patchwarden.toml", "README.md", ".gitignore"]
TOP_DIRS = ["src", "tests", "examples", "properties", "controls", "docs", "scripts", "schemas", "bench"]
SKIP_PARTS = {"__pycache__", ".pytest_cache", "workspace", "workspaces", "out", "cache", "broadcast", "node_modules",
              "lib", "ws", "validation"}
KEEP_SUFFIXES = {".json", ".jsonl", ".log", ".diff", ".sol", ".md", ".txt", ".patch"}
NEVER = {".crt", ".pem", ".key"}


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
                                       for x in rel.parts) and p.suffix not in {".pyc", *NEVER}:
                files.append(rel)
    return files


def keep_p6(rel: Path) -> bool:
    """Phase 6 result files worth shipping: records, logs, raw tool outputs, patches. Derived Foundry/Halmos
    projects (validation, replay and discovery workspaces) are left out; their verdicts are in the JSON records."""
    dirs = rel.parts[:-1]
    if any(p in SKIP_PARTS for p in dirs) or rel.suffix in NEVER:
        return False
    if "replays" in dirs and rel.parent.name != "replays":
        return False
    return rel.suffix in KEEP_SUFFIXES and rel != Path("results/phase6_1/zip_verification.json")


def build() -> None:
    files = source_files()
    prev = [n for n in zipfile.ZipFile(PREV).namelist() if n.startswith("results/") and not n.endswith("/")]
    missing = [n for n in prev if not (ROOT / n).is_file()]
    if missing:
        sys.exit(f"{len(missing)} frozen result file(s) of {PREV.name} are missing on disk, e.g. {missing[:3]}")
    files += [Path(n) for n in sorted(prev)]
    if (R6 / "zip_verification.json").is_file():  # written after the Phase 6 preparation archive
        files.append((R6 / "zip_verification.json").relative_to(ROOT))
    for p in sorted(R61.rglob("*")) if R61.is_dir() else []:
        rel = p.relative_to(ROOT)
        if p.is_file() and keep_p6(rel):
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
        names = [n for n in z.namelist() if not n.endswith("/")]
        rep["integrity"] = {"members": len(names), "first_bad_member": bad, "ok": bad is None,
                            "no_certificates_or_keys": not any(Path(n).suffix in NEVER for n in names)}
        z.extractall(x)
    rep["member_sha256"] = tree(x)
    for key, ref in REFS:
        if not ref.is_file():
            rep[f"{key}_artifacts_preserved"] = {"reference": ref.name, "ok": None, "note": "reference archive absent"}
            continue
        with zipfile.ZipFile(ref) as z:
            prev = {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist()
                    if n.startswith("results/") and not n.endswith("/")}
        missing = sorted(n for n in prev if n not in rep["member_sha256"])
        changed = sorted(n for n in prev if n in rep["member_sha256"] and rep["member_sha256"][n] != prev[n])
        rep[f"{key}_artifacts_preserved"] = {"reference": ref.name, "reference_sha256": sha(ref), "members": len(prev),
                                             "missing": missing, "changed": changed, "ok": not missing and not changed}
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
    chk = subprocess.run([py, "-c", "import json,sys; from pathlib import Path; "
                                    "from patchwarden.bench.phase6.benchmark import sha_json; "
                                    "fz=json.loads(Path('bench/phase6/FREEZE.json').read_text()); "
                                    "bad=[r for r,h in fz['files'].items() if sha_json(json.loads(Path(r).read_text()))!=h]; "
                                    "print(json.dumps(bad))"], cwd=x, env=env, capture_output=True, text=True)
    bad = json.loads(chk.stdout.strip() or "null") if chk.returncode == 0 else None
    rep["phase6_benchmark_frozen"] = {"changed": bad, "ok": bad == [], "error": chk.stderr[-300:] or None}
    och = subprocess.run([py, "-c", "import json; from pathlib import Path; from patchwarden.bench.phase61 import oracle as O; "
                                    "fz=json.loads(Path('bench/phase6_1/oracles/FREEZE.json').read_text())['oracles']; "
                                    "print(json.dumps([c for c,h in fz.items() if O.oracle_sha(O.load_oracle("
                                    "Path('bench/phase6_1/oracles')/c))!=h]))"], cwd=x, env=env, capture_output=True,
                         text=True)
    obad = json.loads(och.stdout.strip() or "null") if och.returncode == 0 else None
    rep["phase6_1_oracles_frozen"] = {"changed": obad, "ok": obad == [], "error": och.stderr[-300:] or None}
    where = subprocess.run([py, "-c", "import patchwarden; print(patchwarden.__file__)"], cwd=x, env=env, capture_output=True,
                           text=True).stdout.strip()
    rep["import_location"] = {"from_copy": where.startswith(str(x / "src"))}
    for name, target in (("unit_tests", "tests/unit"), ("phase5_unit_tests", "tests/unit/test_phase5_*.py"),
                         ("phase5_finalization_unit_tests", "tests/unit/test_phase5f_*.py"),
                         ("phase6_unit_tests", "tests/unit/test_phase6_*.py"),
                         ("phase6_1_unit_tests", "tests/unit/test_phase61_*.py")):
        args = sorted(str(p.relative_to(x)) for p in x.glob(target)) if "*" in target else [target]
        t0 = time.time()
        ut = subprocess.run([py, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", *args], cwd=x, env=env,
                            capture_output=True, text=True)
        lines = [ln for ln in ut.stdout.strip().splitlines() if ln.strip()]
        rep[name] = {"command": f"PYTHONPATH=<copy>/src python -m pytest -q -rs {' '.join(args)}",
                     "exit_code": ut.returncode, "wall_s": round(time.time() - t0, 1),
                     "summary": lines[-1].strip("= ") if lines else None,
                     "skips": [ln.replace(str(x), "<copy>") for ln in lines if ln.startswith("SKIPPED")]}
    R61.mkdir(parents=True, exist_ok=True)
    (R61 / "zip_verification.json").write_text(json.dumps(rep, indent=1))
    print(json.dumps({k: v for k, v in rep.items() if k != "member_sha256"}, indent=1))


def check() -> None:
    rep = json.loads((R61 / "zip_verification.json").read_text())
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
        verify(Path(sys.argv[2]) if len(sys.argv) > 2 else Path(tempfile.mkdtemp(prefix="patchwarden-p61-zipcheck-")))
    elif cmd == "check":
        check()
    else:
        sys.exit(__doc__)
