"""Build patchwarden-business.zip: everything needed to install patchwarden and run the business-logic benchmark adapters
(and the earlier patchwarden v2 repair pilot).

    python scripts/business_bench_archive.py      # writes patchwarden-business.zip in the repository root

Contents (under a top-level ``patchwarden/`` folder): the code, tests, scripts, docs, bench files (pre-registration,
cases, protocol addendum, Docker recipes), vendored Solidity libraries, and ``results/pilot_v2``. Not included:
datasets (cloned at pinned revisions, see docs/PILOT_V2_RUNBOOK.md), virtual environments, caches, git metadata,
other phases' results, and any proxy CA bundle or environment file.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "patchwarden-business.zip"
TOP_FILES = ["README.md", "pyproject.toml", "patchwarden.toml", ".gitignore", "results/phase3_1/freeze_record.json"]
DIRS = ["src", "tests", "scripts", "docs", "bench", "examples", "controls", "properties", "schemas", "vendor", "integrations",
        "results/pilot_v2", "results/pilot_v2_hard", "results/phase6_1", "results/business_evmbench_local",
        "results/acfix"]
SKIP_PARTS = {"__pycache__", ".pytest_cache", ".ruff_cache", ".git", "node_modules", ".venv"}
SKIP_NAMES = {"proxy-ca.crt", "pilot.env", ".env"}


def files() -> list[Path]:
    out = [ROOT / f for f in TOP_FILES if (ROOT / f).is_file()]
    for d in DIRS:
        for p in sorted((ROOT / d).rglob("*")):
            rel = p.relative_to(ROOT)
            if not p.is_file() or p.is_symlink() or SKIP_PARTS & set(rel.parts) or p.name in SKIP_NAMES \
                    or p.suffix in (".pyc", ".zip"):
                continue
            out.append(p)
    return out


def main() -> int:
    chosen = files()
    for p in chosen:
        if p.suffix in (".crt", ".pem", ".key"):
            sys.exit(f"refusing to archive a certificate or key file: {p.relative_to(ROOT)}")
    manifest = {"schema": "patchwarden.archive_manifest/1", "archive": OUT.name,
                "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "files": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in chosen}}
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in chosen:
            z.write(p, f"patchwarden/{p.relative_to(ROOT)}")
        z.writestr("patchwarden/ARCHIVE_MANIFEST.json", json.dumps(manifest, indent=1) + "\n")
    print(f"{OUT.name}: {len(chosen)} files, {OUT.stat().st_size / 1e6:.1f} MB, "
          f"sha256 {hashlib.sha256(OUT.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
