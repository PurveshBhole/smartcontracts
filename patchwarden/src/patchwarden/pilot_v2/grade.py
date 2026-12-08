"""Grading with the sb-heists evaluator (hidden from every arm).

A patch is REPAIRED when it compiles, every exploit test of its contract fails (the attack no longer works) and
every functional check passes. The evaluator runs on a separate clone of sb-heists at the pinned revision; it copies
the patch over the dataset contract, runs that contract's Hardhat tests and restores the original.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from patchwarden.pilot_v2.cases import Case, main_contract


def grade(case: Case, patch_file: Path, grader_root: Path, evalenv_python: Path, out_dir: Path,
          timeout_s: float = 900) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    work = out_dir / "evaluator"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    # the evaluator reads scripts/test-results.json after the run: a file left by an earlier run would be read as
    # this patch's result if the patched run fails before writing its own, so it is removed first
    stale = grader_root / "smartbugs-curated" / "0.4.x" / "scripts" / "test-results.json"
    stale.unlink(missing_ok=True)
    t0 = time.monotonic()
    p = subprocess.run([str(evalenv_python), "src/main.py", "--format", "solidity", "--patch", str(patch_file.resolve()),
                        "--contract-file", case.path, "--main-contract", main_contract(case), "--output", str(work)],
                       cwd=grader_root / "evaluator", capture_output=True, text=True, timeout=timeout_s,
                       env={**os.environ, "PYTHONPATH": str(grader_root / "evaluator" / "src")})
    rec = {"case": case.key, "patch": str(patch_file), "exit_code": p.returncode, "wall_s": round(time.monotonic() - t0, 1),
           "stdout_tail": p.stdout[-1500:], "stderr_tail": p.stderr[-1500:]}
    results = sorted(work.rglob("test-results.json"))
    if not results:
        err = "\n".join(x.read_text(errors="replace")[-1500:] for x in work.rglob("hardhat_error.txt"))
        rec.update(status="NOT_COMPILED" if ("Error HH600" in err or "CompilerError" in err or "ParserError" in err
                                              or "TypeError" in err or "DeclarationError" in err) else "GRADER_ERROR",
                   repaired=False, hardhat_error_tail=err[-1500:])
        return rec
    r = json.loads(results[-1].read_text())
    # sb-heists' reporter lists exploit tests in passedResults/failedResults; functional checks appear only as counts
    # (passedFunctionalCheck, failedFunctionalCheck) plus failedFunctionalCheckResults
    exploits = [dict(t, state="passed") for t in r.get("passedResults") or []] + \
               [dict(t, state="failed") for t in r.get("failedResults") or []]
    exploits = [t for t in exploits if t.get("contractFile") == case.path]
    blocked = sum(1 for t in exploits if t["state"] == "failed")
    f_pass, f_fail = int(r.get("passedFunctionalCheck") or 0), int(r.get("failedFunctionalCheck") or 0)
    rec.update(status="GRADED", exploit_tests=len(exploits), exploits_blocked=blocked,
               functional_checks=f_pass + f_fail, functional_kept=f_pass,
               repaired=bool(exploits) and blocked == len(exploits) and f_pass >= 1 and f_fail == 0,
               tests=[{"title": t.get("title"), "state": t["state"], "error": str(t.get("error") or "")[:200]}
                      for t in exploits],
               failed_functional=[{"title": t.get("title"), "error": str(t.get("error") or "")[:300]}
                                  for t in r.get("failedFunctionalCheckResults") or []])
    return rec
