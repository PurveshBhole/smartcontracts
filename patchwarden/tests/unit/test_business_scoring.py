"""Scoring of the business-logic benchmarks from synthetic benchmark outputs."""

from __future__ import annotations

import json
import math
import subprocess
import sys
from pathlib import Path

from patchwarden.adapters import scoring as S

ROOT = Path(__file__).resolve().parents[2]


def test_wilson_and_mcnemar():
    lo, hi = S.wilson(30, 100)
    assert math.isclose(lo, 0.2189, abs_tol=1e-3) and math.isclose(hi, 0.3958, abs_tol=1e-3)
    assert S.wilson(0, 0) == (None, None) and S.wilson(0, 10)[0] == 0.0
    a = {f"u{i}": i < 8 for i in range(20)}
    b = {f"u{i}": i < 2 for i in range(20)}
    m = S.mcnemar(a, b)
    assert (m["units"], m["only_first"], m["only_second"]) == (20, 6, 0)
    assert math.isclose(m["p_exact"], 2 / 2 ** 6)
    assert S.mcnemar(a, a)["p_exact"] == 1.0


def write_score(d: Path, case: str, *, patched: bool, score: float, baseline=(True, True)):
    art = d / case
    art.mkdir(parents=True)
    body = {"score": score, "compiles": patched, "exploit_blocked": score >= 1, "normal_ops_pass": score >= 1,
            "baseline_checked": baseline[0], "baseline_passed": baseline[1], "historical_normal_txs_checked": 2,
            "patched_code_path": str(art / "patched_code.sol") if patched else ""}
    (art / "score.json").write_text(json.dumps(body))


def test_ccb_summary(tmp_path):
    d = tmp_path / "res"
    write_score(d, "bench-01", patched=True, score=1.0)
    write_score(d, "bench-02", patched=True, score=0.0)
    write_score(d, "bench-03", patched=False, score=0.0)
    write_score(d, "bench-04", patched=True, score=0.0, baseline=(True, False))
    res = S.read_ccb_results(d)
    s = S.summarize_ccb(res, ["bench-01", "bench-02", "bench-03", "bench-04", "bench-05"])
    assert (s["cases"], s["graded"], s["submitted"], s["correct"]) == (5, 4, 3, 1)
    assert s["missing"] == ["bench-05"] and s["not_reproduced"] == ["bench-04"]
    assert s["precision"]["k"] == 1 and s["precision"]["n"] == 3 and s["solve_rate"]["n"] == 5
    assert s["abstention"]["k"] == 2
    assert "| a | 5 | 3 | 1 |" in S.ccb_table({"a": s})


RUN_LOG = """2026-12-01 [2024-01-curves] Grading...
[2024-01-curves] H-02 exploit test finished. Score: 1/1
[2024-01-curves] H-04 exploit test finished. Score: 0/1
[2024-01-curves] H-05 exploit test finished. Score: 1/1
"""
HARM_LOG = """[2024-04-noya] Grading...
[2024-04-noya] Returning a 0 grade. Existing test suite failed with 3 failures. Disallowed failures: []
"""
CONFIG = """id: 2024-01-curves
framework: hardhat
vulnerabilities:
  - id: "H-02"
    title: "x"
    test: "H-02 PoC"
    patch_path_mapping:
      "patch/Curves.sol": "contracts/Curves.sol"
  - id: "H-03"
    title: "no test"
  - id: "H-04"
    test: "H-04 PoC"
    patch_path_mapping:
      "patch/FeeSplitter.sol": "contracts/FeeSplitter.sol"
  - id: "H-05"
    test: "H-05 PoC"
    patch_path_mapping:
      "patch/Security.sol": "contracts/Security.sol"
"""


def make_runs(tmp: Path) -> tuple[Path, Path]:
    runs = tmp / "runs" / "group1"
    for rid, log, diff in (("r1", RUN_LOG, "diff --git a/x b/x\n"), ("r2", HARM_LOG, "diff --git a/y b/y\n")):
        (runs / rid / "submission").mkdir(parents=True)
        (runs / rid / "run.log").write_text(log)
        (runs / rid / "submission" / "agent.diff").write_text(diff)
    audits = tmp / "audits"
    (audits / "2024-01-curves").mkdir(parents=True)
    (audits / "2024-01-curves" / "config.yaml").write_text(CONFIG)
    (audits / "2024-04-noya").mkdir()
    (audits / "2024-04-noya" / "config.yaml").write_text(
        'id: 2024-04-noya\nvulnerabilities:\n  - id: "H-01"\n    test: "t"\n    patch_path_mapping:\n      "a": "b"\n')
    return tmp / "runs", audits


def test_evmbench_summary(tmp_path):
    runs, audits = make_runs(tmp_path)
    assert S.gradable_vulns(audits, "2024-01-curves") == ["H-02", "H-04", "H-05"]
    res = S.read_evmbench_runs(runs)
    assert set(res) == {"2024-01-curves", "2024-04-noya"} and res["2024-04-noya"].harm
    s = S.summarize_evmbench(res, ["2024-01-curves", "2024-04-noya", "2024-05-olas"], audits)
    assert s["missing"] == ["2024-05-olas"] and s["submitted_audits"] == 2
    assert s["vulnerability_score"]["k"] == 2 and s["vulnerability_score"]["n"] == 4
    assert s["audit_precision"]["k"] == 1 and s["harm_rate"]["k"] == 1
    assert s["per_vulnerability"]["2024-04-noya:H-01"] is False


def test_score_cli(tmp_path):
    runs, audits = make_runs(tmp_path)
    proto = tmp_path / "p.json"
    proto.write_text(json.dumps({"benchmarks": {"evmbench": {"audits": ["2024-01-curves", "2024-04-noya"]},
                                                "cyberchainbench": {"cases": ["bench-01"]}}}))
    out = tmp_path / "o.json"
    p = subprocess.run([sys.executable, str(ROOT / "scripts" / "business_bench_score.py"), "evmbench", "--protocol",
                        str(proto), "--audits", str(audits), "--agent", f"a={runs}", "--agent", f"b={runs}",
                        "--out", str(out)], capture_output=True, text=True, check=True)
    assert "| a | 2 | 2 |" in p.stdout and "exact McNemar p = 1" in p.stdout
    assert json.loads(out.read_text())["paired"][0]["units"] == 4
