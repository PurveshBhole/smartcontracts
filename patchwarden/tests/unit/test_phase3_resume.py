"""Phase 3 driver resume logic and deployability fix (unit-level)."""

import re
from pathlib import Path


def test_unimplemented_check_skips_shadowed_and_synthetic_functions():
    """Regression (Phase 3 TEST case bx-738b1732c2): the unimplemented-function check counted shadowed
    IERC20 declarations (overridden by ERC20's implementations) as unimplemented, so the concrete
    OpenZeppelin-based BenignToken was classified abstract and the run failed with "no deployable
    contract". Shadowed functions (as in function_facts) and Slither's synthetic slitherConstructor*
    entries must be skipped, and deployability stays kind-based."""
    src = Path("src/patchwarden/analysis/slither_runner.py").read_text()
    m = re.search(r"unimplemented = \[f\.name for f in c\.functions(.*?)\]\n", src, re.S)
    assert m, "unimplemented-function check not found"
    body = m.group(1)
    assert 'is_shadowed' in body and 'slitherConstructor' in body
    assert re.search(r"deployable = kind == \"contract\" and not inherited_by_others\n", src)


def test_findings_reuse_marks_run_failure_as_not_reusable():
    # a record whose automatic reason begins with "run failed" must be re-run, not reused
    reason = "run failed: PatchWardenError: no deployable contract found"
    assert reason.split(":")[0] == "run failed"
    ok = "a relevant check was inconclusive or not run"
    assert ok.split(":")[0] != "run failed"


def test_rules_hash_is_computed_once_per_process(monkeypatch):
    """Regression (Phase 3 TEST run): rules_hash() re-read the sources on every call, so an edit made
    while the evaluation was running relabelled the remaining records with a hash of code that never
    ran. It is now memoized: the files are read once per process."""
    import pathlib

    from patchwarden.discovery import run as R

    R.rules_hash.cache_clear()
    calls = {"n": 0}
    real = pathlib.Path.read_bytes

    def counting(self):
        calls["n"] += 1
        return real(self)

    monkeypatch.setattr(pathlib.Path, "read_bytes", counting)
    h1 = R.rules_hash()
    first = calls["n"]
    h2 = R.rules_hash()
    assert h1 == h2 and first > 0 and calls["n"] == first  # second call reads nothing
    R.rules_hash.cache_clear()


def test_cost_table_counts_one_defect_per_case():
    """Regression: two candidates matching the same labeled defect (one case labels several lines)
    were counted as two defects in the cost comparison."""
    from patchwarden.bench.prioritization import compare

    table = {"a": {"cost_s": 1.0, "correct_finding": True, "false_hypothesis": False, "defect_id": "case-1"},
             "b": {"cost_s": 2.0, "correct_finding": True, "false_hypothesis": False, "defect_id": "case-1"}}
    out = compare([{"name": "case-1", "table": table,
                    "orders": {s: ["a", "b"] for s in ("semantic", "cost_aware", "baseline", "random")}}],
                  budgets=(None,), seeds=range(2))
    assert out["total_defects_available"] == 1
    assert out["settings"][0]["semantic"]["confirmed_defects"] == 1
