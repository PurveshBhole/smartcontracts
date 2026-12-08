"""Phase 3.1 task 5: hard per-contract time limits (unit level, no external tools)."""

from __future__ import annotations

import sys
import time
from types import SimpleNamespace

from patchwarden.discovery.run import budget_record
from patchwarden.util import budget
from patchwarden.util import proc


def test_subprocess_timeout_is_capped_by_the_active_budget():
    b = budget.Budget(limit_s=1.5)
    with budget.activate(b):
        t0 = time.monotonic()
        r = proc.run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=60)
        took = time.monotonic() - t0
    assert r.timed_out and r.budget_event == "cut" and b.cut_events == 1
    assert took < 4.0  # stopped at the budget, not at the 60 s timeout


def test_nothing_starts_once_the_budget_is_exhausted():
    b = budget.Budget(limit_s=0.2)
    time.sleep(0.25)
    with budget.activate(b):
        r = proc.run([sys.executable, "-c", "print('should not run')"], timeout=60)
    assert r.budget_event == "refused" and r.returncode is None and r.stdout == "" and b.refused_events == 1


def test_no_budget_means_no_cap_and_no_event():
    with budget.activate(None):
        r = proc.run([sys.executable, "-c", "print('ok')"], timeout=30)
    assert r.ok and r.budget_event is None
    assert budget.cap(12.0) == 12.0 and not budget.exhausted()


def test_budget_is_scoped_to_the_with_block():
    b = budget.Budget(limit_s=100)
    with budget.activate(b):
        assert budget.current() is b and budget.cap(500.0) <= 100
    assert budget.current() is None


def test_detector_does_not_start_a_check_after_the_limit(tmp_path):
    from patchwarden.symbolic.detect import Detector

    det = Detector.__new__(Detector)  # no workspace needed: the check must not get that far
    det._build_budget_event, det._built_ok, det._build_error = None, True, ""
    plan = SimpleNamespace(property_id="p__q0", unmodeled_behaviours=[], environment_dependencies=[])
    b = budget.Budget(limit_s=0.1)
    time.sleep(0.15)
    with budget.activate(b):
        sc = det._run_one("H", plan, ["f()"], tmp_path)
    assert sc.budget == "not_run" and sc.classification["status"] == "UNKNOWN"
    assert "hard per-contract time limit" in sc.classification["reason"]


def test_budget_record_separates_completed_timed_out_and_not_run():
    recs = [
        {"candidate_status": "proposed", "checked": True, "budget_status": "completed",
         "verification": {"sequence_checks": [{"budget": None}, {"budget": None}]}},
        {"candidate_status": "proposed", "checked": True, "budget_status": "timed_out",
         "verification": {"sequence_checks": [{"budget": None}, {"budget": "cut"}, {"budget": "not_run"}]}},
        {"candidate_status": "unresolved", "checked": False, "budget_status": "not_run", "verification": None},
        {"candidate_status": "rejected_not_applicable", "checked": False, "verification": None},
    ]
    out = budget_record(recs, 60, "hard", budget.Budget(60), {"total": 61.5, "analysis": 1.0,
                                                              "inference_and_ranking": 0.1, "verification": 55.0,
                                                              "replay": 4.0})
    assert out["candidates"] == {"checkable": 3, "completed": 1, "timed_out": 1, "not_run": 1}
    assert out["sequence_checks"] == {"completed": 3, "timed_out": 1, "not_run": 1}
    assert out["overrun_s"] == 1.5 and out["mode"] == "hard"
