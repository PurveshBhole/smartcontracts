"""Phase 3.1 audit: completeness accounting, subset metrics, unresolved hypotheses, portable export."""

from __future__ import annotations

import json
from pathlib import Path

from patchwarden.bench.audit31 import completeness31, export31, metrics31, verify_export


def _w(p: Path, obj) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj))


def _rec(cid, fw, cell, label, disc_path=None, verdicts=(), code="x", wall=None):
    return {"case_id": cid, "framework": fw, "label": label, "discovery": disc_path, "process_wall_s": wall,
            "automatic": {"cell": cell, "reason_code": code, "verdicts": list(verdicts),
                          "check_breakdown": {"counts": {}, "applicability_rejections": []}},
            "evidence": {"run": {"status": "error", "error": "run failed: boom"} if disc_path is None else {}},
            "adjudications": [], "final": {"cell": cell}}


def _rep(foundry="CONFIRMED", anvil="reproduced", seq=None):
    return {"sequence": seq, "confirmation": {"status": foundry}, "anvil_status": anvil}


def _setup(tmp_path: Path) -> tuple[Path, Path]:
    out, bench = tmp_path / "results" / "phase3_1", tmp_path / "results" / "phase3_1" / "benchmark"
    _w(bench / "manifest.json", {"cases": [{"case_id": "f1", "subset": "seeded_fault"},
                                           {"case_id": "b1", "subset": "benign_control"},
                                           {"case_id": "n1", "subset": "natural_out_of_scope"}]})
    _w(out / "freeze_record.json", {"settings": {"time_limit_s": 100, "ablation_strategies": ["semantic", "random"],
                                                 "random_seeds": [0, 1]}})
    disc = out / "new_runs" / "r1" / "discovery.json"
    _w(disc, {"summary": {"runtime_s": {"total": 50, "analysis": 1}, "budget": {"mode": "hard", "overrun_s": 0.1,
                                                                             "candidates": {"timed_out": 0, "not_run": 0}}},
              "records": [{"candidate_id": "c1", "conclusion": "confirmed_violation_inferred_hypothesis",
                           "replay": {"status": "CONFIRMED", "records": [_rep()]}},
                          {"candidate_id": "c2", "conclusion": "confirmed_violation_unresolved_hypothesis",
                           "replay": {"status": "CONFIRMED", "records": [_rep()]}}],
              "exploration": {"file": str(out / "new_runs" / "r1" / "exploration.json")}})
    _w(out / "new_runs" / "r1" / "exploration.json", {"timeline": [
        {"candidate_id": "c2", "replay": "CONFIRMED", "end_s": 5.0},   # unresolved hypothesis: not a finding
        {"candidate_id": "c1", "replay": "CONFIRMED", "end_s": 9.0}]})
    vul = {"label": "vulnerable", "category": "access_control"}
    _w(out / "adjudication" / "f1.new.json", _rec("f1", "new", "TP", vul, str(disc), [
        {"finding_id": "c1", "claim": "finding", "automatic": "TP"}], "root_cause_match", 50))
    _w(out / "adjudication" / "f1.old.json", _rec("f1", "old", "FN", vul, None, wall=700))
    _w(out / "adjudication" / "b1.new.json", _rec("b1", "new", "UNKNOWN", {"label": "benign"}, str(disc), wall=50))
    # b1.old missing on purpose; n1 has no records at all
    _w(out / "ablation" / "records" / "f1.semantic.0.json", {"cell": "TP", "error": None, "candidates": {}})
    _w(out / "ablation" / "records" / "f1.random.0.json", {"cell": "UNKNOWN", "error": "run failed: x"})
    return out, bench


def test_completeness_accounts_for_every_expected_run(tmp_path):
    out, bench = _setup(tmp_path)
    c = completeness31(out, bench)
    ev = {(r["case_id"], r["framework"]): r for r in c["evaluation"]["runs"]}
    assert c["evaluation"]["expected"] == 6 and len(ev) == 6
    assert ev[("f1", "new")]["status"] == "completed" and ev[("f1", "old")]["status"] == "failed"
    assert ev[("f1", "old")]["detail"].startswith("run failed: boom")
    assert ev[("b1", "old")]["status"] == "missing" and ev[("n1", "new")]["status"] == "missing"
    ab = {(r["case_id"], r["strategy"], r["seed"]): r["status"] for r in c["ablation"]["runs"]}
    assert ab[("f1", "semantic", 0)] == "completed" and ab[("f1", "random", 0)] == "failed"
    assert ab[("f1", "random", 1)] == "missing" and ab[("b1", "semantic", 0)] == "missing"
    assert c["complete"] is False


def test_metrics_ignore_unresolved_hypotheses_and_report_process_walls(tmp_path):
    out, bench = _setup(tmp_path)
    m = metrics31(out, bench)
    sf = m["new"]["seeded_faults"]
    assert sf["automatic"]["cells"]["TP"] == 1 and sf["automatic"]["unknown_rate"] == 0.0
    # the first CONFIRMED event is an unresolved hypothesis (5 s); the first finding is at 9 s
    assert sf["time_to_first_confirmed_finding_s"]["mean"] == 9.0
    assert sf["time_to_first_correct_finding_s"]["mean"] == 9.0
    assert sf["confirmed_unresolved_hypotheses"] == 1
    assert m["old"]["seeded_faults"]["process_runtime_s"]["runs_over_nominal_limit"] == ["f1"]
    assert m["old"]["seeded_faults"]["process_runtime_s"]["failed_runs"] == ["f1"]
    assert m["new"]["benign_controls"]["automatic"]["unknown_rate"] == 1.0
    assert m["new"]["all"]["independently_validated"]["pending"] == 2


def test_portable_export_rewrites_copies_only(tmp_path):
    out, bench = _setup(tmp_path)
    metrics31(out, bench)
    rec_before = (out / "adjudication" / "f1.new.json").read_text()
    r = export31(out)
    assert r["exported"] >= 3
    assert (out / "adjudication" / "f1.new.json").read_text() == rec_before  # source untouched
    v = verify_export(out)
    assert v["hash_mismatches"] == []


def test_time_to_confirmation_needs_the_anvil_reproduction_of_the_same_sequence(tmp_path):
    from patchwarden.bench.audit31 import _confirmed_times, _independently_confirmed

    _w(tmp_path / "exploration.json", {"timeline": [
        {"candidate_id": "a", "sequence": ["g()", "f()"], "replay": "CONFIRMED", "end_s": 3.0},
        {"candidate_id": "a", "sequence": ["f()"], "replay": "CONFIRMED", "end_s": 7.0}]})
    disc = {"records": [{"candidate_id": "a", "conclusion": "confirmed_violation_inferred_hypothesis",
                         "replay": {"status": "CONFIRMED", "records": [_rep(seq=["f()"]),
                                                                       _rep(anvil="diverged", seq=["g()", "f()"])]}}],
            "exploration": {"file": str(tmp_path / "exploration.json")}}
    rec = {"automatic": {"verdicts": [{"finding_id": "a", "claim": "finding", "automatic": "TP"}]}}
    t = _confirmed_times(rec, disc)
    # Foundry confirmed both sequences, but only f() was reproduced on Anvil
    assert t["first_confirmed_finding_s"] == 7.0 and t["first_correct_finding_s"] == 7.0
    assert t["confirmed_without_anvil"] == 1
    assert _independently_confirmed([_rep(anvil="diverged")]) is False
    assert _independently_confirmed([_rep(foundry="UNCONFIRMED")]) is False


def test_ablation_times_are_checked_through_the_run_markers(tmp_path):
    import hashlib

    from patchwarden.bench.audit31 import ablation_confirmation

    out = tmp_path / "results" / "phase3_1"
    run = out / "ablation" / "runs" / "semantic" / "r1"
    _w(run / "exploration.json", {"timeline": [
        {"candidate_id": "a", "sequence": ["f()"], "replay": "CONFIRMED", "end_s": 4.0},
        {"candidate_id": "b", "sequence": ["g()"], "replay": "CONFIRMED", "end_s": 6.0}]})
    _w(run / "discovery.json", {"records": [
        {"candidate_id": "a", "replay": {"records": [_rep(seq=["f()"])]}},
        {"candidate_id": "b", "replay": {"records": [_rep(anvil="failed", seq=["g()"])]}}],
        "exploration": {"file": str(run / "exploration.json")}})
    kw = {"time_limit_mode": "hard", "exploration": "semantic", "seed": 0}
    tag = hashlib.sha1(json.dumps(["f1", kw], sort_keys=True).encode()).hexdigest()[:10]
    (out / "ablation" / "runs" / "semantic" / f"f1.{tag}.path").write_text(str(run / "discovery.json"))
    # the record predates the _path fix: the discovery is found through the marker
    _w(out / "ablation" / "records" / "f1.semantic.0.json", {"case_id": "f1", "strategy": "semantic", "seed": 0,
                                                             "discovery": None})
    _w(out / "ablation" / "records" / "f2.semantic.0.json", {"case_id": "f2", "strategy": "semantic", "seed": 0,
                                                             "discovery": None})
    a = ablation_confirmation(out)
    assert a["runs"] == 2 and a["discovery_found"] == 1 and a["discovery_missing"] == ["f2.semantic.0"]
    assert a["foundry_confirmed_events"] == 2 and a["events_without_anvil_reproduction"] == 1
    assert a["events_lacking"] == ["f1.semantic.0:b"] and a["record_times_are_independently_confirmed"] is False
