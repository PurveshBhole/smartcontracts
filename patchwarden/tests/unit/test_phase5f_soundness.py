"""Phase 5 finalization, Tasks 1 and 2: regression tests for the verifier soundness problems.

Task 1: the relational explorer capped symbolic sequence enumeration at 40 and the obligation could PASS although
required sequences had been omitted. Task 2: a patched Foundry test process with a non-zero exit code could PASS
when the expected individual test reported Success; the concrete differential run had the same gap."""

from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from patchwarden.util.proc import ProcResult
from patchwarden.verification import relational as R
from patchwarden.verification import verifier as VF
from patchwarden.verification.classify import classify
from patchwarden.verification.permitted import PermittedDifferences

# ----------------------------------------------------------------------------------------------- helpers
SIGS = [f"f{i}(uint256)" for i in range(6)]


def six_function_model(unsupported: list[str] | None = None, n: int = 6) -> R.RelationalModel:
    fns = [R.RelFunction(SIGS[i], f"0x{i + 1:08x}", ["uint256"], ["x"]) for i in range(n)]
    dep = {"deployer": "address(uint160(911632))", "contract": "C", "ctor_hex": None, "ctor_args": [], "value": 0,
           "init_balance": 0, "chain_id": 31337, "block": [1, 1700000000, 12], "setup_calls": []}
    pd = PermittedDifferences(template="authority_integrity", supported=True, reason="", kind="D1")
    return R.RelationalModel(fns, [], [], [R.VarPair("x", "scalar", 0, 0)], True, [], list(unsupported or []), dep, pd)


def equivalent(seqs) -> list[R.SeqResult]:
    return [R.SeqResult(q, [f.signature for f in s], "EQUIVALENT", "ok", "REACHABLE") for q, s in enumerate(seqs)]


def ob(i, cat, st):
    return {"id": i, "category": cat, "status": st, "blocking": True, "outcome": st}


SECURITY_AND_OTHERS_PASS = [ob("sanity.compile", "sanity", "PASS"), ob("sanity.interface", "sanity", "PASS"),
                            ob("security.main", "security", "PASS"),
                            ob("preservation.differential", "preservation", "PASS"),
                            ob("preservation.regression_tests", "preservation", "PASS")]


def obligations_for(seqs, enum, cex=None) -> list[dict]:
    model = six_function_model()
    rel = VF.relational_obligations(seqs, enum, {"sequences": []}, {"relational_depth": 2}, 1.0, cex or {}, model)
    return SECURITY_AND_OTHERS_PASS + [o.as_dict() for o in rel]


# ----------------------------------------------------------------------------------------------- Task 1
def test_regression_six_functions_depth_two_require_42_sequences_of_which_40_are_checked():
    model = six_function_model()
    run, enum = R.enumerate_sequences(model, 2, max_sequences=40)
    assert len(run) == 40 and enum.required == 42 and enum.modelled == 42
    assert len(enum.explored) == 40 and len(enum.omitted) == 2 and enum.unsupported == 0
    assert enum.omitted == [[SIGS[5], SIGS[4]], [SIGS[5], SIGS[5]]]  # the last two depth-2 sequences
    assert not enum.complete_over_modelled and not enum.complete and enum.discharged == []
    d = enum.as_dict()
    assert (d["required"], d["explored"], d["omitted"], d["unsupported"], d["open_omissions"]) == (42, 40, 2, 0, 2)


def test_regression_truncated_enumeration_is_unknown_and_never_bounded_verified():
    """Every one of the 40 checked sequences is EQUIVALENT with a reachable cover; the 2 omitted ones must still
    keep the relational obligation UNKNOWN / INCOMPLETE and the candidate out of bounded_verified."""
    run, enum = R.enumerate_sequences(six_function_model(), 2, max_sequences=40)
    seqs = equivalent(run)
    v = R.decide_symbolic(seqs, enum, {})
    assert v["status"] == "UNKNOWN" and v["outcome"] == "INCOMPLETE" and "enumeration_truncated" in v["reason_codes"]
    obs = obligations_for(seqs, enum)
    rel = next(o for o in obs if o["id"] == "preservation.relational_symbolic")
    assert rel["status"] == "UNKNOWN" and rel["evidence"]["enumeration"]["omitted"] == 2
    assert any("40 of 42" in n for n in rel["notes"])
    assert next(o for o in obs if o["id"] == "preservation.relational_coverage")["status"] == "PASS"
    c = classify(obs)
    assert c["label"] != "bounded_verified" and not c["accepted"]
    assert c["label"] == "security_passed_partial_preservation"
    assert "preservation.relational_symbolic=UNKNOWN" in c["reason"]


def test_complete_enumeration_is_the_only_way_to_a_relational_pass():
    """Positive control: the same 42 sequences, all checked (no cap) and all EQUIVALENT."""
    run, enum = R.enumerate_sequences(six_function_model(), 2, max_sequences=None)
    assert len(run) == 42 and enum.complete and enum.max_sequences is None
    v = R.decide_symbolic(equivalent(run), enum, {})
    assert v["status"] == "PASS" and v["outcome"] == "EQUIVALENT_WITHIN_BOUNDS"
    assert classify(obligations_for(equivalent(run), enum))["label"] == "bounded_verified"
    _, enum0 = R.enumerate_sequences(six_function_model(), 2, max_sequences=0)  # 0 also means "no cap"
    assert enum0.complete


def test_missing_extra_unconfirmed_and_unknown_results_are_never_a_pass():
    run, enum = R.enumerate_sequences(six_function_model(), 2, max_sequences=None)
    seqs = equivalent(run)
    assert R.decide_symbolic(seqs[:-1], enum, {})["reason_codes"] == ["missing_results"]
    stray = R.SeqResult(99, [SIGS[0], SIGS[0], SIGS[0]], "EQUIVALENT", "", "REACHABLE")
    assert "result_mismatch" in R.decide_symbolic(seqs + [stray], enum, {})["reason_codes"]
    dup = seqs + [R.SeqResult(98, seqs[0].sequence, "EQUIVALENT", "", "REACHABLE")]
    assert R.decide_symbolic(dup, enum, {})["status"] == "UNKNOWN"
    diff = [R.SeqResult(s.q, s.sequence, "DIFFERENCE" if s.q == 7 else s.status, "", s.cover) for s in seqs]
    assert R.decide_symbolic(diff, enum, {7: "EQUIVALENT"})["reason_codes"] == ["unconfirmed_difference"]
    assert R.decide_symbolic(diff, enum, {7: None})["status"] == "UNKNOWN"
    unk = [R.SeqResult(s.q, s.sequence, "UNKNOWN" if s.q == 3 else s.status, "timeout", s.cover) for s in seqs]
    assert R.decide_symbolic(unk, enum, {})["reason_codes"] == ["no_verdict"]
    _, empty = R.enumerate_sequences(six_function_model(n=0), 2)
    assert R.decide_symbolic([], empty, {})["status"] == "UNKNOWN"


def test_a_confirmed_difference_fails_even_when_the_enumeration_is_truncated():
    run, enum = R.enumerate_sequences(six_function_model(), 2, max_sequences=40)
    seqs = [R.SeqResult(s.q, s.sequence, "DIFFERENCE" if s.q == 10 else s.status, "", s.cover) for s in equivalent(run)]
    seqs[10].counterexample = {"steps": []}
    cex = {"symbolic_counterexample:q10": R.CaseResult("q00c000", seqs[10].sequence, "symbolic_counterexample:q10",
                                                       {"steps": [{"function": SIGS[1]}]}, "DIFFERENCE",
                                                       differences=[{"aspect": "storage"}])}
    assert R.decide_symbolic(seqs, enum, {10: "DIFFERENCE"})["status"] == "FAIL"
    obs = obligations_for(seqs, enum, cex)
    assert next(o for o in obs if o["id"] == "preservation.relational_symbolic")["status"] == "FAIL"
    assert classify(obs)["label"] == "incorrect_repair"


def test_unmodelled_entry_points_scope_the_relational_pass_to_the_modelled_sequences():
    model = six_function_model(unsupported=["g(uint256[][]): parameter types ['uint256[][]'] are not supported"], n=5)
    run, enum = R.enumerate_sequences(model, 2, max_sequences=None)
    assert (enum.required, enum.modelled, enum.unsupported, len(enum.omitted)) == (42, 30, 12, 0)
    assert enum.complete_over_modelled and not enum.complete
    v = R.decide_symbolic(equivalent(run), enum, {})
    assert v["status"] == "PASS" and v["outcome"] == "EQUIVALENT_ON_MODELLED_SEQUENCES"
    rel = VF.relational_obligations(equivalent(run), enum, {}, {}, 0.0, {}, model)[0]
    assert "MODELLED" in rel.description and any("model_coverage" in n for n in rel.notes)


def test_run_symbolic_checks_only_the_capped_sequences_and_records_the_omissions(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(R, "_workspace", lambda *a, **k: None)
    monkeypatch.setattr(R, "forge_build", lambda *a, **k: NS(returncode=0, stdout="", stderr=""))

    def fake_one(cfg, ws, model, s, q, name, *a):
        called.append(q)
        return R.SeqResult(q, [f.signature for f in s], "EQUIVALENT", "", "REACHABLE")
    monkeypatch.setattr(R, "_run_one", fake_one)
    cfg = NS(get=lambda k, d=None: d)
    res, notes, enum = R.run_symbolic(cfg, tmp_path, None, "", six_function_model(), 2, max_sequences=40, workers=2)
    assert sorted(called) == list(range(40)) and len(res) == 40
    assert len(enum.omitted) == 2 and any("truncated" in n for n in notes)
    assert R.decide_symbolic(res, enum, {})["status"] == "UNKNOWN"


# ----------------------------------------------------------------------------------------------- Task 2: forge output
def forge_json(suites: dict[str, dict[str, str | tuple[str, str]]]) -> str:
    out = {}
    for suite, tests in suites.items():
        tr = {}
        for name, st in tests.items():
            status, reason = st if isinstance(st, tuple) else (st, None)
            tr[name] = {"status": status, "reason": reason, "decoded_logs": [], "counterexample": None}
        out[suite] = {"duration": "1ms", "test_results": tr, "warnings": []}
    return json.dumps(out)


def frun(stdout="", returncode=0, timed_out=False, stderr="", match=None):
    return {"returncode": returncode, "timed_out": timed_out, "stdout": stdout, "stderr": stderr, "wall_s": 0.1,
            "match_test": match}


DECLARED = {"test/T.t.sol": ["test_a", "test_b"]}
SUITE = "test/T.t.sol:T"
ORIG_OK = frun(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success"}}))


def judge(patched, original=ORIG_OK, declared=DECLARED):
    jo = VF.judge_original_tests(declared, original)
    return VF.judge_regression_tests(declared, original, jo, patched)


def test_strict_tests_positive_control():
    st, oc, summary, ev, diffs = judge(frun(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success"}})))
    assert (st, oc) == ("PASS", "TESTS_PASS") and "forge exit 0" in summary and ev["baseline"] == [
        "test/T.t.sol:test_a", "test/T.t.sol:test_b"]


def test_regression_nonzero_exit_with_successful_expected_tests_is_not_a_pass():
    """The reported bug: forge exits non-zero, yet every expected test reports Success."""
    st, oc, summary, *_ = judge(frun(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success"}}),
                                     returncode=1))
    assert st == "UNKNOWN" and oc == "INCOMPLETE" and "exited with code 1" in summary


def test_truncated_json_is_not_a_pass():
    text = forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success"}})
    for rc in (0, 1):
        st, oc, summary, *_ = judge(frun(text[: len(text) // 2], returncode=rc))
        assert st == "UNKNOWN" and "no parseable test results" in summary
    st, *_ = judge(frun("No tests found in project! Forge looks for functions that start with `test`", returncode=0))
    assert st == "UNKNOWN"


def test_missing_expected_tests_are_not_a_pass():
    st, oc, summary, ev, _ = judge(frun(forge_json({SUITE: {"test_a()": "Success"}})))
    assert st == "UNKNOWN" and "did not run" in summary and ev["patched"]["missing"] == ["test/T.t.sol:test_b"]


def test_failing_setup_on_the_patched_contract_is_a_regression():
    st, oc, summary, _, diffs = judge(frun(forge_json({SUITE: {"setUp()": ("Failure", "EvmError: Revert")}}),
                                           returncode=1))
    assert st == "FAIL" and oc == "SETUP_REGRESSION" and diffs[0]["test"] == "test/T.t.sol:setUp()"


def test_timeouts_are_not_a_pass():
    st, oc, summary, *_ = judge(frun("", returncode=None, timed_out=True))
    assert st == "UNKNOWN" and "timed out" in summary
    partial = frun(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success"}}), timed_out=True)
    assert judge(partial)[0] == "UNKNOWN"  # even a complete-looking output of a timed-out process
    st, oc, summary, *_ = judge(ORIG_OK, original=frun("", returncode=None, timed_out=True))
    assert (st, oc) == ("UNKNOWN", "ORIGINAL_RUN_INVALID") and "timed out" in summary


def test_skipped_failing_and_uncompilable_patched_runs():
    st, oc, *_ = judge(frun(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Skipped"}})))
    assert st == "UNKNOWN"
    st, oc, summary, _, diffs = judge(frun(forge_json({SUITE: {"test_a()": "Success", "test_b()": (
        "Failure", "assertion failed")}}), returncode=1))
    assert (st, oc) == ("FAIL", "TEST_REGRESSION") and diffs[0]["test"] == "test/T.t.sol:test_b()"
    st, oc, *_ = judge(frun("", returncode=1, stderr="Compiler run failed:\nError (7576): Undeclared identifier."))
    assert (st, oc) == ("FAIL", "TESTS_DO_NOT_COMPILE")
    st, *_ = judge(frun(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success",
                                            "test_extra()": "Success"}})))
    assert st == "UNKNOWN"  # an unexplained result


def test_the_original_run_must_be_valid_and_explains_its_exclusions():
    bad_rc = frun(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success"}}), returncode=1)
    assert judge(ORIG_OK, original=bad_rc)[1] == "ORIGINAL_RUN_INVALID"
    trunc = ORIG_OK["stdout"][:40]
    assert judge(ORIG_OK, original=frun(trunc))[1] == "ORIGINAL_RUN_INVALID"
    assert judge(ORIG_OK, original=frun(forge_json({SUITE: {"test_a()": "Success"}})))[1] == "ORIGINAL_RUN_INVALID"
    # a test failing on the original is excluded (explained) and the patched run is filtered to the baseline
    o_fail = frun(forge_json({SUITE: {"test_a()": "Success", "test_b()": ("Failure", "attack succeeds")}}), returncode=1)
    jo = VF.judge_original_tests(DECLARED, o_fail)
    assert jo["valid"] and jo["baseline"] == {"test/T.t.sol": ["test_a"]} and jo["excluded"][0]["original"] == "Failure"
    flt = VF.baseline_filter(jo["baseline"])
    assert re.match(flt, "test_a()") and not re.match(flt, "test_ab()") and not re.match(flt, "test_b()")
    st, oc, summary, *_ = judge(frun(forge_json({SUITE: {"test_a()": "Success"}}), match=flt), original=o_fail)
    assert st == "PASS" and "excluded" in summary
    # a setUp failure on the original explains the missing tests of its file; the other file is the baseline
    two = {"test/T.t.sol": ["test_a", "test_b"], "test/U.t.sol": ["test_c"]}
    o_setup = frun(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success"},
                               "test/U.t.sol:U": {"setUp()": ("Failure", "revert")}}), returncode=1)
    jo = VF.judge_original_tests(two, o_setup)
    assert jo["valid"] and "test/U.t.sol" not in jo["baseline"]
    assert jo["excluded"] == [{"test": "test/U.t.sol:test_c", "original": "NOT_RUN",
                               "why": "setUp() failed on the original"}]
    # nothing passes on the original: no baseline
    none = frun(forge_json({SUITE: {"test_a()": ("Failure", "x"), "test_b()": ("Failure", "y")}}), returncode=1)
    assert judge(ORIG_OK, original=none)[1] == "NO_BASELINE"


class FakeForge:
    """Stands in for ``forge test`` in the verifier's own ``_tests`` path: per workspace (original / patched)."""

    def __init__(self, original: ProcResult, patched: ProcResult):
        self.res = {"tests_original": original, "tests_patched": patched}
        self.calls = []

    def __call__(self, cfg, ws, match_test=None, match_contract=None, verbosity=4, timeout=600):
        self.calls.append((Path(ws).name, match_test))
        return self.res[Path(ws).name]


def _proc(stdout, rc=0, timed_out=False):
    return ProcResult(["forge", "test"], "/", rc, stdout, "", 0.1, timed_out)


@pytest.mark.parametrize("patched,expected", [
    (_proc(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success"}}), rc=1), "UNKNOWN"),
    (_proc(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success"}})[:60]), "UNKNOWN"),
    (_proc(forge_json({SUITE: {"test_a()": "Success"}})), "UNKNOWN"),
    (_proc(forge_json({SUITE: {"setUp()": ("Failure", "revert")}}), rc=1), "FAIL"),
    (_proc("", rc=None, timed_out=True), "UNKNOWN"),
    (_proc(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success"}})), "PASS"),
])
def test_the_verifier_tests_path_end_to_end(monkeypatch, tmp_path, patched, expected):
    import patchwarden.toolchain.foundry as F

    tf = tmp_path / "T.t.sol"
    tf.write_text("contract T { function setUp() public {} function test_a() public {} function test_b() public {} }")
    task = NS(regression_tests=[str(tf)], source_text="contract C {}", source_file="C.sol",
              compiler={"version": "0.8.28"})
    fake = FakeForge(_proc(forge_json({SUITE: {"test_a()": "Success", "test_b()": "Success"}})), patched)
    monkeypatch.setattr(F, "forge_test", fake)
    monkeypatch.setattr(F, "create_workspace", lambda *a, **k: None)
    v = VF.IndependentVerifier(NS(get=lambda k, d=None: d), task, tmp_path / "out")
    o = v._tests(tmp_path / "ws", "contract C { }")
    assert o.status == expected, (o.outcome, o.notes)
    assert [c[0] for c in fake.calls] == ["tests_original", "tests_patched"]
    assert o.tool["patched_returncode"] == patched.returncode


# ----------------------------------------------------------------------------------------------- Task 2: differential
DIFF_EXPECTED = {"test/AegisDiff_q00.t.sol": ["test_q00c000", "test_q00c001"]}
DSUITE = "test/AegisDiff_q00.t.sol:AegisDiff_q00"


def test_concrete_run_validity_uses_the_phase41_judgement():
    good = forge_json({DSUITE: {"test_q00c000()": "Success", "test_q00c001()": "Success"}})
    j = R.judge_concrete_run(returncode=0, timed_out=False, stdout=good, stderr="", expected=DIFF_EXPECTED)
    assert j["valid"] and j["status"] == {"test_q00c000": "Success", "test_q00c001": "Success"}
    for rc, to, out in ((1, False, good), (0, False, good[:50]), (None, True, ""),
                        (0, False, forge_json({DSUITE: {"test_q00c000()": "Success"}})),
                        (1, False, forge_json({DSUITE: {"test_q00c000()": "Success", "test_q00c001()": (
                            "Failure", "patchwarden: original deployment failed")}})),
                        (1, False, forge_json({DSUITE: {"setUp()": ("Failure", "revert")}}))):
        assert not R.judge_concrete_run(returncode=rc, timed_out=to, stdout=out, stderr="",
                                        expected=DIFF_EXPECTED)["valid"], (rc, to, out[:80])


def test_regression_differential_cannot_pass_on_an_invalid_forge_process():
    eq = {"EQUIVALENT": 10}
    assert VF.decide_differential(10, eq, False, {"valid": True, "returncode": 0})[0] == "PASS"
    st, oc, why = VF.decide_differential(10, eq, False, {"valid": False, "returncode": 1, "summary": "forge exited"})
    assert st == "UNKNOWN" and "not valid" in why
    assert VF.decide_differential(10, eq, False, {"valid": True, "timed_out": True})[0] == "UNKNOWN"
    assert VF.decide_differential(10, {"EQUIVALENT": 9, "NOT_RUN": 1}, False, {"valid": True})[0] == "UNKNOWN"
    assert VF.decide_differential(10, {"PERMITTED": 10}, False, {"valid": True})[1] == "NO_LEGITIMATE_VECTOR"
    assert VF.decide_differential(0, {}, False, {"valid": True})[0] == "UNKNOWN"
    assert VF.decide_differential(10, eq, True, {"valid": False})[0] == "FAIL"  # evidence from a valid case


def test_run_concrete_end_to_end_nonzero_exit_is_recorded_as_invalid(monkeypatch, tmp_path):
    """Through the real ``run_concrete``: every case test reports Success and writes valid, equivalent evidence,
    but the forge process exits 1. The run must be invalid and the differential decision UNKNOWN."""
    model = six_function_model(n=1)

    def fake_ws(cfg, ws, task, patched_text, files):
        for rel, src in files.items():
            (ws / rel).parent.mkdir(parents=True, exist_ok=True)
            (ws / rel).write_text(src)

    def fake_forge(cfg, ws, match_test=None, match_contract=None, verbosity=4, timeout=600):
        tests, suites = {}, {}
        for f in sorted((ws / "test").glob("*.t.sol")):
            src = f.read_text()
            token = re.search(r'"run_token", "([0-9a-f]+)"', src).group(1)
            names = re.findall(r"function (test_(q\d+c\d+))\(\)", src)
            suites[f"test/{f.name}:{f.stem.split('.')[0]}"] = {f"{n}()": "Success" for n, _ in names}
            for _, case in names:
                tests[case] = token
        (ws / "aegis-out").mkdir(parents=True, exist_ok=True)
        for case, token in tests.items():
            ev = {"run_token": token, "case": case, "completed": True, "setup_diverged": False,
                  "s0.legit_before": True, "s0.adv": False, "s0.viol": False, "s0.legit": True, "s0.so": True,
                  "s0.sp": True, "s0.ro": "0x", "s0.rp": "0x", "s0.dco": 0, "s0.dcp": 0, "s0.bal_o": 0, "s0.bal_p": 0,
                  "s0.eq_state": True, "s0.eq_views": True, "s0.eq_events": True}
            (ws / "aegis-out" / f"{case}.json").write_text(json.dumps(ev))
        return _proc(forge_json(suites), rc=1)
    monkeypatch.setattr(R, "_workspace", fake_ws)
    monkeypatch.setattr(R, "forge_test", fake_forge)
    cfg = NS(get=lambda k, d=None: d)
    cases = [(s, c, "vector") for s, c in R.vectors(model, 1, [R.PRINCIPALS["alice"]], max_cases=4)]
    results, run = R.run_concrete(cfg, tmp_path, None, "", model, cases)
    assert {r.status for r in results} == {"EQUIVALENT"}  # every case looks fine on its own ...
    assert run["returncode"] == 1 and not run["valid"] and run["expected_tests"] == len(cases)
    st, oc, why = VF.decide_differential(len(cases), {"EQUIVALENT": len(cases)}, False, run)
    assert st == "UNKNOWN" and oc == "INCOMPLETE"  # ... but the process failed: no PASS


# ----------------------------------------------------------------------------------------------- record identity
def test_regression_the_same_patch_verified_twice_never_overwrites_a_record(monkeypatch, tmp_path):
    """Found while preparing the final demonstration: record directories were keyed by the patched text only, so the
    same patch verified with other options (preservation disabled, a starved solver, a capped enumeration) or under
    another provenance (two baselines proposing the same patch) overwrote the earlier verification.json."""
    from tests.unit.phase4_fixtures import owned_vault_task

    task = owned_vault_task()
    task.requirement["requirement_status"] = "rejected"  # finishes without running any tool
    cfg = NS(get=lambda k, d=None: d)
    text = task.source_text.replace("pendingOwner = next;", 'require(msg.sender == owner, "x");\n        pendingOwner = next;')
    recs = [VF.IndependentVerifier(cfg, task, tmp_path / "v", opt).verify(text, provenance=prov, label="L")
            for opt, prov in ((VF.VerifierOptions(), "external:tool-a"), (VF.VerifierOptions(), "external:tool-b"),
                              (VF.VerifierOptions(preservation=False), "external:tool-a"))]
    paths = {r["_path"] for r in recs}
    assert len(paths) == 3 and all(Path(p).is_file() for p in paths)
    assert len({r["candidate"]["id"] for r in recs}) == 1  # the candidate identity is still the patched text
    assert len({r["record_id"] for r in recs}) == 3
    again = VF.IndependentVerifier(cfg, task, tmp_path / "v", VF.VerifierOptions()).verify(
        text, provenance="external:tool-a", label="L")
    # Phase 6 (A.2) changed this: an identical repeated run keeps the stable configuration hash but gets its own
    # run id, so it never overwrites the earlier record (formerly the identical run reused the same directory)
    assert again["config_hash"] == recs[0]["config_hash"] and again["run_id"] != recs[0]["run_id"]
    assert again["_path"] != recs[0]["_path"] and Path(recs[0]["_path"]).is_file()
