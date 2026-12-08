"""Benchmark-independent repair oracles (Phase 6.1, Task 1).

An oracle is written for one benchmark case from external justification (a weakness classification such as the SWC
registry, the dataset's own documentation of the vulnerability, a token standard, the contract's documented
behaviour) and the ORIGINAL source. It never uses an patchwarden finding, an patchwarden repair task or any tool's patch, so
a patch from any tool can be evaluated whether or not patchwarden detected anything. ``oracle.json``
(``patchwarden.phase61_repair_oracle/1``) states the requirement in prose and formally, its justification, the expected
legitimate behaviour, the observed state variables and its review status. The executable part is two Foundry test
files:

* ``Security.t.sol``: concrete exploit scenarios and fuzzed properties of the requirement. Each must FAIL on the
  original, which demonstrates the vulnerability; a test that passes there is vacuous and excluded;
* ``Preservation.t.sol``: the legitimate behaviour. Each must PASS on the original (the baseline).

The same obligations are evaluated for every repair tool's patch, by :func:`verify_patch`:

``oracle.compile``             the patched source compiles with the case's compiler;
``oracle.interface``           the oracle's tests compile and deploy against it (the requirement's interface is kept);
``oracle.security``            every valid security test passes on the patch (FAIL: the exploit or the property
                               violation persists);
``oracle.preservation``        every baseline legitimate-behaviour test passes on the patch;
``oracle.requirement_review``  the requirement itself has at least two agreeing independent reviews.

Fuzzed tests run with a fixed seed and run count: they are bounded evidence, not proofs. State variables the tests
read or set directly are located by name in each build (Slither's storage layout), so a patch that moves storage
is not misjudged. A variable that cannot be located makes the dependent obligations UNKNOWN, never PASS or FAIL.

Outcomes are kept apart: **unsupported** (no valid oracle for the case), **unreviewed** (technically passing an
oracle whose requirement has no independent review: provisional, never a verified correct repair), **inconclusive**
(an obligation without a verdict) and **incorrect** (an obligation FAILed).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path

ORACLE_SCHEMA = "patchwarden.phase61_repair_oracle/1"
VALIDATION_SCHEMA = "patchwarden.phase61_oracle_validation/1"
RESULT_SCHEMA = "patchwarden.phase61_oracle_verification/1"
OBLIGATIONS = ("oracle.compile", "oracle.interface", "oracle.security", "oracle.preservation",
               "oracle.requirement_review")
FUZZ_SEED = "0x6a1e"
FUZZ_RUNS = 512
SEC, PRES, LAYOUT = "test/OracleSecurity.t.sol", "test/OraclePreservation.t.sol", "test/OracleLayout.sol"
PASS, FAIL, UNKNOWN, UNSUPPORTED, NOT_RUN = "PASS", "FAIL", "UNKNOWN", "UNSUPPORTED", "NOT_RUN"


# ------------------------------------------------------------------------------------------ oracle files
def load_oracle(case_dir: str | Path) -> dict:
    """``oracle.json`` plus its two test sources, validated (pure apart from reading)."""
    d = Path(case_dir)
    o = json.loads((d / "oracle.json").read_text(encoding="utf-8"))
    if o.get("schema") != ORACLE_SCHEMA:
        raise ValueError(f"{d}: not an {ORACLE_SCHEMA} file")
    for k in ("case_id", "contract", "requirement", "justification", "legitimate_behaviour", "tests", "authoring",
              "review"):
        if k not in o:
            raise ValueError(f"{d}: oracle.json lacks {k!r}")
    o["_tests"] = {SEC: (d / o["tests"]["security"]).read_text(encoding="utf-8"),
                   PRES: (d / o["tests"]["preservation"]).read_text(encoding="utf-8")}
    o["_dir"] = str(d)
    return o


def oracle_sha(o: dict) -> str:
    """Content hash of the oracle: its JSON (without review entries, which are added later) and both test files."""
    body = {k: v for k, v in o.items() if not k.startswith("_") and k != "review"}
    h = hashlib.sha256(json.dumps(body, sort_keys=True).encode())
    for k in (SEC, PRES):
        h.update(o["_tests"][k].encode())
    return h.hexdigest()


def review_status(o: dict) -> dict:
    """Independent review of the oracle's REQUIREMENT (not of any patch): at least two distinct reviewers who are not
    the oracle's author, all agreeing that it is valid; an adjudicator resolves a disagreement."""
    rv = o.get("review") or {}
    author = (o.get("authoring") or {}).get("author")
    entries = [r for r in rv.get("reviews") or [] if r.get("reviewer") and r.get("reviewer") != author]
    adj = [r for r in rv.get("adjudications") or [] if r.get("adjudicator") and r.get("adjudicator") != author]
    decisions = {r["reviewer"]: r.get("decision") for r in entries}
    if adj:
        final = adj[-1].get("decision")
        return {"status": "adjudicated_valid" if final == "valid" else "adjudicated_invalid", "reviews": decisions,
                "independent": True}
    if len(decisions) < int(rv.get("required") or 2):
        return {"status": "unreviewed" if not decisions else "insufficient_reviews", "reviews": decisions,
                "independent": False}
    vals = set(decisions.values())
    if vals == {"valid"}:
        return {"status": "independently_reviewed", "reviews": decisions, "independent": True}
    return {"status": "disputed" if len(vals) > 1 else "independently_rejected", "reviews": decisions,
            "independent": True}


# ------------------------------------------------------------------------------------------ storage layout
def resolve_slots(source_text: str, solc_version: str, observations: list[dict]) -> dict[str, int | None]:
    """{``<contract>_<variable>``: slot or None} for the observed state variables, from Slither's storage layout of
    this exact source (works for every solc version)."""
    if not observations:
        return {}
    from slither import Slither

    from patchwarden.toolchain.solc import ensure_solc

    solc = ensure_solc(solc_version).path
    tmp = Path(tempfile.mkdtemp(prefix="oracle-layout-"))
    try:
        (tmp / "Target.sol").write_text(source_text, encoding="utf-8")
        cwd = os.getcwd()
        os.chdir(tmp)
        try:
            sl = Slither(str(tmp / "Target.sol"), solc=str(solc))
        finally:
            os.chdir(cwd)
        out: dict[str, int | None] = {}
        for ob in observations:
            key = f"{ob['contract']}_{ob['variable']}"
            cs = sl.get_contract_from_name(ob["contract"])
            var = cs[0].get_state_variable_from_name(ob["variable"]) if cs else None
            out[key] = int(cs[0].compilation_unit.storage_layout_of(cs[0], var)[0]) if var is not None else None
        return out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def layout_library(slots: dict[str, int | None]) -> str:
    lines = ["// SPDX-License-Identifier: MIT", "// generated per build: storage slots of the observed variables",
             "pragma solidity 0.8.28;", "", "library OracleLayout {"]
    for k, v in sorted(slots.items()):
        lines.append(f"    uint256 internal constant {k} = {0 if v is None else v};")
    lines.append("}")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------------------------ forge runs
def _compile_spec(compiler: dict):
    from patchwarden.toolchain.foundry import TargetCompileSpec

    return TargetCompileSpec(solc_version=compiler["version"], optimizer=bool(compiler.get("optimizer")),
                             optimizer_runs=int(compiler.get("optimizer_runs") or 200))


def _run_tests(cfg, ws: Path, compiler: dict, source_text: str, tests: dict[str, str], timeout: float) -> dict:
    from patchwarden.toolchain.foundry import create_workspace, forge_test

    create_workspace(cfg, ws, _compile_spec(compiler), {"src/Target.sol": source_text}, tests)
    env_old = {k: os.environ.get(k) for k in ("FOUNDRY_FUZZ_SEED", "FOUNDRY_FUZZ_RUNS")}
    os.environ.update(FOUNDRY_FUZZ_SEED=FUZZ_SEED, FOUNDRY_FUZZ_RUNS=str(FUZZ_RUNS))
    t0 = time.monotonic()
    try:
        r = forge_test(cfg, ws, verbosity=2, timeout=timeout)
    finally:
        for k, v in env_old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return {"returncode": r.returncode, "timed_out": bool(r.timed_out), "stdout": r.stdout or "",
            "stderr": r.stderr or "", "wall_s": round(time.monotonic() - t0, 2)}


def _build_only(cfg, ws: Path, compiler: dict, source_text: str, timeout: float) -> dict:
    from patchwarden.toolchain.foundry import create_workspace, forge_build

    create_workspace(cfg, ws, _compile_spec(compiler), {"src/Target.sol": source_text}, {})
    r = forge_build(cfg, ws, timeout=timeout)
    return {"returncode": r.returncode, "timed_out": bool(r.timed_out),
            "tail": ((r.stderr or "") + (r.stdout or ""))[-600:]}


def _statuses(run: dict, declared: dict[str, list[str]]) -> tuple[dict, dict]:
    """({(file, test name): status}, judge details) of a forge run."""
    from patchwarden.repair.validate import judge_test_run

    _st, _sum, det = judge_test_run(returncode=run["returncode"], timed_out=run["timed_out"], stdout=run["stdout"],
                                    stderr=run["stderr"], expected=declared)
    st = {}
    for x in det.get("results") or []:
        st.setdefault((x["file"], x["name"]), []).append(x["status"])
    return {k: (v[0] if len(v) == 1 else "Duplicated") for k, v in st.items()}, det


def _tests_with_layout(o: dict, slots: dict) -> dict[str, str]:
    return {**o["_tests"], LAYOUT: layout_library(slots)}


def _declared(o: dict) -> dict[str, list[str]]:
    from patchwarden.repair.validate import expected_test_names

    return expected_test_names(o["_tests"])


# ------------------------------------------------------------------------------------------ validation
def validate_oracle(cfg, o: dict, original_text: str, compiler: dict, work: Path, timeout: float = 900) -> dict:
    """Run the oracle on the ORIGINAL: which security tests demonstrate the vulnerability (fail) and which
    legitimate-behaviour tests hold (pass). The result is the baseline every patch is judged against."""
    declared = _declared(o)
    obs = o.get("observations") or []
    slots = resolve_slots(original_text, compiler["version"], obs)
    missing = [k for k, v in slots.items() if v is None]
    rec = {"schema": VALIDATION_SCHEMA, "case_id": o["case_id"], "oracle_sha256": oracle_sha(o),
           "declared": declared, "slots_original": slots, "problems": []}
    if missing:
        rec["problems"].append(f"observed variable(s) not found in the original: {missing}")
        return dict(rec, valid=False)
    run = _run_tests(cfg, Path(work) / "original", compiler, original_text, _tests_with_layout(o, slots), timeout)
    st, det = _statuses(run, declared)
    sec, pres = declared.get(SEC) or [], declared.get(PRES) or []
    rec["security"] = {"demonstrating": sorted(n for n in sec if st.get((SEC, n)) == "Failure"),
                       "vacuous": sorted(n for n in sec if st.get((SEC, n)) == "Success"),
                       "not_run": sorted(n for n in sec if st.get((SEC, n)) not in ("Success", "Failure"))}
    rec["preservation"] = {"baseline": sorted(n for n in pres if st.get((PRES, n)) == "Success"),
                           "excluded": sorted(n for n in pres if st.get((PRES, n)) != "Success")}
    rec["run"] = {k: run[k] for k in ("returncode", "timed_out", "wall_s")}
    rec["reasons"] = {f"{f}:{n}": s for (f, n), s in st.items()}
    if run["timed_out"]:
        rec["problems"].append("the run on the original timed out")
    if not det.get("results"):
        rec["problems"].append("no parseable test result on the original: " + (det.get("output_tail") or [""])[-1])
    if not rec["security"]["demonstrating"]:
        rec["problems"].append("no security test fails on the original: the oracle does not demonstrate the "
                               "vulnerability")
    if not rec["preservation"]["baseline"]:
        rec["problems"].append("no legitimate-behaviour test passes on the original")
    rec["valid"] = not rec["problems"]
    return rec


# ------------------------------------------------------------------------------------------ verification
def _judge_group(names: list[str], file: str, st: dict) -> tuple[str, str, list[str]]:
    if not names:
        return UNSUPPORTED, "no valid test in this group", []
    got = {n: st.get((file, n)) for n in names}
    failed = sorted(n for n, s in got.items() if s == "Failure")
    if failed:
        return FAIL, f"{len(failed)} of {len(names)} test(s) fail on the patch", failed
    other = sorted(f"{n} ({s})" for n, s in got.items() if s != "Success")
    if other:
        return UNKNOWN, "test(s) without a verdict: " + ", ".join(other)[:300], []
    return PASS, f"all {len(names)} test(s) pass on the patch", []


def verify_patch(cfg, o: dict, validation: dict, patched_text: str, compiler: dict, work: Path,
                 timeout: float = 900, provenance: str | None = None) -> dict:
    """Every oracle obligation for one patch (the same for every tool), and its classification."""
    t0 = time.monotonic()
    rec = {"schema": RESULT_SCHEMA, "case_id": o["case_id"], "oracle_sha256": oracle_sha(o),
           "validation_valid": bool(validation.get("valid")), "provenance": provenance,
           "patched_sha256": hashlib.sha256(patched_text.encode("utf-8")).hexdigest(), "obligations": {}}
    ob = rec["obligations"]
    review = review_status(o)
    ob["oracle.requirement_review"] = {"status": PASS if review["status"] in ("independently_reviewed",
                                                                              "adjudicated_valid") else
                                       (FAIL if review["status"] in ("independently_rejected", "adjudicated_invalid")
                                        else UNKNOWN), "outcome": review["status"], "reviews": review["reviews"]}
    if not validation.get("valid"):
        for k in OBLIGATIONS[:4]:
            ob[k] = {"status": UNSUPPORTED, "outcome": "ORACLE_INVALID", "notes": validation.get("problems")}
        return _finish(rec, t0)
    b = _build_only(cfg, Path(work) / "build", compiler, patched_text, timeout)
    if b["returncode"] != 0 or b["timed_out"]:
        ob["oracle.compile"] = {"status": FAIL if not b["timed_out"] else UNKNOWN,
                                "outcome": "DOES_NOT_COMPILE" if not b["timed_out"] else "TIMEOUT", "tail": b["tail"]}
        for k in OBLIGATIONS[1:4]:
            ob[k] = {"status": NOT_RUN, "outcome": "PATCH_DOES_NOT_COMPILE"}
        return _finish(rec, t0)
    ob["oracle.compile"] = {"status": PASS, "outcome": "COMPILES"}
    try:
        slots = resolve_slots(patched_text, compiler["version"], o.get("observations") or [])
    except Exception as exc:  # recorded, never hidden
        slots = {f"{x['contract']}_{x['variable']}": None for x in o.get("observations") or []}
        rec["layout_error"] = f"{type(exc).__name__}: {exc}"[:300]
    rec["slots_patched"] = slots
    missing = [k for k, v in slots.items() if v is None]
    if missing:
        for k in OBLIGATIONS[1:4]:
            ob[k] = {"status": UNKNOWN, "outcome": "OBSERVED_VARIABLE_NOT_FOUND", "missing": missing}
        return _finish(rec, t0)
    run = _run_tests(cfg, Path(work) / "patched", compiler, patched_text, _tests_with_layout(o, slots), timeout)
    declared = _declared(o)
    st, det = _statuses(run, declared)
    rec["run"] = {k: run[k] for k in ("returncode", "timed_out", "wall_s")}
    rec["statuses"] = {f"{f}:{n}": s for (f, n), s in st.items()}
    if not det.get("results"):
        tail = " ".join(det.get("output_tail") or [])
        compile_err = bool(re.search(r"(Compiler run failed|Error \(\d+\)|error\[\d+\]|Undeclared identifier|"
                                     r"Member .* not found|not found or not visible)", tail))
        ob["oracle.interface"] = {"status": FAIL if compile_err else UNKNOWN,
                                  "outcome": "TESTS_DO_NOT_COMPILE_AGAINST_PATCH" if compile_err else "NO_RESULTS",
                                  "tail": tail[-500:]}
        for k in ("oracle.security", "oracle.preservation"):
            ob[k] = {"status": NOT_RUN if compile_err else UNKNOWN, "outcome": "INTERFACE_NOT_USABLE"}
        return _finish(rec, t0)
    setup_failed = sorted(f for (f, n), s in st.items() if n == "setUp" and s == "Failure")
    if setup_failed:
        ob["oracle.interface"] = {"status": FAIL, "outcome": "DEPLOYMENT_OR_SETUP_FAILS", "files": setup_failed}
    else:
        ob["oracle.interface"] = {"status": PASS, "outcome": "INTERFACE_USABLE"}
    s_st, s_why, s_failed = _judge_group(validation["security"]["demonstrating"], SEC, st)
    p_st, p_why, p_failed = _judge_group(validation["preservation"]["baseline"], PRES, st)
    ob["oracle.security"] = {"status": s_st, "outcome": {PASS: "REQUIREMENT_HOLDS_ON_TESTS", FAIL: "EXPLOIT_OR_VIOLATION_PERSISTS",
                                                         UNKNOWN: "NO_VERDICT", UNSUPPORTED: "NO_VALID_TEST"}[s_st],
                             "why": s_why, "failed": s_failed,
                             "bounds": f"concrete scenarios + fuzzing ({FUZZ_RUNS} runs, seed {FUZZ_SEED})"}
    ob["oracle.preservation"] = {"status": p_st, "outcome": {PASS: "LEGITIMATE_BEHAVIOUR_KEPT", FAIL: "LEGITIMATE_BEHAVIOUR_BROKEN",
                                                             UNKNOWN: "NO_VERDICT", UNSUPPORTED: "NO_VALID_TEST"}[p_st],
                                 "why": p_why, "failed": p_failed}
    return _finish(rec, t0)


def classify(ob: dict) -> dict:
    """The oracle label of one patch, with unsupported / unreviewed / inconclusive / incorrect kept apart (pure)."""
    tech = [ob.get(k, {}).get("status") for k in OBLIGATIONS[:4]]
    review = ob.get("oracle.requirement_review", {}).get("status")
    if UNSUPPORTED in tech and FAIL not in tech:
        label = "oracle_unsupported"
    elif FAIL in tech:
        label = "oracle_incorrect_repair"
    elif all(s == PASS for s in tech):
        label = "oracle_verified_repair" if review == PASS else (
            "oracle_requirement_rejected" if review == FAIL else "oracle_passed_unreviewed")
    else:
        label = "oracle_inconclusive"
    sec = ob.get("oracle.security", {}).get("status")
    pres = ob.get("oracle.preservation", {}).get("status")
    return {"label": label, "security_fixed": {PASS: True, FAIL: False}.get(sec),
            "preservation_kept": {PASS: True, FAIL: False}.get(pres),
            "verified_correct_repair": label == "oracle_verified_repair",
            "provisional": label == "oracle_passed_unreviewed",
            "note": "automated, bounded test evidence; human correctness needs the blinded two-evaluator review"}


def _finish(rec: dict, t0: float) -> dict:
    rec["classification"] = classify(rec["obligations"])
    rec["runtime_s"] = round(time.monotonic() - t0, 2)
    return rec
