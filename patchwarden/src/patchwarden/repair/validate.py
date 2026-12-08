"""Preliminary validation of a patched contract (Phase 4, Task 4).

Stages, in order (each PASS / FAIL / UNKNOWN / SKIPPED with evidence and timing):

``schema``                the proposal validated against the Pydantic schema (done by the generator);
``anchors``               every edit's original text was found inside an allowed region of an allowed file;
``policy``                pragma/imports unchanged; no selfdestruct, delegatecall, callcode, assembly or tx.origin
                          introduced;
``compile``               ``forge build`` of the patched contract with the task's exact solc version;
``interface``             the patched contract still exposes every public/external function of the original
                          (Slither facts of the patched source);
``counterexample_replay`` the ORIGINAL witness replayed on the patched contract in the dedicated patch-validation
                          harness (:mod:`patchwarden.repair.patch_replay`; Phase 4.1), which never asserts the outcome:
                          FAIL = ``VIOLATION_PERSISTS``; PASS = ``PREVENTED_BY_CHECK`` (the first reverting step is
                          stopped by a check the patch introduced or modified) or ``NO_VIOLATION`` (every step
                          succeeds and the property holds); UNKNOWN = ``UNEXPECTED_REVERT`` (a revert not attributable
                          to the patch), ``HARNESS_FAILURE`` (forge timed out, exited non-zero, or the harness test did
                          not pass) or ``EVIDENCE_INVALID`` (missing, stale, foreign, incomplete or structurally
                          mismatched evidence, or the witness no longer satisfies the property's assumptions);
``regression_tests``      the task's regression / legitimate-functionality Foundry tests on the patched contract
                          (:func:`judge_test_run`, Phase 4.1): PASS only if forge completed in time, exited 0, and
                          every expected test of the task's test files ran and succeeded with no unexplained result;
                          a parsed successful test never overrides a failed process;
``symbolic_recheck``      the violated property re-checked by Halmos on the patched contract with the same
                          bounds: PASS iff PROVED_BOUNDED (bounded!), FAIL iff VIOLATED (a new counterexample is
                          reported), UNKNOWN otherwise -- never treated as a pass;
``behaviour_preservation`` (Phase 4.1) conservative differential concrete probes, original vs patched
                          (:mod:`patchwarden.repair.behaviour`): authorized calls, parameter ranges, state updates, asset
                          consistency and property-judged witness variants. FAIL only when a check the patch introduced
                          blocks a benign authorized call that succeeded before; other differences are UNKNOWN;
                          unsupported obligations are UNKNOWN and listed. Not functional equivalence (Phase 5);
``functionality``         FUNCTION LIVENESS only (not behavioural preservation): non-vacuity covers of the same checks,
                          original vs patched: a function that could return successfully before
                          (``function_reachable`` REACHABLE) and can no longer return in the bounded model
                          (UNREACHABLE) has been disabled -> FAIL;
``related_properties``    properties that held on the original and share a function or variable with the edit are
                          re-checked; a new violation is a regression -> FAIL.

Candidate status: ``rejected`` (some FAIL), ``inconclusive`` (no FAIL, some UNKNOWN or a required stage that
could not run), ``provisionally_validated`` (every required stage PASS). Even the last is provisional: bounded
symbolic checks and tests do not prove a repair correct or behaviour-preserving (that is Phase 5).
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from patchwarden.config import Config

VALIDATION_SCHEMA = "patchwarden.repair_validation/1"
ORDER = ["schema", "anchors", "policy", "compile", "interface", "counterexample_replay", "regression_tests",
         "behaviour_preservation", "symbolic_recheck", "functionality", "related_properties"]
REQUIRED = {"compile", "interface", "counterexample_replay", "symbolic_recheck", "functionality"}


@dataclass
class Stage:
    name: str
    status: str
    summary: str
    details: dict = field(default_factory=dict)
    wall_s: float = 0.0


@dataclass
class ValidationReport:
    schema: str
    candidate_status: str
    stages: list[Stage]
    failed_stage: str | None
    feedback: list[str]
    progress: int
    wall_s: float
    note: str = ("provisional: compilation, counterexample replay, bounded symbolic re-checks and tests are evidence, "
                 "not a proof that the repair is correct or preserves intended behaviour")

    def stage(self, name: str) -> Stage | None:
        return next((s for s in self.stages if s.name == name), None)

    def as_dict(self) -> dict:
        return asdict(self)


def _spec(task):
    from patchwarden.toolchain.foundry import TargetCompileSpec

    c = task.compiler
    return TargetCompileSpec(solc_version=c["version"], optimizer=bool(c.get("optimizer")),
                             optimizer_runs=int(c.get("optimizer_runs") or 200))


def _public_interface(contract) -> set[str]:
    return {f.signature for f in contract.functions
            if f.signature and f.visibility in ("public", "external") and not f.is_constructor}


def _covers_by_sequence(checks: list[dict]) -> dict[tuple, dict]:
    out = {}
    for sc in checks or []:
        cov = sc.get("covers")
        if cov is None:
            cl = sc.get("classification") or {}
            cov = {c["id"]: c["status"] for c in cl.get("covers") or []}
        out[tuple(sc.get("sequence") or [])] = cov or {}
    return out


class Validator:
    def __init__(self, cfg: Config, task, workdir: Path, *, symbolic: bool = True, related_limit: int = 3,
                 test_timeout_s: float = 300, compile_timeout_s: float = 300,
                 original_interface: list[str] | None = None,
                 fn_ranges: list[tuple[str, int, int]] | None = None, original_contract=None):
        self.cfg = cfg
        self.original_interface = original_interface
        self.fn_ranges = fn_ranges  # (signature, first line, last line) of the ORIGINAL contract's functions
        self.original_contract = original_contract  # Slither facts of the ORIGINAL contract (computed if None)
        self.task = task
        self.workdir = Path(workdir).resolve()
        self.symbolic = symbolic
        self.related_limit = related_limit
        self.test_timeout_s = test_timeout_s
        self.compile_timeout_s = compile_timeout_s

    # ------------------------------------------------------------------------------------ public
    def validate(self, apply_result, edited_functions: list[str]) -> ValidationReport:
        t0 = time.monotonic()
        stages: list[Stage] = [Stage("schema", "PASS", "the proposal follows the patch schema")]
        if not apply_result.ok:
            pol = [e for e in apply_result.errors if e.startswith("policy:")]
            anchors = [e for e in apply_result.errors if not e.startswith("policy:")]
            stages.append(Stage("anchors", "FAIL" if anchors else "PASS",
                                "; ".join(anchors) or "every edit was located inside an allowed region",
                                {"errors": anchors}))
            if pol:
                stages.append(Stage("policy", "FAIL", "; ".join(pol), {"violations": pol}))
            return self._report(stages, t0)
        stages.append(Stage("anchors", "PASS", f"{len(apply_result.edits)} edit(s) located inside allowed regions",
                            {"edits": [{"location_id": e.location_id, "lines": [e.start_line, e.end_line],
                                        "matched_by": e.matched_by} for e in apply_result.edits]}))
        stages.append(Stage("policy", "PASS", "pragma and imports unchanged; no forbidden construct introduced"))
        patched = apply_result.patched_text
        stages.append(self._compile(patched))
        if stages[-1].status != "PASS":
            return self._report(stages, t0)
        facts_stage, contract, view = self._interface(patched)
        stages.append(facts_stage)
        if facts_stage.status != "PASS":
            return self._report(stages, t0)
        stages.append(self._replay(patched, contract, view, apply_result))
        stages.append(self._tests(patched))
        if any(s.status == "FAIL" for s in stages):
            stages.append(Stage("behaviour_preservation", "SKIPPED", "rejected by an earlier stage"))
        else:
            stages.append(self._behaviour(patched, contract))
        if any(s.status == "FAIL" for s in stages) or not self.symbolic:
            reason = "rejected by an earlier stage" if any(s.status == "FAIL" for s in stages) else "symbolic stages disabled"
            for n in ("symbolic_recheck", "functionality", "related_properties"):
                stages.append(Stage(n, "SKIPPED", reason))
            return self._report(stages, t0)
        sym, func = self._symbolic(patched, contract)
        stages += [sym, func]
        if sym.status == "FAIL" or func.status == "FAIL":
            stages.append(Stage("related_properties", "SKIPPED", "rejected by an earlier stage"))
        else:
            stages.append(self._related(patched, contract, edited_functions))
        return self._report(stages, t0)

    # ------------------------------------------------------------------------------------ stages
    def _compile(self, patched: str) -> Stage:
        from patchwarden.toolchain.foundry import create_workspace, forge_build
        from patchwarden.toolchain import halmos as H

        t0 = time.monotonic()
        ws = self.workdir / "build"
        create_workspace(self.cfg, ws, _spec(self.task), {f"src/{self.task.source_file}": patched})
        r = forge_build(self.cfg, ws, timeout=self.compile_timeout_s)
        out = H.strip_ansi((r.stderr or "") + "\n" + (r.stdout or ""))
        diag = [ln for ln in out.splitlines() if any(k in ln for k in ("Error", "error", "-->", "|"))][:40]
        if r.timed_out:
            return Stage("compile", "UNKNOWN", "forge build timed out", {"budget_event": r.budget_event},
                         round(time.monotonic() - t0, 2))
        if r.returncode != 0:
            return Stage("compile", "FAIL", f"compilation failed with solc {self.task.compiler['version']}",
                         {"diagnostics": diag or out.strip().splitlines()[-20:]}, round(time.monotonic() - t0, 2))
        return Stage("compile", "PASS", f"compiled with solc {self.task.compiler['version']}",
                     {"warnings": [ln for ln in out.splitlines() if "Warning" in ln][:10]}, round(time.monotonic() - t0, 2))

    def _interface(self, patched: str):
        from patchwarden.repair.workspace import analyze_text

        t0 = time.monotonic()
        try:
            contract, _sdg, view, _td = analyze_text(self.cfg, self.workdir, self.task.task_id, self.task.source_file,
                                                     patched, self.task.contract)
        except Exception as exc:
            return Stage("interface", "UNKNOWN", f"the patched source could not be analysed: {str(exc)[:300]}",
                         wall_s=round(time.monotonic() - t0, 2)), None, None
        if self.original_interface is None:
            self.original_interface = _original_interface(self.cfg, self.task, self.workdir / "original_analysis")
        orig = set(self.original_interface)
        now = _public_interface(contract)
        missing = sorted(orig - now)
        if missing:
            return Stage("interface", "FAIL", "public/external functions removed or renamed: " + ", ".join(missing),
                         {"missing": missing, "added": sorted(now - orig)}, round(time.monotonic() - t0, 2)), contract, view
        return Stage("interface", "PASS", "every public/external function of the original is still present",
                     {"added": sorted(now - orig)}, round(time.monotonic() - t0, 2)), contract, view

    def _original(self):
        if self.original_contract is None:
            from patchwarden.repair.workspace import analyze_text

            self.original_contract, *_ = analyze_text(self.cfg, self.workdir / "original_analysis", self.task.task_id,
                                                      self.task.source_file, self.task.source_text, self.task.contract)
        return self.original_contract

    def _original_fn_ranges(self) -> list[tuple[str, int, int]]:
        if self.fn_ranges is None:
            self.fn_ranges = [(f.signature or f.name, min(f.lines), max(f.lines)) for f in self._original().functions
                              if f.lines]
        return self.fn_ranges

    def patch_info(self, apply_result, patched: str):
        from patchwarden.repair import patch_replay as PR

        try:
            reach, mods = PR.call_reach(self._original().functions)
        except Exception:  # facts unavailable: attribution falls back to the edited functions themselves
            reach, mods = {}, {}
        return PR.patch_info(apply_result, self._original_fn_ranges(), patched, original_text=self.task.source_text,
                             reach=reach, modifiers=mods)

    def _original_step_ok(self) -> list | None:
        txs = (self.task.replay.step_txs if self.task.replay else None) or []
        return [None if t.get("status") is None else t.get("status") == 1 for t in txs] or None

    def _replay(self, patched: str, contract, view, apply_result=None) -> Stage:
        """Counterexample replay in the patch-validation harness (Phase 4.1). The confirmation replay asserts that
        the violation reproduces, so its failing test cannot separate a fixed contract from a broken harness; this
        harness never asserts the outcome and the decision is :func:`patchwarden.repair.patch_replay.classify_counterexample`."""
        from patchwarden.errors import PatchWardenError
        from patchwarden.pipeline import _rebuild_plan
        from patchwarden.repair import patch_replay as PR

        t0 = time.monotonic()
        w = self.task.witness
        info = self.patch_info(apply_result, patched) if apply_result is not None else None
        self._info = info
        try:
            plan = _rebuild_plan(self.cfg, view, contract, w)
            self._patched_plan = plan
        except PatchWardenError as exc:
            return Stage("counterexample_replay", "UNKNOWN", "the patch-validation harness could not be built: the "
                         f"replay plan could not be rebuilt on the patched contract: {str(exc)[:300]}",
                         {"outcome": PR.HARNESS_FAILURE, "schema": PR.PATCH_REPLAY_SCHEMA,
                          "patch_info": info.as_dict() if info else None}, round(time.monotonic() - t0, 2))
        r = PR.replay_counterexample(self.cfg, self.workdir / "replay", {f"src/{self.task.source_file}": patched},
                                     _spec(self.task), plan, w, self.task.source_file, info,
                                     timeout_s=self.test_timeout_s, original_step_ok=self._original_step_ok())
        det = r.as_dict()
        wall = round(time.monotonic() - t0, 2)
        summary = {PR.VIOLATION_PERSISTS: "the original counterexample still violates the property on the patched "
                                          "contract",
                   PR.PREVENTED_BY_CHECK: "the original counterexample no longer violates the property: " + r.reason,
                   PR.NO_VIOLATION: "the original counterexample no longer violates the property: " + r.reason,
                   }.get(r.outcome, f"{r.outcome}: {r.reason}")
        return Stage("counterexample_replay", r.stage_status, summary[:700], det, wall)

    def _behaviour(self, patched: str, contract) -> Stage:
        """Differential behaviour probes, original vs patched (Phase 4.1, Task 4)."""
        from patchwarden.errors import PatchWardenError
        from patchwarden.pipeline import _rebuild_plan
        from patchwarden.repair.behaviour import run_behaviour

        t0 = time.monotonic()
        try:
            oc = self._original()
            oplan = _rebuild_plan(self.cfg, None, oc, self.task.witness)
            pplan = getattr(self, "_patched_plan", None) or _rebuild_plan(self.cfg, None, contract, self.task.witness)
        except (PatchWardenError, Exception) as exc:  # plan or facts unavailable: nothing can be compared
            return Stage("behaviour_preservation", "UNKNOWN", "behaviour probes could not be built: "
                         f"{str(exc)[:300]}", {"unsupported": True}, round(time.monotonic() - t0, 2))
        try:
            res = run_behaviour(self.cfg, self.workdir / "behaviour", self.task, oc, contract, oplan, pplan,
                                _spec(self.task), patched, getattr(self, "_info", None), timeout_s=self.test_timeout_s)
        except Exception as exc:  # recorded, never hidden
            return Stage("behaviour_preservation", "UNKNOWN", f"behaviour probes failed to run: {str(exc)[:300]}",
                         {"error": f"{type(exc).__name__}: {exc}"[:600]}, round(time.monotonic() - t0, 2))
        return Stage("behaviour_preservation", res["status"], res["summary"][:700], res, round(time.monotonic() - t0, 2))

    def _tests(self, patched: str) -> Stage:
        from patchwarden.toolchain.foundry import create_workspace, forge_test
        from patchwarden.util.paths import resolve

        t0 = time.monotonic()
        files = [resolve(p) for p in self.task.regression_tests]
        if not files:
            return Stage("regression_tests", "SKIPPED", "the task provides no regression tests")
        tests = {f"test/{Path(f).name}": Path(f).read_text(encoding="utf-8") for f in files}
        ws = self.workdir / "tests"
        create_workspace(self.cfg, ws, _spec(self.task), {f"src/{self.task.source_file}": patched}, tests)
        r = forge_test(self.cfg, ws, verbosity=2, timeout=self.test_timeout_s)
        status, summary, det = judge_test_run(returncode=r.returncode, timed_out=r.timed_out, stdout=r.stdout or "",
                                              stderr=r.stderr or "", expected=expected_test_names(tests),
                                              budget_event=getattr(r, "budget_event", None))
        return Stage("regression_tests", status, summary, det, round(time.monotonic() - t0, 2))

    def _detector(self, patched: str, name: str):
        from patchwarden.symbolic.detect import Detector

        return Detector(self.cfg, self.workdir / name, {f"src/{self.task.source_file}": patched}, _spec(self.task),
                        self.task.source_file, task_id=self.task.task_id, mode="blind")

    def _check(self, patched: str, contract, prop_spec: dict, name: str) -> dict:
        from patchwarden.discovery.conclude import refinement
        from patchwarden.properties.model import Property

        det = self._detector(patched, name)
        wd = self.workdir / name / "witnesses"
        wd.mkdir(parents=True, exist_ok=True)
        res = det.detect_property(contract, Property.model_validate(prop_spec), wd).as_dict()
        ref = refinement(res)
        res["_refined_status"] = ref["refined_status"]
        res["_refinement"] = ref
        return res

    def _symbolic(self, patched: str, contract) -> tuple[Stage, Stage]:
        t0 = time.monotonic()
        try:
            res = self._check(patched, contract, self.task.property, "symbolic")
        except Exception as exc:
            msg = f"the symbolic re-check could not run: {str(exc)[:300]}"
            return (Stage("symbolic_recheck", "UNKNOWN", msg, wall_s=round(time.monotonic() - t0, 2)),
                    Stage("functionality", "UNKNOWN", "no covers (the symbolic re-check did not run)"))
        wall = round(time.monotonic() - t0, 2)
        status = res.get("_refined_status") or res.get("status")
        viol = [sc for sc in res.get("sequence_checks") or [] if (sc.get("classification") or {}).get("status") == "VIOLATED"]
        det = {"status": res.get("status"), "refined_status": status, "reason": (res.get("reason") or "")[:400],
               "sequence_checks": [{"sequence": sc.get("sequence"), "status": (sc.get("classification") or {}).get("status"),
                                    "covers": {c["id"]: c["status"] for c in (sc.get("classification") or {}).get("covers") or []}}
                                   for sc in res.get("sequence_checks") or []]}
        if viol:
            w = viol[0].get("witness") or {}
            det["new_counterexample"] = {"sequence": viol[0].get("sequence"),
                                         "steps": [{"function": s.get("function"), "caller": s.get("caller"),
                                                    "args": [a.get("value") for a in s.get("args") or []]}
                                                   for s in w.get("steps") or []]}
            sym = Stage("symbolic_recheck", "FAIL", f"the property is still violated on the patched contract (sequence "
                        f"{viol[0].get('sequence')})", det, wall)
        elif status == "PROVED_BOUNDED":
            det["claim"] = "proved_bounded"
            sym = Stage("symbolic_recheck", "PASS", "the property holds on the patched contract within the same bounds "
                        "(bounded result, not a proof)", det, wall)
        elif _bounded_no_violation(res):
            ref = res.get("_refinement") or {}
            det.update(claim="bounded_no_violation", effective_depth=ref.get("effective_depth"),
                       requested_depth=ref.get("requested_depth"),
                       conditions={c["id"]: c["holds"] for c in ref.get("conditions") or []})
            sym = Stage("symbolic_recheck", "PASS", "no violation in the complete bounded exploration of every sequence; "
                        f"effective depth under the property's assumptions is {ref.get('effective_depth')} of "
                        f"{ref.get('requested_depth')} (after the patch the unauthorized caller cannot complete those "
                        "sequences; Phase 2.1 refinement status stays UNKNOWN, recorded)", det, wall)
        else:
            sym = Stage("symbolic_recheck", "UNKNOWN", f"symbolic re-check inconclusive ({status}): " +
                        (res.get("reason") or "")[:300], det, wall)
        # functionality: per-function liveness evidence from the non-vacuity covers, before vs after
        before = function_liveness(self.task.verification.get("sequence_checks") or [])
        for st in self.task.replay.step_txs or []:  # the original witness's successful steps are live functions
            if st.get("status") == 1 and st.get("function"):
                before.setdefault(st["function"], {"alive": False, "dead": False})["alive"] = True
        after = function_liveness(res.get("sequence_checks") or [])
        live_before = sorted(f for f, e in before.items() if e["alive"])
        disabled = [f for f in live_before if after.get(f, {}).get("dead") and not after.get(f, {}).get("alive")]
        unknown = [f for f in live_before if f not in disabled and not after.get(f, {}).get("alive")]
        det_f = {"obligation": "function_liveness", "live_before": live_before,
                 "live_after": sorted(f for f, e in after.items() if e["alive"]), "disabled": disabled,
                 "no_evidence_after": unknown,
                 "note": "liveness only: some caller can still complete each function in the bounded model; this is "
                         "not behavioural preservation (see behaviour_preservation)"}
        if disabled:
            func = Stage("functionality", "FAIL", "function liveness: the patch disables legitimate functionality: " +
                         ", ".join(disabled) + " can no longer return successfully for any caller in the bounded model "
                         "(it could before)", det_f)
        elif live_before and not unknown:
            func = Stage("functionality", "PASS", "function liveness: every function that could succeed before still can "
                         f"({len(live_before)} function(s) with reachability evidence; liveness, not behavioural "
                         "preservation)", det_f)
        else:
            func = Stage("functionality", "UNKNOWN", "function liveness: no reachability evidence after the patch for: " +
                         (", ".join(unknown) or "(no function had evidence before)"), det_f)
        return sym, func

    def _related(self, patched: str, contract, edited_functions: list[str]) -> Stage:
        t0 = time.monotonic()
        edited = set(edited_functions)
        rel = [r for r in self.task.related_properties if set(r.functions) & edited or not r.functions][: self.related_limit]
        if not rel:
            return Stage("related_properties", "SKIPPED", "no property that held on the original shares a function with "
                         "the edit")
        out, failed, unknown = [], [], []
        for i, r in enumerate(rel):
            try:
                res = self._check(patched, contract, r.property, f"related_{i}")
                st = res.get("_refined_status") or res.get("status")
                if st not in ("PROVED_BOUNDED", "VIOLATED") and _complete_no_violation(res):
                    st = "NO_VIOLATION_VACUOUS"  # complete exploration, no violation; vacuity covers unmet
            except Exception as exc:
                st = f"ERROR: {str(exc)[:200]}"
            out.append({"candidate_id": r.candidate_id, "template": r.template, "status": st})
            if st == "VIOLATED":
                failed.append(r.candidate_id)
            elif st not in ("PROVED_BOUNDED", "NO_VIOLATION_VACUOUS"):
                unknown.append(r.candidate_id)
        wall = round(time.monotonic() - t0, 2)
        if failed:
            return Stage("related_properties", "FAIL", "the patch breaks properties that held before: " + ", ".join(failed),
                         {"results": out}, wall)
        if unknown:
            return Stage("related_properties", "UNKNOWN", "related properties inconclusive: " + ", ".join(unknown),
                         {"results": out}, wall)
        vac = [o["candidate_id"] for o in out if o["status"] == "NO_VIOLATION_VACUOUS"]
        return Stage("related_properties", "PASS", f"no new violation of {len(out)} related propert(y/ies) (bounded)" +
                     (f"; vacuous after the patch: {', '.join(vac)}" if vac else ""), {"results": out}, wall)

    # ------------------------------------------------------------------------------------ report
    def _report(self, stages: list[Stage], t0: float) -> ValidationReport:
        have = {s.name for s in stages}
        for n in ORDER:
            if n not in have:
                stages.append(Stage(n, "SKIPPED", "not reached"))
        stages.sort(key=lambda s: ORDER.index(s.name))
        failed = next((s for s in stages if s.status == "FAIL"), None)
        progress = 0  # stages passed before the first FAIL/UNKNOWN (or a required stage that did not run)
        for s in stages:
            if s.status == "PASS":
                progress += 1
            elif s.status == "SKIPPED" and s.name not in REQUIRED:
                continue
            else:
                break
        if failed:
            status = "rejected"
        elif all(next(s for s in stages if s.name == n).status == "PASS" for n in REQUIRED) and \
                all(s.status in ("PASS", "SKIPPED") for s in stages):
            status = "provisionally_validated"
        else:
            status = "inconclusive"
        return ValidationReport(schema=VALIDATION_SCHEMA, candidate_status=status, stages=stages,
                                failed_stage=failed.name if failed else None, feedback=feedback_items(stages),
                                progress=progress, wall_s=round(time.monotonic() - t0, 2))


# Which covers witness that a function can return successfully (alive), and which prove it cannot (dead).
# "function_reachable" drops the property assumptions (any caller); a sequence of a single function makes it
# specific to that function. "last_step_success" / "all_steps_success" / "sequence_executable" UNREACHABLE are NOT
# death evidence: after a correct single-use or access-control fix the repeated or unauthorized step SHOULD fail.
_ALIVE = {"function_reachable": "single", "first_step_success": "first", "last_step_success": "last",
          "all_steps_success": "all", "sequence_executable": "all"}
_DEAD = {"function_reachable": "single", "first_step_success": "first"}


def function_liveness(checks: list[dict]) -> dict[str, dict]:
    """{function: {"alive": bool, "dead": bool}} from per-sequence covers (``covers`` dict or classification)."""
    out: dict[str, dict] = {}
    for seq, cov in _covers_by_sequence(checks).items():
        if not seq:
            continue
        for cid, status in cov.items():
            for table, flag, want in ((_ALIVE, "alive", "REACHABLE"), (_DEAD, "dead", "UNREACHABLE")):
                kind = table.get(cid)
                if kind is None or status != want:
                    continue
                if kind == "single":
                    fns = [seq[0]] if len(set(seq)) == 1 else []
                elif kind == "first":
                    fns = [seq[0]]
                elif kind == "last":
                    fns = [seq[-1]]
                else:
                    fns = sorted(set(seq))
                for f in fns:
                    out.setdefault(f, {"alive": False, "dead": False})[flag] = True
    return out


def _complete_no_violation(res: dict) -> bool:
    """Every sequence check explored completely with the assertion holding (main PASS; no incompleteness, run or
    modelling signals) and none VIOLATED, whatever non-vacuity covers failed. Used for RELATED properties only: their
    stage asks whether the patch introduced a new violation, and a complete exploration with main PASS answers that
    within the bounds even when the patch makes some sequence impossible (e.g. a repeated call that now reverts)."""
    if res.get("status") == "VIOLATED":
        return False
    if res.get("status") == "PROVED_BOUNDED":
        return True
    checks = res.get("sequence_checks") or []
    if not checks:
        return False
    for sc in checks:
        cl = sc.get("classification") or {}
        if cl.get("status") == "VIOLATED" or cl.get("main_exitcode_name") != "PASS":
            return False
        if cl.get("incomplete_signals") or cl.get("run_signals") or cl.get("modelling_blockers"):
            return False
        if sc.get("budget") in ("cut", "not_run"):
            return False
    return True


def _bounded_no_violation(res: dict) -> bool:
    """Repair-validation criterion for an UNKNOWN property result: Phase 2.1 refinement conditions C1 (coverage
    complete), C2 (every non-proved check is a complete-exploration PASS whose only failed required cover is
    ``function_reachable``) and C3 (every function of a vacuous sequence succeeds as the last step of another
    checked sequence) all hold, and nothing is VIOLATED. C4 (positive effective depth) is NOT required: after an
    access-control repair the attacker legitimately cannot complete any sequence. The ``functionality`` stage
    separately requires every previously reachable function to stay reachable for some caller, so a disabling patch
    cannot pass this way. Detection rules are unchanged; this only decides what repair validation accepts."""
    if res.get("status") != "UNKNOWN":
        return False
    conds = {c["id"]: c["holds"] for c in (res.get("_refinement") or {}).get("conditions") or []}
    return bool(conds.get("C1_coverage_complete") and conds.get("C2_only_vacuity") and
                conds.get("C3_per_function_reachability"))


def _original_interface(cfg: Config, task, base: Path) -> list[str]:
    from patchwarden.repair.workspace import analyze_text

    contract, *_ = analyze_text(cfg, base, task.task_id, task.source_file, task.source_text, task.contract)
    return sorted(_public_interface(contract))


_TEST_FN = re.compile(r"\bfunction\s+((?:test|invariant)\w*)\s*\(")
_COMPILE_ERR = re.compile(r"Compiler run failed|Compilation failed|Error \(\d+\)|ParserError|TypeError|DeclarationError")


def expected_test_names(test_sources: dict[str, str]) -> dict[str, list[str]]:
    """{test file (workspace-relative): sorted test function names} declared in the task's regression test files
    (forge runs ``test*`` and ``invariant*`` functions). Comments are stripped first."""
    out = {}
    for rel, text in test_sources.items():
        body = re.sub(r"//[^\n]*|/\*.*?\*/", "", text, flags=re.S)
        out[rel] = sorted(set(_TEST_FN.findall(body)))
    return out


def judge_test_run(*, returncode: int | None, timed_out: bool, stdout: str, stderr: str = "",
                   expected: dict[str, list[str]], budget_event: str | None = None) -> tuple[str, str, dict]:
    """Pure decision for the ``regression_tests`` stage (Phase 4.1, Task 2): (status, summary, details).

    PASS requires all of: no process timeout; forge exit code 0; parseable results; every expected test (every
    ``test*``/``invariant*`` function of the task's test files) reported exactly once with status ``Success``; and
    no unexplained result (a result that is not an expected test, e.g. a failing ``setUp()``, or a status other
    than Success/Failure). A parsed successful test never overrides a failed process. FAIL: some test ran and
    failed, or the test files do not compile against the patched contract. UNKNOWN: everything else (timeout,
    unparseable output, a non-zero exit with no failing test, missing, skipped or unexplained results)."""
    from patchwarden.toolchain import halmos as H

    out_tail = H.strip_ansi((stderr or "") + "\n" + (stdout or "")).strip().splitlines()[-25:]
    det: dict = {"returncode": returncode, "timed_out": bool(timed_out), "budget_event": budget_event,
                 "expected": expected, "results": [], "missing": [], "unexplained": [], "not_successful": []}
    try:
        text = (stdout or "").strip()
        suites = json.loads(text[text.index("{"):]) if "{" in text else None
        if suites is not None and not isinstance(suites, dict):
            suites = None
    except ValueError:
        suites = None
    results = []
    for suite, data in (suites or {}).items():
        if not isinstance(data, dict):
            continue
        file_rel = suite.split(":")[0]
        for name, tr in (data.get("test_results") or {}).items():
            tr = tr if isinstance(tr, dict) else {}
            results.append({"file": file_rel, "suite": suite.split(":")[-1], "test": name,
                            "name": name.split("(")[0], "status": tr.get("status"), "ok": tr.get("status") == "Success",
                            "reason": tr.get("reason"), "decoded_logs": (tr.get("decoded_logs") or [])[:5]})
    det["results"] = results
    failed = [x for x in results if x["status"] == "Failure"]
    exp_pairs = {(f, n) for f, names in expected.items() for n in names}
    got: dict[tuple[str, str], list[dict]] = {}
    for x in results:
        got.setdefault((x["file"], x["name"]), []).append(x)
    det["missing"] = sorted(f"{f}:{n}" for f, n in exp_pairs - set(got))
    det["unexplained"] = sorted(f"{x['file']}:{x['test']} ({x['status']})" for k, xs in got.items() for x in xs
                                if k not in exp_pairs)
    det["duplicated"] = sorted(f"{f}:{n}" for (f, n), xs in got.items() if len(xs) > 1)
    det["not_successful"] = sorted(f"{x['file']}:{x['test']} ({x['status']})" for x in results
                                   if x["status"] not in ("Success", "Failure"))
    if failed:
        return "FAIL", (f"{len(failed)} of {len(results)} regression test(s) failed: " +
                        ", ".join(f"{x['test']} ({x['reason']})" for x in failed))[:600], det
    if timed_out:
        det["output_tail"] = out_tail
        return "UNKNOWN", ("the regression test process timed out" + (" (validation budget cut)" if budget_event else "")
                           + "; partial or missing results are not evidence that legitimate behaviour is kept"), det
    if suites is None:
        det["output_tail"] = out_tail
        if returncode not in (0, None) and any(_COMPILE_ERR.search(ln) for ln in out_tail):
            return "FAIL", "the regression tests do not compile against the patched contract", det
        return "UNKNOWN", f"forge exited with code {returncode} and reported no parseable test results", det
    if returncode != 0:
        det["output_tail"] = out_tail
        return "UNKNOWN", (f"forge exited with code {returncode} although no parsed test failed; a parsed successful "
                           "test does not override a failed process"), det
    if not exp_pairs:
        return "UNKNOWN", "the task's test files declare no test function", det
    problems = []
    if det["missing"]:
        problems.append(f"{len(det['missing'])} expected test(s) did not run: " + ", ".join(det["missing"])[:300])
    if det["unexplained"]:
        problems.append("unexplained result(s): " + ", ".join(det["unexplained"])[:300])
    if det["duplicated"]:
        problems.append("test(s) reported more than once: " + ", ".join(det["duplicated"])[:200])
    if det["not_successful"]:
        problems.append("test(s) did not execute successfully: " + ", ".join(det["not_successful"])[:300])
    if problems:
        return "UNKNOWN", "; ".join(problems), det
    return "PASS", f"all {len(exp_pairs)} expected regression test(s) ran and passed (forge exit 0)", det


def _replay_feedback(s: Stage) -> str:
    d = s.details or {}
    outcome = d.get("outcome")
    steps = [(x.get("index"), "ok" if x.get("ok") else "reverted") for x in d.get("steps") or []]
    fr = d.get("first_revert") or {}
    rev = (f"{fr.get('kind')} revert" + (f" {fr.get('message')!r}" if fr.get("message") else "") +
           (f" {fr.get('selector')}" if fr.get("kind") == "custom" else "")) if fr else ""
    if outcome == "VIOLATION_PERSISTS":
        return ("the original counterexample still violates the requirement after your patch (steps: "
                f"{steps}); the root cause is not fixed")
    if outcome == "UNEXPECTED_REVERT":
        return (f"the original counterexample no longer violates the property only because step {fr.get('index')} "
                f"({fr.get('function')}) fails with a {rev} that is not a check your patch introduced; prevent the "
                "violation with an explicit, justified check (e.g. a require with a message) at the root cause "
                "instead of relying on an unrelated failure")
    if outcome == "HARNESS_FAILURE":
        t = (d.get("forge") or {}).get("test") or {}
        return ("the patch-validation harness could not run the original counterexample: " + str(d.get("reason") or
                s.summary)[:300] + (f" (forge: {t.get('reason')})" if t.get("reason") else "") +
                "; check that deployment and setup of the patched contract still succeed")
    return f"counterexample_replay: {s.summary}"[:700]


def feedback_items(stages: list[Stage]) -> list[str]:
    """Structured, model-facing feedback: the failed obligation and its evidence."""
    items = []
    for s in stages:
        if s.status not in ("FAIL", "UNKNOWN"):
            continue
        d = s.details or {}
        if s.name == "anchors":
            items += [f"edit rejected: {e}" for e in d.get("errors") or [s.summary]]
        elif s.name == "compile":
            items.append("compilation failed: " + " | ".join(d.get("diagnostics") or [])[:1200])
        elif s.name == "counterexample_replay":
            items.append(_replay_feedback(s))
        elif s.name == "regression_tests":
            bad = [r for r in (d.get("results") or []) if r.get("status") == "Failure"]
            for r in bad:
                items.append(f"legitimate-functionality test {r['test']} failed: {r.get('reason')}")
            if not bad:
                items.append("regression tests: " + s.summary)
        elif s.name == "symbolic_recheck" and s.status == "FAIL":
            items.append("the property is still violated; new counterexample: " + str(d.get("new_counterexample"))[:600])
        elif s.name == "functionality":
            items.append(s.summary + " - authorized callers must still be able to use it")
        elif s.name == "behaviour_preservation":
            for k, o in (d.get("obligations") or {}).items():
                if o.get("status") == "FAIL" or o.get("difference"):
                    for x in (o.get("narrowed") or [])[:3]:
                        rv = x.get("revert") or {}
                        items.append(f"legitimate behaviour changed ({k}): {x.get('description')} succeeded on the "
                                     f"original but now fails" + (f" with {rv.get('kind')} {rv.get('message')!r}"
                                                                   if rv.get("message") else "") +
                                     ("; this is a check your patch added - do not block authorized or valid use"
                                      if x.get("by_patch_check") else ""))
                    for x in (o.get("differences") or [])[:2]:
                        items.append(f"legitimate behaviour changed ({k}): {x.get('description')} leaves a different "
                                     f"state: {json.dumps(x.get('differences'))[:300]}")
            if not items or not any(i.startswith("legitimate behaviour") for i in items):
                items.append("behaviour_preservation: " + s.summary)
        else:
            items.append(f"{s.name}: {s.summary}")
    return items
