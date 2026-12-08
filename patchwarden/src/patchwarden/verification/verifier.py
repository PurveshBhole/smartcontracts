"""The independent repair verifier (Phase 5): one candidate patched source in, one verification record out.

Inputs: the ORIGINAL repair task and the PATCHED source text (plus an opaque provenance label). Nothing from a
patch generator is read. Steps, each producing obligations (:mod:`patchwarden.verification.obligations`):

1. requirement: the violated requirement must be independently established (a rejected requirement means there
   is nothing to verify against: ``unsupported_verification``; an unreviewed one is verified provisionally);
2. sanity: the patched source compiles with the task's exact compiler and keeps the public interface;
3. properties (Task 2): the violated requirement, the relevant alternative violations and the regression
   properties, re-verified on the patched contract over every sequence within the bounds, with fresh
   counterexamples confirmed by concrete replay;
4. preservation (Task 3): the relational symbolic check and its coverage, the concrete differential test vectors
   (with events), and the task's regression tests (counted only where they pass on the original);
5. classification (Task 1), structured feedback (Task 5) and the protocol record (Task 6).
"""

from __future__ import annotations

import json
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

from patchwarden.config import Config
from patchwarden.util.jsonio import read_json, write_json
from patchwarden.verification import classify as CL
from patchwarden.verification import feedback as FB
from patchwarden.verification.obligations import (
    FAIL,
    INCOMPLETE,
    NOT_RUN,
    PASS,
    SKIPPED,
    UNKNOWN,
    UNSUPPORTED,
    UNSUPPORTED_OUTCOME,
    Obligation,
)

VERIFY_SCHEMA = "patchwarden.repair_verification/1"
PROTOCOL = "patchwarden.rvp/1"
VERIFIER_VERSION = "phase6-prep/1"
MISSING = "MISSING_REQUIRED_OBLIGATION"


def new_run_dir(base: Path) -> Path:
    """A fresh, never reused ``run-<UTC time>-<random>`` directory under ``base`` (created atomically)."""
    import secrets

    base.mkdir(parents=True, exist_ok=True)
    while True:
        rd = base / f"run-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(4)}"
        try:
            rd.mkdir()
            return rd
        except FileExistsError:  # pragma: no cover - astronomically unlikely
            continue


@dataclass
class VerifierOptions:
    depth: int | None = None  # property sequence depth override (default: the property's own bound)
    relational_depth: int = 2
    symbolic_relational: bool = True
    concrete_cases: int = 160
    preservation: bool = True  # False: preservation obligations are NOT executed (recorded as such)
    max_alternatives: int = 6
    max_regressions: int = 4
    relational_timeout_s: float = 300.0
    # cap on the number of symbolically checked relational sequences (None / 0: no cap). Sequences beyond the cap
    # are recorded as omitted and keep preservation.relational_symbolic UNKNOWN (never a PASS).
    relational_max_sequences: int | None = 40
    test_timeout_s: float = 600.0  # per forge invocation of the task's regression tests
    solver_timeout: str = "10s"
    workers: int = 3
    keep_workspaces: bool = False
    seed: int = 0
    # deliberately reduced property-verification budgets (documented in the record; used to show that a solver
    # timeout is never a proof). None keeps each property's own bounds.
    property_solver_timeout: str | None = None
    property_timeout_s: int | None = None

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def _spec(task):
    from patchwarden.toolchain.foundry import TargetCompileSpec

    c = task.compiler
    return TargetCompileSpec(solc_version=c["version"], optimizer=bool(c.get("optimizer")),
                             optimizer_runs=int(c.get("optimizer_runs") or 200))


def _interface(contract) -> set[str]:
    return {f.signature for f in contract.functions
            if f.signature and f.visibility in ("public", "external") and not f.is_constructor}


def load_discovery(task) -> dict | None:
    from patchwarden.util.paths import resolve

    p = (task.discovery or {}).get("path")
    rp = resolve(p) if p else None
    if rp is None or not Path(rp).is_file():
        return None
    try:
        return read_json(rp)
    except (OSError, ValueError):
        return None


class IndependentVerifier:
    def __init__(self, cfg: Config, task, out_dir: Path, options: VerifierOptions | None = None,
                 reviews: list[dict] | None = None, reviews_file: str | None = None,
                 entry_point_reviews: list[dict] | None = None, entry_point_reviews_file: str | None = None,
                 obligation_manifest: dict | None = None):
        self.cfg = cfg
        self.task = task
        self.out_dir = Path(out_dir).resolve()
        self.opt = options or VerifierOptions()
        self.reviews = list(reviews or [])
        self.reviews_file = reviews_file
        self.ep_reviews = list(entry_point_reviews or [])
        self.ep_reviews_file = entry_point_reviews_file
        self.manifest = obligation_manifest  # explicit task manifest (verification.manifest.load); None = derived
        self._orig = None

    # ------------------------------------------------------------------------------------------ helpers
    def _analyze(self, base: Path, text: str):
        from patchwarden.repair.workspace import analyze_text

        contract, *_ = analyze_text(self.cfg, base, self.task.task_id, self.task.source_file, text, self.task.contract)
        return contract

    def _requirement(self) -> tuple[str | None, list[str], dict | None]:
        from patchwarden.discovery.run import review_for

        req = self.task.requirement or {}
        st, stm, rev = req.get("requirement_status"), list(req.get("statements") or []), None
        if self.reviews:
            view = {"candidate_id": self.task.candidate_id, "contract": self.task.contract,
                    "template": req.get("template"), "functions": self.task.candidate_functions,
                    "variables": self.task.candidate_variables, "property": self.task.property}
            rev = review_for(view, self.reviews)
            if rev:
                v = rev.get("validation") or {}
                st = v.get("status") or st
                stm = [e.get("statement") for e in v.get("evidence") or [] if e.get("statement")] or stm
        return st, stm, rev

    def _compile(self, ws: Path, text: str) -> Obligation:
        from patchwarden.toolchain import halmos as H
        from patchwarden.toolchain.foundry import create_workspace, forge_build

        t0 = time.monotonic()
        create_workspace(self.cfg, ws, _spec(self.task), {f"src/{self.task.source_file}": text})
        r = forge_build(self.cfg, ws, timeout=600)
        out = H.strip_ansi((r.stderr or "") + "\n" + (r.stdout or ""))
        tool = {"name": "forge build", "solc": self.task.compiler.get("version"), "returncode": r.returncode}
        if r.timed_out:
            return Obligation("sanity.compile", "sanity", "the patched source compiles", UNKNOWN, INCOMPLETE,
                              tool=tool, runtime_s=round(time.monotonic() - t0, 2), evidence={"reason": "timeout"})
        if r.returncode != 0:
            diag = [ln for ln in out.splitlines() if "Error" in ln or "-->" in ln][:20]
            return Obligation("sanity.compile", "sanity", "the patched source compiles", FAIL, "COMPILE_ERROR",
                              tool=tool, runtime_s=round(time.monotonic() - t0, 2),
                              evidence={"reason": "compilation failed: " + " | ".join(diag)[:600]})
        return Obligation("sanity.compile", "sanity", "the patched source compiles", PASS, "COMPILES", tool=tool,
                          runtime_s=round(time.monotonic() - t0, 2))

    # ------------------------------------------------------------------------------------------ main
    def verify(self, patched_text: str, provenance: str = "unspecified", label: str | None = None) -> dict:
        from patchwarden.provenance import tool_versions
        from patchwarden.verification import sources as S

        t_start = time.monotonic()
        cand_id = "cand-" + S.sha256_text(patched_text)[:12]
        task = self.task
        manifest = self._manifest()
        # Phase 6 (A.2): a STABLE configuration hash (what was verified, how, against which manifest) and a UNIQUE
        # run id per execution: repeating an identical experiment never overwrites an earlier record
        config = {"verifier_version": VERIFIER_VERSION, "task_id": task.task_id, "candidate_id": task.candidate_id,
                  "original_sha256": S.sha256_text(task.source_text), "patched_sha256": S.sha256_text(patched_text),
                  "options": self.opt.as_dict(), "provenance": provenance, "label": label,
                  "reviews_file": self.reviews_file, "reviews_sha256": S.sha256_text(json.dumps(self.reviews,
                                                                                               sort_keys=True)),
                  "entry_point_reviews_sha256": S.sha256_text(json.dumps(self.ep_reviews, sort_keys=True)),
                  "obligation_manifest_sha256": manifest.get("manifest_sha256")}
        config_hash = S.sha256_text(json.dumps(config, sort_keys=True, default=str))
        rd = new_run_dir(self.out_dir / cand_id / f"cfg-{config_hash[:10]}")
        run_id = rd.name.removeprefix("run-")
        ws = rd / "workspaces"
        req_status, statements, review = self._requirement()
        try:
            tools = tool_versions(self.cfg)
        except Exception as exc:  # versions are provenance, never a blocker
            tools = {"error": str(exc)[:200]}
        from patchwarden.discovery.run import rules_hash

        rec = {"schema": VERIFY_SCHEMA, "protocol": PROTOCOL, "verifier_version": VERIFIER_VERSION,
               "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "label": label,
               "record_id": f"{cand_id}/cfg-{config_hash[:10]}/{rd.name}", "run_id": run_id,
               "config_hash": config_hash, "config": config,
               "candidate": {"id": cand_id, "provenance": provenance, "patched_sha256": S.sha256_text(patched_text),
                             "patched_file": str(rd / f"patched_{task.source_file}")},
               "original": {"task_id": task.task_id, "contract": task.contract, "file": task.source_file,
                            "sha256": S.sha256_text(task.source_text), "task_source_sha256": task.source_sha256,
                            "candidate_id": task.candidate_id},
               "toolchain": {"compiler": task.compiler, "harness_solc": self.cfg.get("tools.harness_solc", "0.8.28"),
                             "rules_hash": rules_hash(), "tools": tools},
               "requirement_evidence": {"requirement": task.requirement, "status": req_status, "statements": statements,
                                        "review_applied": review, "reviews_file": self.reviews_file,
                                        "eligibility": task.eligibility.model_dump(mode="json"),
                                        "witness_sha256": S.sha256_text(json.dumps(task.witness, sort_keys=True)),
                                        "replay": task.replay.model_dump(mode="json"),
                                        "discovery": task.discovery},
               "options": self.opt.as_dict(), "independence": {
                   "inputs": ["original repair task", "patched source text"],
                   "not_read": ["patch proposals", "explanations", "anchors", "localization", "generator identity"]}}
        (rd / f"patched_{task.source_file}").write_text(patched_text, encoding="utf-8")
        (rd / f"original_{task.source_file}").write_text(task.source_text, encoding="utf-8")
        rec["original"]["source_file"] = str(rd / f"original_{task.source_file}")
        # Phase 6 (A.3): the task's obligation manifest is fixed BEFORE any obligation runs
        write_json(rd / "obligation_manifest.json", manifest)
        rec["obligation_manifest"] = {"source": manifest.get("source"), "path": manifest.get("path"),
                                      "manifest_sha256": manifest.get("manifest_sha256"),
                                      "file": str(rd / "obligation_manifest.json"),
                                      "required_static": [r["id"] for r in manifest.get("required") or []],
                                      "regression_candidates": [c["id"] for c in (manifest.get("regression") or {})
                                                                .get("candidates") or []]}
        rec["entry_point_reviews"] = {"file": self.ep_reviews_file, "count": len(self.ep_reviews)}
        obligations: list[Obligation] = []
        facts_p = facts_o = None
        try:
            if req_status == "rejected":
                rec["notes"] = ["the requirement was reviewed and rejected: verification is not applicable"]
                return self._finish(rd, rec, obligations, None, None, t_start, req_status)
            facts_o = self._original_facts(ws)
            comp = self._compile(ws / "compile", patched_text)
            obligations.append(comp)
            if comp.status != PASS:
                return self._finish(rd, rec, obligations, None, facts_o, t_start, req_status)
            try:
                facts_p = self._analyze(ws / "analysis_patched", patched_text)
            except Exception as exc:
                obligations.append(Obligation("sanity.analysis", "sanity", "the patched contract can be analysed",
                                              UNSUPPORTED, UNSUPPORTED_OUTCOME, evidence={"reason": str(exc)[:400]}))
                return self._finish(rd, rec, obligations, None, facts_o, t_start, req_status)
            missing = sorted(_interface(facts_o) - _interface(facts_p))
            obligations.append(Obligation("sanity.interface", "sanity", "every public/external function of the original "
                                          "is still present", FAIL if missing else PASS,
                                          "INTERFACE_CHANGED" if missing else "INTERFACE_KEPT",
                                          evidence={"missing": missing,
                                                    "added": sorted(_interface(facts_p) - _interface(facts_o))}))
            d = S.diff(task.source_text, patched_text, facts_o, facts_p)
            rec["diff"] = d
            if missing:
                return self._finish(rd, rec, obligations, facts_p, facts_o, t_start, req_status)
            props = self._properties(ws, patched_text, facts_p, facts_o, d, rec)
            obligations += props
            from patchwarden.verification import entry_points as EP

            obligations.append(EP.decide(EP.new_entry_points(facts_o, facts_p), [o.as_dict() for o in props],
                                         self.ep_reviews, contract=task.contract,
                                         patched_sha256=rec["candidate"]["patched_sha256"]))
            if self.opt.preservation:
                obligations += self._preservation(ws, patched_text, facts_p, facts_o, rec)
            else:
                for oid, desc in (("preservation.relational_symbolic", "relational symbolic equivalence on legitimate "
                                   "executions"), ("preservation.model_coverage", "coverage of the relational model"),
                                  ("preservation.differential", "concrete differential test vectors"),
                                  ("preservation.regression_tests", "the task's regression tests")):
                    obligations.append(Obligation(oid, "preservation", desc, NOT_RUN, NOT_RUN,
                                                  notes=["not executed: preservation checking was disabled for this run"]))
            return self._finish(rd, rec, obligations, facts_p, facts_o, t_start, req_status)
        except Exception as exc:  # recorded, never hidden
            rec["error"] = f"{type(exc).__name__}: {exc}"[:800]
            return self._finish(rd, rec, obligations, facts_p, facts_o, t_start, req_status)

    def _manifest(self) -> dict:
        if self.manifest is None:
            from patchwarden.verification import manifest as MF

            self.manifest = MF.derive(self.task, load_discovery(self.task), self.reviews)
        return self.manifest

    def _original_facts(self, ws: Path):
        if self._orig is None:
            self._orig = self._analyze(ws / "analysis_original", self.task.source_text)
        return self._orig

    # ------------------------------------------------------------------------------------------ properties
    def _properties(self, ws: Path, patched: str, facts_p, facts_o, d: dict, rec: dict) -> list[Obligation]:
        from patchwarden.verification.properties import reconstruct, verify_item

        disc = load_discovery(self.task)
        from patchwarden.verification import manifest as MF

        required = {r["id"] for r in MF.resolve(self._manifest(), set(d["functions_changed"]),
                                                set(d["variables_written_by_changed_functions"]))}
        items, notes = reconstruct(self.task, disc, self.reviews, set(d["functions_changed"]),
                                   set(d["variables_written_by_changed_functions"]),
                                   max_alternatives=self.opt.max_alternatives, max_regressions=self.opt.max_regressions,
                                   required=required)
        rec["property_obligations"] = {"reconstructed": [{"id": i.id, "category": i.category, "blocking": i.blocking,
                                                          "property_id": i.spec.get("id"), "origin": i.origin,
                                                          "requirement_status": i.requirement_status} for i in items],
                                       "notes": notes, "discovery_available": disc is not None}
        out = []
        for it in items:
            if self.opt.property_solver_timeout or self.opt.property_timeout_s:
                import copy

                it.spec = copy.deepcopy(it.spec)
                b = it.spec.setdefault("bounds", {})
                if self.opt.property_solver_timeout:
                    b["solver_timeout_assertion"] = self.opt.property_solver_timeout
                if self.opt.property_timeout_s:
                    b["timeout_seconds"] = int(self.opt.property_timeout_s)
            out.append(verify_item(self.cfg, ws / "properties", self.task, it, patched, facts_p, facts_o,
                                   _spec(self.task), depth_override=self.opt.depth))
        return out

    # ------------------------------------------------------------------------------------------ preservation
    def _principals(self, plan) -> list[str]:
        from patchwarden.verification.relational import PRINCIPALS

        dep = "0x" + f"{int(plan.deployer_addr or 0):040x}"
        prs = [dep, PRINCIPALS["alice"], PRINCIPALS["bob"]]
        for st in self.task.witness.get("steps") or []:
            for a in [st.get("caller")] + [x.get("value") for x in st.get("args") or [] if x.get("abi_type") == "address"]:
                if isinstance(a, str) and a.lower() not in [p.lower() for p in prs] and int(a, 16) > 0xFFFF:
                    prs.append(a)
        return prs[:5]

    def _witness_case(self, model) -> list:
        fmap = {f.signature: f for f in model.functions}
        steps, seq = [], []
        for st in self.task.witness.get("steps") or []:
            f = fmap.get(st.get("function"))
            if f is None:
                return []
            vals = []
            for a, t in zip(st.get("args") or [], f.types):
                v = a.get("value")
                if isinstance(v, dict):
                    return []
                vals.append(v)
            seq.append(f)
            steps.append({"function": f.signature, "caller": st.get("caller"), "args": vals,
                          "value": int(st.get("value") or 0)})
        return [(seq, {"steps": steps}, "witness")] if seq else []

    def _preservation(self, ws: Path, patched: str, facts_p, facts_o, rec: dict) -> list[Obligation]:
        from patchwarden.errors import PatchWardenError
        from patchwarden.pipeline import _rebuild_plan
        from patchwarden.verification import permitted as PM
        from patchwarden.verification import relational as R

        out = []
        try:
            plan = _rebuild_plan(self.cfg, None, facts_o, self.task.witness)
        except PatchWardenError as exc:
            msg = f"the deployment/environment of the repair task cannot be rebuilt: {str(exc)[:300]}"
            return [Obligation(i, "preservation", msg, UNSUPPORTED, UNSUPPORTED_OUTCOME)
                    for i in ("preservation.relational_symbolic", "preservation.model_coverage",
                              "preservation.differential")] + [self._tests(ws, patched)]
        pd = PM.build(facts_o, self.task.property)
        model = R.build_model(facts_o, facts_p, plan, pd)
        cov = R.model_coverage(facts_o, facts_p, model, set((rec.get("diff") or {}).get("functions_changed") or []))
        rec["permitted_differences"] = pd.as_dict()
        rec["relational_model"] = {"functions": [f.signature for f in model.functions],
                                   "views": [f.signature for f in model.views0 + model.views1],
                                   "compared_state": [f"{v.name} ({v.kind})" for v in model.vars],
                                   "layout_same": model.layout_same, "notes": model.notes,
                                   "unsupported_functions": model.unsupported_functions, "coverage": cov}
        cov_ob = model_coverage_obligation(cov)
        bounds = {"relational_depth": self.opt.relational_depth, "callers": "symbolic (any non-special address)",
                  "inputs": "symbolic elementary values", "value_max_wei": model.value_max,
                  "bytes_length": model.bytes_len, "loop": 3, "solver_timeout": self.opt.solver_timeout,
                  "initial_state": "the repair task's deployment and setup, identical for both contracts",
                  "events": "compared in the concrete differential vectors only"}
        cex_cases = []
        if not pd.supported:
            out.append(Obligation("preservation.relational_symbolic", "preservation", "relational symbolic equivalence "
                                  "on legitimate executions", UNSUPPORTED, UNSUPPORTED_OUTCOME, bounds=bounds,
                                  evidence={"reason": pd.reason}))
            out.append(Obligation("preservation.relational_coverage", "preservation", "every function is "
                                  "legitimately exercised", UNSUPPORTED, UNSUPPORTED_OUTCOME, evidence={"reason": pd.reason}))
        elif not model.functions:
            out.append(Obligation("preservation.relational_symbolic", "preservation", "relational symbolic equivalence",
                                  UNSUPPORTED, UNSUPPORTED_OUTCOME, evidence={"reason": "no modelled function"}))
        elif self.opt.symbolic_relational:
            t0 = time.monotonic()
            seqs, notes, enum = R.run_symbolic(self.cfg, ws / "relational", self.task, patched, model,
                                               self.opt.relational_depth, timeout_s=self.opt.relational_timeout_s,
                                               solver_timeout=self.opt.solver_timeout, workers=self.opt.workers,
                                               max_sequences=self.opt.relational_max_sequences)
            fmap = {f.signature: f for f in model.functions}
            for sr in seqs:
                if sr.status == "DIFFERENCE" and sr.counterexample:
                    cex_cases.append(([fmap[s] for s in sr.sequence], sr.counterexample, f"symbolic_counterexample:q{sr.q:02d}"))
            rel_ev = {"sequences": [{"q": s.q, "sequence": s.sequence, "status": s.status, "cover": s.cover,
                                     "reason": s.reason[:200], "wall_s": s.wall_s,
                                     "halmos_returncode": (s.halmos or {}).get("returncode"),
                                     "halmos_timed_out": (s.halmos or {}).get("timed_out")} for s in seqs],
                      "notes": notes, "permitted_differences": pd.description}
            bounds = dict(bounds, max_sequences=enum.max_sequences)
            out.append(("_pending_relational", seqs, enum, rel_ev, bounds, round(time.monotonic() - t0, 2)))
        else:
            out.append(Obligation("preservation.relational_symbolic", "preservation", "relational symbolic equivalence",
                                  NOT_RUN, NOT_RUN, notes=["not executed: symbolic relational checking disabled"]))
        # concrete differential: vectors + symbolic counterexamples + the original witness
        diff_ob = None
        if pd.supported and model.functions:
            t0 = time.monotonic()
            vec = [(s, c, "vector") for s, c in R.vectors(model, self.opt.relational_depth, self._principals(plan),
                                                         max_cases=self.opt.concrete_cases, seed=self.opt.seed)]
            cases = vec + cex_cases + self._witness_case(model)
            results, run = R.run_concrete(self.cfg, ws / "differential", self.task, patched, model, cases)
            from collections import Counter

            cnt = Counter(r.status for r in results if r.origin == "vector")
            bad = [r for r in results if r.origin == "vector" and r.status in ("DIFFERENCE", "NEW_PERMISSION")]
            ev = {"cases": len(vec), "by_status": dict(cnt), "forge": run,
                  "failures": [{"case": r.name, "sequence": r.sequence, "inputs": r.inputs, "differences": r.differences,
                                "reason": r.reason} for r in bad[:8]],
                  "witness": [{"status": r.status, "reason": r.reason} for r in results if r.origin == "witness"]}
            st, oc, why = decide_differential(len(vec), dict(cnt), bool(bad), run)
            if why:
                ev["not_pass_reason"] = why
            diff_ob = Obligation("preservation.differential", "preservation", "concrete differential test vectors "
                                 "(success, return data, storage, balances, views and events on legitimate steps)", st,
                                 oc, bounds={"cases": len(vec), "depth": self.opt.relational_depth,
                                             "principals": self._principals(plan)},
                                 tool={"name": "foundry (concrete)", "returncode": run.get("returncode")},
                                 runtime_s=round(time.monotonic() - t0, 2), evidence=ev,
                                 counterexample={"kind": "concrete", "steps": bad[0].inputs["steps"]} if bad else None,
                                 differences=bad[0].differences if bad else [])
            cex_results = {r.origin: r for r in results if r.origin.startswith("symbolic_counterexample")}
        else:
            cex_results = {}
            diff_ob = Obligation("preservation.differential", "preservation", "concrete differential test vectors",
                                 UNSUPPORTED, UNSUPPORTED_OUTCOME, evidence={"reason": pd.reason if not pd.supported
                                                                             else "no modelled function"})
        final = []
        for o in out:
            if isinstance(o, tuple) and o[0] == "_pending_relational":
                _, seqs, enum, rel_ev, bounds_, wall = o
                final += relational_obligations(seqs, enum, rel_ev, bounds_, wall, cex_results, model)
            else:
                final.append(o)
        final.append(cov_ob)
        final.append(diff_ob)
        final.append(self._tests(ws, patched))
        return final

    def _tests(self, ws: Path, patched: str) -> Obligation:
        from patchwarden.repair.validate import expected_test_names
        from patchwarden.toolchain.foundry import create_workspace, forge_test
        from patchwarden.util.paths import resolve

        desc = "the task's regression tests"
        files = [resolve(p) for p in self.task.regression_tests or []]
        files = [f for f in files if f and Path(f).is_file()]
        if not files:
            return Obligation("preservation.regression_tests", "preservation", desc, SKIPPED,
                              NOT_RUN, notes=["not configured: the repair task provides no regression tests"])
        tests = {f"test/{Path(f).name}": Path(f).read_text(encoding="utf-8") for f in files}
        declared = expected_test_names(tests)
        t0 = time.monotonic()

        def run(text, name, match=None):
            w = ws / f"tests_{name}"
            create_workspace(self.cfg, w, _spec(self.task), {f"src/{self.task.source_file}": text}, tests)
            t1 = time.monotonic()
            r = forge_test(self.cfg, w, match_test=match, verbosity=2, timeout=self.test_timeout_s)
            return {"returncode": r.returncode, "timed_out": bool(r.timed_out), "stdout": r.stdout or "",
                    "stderr": r.stderr or "", "wall_s": round(time.monotonic() - t1, 2), "match_test": match}
        ro = run(self.task.source_text, "original")
        jo = judge_original_tests(declared, ro)
        rp = None
        if jo["valid"] and jo["baseline"]:
            # tests that did not succeed on the original are excluded from the patched run (they are not evidence),
            # so that the patched process must exit successfully on exactly the baseline tests
            rp = run(patched, "patched", baseline_filter(jo["baseline"]) if jo["excluded"] else None)
        st, oc, summary, ev, diffs = judge_regression_tests(declared, ro, jo, rp)
        tool = {"name": "forge test", "original_returncode": ro["returncode"], "original_timed_out": ro["timed_out"],
                "patched_returncode": rp["returncode"] if rp else None,
                "patched_timed_out": rp["timed_out"] if rp else None}
        return Obligation("preservation.regression_tests", "preservation", desc, st, oc, tool=tool,
                          runtime_s=round(time.monotonic() - t0, 2), evidence=ev, differences=diffs, notes=[summary])

    @property
    def test_timeout_s(self) -> float:
        return float(self.opt.test_timeout_s)

    # ------------------------------------------------------------------------------------------ finish
    def _finish(self, rd: Path, rec: dict, obligations: list[Obligation], facts_p, facts_o, t_start: float,
                req_status) -> dict:
        from patchwarden.verification import manifest as MF

        obs = [o.as_dict() for o in obligations]
        research = bool(self.task.eligibility.research_only) or req_status not in ("independently_established",
                                                                                   "rejected")
        d = rec.get("diff")
        required = MF.resolve(self._manifest(), set(d["functions_changed"]) if d else None,
                              set(d["variables_written_by_changed_functions"]) if d else None)
        mc = MF.check(required, obs)
        # classified on the obligations AS PRODUCED: classify() adds every missing required one and reports it
        rec["classification"] = CL.classify(obs, requirement_status=req_status, research=research,
                                            required=[r["id"] for r in required])
        for r in required:  # every required obligation the run did not produce is explicit and never satisfied
            if r["id"] in mc["missing"]:
                obs.append(Obligation(r["id"], r["category"], r.get("why") or "required by the obligation manifest",
                                      NOT_RUN, MISSING, notes=["required by the task's obligation manifest but not "
                                                               "produced by this run"]).as_dict())
        rec["manifest_check"] = mc
        rec["obligations"] = obs
        dep = (self.task.witness.get("deployment") or {}).get("deployer_addr")
        from patchwarden.verification.relational import PRINCIPALS

        roles = {"deployer": dep, "alice": PRINCIPALS["alice"], "bob": PRINCIPALS["bob"]}
        rec["feedback"] = FB.build(obs, facts_p, facts_o, self.task.source_file, roles)
        rec["runtime_s"] = round(time.monotonic() - t_start, 2)
        rec["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        rec["reviews"] = []  # independent human review decisions (protocol.import_reviews)
        write_json(rd / "verification.json", rec)
        rec["_path"] = str(rd / "verification.json")
        if not self.opt.keep_workspaces:
            shutil.rmtree(rd / "workspaces", ignore_errors=True)
        return rec


# ------------------------------------------------------------------------------------------ pure decisions
def relational_obligations(seqs, enum, ev, bounds, wall, cex_results, model) -> list[Obligation]:
    """``preservation.relational_symbolic`` and ``preservation.relational_coverage`` from the per-sequence results,
    the enumeration record and the concrete replays of the symbolic counterexamples (pure;
    :func:`patchwarden.verification.relational.decide_symbolic` decides)."""
    from patchwarden.verification import relational as R

    concrete = {}
    for s in seqs:
        cr = cex_results.get(f"symbolic_counterexample:q{s.q:02d}")
        concrete[s.q] = cr.status if cr is not None else None
    v = R.decide_symbolic(seqs, enum, concrete)
    ev = dict(ev, enumeration=enum.as_dict(),
              confirmed=[{"q": s.q, "sequence": s.sequence,
                          "case": cex_results[f"symbolic_counterexample:q{s.q:02d}"].name} for s in v["confirmed"]],
              unconfirmed=[{"q": s.q, "sequence": s.sequence, "concrete": concrete.get(s.q)} for s in v["unconfirmed"]],
              missing_results=v["missing_results"], unexpected_results=v["unexpected_results"],
              verdict_reasons=v["reasons"], verdict_reason_codes=v["reason_codes"])
    tool = {"name": "halmos+z3 (product program)", "sequences_checked": len(enum.explored),
            "sequences_required": enum.required, "sequences_omitted": len(enum.omitted),
            "halmos_nonzero_exits": sum(1 for s in seqs if (s.halmos or {}).get("returncode") not in (0, None)),
            "halmos_timeouts": sum(1 for s in seqs if (s.halmos or {}).get("timed_out"))}
    scope = "every required sequence" if enum.unsupported == 0 else "the MODELLED sequences"
    desc = (f"relational symbolic equivalence of ORIGINAL and PATCHED on every legitimate execution of {scope} up to "
            "the depth bound (permitted differences excluded); omitted or unverified sequences are never counted")
    notes = list(v["reasons"])
    if enum.unsupported:
        notes.append(f"{enum.unsupported} of {enum.required} required sequence(s) contain an unmodelled entry point "
                     f"({', '.join(enum.unsupported_functions)[:300]}): not assessed, see preservation.model_coverage")
    if v["status"] == FAIL:
        s = v["confirmed"][0]
        cr = cex_results[f"symbolic_counterexample:q{s.q:02d}"]
        rel = Obligation("preservation.relational_symbolic", "preservation", desc, FAIL, v["outcome"], bounds=bounds,
                         tool=tool, runtime_s=wall, evidence=ev, notes=notes,
                         counterexample={"kind": "symbolic, confirmed concretely", "steps": cr.inputs["steps"]},
                         differences=cr.differences)
    else:
        rel = Obligation("preservation.relational_symbolic", "preservation", desc, v["status"], v["outcome"],
                         bounds=bounds, tool=tool, runtime_s=wall, evidence=ev, notes=notes)
    exercised = {s.sequence[-1] for s in seqs if s.cover == "REACHABLE"}
    missing = sorted(f.signature for f in model.functions if f.signature not in exercised)
    cov = Obligation("preservation.relational_coverage", "preservation", "every modelled function is exercised by "
                     "some legitimate execution in which it succeeds (else its preservation is not assessed)",
                     PASS if not missing else UNKNOWN, "ALL_FUNCTIONS_EXERCISED" if not missing else "NOT_EXERCISED",
                     bounds=bounds, evidence={"exercised": sorted(exercised), "not_exercised": missing,
                                              "over_checked_sequences_only": True},
                     notes=[] if not missing else ["no legitimate successful execution within the checked sequences "
                                                   "for: " + ", ".join(missing)])
    return [rel, cov]


def model_coverage_obligation(cov: dict) -> Obligation:
    """``preservation.model_coverage``: PASS only when the relational model leaves no RELEVANT behaviour unmodelled
    (:func:`patchwarden.verification.relational.model_coverage`); otherwise UNKNOWN, so that bounded verification of the
    supported subset is never reported as full configured preservation coverage."""
    rel = [i for i in cov["items"] if i["relevant"]]
    return Obligation("preservation.model_coverage", "preservation", "the relational model observes every relevant "
                      "behaviour of the original (entry points, fallback, state, views, external calls, environment); "
                      "relevant unmodelled behaviour is never counted as preserved",
                      PASS if not rel else UNKNOWN, "MODEL_COVERS_RELEVANT_BEHAVIOUR" if not rel else
                      "UNMODELLED_BEHAVIOUR", evidence=cov,
                      notes=([f"{i['kind']} ({i['subject']}): {i['detail']}" for i in rel][:12] or
                             ["no relevant unmodelled behaviour"]) +
                      [f"assumption - {i['kind']} ({i['subject']}): {i['detail']}" for i in cov["assumptions"]][:8])


def decide_differential(n_vectors: int, by_status: dict, bad: bool, run: dict) -> tuple[str, str, str | None]:
    """(status, outcome, reason when not PASS) of ``preservation.differential``. FAIL needs a vector whose own test
    succeeded with valid evidence showing a difference / new permission on a legitimate execution. PASS needs a
    VALID forge process (:func:`patchwarden.verification.relational.judge_concrete_run`: no timeout, exit code 0,
    complete output, every case test exactly once with Success, no unexplained result), every vector judged and at
    least one legitimate equivalent vector."""
    if bad:
        return FAIL, "DIFFERENCE_ON_LEGITIMATE_EXECUTION", None
    if not n_vectors:
        return UNKNOWN, INCOMPLETE, "no differential vector"
    if run.get("timed_out"):
        return UNKNOWN, INCOMPLETE, "the differential forge run timed out"
    if not run.get("valid"):
        return UNKNOWN, INCOMPLETE, ("the differential forge run is not valid (exit code "
                                     f"{run.get('returncode')}): {run.get('summary') or ''}")[:500]
    if by_status.get("NOT_RUN"):
        return UNKNOWN, INCOMPLETE, f"{by_status['NOT_RUN']} vector(s) without valid evidence"
    if not by_status.get("EQUIVALENT"):
        return UNKNOWN, "NO_LEGITIMATE_VECTOR", "no vector exercises a legitimate execution to its end"
    return PASS, "EQUIVALENT_ON_VECTORS", None


def _pairs(names: dict[str, list[str]]) -> set[tuple[str, str]]:
    return {(f, n) for f, ns in names.items() for n in ns}


def judge_original_tests(declared: dict[str, list[str]], run: dict) -> dict:
    """Validity and baseline of the ORIGINAL regression-test run (Phase 5 finalization, Task 2).

    The run on the original decides which tests can be preservation evidence. It is VALID only with: no timeout;
    parseable output; every declared test reported exactly once, or not run because a ``setUp()`` of its file failed
    on the original (explained); no other result (anything that is not a declared test or a failing ``setUp()``);
    only Success / Failure / Skipped statuses; and an exit code consistent with the results (non-zero iff something
    failed). Baseline: the declared tests reported with Success. Excluded (explained, never evidence): declared tests
    that failed or were skipped on the original, or did not run there because of a failing ``setUp()``."""
    from patchwarden.repair.validate import judge_test_run

    _st, _summary, det = judge_test_run(returncode=run.get("returncode"), timed_out=run.get("timed_out", False),
                                        stdout=run.get("stdout") or "", stderr=run.get("stderr") or "",
                                        expected=declared)
    results = det.get("results") or []
    dp = _pairs(declared)
    got: dict[tuple[str, str], list[dict]] = {}
    for x in results:
        got.setdefault((x["file"], x["name"]), []).append(x)
    setup_failed = sorted({x["file"] for x in results if x["name"] == "setUp" and x["status"] == "Failure"})
    failures = [x for x in results if x["status"] == "Failure"]
    problems = []
    if run.get("timed_out"):
        problems.append("the test process timed out on the original")
    if not results:
        problems.append(f"no parseable test results on the original (exit code {run.get('returncode')})")
    unexplained = [f"{x['file']}:{x['test']} ({x['status']})" for k, xs in got.items() for x in xs
                   if k not in dp and not (x["name"] == "setUp" and x["status"] == "Failure")]
    if unexplained:
        problems.append("unexplained result(s) on the original: " + ", ".join(unexplained)[:300])
    dup = sorted(f"{f}:{n}" for (f, n), xs in got.items() if (f, n) in dp and len(xs) > 1)
    if dup:
        problems.append("test(s) reported more than once on the original: " + ", ".join(dup)[:200])
    odd = sorted(f"{x['file']}:{x['test']} ({x['status']})" for x in results
                 if x["status"] not in ("Success", "Failure", "Skipped"))
    if odd:
        problems.append("unexpected test status(es) on the original: " + ", ".join(odd)[:200])
    missing = sorted((f, n) for (f, n) in dp if (f, n) not in got)
    missing_unexplained = [f"{f}:{n}" for f, n in missing if f not in setup_failed]
    if results and missing_unexplained:
        problems.append(f"{len(missing_unexplained)} declared test(s) did not run on the original: "
                        + ", ".join(missing_unexplained)[:300])
    rc = run.get("returncode")
    if results and rc not in (0, None) and not failures:
        problems.append(f"forge exited with code {rc} on the original although nothing failed")
    if results and rc == 0 and failures:
        problems.append("forge exited with code 0 on the original although a test failed")
    baseline: dict[str, list[str]] = {}
    excluded = []
    for f, n in sorted(dp):
        xs = got.get((f, n)) or []
        if len(xs) == 1 and xs[0]["status"] == "Success":
            baseline.setdefault(f, []).append(n)
        elif not xs:
            excluded.append({"test": f"{f}:{n}", "original": "NOT_RUN", "why": "setUp() failed on the original"
                             if f in setup_failed else "did not run on the original"})
        else:
            excluded.append({"test": f"{f}:{n}", "original": xs[0]["status"],
                             "why": f"{xs[0]['status'].lower()} on the original: not preservation evidence",
                             "reason": xs[0].get("reason")})
    return {"valid": not problems, "problems": problems, "baseline": baseline, "excluded": excluded,
            "setup_failed_files": setup_failed,
            "results": {f"{x['file']}:{x['test']}": x["status"] for x in results}}


def baseline_filter(baseline: dict[str, list[str]]) -> str:
    """The ``forge test --match-test`` regular expression selecting exactly the baseline test functions (forge
    matches the signature, e.g. ``test_a()``). A test outside the baseline with the same name is also selected; it
    is then an unexplained result (never a PASS)."""
    import re

    names = sorted({n for ns in baseline.values() for n in ns})
    return "^(" + "|".join(re.escape(n) for n in names) + r")\(\)$"


def judge_regression_tests(declared: dict[str, list[str]], original: dict, jo: dict,
                           patched: dict | None) -> tuple[str, str, str, dict, list[dict]]:
    """(status, outcome, summary, evidence, differences) of ``preservation.regression_tests`` (pure), with the
    Phase 4.1 judgement (:func:`patchwarden.repair.validate.judge_test_run`) as the reference for the patched run.

    PASS requires ALL of: a valid original run with a non-empty baseline (:func:`judge_original_tests`); for the
    patched run, no timeout, exit code 0, parseable and complete output, every baseline test reported exactly once
    with Success, and no unexplained, failed or skipped result. A parsed successful test never overrides a failed
    process. FAIL (evidence): a baseline test ran and failed on the patched contract, a ``setUp()`` that succeeds on
    the original fails on the patched contract, or the tests do not compile against it. Everything else is UNKNOWN."""
    from patchwarden.repair.validate import judge_test_run

    ev = {"declared": declared, "original": {"returncode": original.get("returncode"),
                                             "timed_out": original.get("timed_out"), "results": jo.get("results"),
                                             "problems": jo.get("problems"), "wall_s": original.get("wall_s")},
          "baseline": sorted(f"{f}:{n}" for f, n in _pairs(jo.get("baseline") or {})),
          "excluded": jo.get("excluded") or []}
    if not jo.get("valid"):
        return (UNKNOWN, "ORIGINAL_RUN_INVALID", "the regression tests cannot be judged: the run on the original is not "
                "valid: " + "; ".join(jo.get("problems") or [])[:500], ev, [])
    if not jo.get("baseline"):
        return UNKNOWN, "NO_BASELINE", "no declared regression test passes on the original", ev, []
    if patched is None:
        return UNKNOWN, NOT_RUN, "the regression tests were not run on the patched contract", ev, []
    st, summary, det = judge_test_run(returncode=patched.get("returncode"), timed_out=patched.get("timed_out", False),
                                      stdout=patched.get("stdout") or "", stderr=patched.get("stderr") or "",
                                      expected=jo["baseline"])
    results = det.get("results") or []
    bp = _pairs(jo["baseline"])
    bfiles = set(jo["baseline"])
    ev["patched"] = {"returncode": patched.get("returncode"), "timed_out": patched.get("timed_out"),
                     "match_test": patched.get("match_test"), "wall_s": patched.get("wall_s"),
                     "results": {f"{x['file']}:{x['test']}": x["status"] for x in results},
                     "judgement": st, "summary": summary[:600],
                     **{k: det.get(k) for k in ("missing", "unexplained", "duplicated", "not_successful") if det.get(k)}}
    if det.get("output_tail"):
        ev["patched"]["output_tail"] = det["output_tail"][-12:]
    failed_b = [x for x in results if x["status"] == "Failure" and (x["file"], x["name"]) in bp]
    setup_b = [x for x in results if x["status"] == "Failure" and x["name"] == "setUp" and x["file"] in bfiles]
    if failed_b or setup_b:
        diffs = [{"aspect": "test", "test": f"{x['file']}:{x['test']}", "original": "Success", "patched": "Failure",
                  "reason": x.get("reason")} for x in failed_b + setup_b]
        oc = "TEST_REGRESSION" if failed_b else "SETUP_REGRESSION"
        what = (f"{len(failed_b)} regression test(s) that pass on the original fail on the patched contract"
                if failed_b else "a setUp() that succeeds on the original fails on the patched contract")
        return FAIL, oc, what + ": " + ", ".join(f"{d['test']} ({d['reason']})" for d in diffs)[:500], ev, diffs
    if st == "FAIL" and not results:
        return FAIL, "TESTS_DO_NOT_COMPILE", summary, ev, []
    if st == "PASS":
        n = len(bp)
        return (PASS, "TESTS_PASS", f"all {n} baseline regression test(s) ran and passed on the patched contract "
                f"(forge exit 0)" + (f"; {len(jo['excluded'])} declared test(s) not successful on the original were "
                                     "excluded" if jo["excluded"] else ""), ev, [])
    if st == "FAIL":
        summary = "a test outside the baseline failed on the patched contract: " + summary
    return UNKNOWN, INCOMPLETE, summary, ev, []
