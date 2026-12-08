"""Symbolic detection orchestrator.

For each property:
  1. enumerate every call sequence of length 1..d over the complete set of state-mutating entry
     points (including fallback/receive); record automatically excluded entry points and whether
     the enumeration was truncated;
  2. compile one fixed-sequence plan + Halmos harness per sequence (a compilation failure is
     recorded as an UNKNOWN check, never silently dropped);
  3. build one Foundry workspace incrementally and run Halmos (Z3) per harness under explicit
     bounds;
  4. classify each sequence check (VIOLATED / PROVED_BOUNDED / UNKNOWN) and extract a complete
     multi-transaction witness for every violation;
  5. aggregate: VIOLATED if any sequence is violated; PROVED_BOUNDED only if every required
     sequence produced a PROVED_BOUNDED result and there are no coverage gaps; else UNKNOWN.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

from patchwarden.analysis.facts import ContractFacts
from patchwarden.config import Config
from patchwarden.errors import PatchWardenError, PropertyError
from patchwarden.logging_utils import get_logger
from patchwarden.properties.harness import HarnessWriter, generate_harness
from patchwarden.properties.model import Property, dump_property
from patchwarden.properties.plan import CheckPlan
from patchwarden.properties.templates import PINNED_ENV, compile_property, enumerate_sequences
from patchwarden.symbolic import classify as C
from patchwarden.symbolic.witness import extract
from patchwarden.toolchain import halmos as H
from patchwarden.toolchain.foundry import TargetCompileSpec, create_workspace, forge_build
from patchwarden.util.jsonio import write_json

log = get_logger("detect")


@dataclass
class SequenceCheck:
    check_id: str
    sequence: list[str]
    harness_contract: str | None
    classification: dict
    witness_file: str | None = None
    witness: dict | None = None
    halmos: dict | None = None
    unmodeled_behaviours: list[str] = field(default_factory=list)
    environment_dependencies: list[str] = field(default_factory=list)

    harness_mode: str = "stack"  # "storage" after the stack-too-deep fallback
    # Phase 3.1 hard budget: "cut" (Halmos stopped at the per-contract limit), "not_run" (limit reached
    # before this check started), None (the budget played no role)
    budget: str | None = None

    @property
    def status(self) -> str:
        return self.classification.get("status", C.UNKNOWN)


@dataclass
class PropertyResult:
    property_id: str
    title: str
    kind: str
    template: str
    contract: str
    status: str
    reason: str
    requirement: dict
    property_spec: dict = field(default_factory=dict)
    coverage: dict = field(default_factory=dict)
    sequence_checks: list[SequenceCheck] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    bounds: dict = field(default_factory=dict)
    assumptions: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        d = asdict(self)
        d["evidence_source"] = self.requirement.get("evidence_source")
        return d


def _bounds_record(plan: CheckPlan, depth: int) -> dict:
    return {
        "attacker_model": "eoa",
        "sequence_depth": depth,
        "loop": plan.loop,
        "array_lengths": plan.array_lengths,
        "bytes_lengths": plan.bytes_lengths,
        "dynamic_array_length": plan.dynamic_array_length,
        "solver": "z3",
        "solver_timeout_assertion": plan.solver_timeout_assertion,
        "wall_clock_timeout_s_per_sequence": plan.timeout_seconds,
        "initial_target_balance": plan.initial_target_balance,
        "msg_value_max_per_payable_step": plan.msg_value_max,
        "environment": plan.env.as_dict(),
        "storage": "concrete initial state (deployment + setup transactions)",
    }


class Detector:
    def __init__(self, cfg: Config, workdir: Path, target_source: dict[str, str], target_spec: TargetCompileSpec,
                 target_file: str = "Target.sol", task_id: str = "", mode: str = "blind"):
        self.cfg = cfg
        self.workdir = Path(workdir).resolve()
        self.target_source = target_source
        self.target_spec = target_spec
        self.target_file = target_file
        self.task_id = task_id
        self.mode = mode
        self.harness_solc = cfg.get("tools.harness_solc", "0.8.28")
        self._created = False
        self._built_ok = False
        self._build_error = ""
        self._build_budget_event: str | None = None

    def detect_property(self, contract: ContractFacts, prop: Property, witness_dir: Path,
                        depth_override: int | None = None) -> PropertyResult:
        spec = dump_property(prop)
        self._current_spec = spec  # embedded in every witness so replay can rebuild the plan
        res = PropertyResult(property_id=prop.id, title=prop.title, kind=prop.kind.value, template=prop.template,
                             contract=contract.name, status=C.UNKNOWN, reason="",
                             requirement=prop.evidence.provenance_record(), property_spec=spec)
        try:
            enum = enumerate_sequences(self.cfg, contract, prop, depth_override)
            base_plan = compile_property(self.cfg, contract, prop, depth_override=depth_override)
        except PropertyError as exc:
            res.unsupported = [str(exc)]
            res.reason = f"property cannot be checked: {exc}"
            return res
        res.bounds = _bounds_record(base_plan, enum.depth)
        res.assumptions = {"environment": base_plan.env_assumptions_sol, "property": base_plan.assumptions_sol,
                           "post_sequence": base_plan.post_assumptions_sol,
                           "caller_unauthorized": prop.assumptions.caller_unauthorized,
                           "authorization_from_analysis": prop.assumptions.authorization_from_analysis}
        res.coverage = {
            "entry_points": [e.signature for e in enum.entry_points],
            "excluded_entry_points": enum.excluded_entry_points,
            "restricted_to": enum.restricted_to,
            "sequences_required": enum.total_possible,
            "sequences_enumerated": len(enum.sequences),
            "truncated": enum.truncated,
        }
        if not base_plan.supported:
            res.unsupported = base_plan.unsupported
            res.reason = "property not supported in Phase 1: " + "; ".join(base_plan.unsupported)
            return res

        blockers: list[str] = []
        if enum.excluded_entry_points:
            blockers.append("entry points not modeled: " + ", ".join(
                f"{e['signature']} ({e['reason']})" for e in enum.excluded_entry_points))
        if enum.truncated:
            blockers.append(f"sequence enumeration truncated at {enum.max_sequences} of {enum.total_possible}")

        plans: dict[str, tuple[CheckPlan, list[str]]] = {}
        new_files: dict[str, str] = {}
        checks: list[SequenceCheck] = []
        for k, seq in enumerate(enum.sequences):
            sig = [f.signature for f in seq]
            check_id = f"{prop.id}__q{k}"
            try:
                plan = compile_property(self.cfg, contract, prop, sequence=seq)
                plan.property_id = check_id
                src = generate_harness(plan, self.harness_solc, self.target_file)
            except PropertyError as exc:
                checks.append(SequenceCheck(check_id, sig, None, C.Classification(
                    C.UNKNOWN, f"harness could not be generated: {exc}", None, None).as_dict()))
                continue
            name = HarnessWriter(plan, self.harness_solc, self.target_file).contract_name()
            new_files[f"test/{name}.t.sol"] = src
            plans[name] = (plan, sig)
        harness_mode = "stack"
        if new_files:
            self._build(new_files)
            if not self._built_ok and "Stack too deep" in self._build_error:
                # Fallback: regenerate this property's harnesses with storage-backed inputs and
                # observations (same checks, no stack locals) and rebuild once.
                log.warning("property %s: harness hit 'Stack too deep'; rebuilding in storage mode", prop.id)
                new_files = {f"test/{name}.t.sol": generate_harness(plan, self.harness_solc, self.target_file,
                                                                     storage_mode=True)
                             for name, (plan, _sig) in plans.items()}
                self._build(new_files)
                harness_mode = "storage"
        for name, (plan, sig) in plans.items():
            sc = self._run_one(name, plan, sig, witness_dir)
            sc.harness_mode = harness_mode
            checks.append(sc)

        res.sequence_checks = checks
        res.status, res.reason = C.aggregate([(" -> ".join(c.sequence), c.status) for c in checks],
                                             expected=enum.total_possible, blockers=blockers)
        return res

    def _run_one(self, harness_contract: str, plan: CheckPlan, sig: list[str], witness_dir: Path) -> SequenceCheck:
        uncontrolled = [d for d in plan.environment_dependencies if d not in PINNED_ENV]
        sc = SequenceCheck(plan.property_id, sig, harness_contract, {},
                           unmodeled_behaviours=plan.unmodeled_behaviours,
                           environment_dependencies=plan.environment_dependencies)
        from patchwarden.util import budget as _budget

        if self._build_budget_event or _budget.exhausted():
            sc.budget = "not_run"
            sc.classification = C.Classification(C.UNKNOWN, "not run: hard per-contract time limit reached",
                                                 None, None).as_dict()
            return sc
        if not self._built_ok:
            sc.classification = C.Classification(C.UNKNOWN, f"harness build failed: {self._build_error[-800:]}",
                                                 None, None).as_dict()
            return sc
        jo = self.workdir / f"halmos_{harness_contract}.json"
        smt = self.workdir / f"smt_{harness_contract}"
        argv = H.build_command(self.cfg, self.workdir, harness_contract, "check_", plan.loop, plan.array_lengths,
                               plan.bytes_lengths, plan.solver_timeout_assertion,
                               self.cfg.get("symbolic.solver_timeout_branching", "1ms"),
                               self.cfg.get("symbolic.storage_layout", "solidity"), jo, smt)
        hrun = H.run(self.cfg, argv, jo, timeout=plan.timeout_seconds, cwd=self.workdir)
        main = hrun.outcomes.get("check_prop")
        covers = []
        for cov in plan.covers:
            safe = "".join(ch if ch.isalnum() else "_" for ch in cov.id)
            covers.append(({"id": cov.id, "required": cov.required, "description": cov.description},
                           hrun.outcomes.get(f"check_cover_{safe}")))
        cls = C.classify(main, covers, hrun, unmodeled=plan.unmodeled_behaviours, uncontrolled_env=uncontrolled)
        sc.classification = cls.as_dict()
        if hrun.budget_event:
            sc.budget = "cut" if hrun.budget_event == "cut" else "not_run"
        sc.halmos = {"argv": argv, "returncode": hrun.returncode, "timed_out": hrun.timed_out,
                     "duration_s": round(hrun.duration_s, 2), "json_output": str(jo) if hrun.json_path else None,
                     "error": hrun.error, "global_warnings": [w.__dict__ for w in hrun.global_warnings],
                     "stdout_tail": H.strip_ansi(hrun.stdout)[-3000:]}
        if cls.status == C.VIOLATED and main is not None:
            valid = [m for m in main.models if m.get("is_valid")]
            try:
                w = extract(plan, valid[0].get("model", {}), task_id=self.task_id, mode=self.mode,
                            property_spec=self._current_spec or {})
                wf = witness_dir / f"{plan.property_id}.witness.json"
                write_json(wf, w)
                sc.witness_file = str(wf)
                sc.witness = w
            except PatchWardenError as exc:
                sc.classification["witness_error"] = str(exc)
        return sc

    _current_spec: dict | None = None

    # -- workspace ----------------------------------------------------------------------
    def _build(self, new_files: dict[str, str]) -> None:
        """Create the workspace skeleton once, then write harness files and compile
        incrementally (forge build reuses cached artifacts of unchanged files)."""
        if not self._created:
            create_workspace(self.cfg, self.workdir, self.target_spec, self.target_source, tests={})
            self._created = True
        for rel, content in new_files.items():
            p = self.workdir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        b = forge_build(self.cfg, self.workdir, timeout=self.cfg.get("symbolic.build_timeout_seconds", 900))
        self._build_budget_event = b.budget_event
        if b.budget_event:  # stopped/refused by the hard per-contract budget: not a harness defect
            self._built_ok = False
            self._build_error = "harness build stopped at the hard per-contract time limit"
            return
        self._built_ok = b.returncode == 0
        self._build_error = "" if self._built_ok else H.strip_ansi((b.stdout + b.stderr))[-3000:]
        if not self._built_ok:
            log.error("harness workspace build failed: %s", self._build_error[-500:])
            # Keep this property's harnesses for inspection, but out of the build, so that one
            # property's uncompilable harness cannot make every later property's build fail.
            failed_dir = self.workdir / "failed_harnesses"
            failed_dir.mkdir(exist_ok=True)
            for rel in new_files:
                src = self.workdir / rel
                if src.exists():
                    src.replace(failed_dir / src.name)
