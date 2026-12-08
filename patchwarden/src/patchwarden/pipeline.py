"""High-level orchestration used by the CLI: analyze, detect, replay, exploit-test.

Each function produces a structured JSON record (with provenance) and returns it. Detector
inputs honour the task mode: in blind mode no guidance or ground truth is read.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from patchwarden import __version__
from patchwarden.analysis.facts import ContractFacts
from patchwarden.analysis.hypotheses import derive
from patchwarden.analysis.slither_runner import analyze as slither_analyze
from patchwarden.config import Config
from patchwarden.datasets.manifest import DetectorView, Mode, load_detector_view, load_original_sources, load_task
from patchwarden.datasets.registry import resolve_task
from patchwarden.errors import PatchWardenError, TaskNotFoundError
from patchwarden.logging_utils import add_jsonl_handler, get_logger, remove_handler
from patchwarden.properties.model import Property, load_properties
from patchwarden.properties.synthesize import synthesize
from patchwarden.properties.templates import compile_property, resolve_sequence
from patchwarden.provenance import new_run_id, provenance, utc_now
from patchwarden.symbolic import classify as C
from patchwarden.symbolic.detect import Detector
from patchwarden.toolchain.foundry import TargetCompileSpec
from patchwarden.util.jsonio import read_json, write_json

log = get_logger("pipeline")


def _dataset_root(cfg: Config, task_dir: Path) -> Path | None:
    try:
        return cfg.dataset_dir(load_task(task_dir).dataset.name)
    except Exception:
        return None


def _open_view(cfg: Config, task_dir: Path, mode: str) -> DetectorView:
    return load_detector_view(task_dir, mode, dataset_root=_dataset_root(cfg, task_dir))


@dataclass
class RunContext:
    cfg: Config
    run_id: str
    run_dir: Path

    @classmethod
    def create(cls, cfg: Config, kind: str, out_dir: Path | None = None) -> "RunContext":
        run_id = new_run_id(kind)
        # Absolute: external tools (forge/halmos) run with cwd set to a workspace under this dir
        # and must receive an absolute --root.
        run_dir = ((out_dir or cfg.runs_dir) / run_id).resolve()
        run_dir.mkdir(parents=True, exist_ok=True)
        return cls(cfg, run_id, run_dir)


def _target_spec(view: DetectorView, contract: ContractFacts) -> TargetCompileSpec:
    return TargetCompileSpec(solc_version=contract.solc_version or view.task.compiler.version,
                             optimizer=view.task.compiler.optimizer,
                             optimizer_runs=view.task.compiler.optimizer_runs)


def select_target(facts: list[ContractFacts], view: DetectorView, contract_name: str | None) -> tuple[ContractFacts, dict]:
    """Choose the contract under analysis from code-only evidence and record why (Phase 3).

    Candidates are deployable contracts (not interfaces, libraries, abstract contracts — including
    legacy contracts with unimplemented functions — and not inherited by another contract in the
    sources). Ranking: (1) the contract named like the target file; (2) more state-mutating entry
    points; (3) more state variables; (4) declared later in the file. No label or test metadata
    is consulted."""
    if contract_name:
        for c in facts:
            if c.name == contract_name:
                return c, {"selected": c.name, "reason": "requested explicitly", "candidates": []}
        raise PatchWardenError(f"contract {contract_name!r} not found in analysis")
    stem = Path(getattr(view, "entry_file", "") or "").stem.lower()
    if not stem:
        try:
            stem = Path(view.task.detector_source.entry or "").stem.lower()
        except Exception:
            stem = ""
    rows = []
    for pos, c in enumerate(facts):
        rows.append({"name": c.name, "kind": c.kind, "deployable": c.deployable,
                     "file_stem_match": bool(stem) and c.name.lower() == stem,
                     "mutating_entry_points": len(c.mutating_entry_points()) if c.deployable else 0,
                     "state_vars": len([v for v in c.state_vars if not v.constant]), "position": pos})
    cands = [r for r in rows if r["deployable"]]
    if not cands:
        raise PatchWardenError("no deployable contract found in the analysed sources")
    best = sorted(cands, key=lambda r: (not r["file_stem_match"], -r["mutating_entry_points"],
                                        -r["state_vars"], -r["position"]))[0]
    reason = ("only deployable contract" if len(cands) == 1 else "named like the target file"
              if best["file_stem_match"] else "most state-mutating entry points / state among deployable contracts")
    chosen = next(c for c in facts if c.name == best["name"])
    return chosen, {"selected": chosen.name, "reason": reason, "candidates": rows}


def _pick_contract(facts: list[ContractFacts], view: DetectorView, contract_name: str | None) -> ContractFacts:
    return select_target(facts, view, contract_name)[0]


# ---------------------------------------------------------------------------------------
# analyze
# ---------------------------------------------------------------------------------------

def run_analyze(cfg: Config, task_ref: str, mode: str = "blind", file: str | None = None,
                out_dir: Path | None = None) -> dict:
    rc = RunContext.create(cfg, "analyze", out_dir)
    handler = add_jsonl_handler(rc.run_dir / "run.log.jsonl")
    try:
        task_dir = resolve_task(cfg, task_ref)
        view = _open_view(cfg, task_dir, mode)
        log.info("analyzing task %s (mode=%s)", view.task_id, mode)
        record, facts = slither_analyze(cfg, view, file)
        hypotheses = {}
        if record.get("status") == "OK":
            for c in facts:
                hs = derive(c)
                if hs:
                    hypotheses[c.name] = [h.to_dict() for h in hs]
        out = {
            "schema": "patchwarden.analysis/1",
            "run_id": rc.run_id,
            "task_id": view.task_id,
            "mode": mode,
            "detector_view": view.as_dict(),
            "analysis": record,
            "hypotheses": hypotheses,
            "provenance": provenance(cfg, {"command": "analyze", "task_ref": task_ref}),
        }
        path = write_json(rc.run_dir / "analysis.json", out)
        log.info("analysis written to %s (status=%s)", path, record.get("status"))
        out["_path"] = str(path)
        return out
    finally:
        remove_handler(handler)


# ---------------------------------------------------------------------------------------
# detect
# ---------------------------------------------------------------------------------------

def _load_or_synthesize(cfg: Config, view: DetectorView, contract: ContractFacts,
                        property_file: str | None) -> tuple[list[Property], str]:
    if property_file:
        props = load_properties(property_file)
        props = [p for p in props if p.target.contract == contract.name or p.target.contract == "*"]
        for p in props:
            if p.target.contract == "*":
                p.target.contract = contract.name
        return props, f"user property file {property_file}"
    return synthesize(contract), "synthesized from static-analysis hypotheses"


def run_detect(cfg: Config, task_ref: str, mode: str = "blind", property_file: str | None = None,
               file: str | None = None, contract_name: str | None = None,
               out_dir: Path | None = None, run_replay: bool = False, depth: int | None = None) -> dict:
    rc = RunContext.create(cfg, "detect", out_dir)
    handler = add_jsonl_handler(rc.run_dir / "run.log.jsonl")
    witness_dir = rc.run_dir / "witnesses"
    witness_dir.mkdir(exist_ok=True)
    try:
        task_dir = resolve_task(cfg, task_ref)
        view = _open_view(cfg, task_dir, mode)
        log.info("detect: task=%s mode=%s", view.task_id, mode)
        record, facts = slither_analyze(cfg, view, file)
        if record.get("status") != "OK":
            out = _detect_error(rc, view, mode, task_ref, "analysis failed", record)
            write_json(rc.run_dir / "detect.json", out)
            return out
        contract = _pick_contract(facts, view, contract_name)
        props, prop_source = _load_or_synthesize(cfg, view, contract, property_file)

        src_map = _detector_source_map(view)
        spec = _target_spec(view, contract)
        workdir = rc.run_dir / "workspace"
        target_file = "Target.sol" if view.task.detector_source.location == "task_dir" else _entry_name(view)
        det = Detector(cfg, workdir, src_map, spec, target_file, task_id=view.task_id, mode=mode)
        results = []
        for prop in props:
            log.info("  property %s (%s, %s, %s)", prop.id, prop.template, prop.origin, prop.requirement_status)
            pr = det.detect_property(contract, prop, witness_dir, depth_override=depth)
            results.append(pr.as_dict())

        summary = _summarize(results)
        out = {
            "schema": "patchwarden.detection/1",
            "run_id": rc.run_id,
            "task_id": view.task_id,
            "mode": mode,
            "contract": contract.name,
            "property_source": prop_source,
            "guidance_attached": view.guidance is not None,
            "summary": summary,
            "properties": results,
            "analysis_hypotheses": {contract.name: [h.to_dict() for h in derive(contract)]},
            "provenance": provenance(cfg, {"command": "detect", "task_ref": task_ref,
                                           "property_file": property_file, "depth_override": depth}),
        }
        write_json(rc.run_dir / "detect.json", out)
        log.info("detect complete: %s", summary)

        if run_replay:
            out["replays"] = _replay_all(cfg, view, task_dir, contract, results, witness_dir, rc.run_dir)
            out["findings"] = classify_findings(results, out["replays"])
            out["summary"]["findings"] = _finding_counts(out["findings"])
            write_json(rc.run_dir / "detect.json", out)
        out["_path"] = str(rc.run_dir / "detect.json")
        out["_run_dir"] = str(rc.run_dir)
        return out
    finally:
        remove_handler(handler)


def _entry_name(view: DetectorView) -> str:
    e = view.task.detector_source.entry_file
    return Path(e).name if e else "Target.sol"


def _detector_source_map(view: DetectorView) -> dict[str, str]:
    """Map workspace src paths -> contents from the detector-visible sources."""
    if view.task.detector_source.location == "task_dir":
        entry = view.entry_path()
        return {"src/Target.sol": entry.read_text(encoding="utf-8")}
    # In-place dataset sources (single-file analysis target): copy the analysed file.
    out = {}
    for f in view.source_files():
        out[f"src/{f.name}"] = f.read_text(encoding="utf-8", errors="replace")
    return out


def _summarize(results: list[dict]) -> dict:
    by = {C.VIOLATED: 0, C.PROVED_BOUNDED: 0, C.UNKNOWN: 0}
    origin: dict[str, int] = {}
    validation: dict[str, int] = {}
    for r in results:
        by[r["status"]] = by.get(r["status"], 0) + 1
        req = r.get("requirement") or {}
        origin[req.get("origin", "unknown")] = origin.get(req.get("origin", "unknown"), 0) + 1
        vs = req.get("validation_status", "unknown")
        validation[vs] = validation.get(vs, 0) + 1
    return {"properties": len(results), **{k.lower(): v for k, v in by.items()},
            "violated_properties": [r["property_id"] for r in results if r["status"] == C.VIOLATED],
            "by_origin": origin, "by_validation_status": validation}


# Finding classes. Phase 2: origin (who proposed the property) and validation (is it an
# independently established requirement?) are separate; only a CONFIRMED violation of an
# independently established requirement is a security finding.
FINDING_SECURITY = "confirmed_security_finding"
FINDING_UNREVIEWED_USER = "confirmed_violation_unreviewed_user_property"
FINDING_INFERRED = "confirmed_violation_inferred_hypothesis"
FINDING_UNRESOLVED = "confirmed_violation_unresolved_hypothesis"
FINDING_LABEL = "confirmed_violation_label_hypothesis"
FINDING_REJECTED = "confirmed_violation_rejected_property"
FINDING_UNCONFIRMED = "unconfirmed_counterexample"

FINDING_NOTES = {
    FINDING_SECURITY: "violation of an independently established requirement (explicit validation evidence), "
                      "confirmed by concrete replay",
    FINDING_UNREVIEWED_USER: "real violating execution of a user-supplied property that has no validation evidence "
                             "yet; review the requirement before treating it as a vulnerability",
    FINDING_INFERRED: "real violating execution of a property patchwarden inferred from the code; the property is an "
                      "unreviewed hypothesis about intent, not an established requirement",
    FINDING_LABEL: "real violating execution of a property derived from a dataset label (labels are unverified)",
    FINDING_UNRESOLVED: "real violating execution of an inferred property whose applicability the code evidence "
                        "could not resolve (e.g. repetition may be intended); needs review, not a vulnerability",
    FINDING_REJECTED: "real violating execution of a property that review rejected as a requirement "
                      "(e.g. intended behaviour); not a vulnerability",
    FINDING_UNCONFIRMED: "symbolic counterexample that concrete replay did not confirm",
}


def finding_class(confirmed: bool, requirement: dict | None) -> str:
    req = requirement or {}
    if not confirmed:
        return FINDING_UNCONFIRMED
    vs = req.get("validation_status")
    if vs == "independently_established" and req.get("validation_evidence"):
        return FINDING_SECURITY
    if vs == "rejected":
        return FINDING_REJECTED
    return {"user_supplied": FINDING_UNREVIEWED_USER, "dataset_label": FINDING_LABEL}.get(
        req.get("origin"), FINDING_INFERRED)


def classify_findings(results: list[dict], replays: list[dict]) -> list[dict]:
    """One record per replayed witness, classified by replay confirmation, property origin and
    semantic validation status."""
    by_id = {r["property_id"]: r for r in results}
    out = []
    for rp in replays:
        prop = by_id.get(rp["property_id"], {})
        req = prop.get("requirement") or {}
        cls = finding_class(rp.get("confirmation", {}).get("status") == "CONFIRMED", req)
        out.append({"finding_class": cls, "property_id": rp["property_id"], "check_id": rp.get("check_id"),
                    "sequence": rp.get("sequence"), "requirement": prop.get("requirement"),
                    "origin": req.get("origin"), "validation_status": req.get("validation_status"),
                    "confirmation": rp.get("confirmation"),
                    "is_security_finding": cls == FINDING_SECURITY, "note": FINDING_NOTES[cls]})
    return out


def _finding_counts(findings: list[dict]) -> dict:
    out: dict[str, int] = {}
    for f in findings:
        out[f["finding_class"]] = out.get(f["finding_class"], 0) + 1
    return out


def _detect_error(rc: RunContext, view, mode, task_ref, reason, record) -> dict:
    return {"schema": "patchwarden.detection/1", "run_id": rc.run_id, "task_id": view.task_id, "mode": mode,
            "status": "ERROR", "reason": reason, "analysis": record,
            "provenance": provenance(rc.cfg, {"command": "detect", "task_ref": task_ref})}


# ---------------------------------------------------------------------------------------
# replay
# ---------------------------------------------------------------------------------------

def _rebuild_plan(cfg: Config, view: DetectorView, contract: ContractFacts, witness: dict):
    """Rebuild the exact plan a witness was produced from: same property, same call sequence and
    the environment schedule recorded in the witness (not the current configuration)."""
    from patchwarden.properties.model import Property
    from patchwarden.symbolic.witness import WITNESS_SCHEMA, environment_from_witness

    if witness.get("schema") != WITNESS_SCHEMA:
        raise PatchWardenError(f"witness schema {witness.get('schema')!r} is not supported by this version "
                         f"({WITNESS_SCHEMA}); re-run detect")
    spec = witness.get("property_spec")
    if not spec:
        raise PatchWardenError("witness has no embedded property spec; cannot rebuild the replay plan")
    prop = Property.model_validate(spec)
    seq = resolve_sequence(cfg, contract, prop, list(witness.get("sequence") or []))
    plan = compile_property(cfg, contract, prop, sequence=seq, env_override=environment_from_witness(witness))
    plan.property_id = witness.get("check_id") or prop.id
    return plan


def _replay_sources(view: DetectorView, task_dir: Path) -> tuple[dict[str, str], str]:
    """Source map of the ORIGINAL (unmodified) contract used for concrete replay, and the name
    of the file that defines the deployed contract."""
    orig = load_original_sources(task_dir)
    if orig.location == "task_dir":
        text = (task_dir / orig.root / orig.entry_file).read_text(encoding="utf-8")
        return {"src/Target.sol": text}, "Target.sol"
    return _detector_source_map(view), _entry_name(view)


@dataclass
class ReplayInputs:
    """Everything needed to replay one witness: the plan rebuilt from the witness, and the
    original sources/compiler settings of the task it was found on."""
    view: DetectorView
    task_dir: Path
    contract: ContractFacts
    plan: object  # CheckPlan
    sources: dict[str, str]
    spec: TargetCompileSpec
    target_file: str


def load_replay_inputs(cfg: Config, task_ref: str | None, witness: dict) -> ReplayInputs:
    task_ref = task_ref or witness.get("task_id")
    if not task_ref:
        raise TaskNotFoundError("no task reference (pass --task or use a witness with task_id)")
    task_dir = resolve_task(cfg, task_ref)
    view = _open_view(cfg, task_dir, witness.get("mode", "blind"))
    _record, facts = slither_analyze(cfg, view, None)
    contract = _pick_contract(facts, view, witness.get("contract"))
    plan = _rebuild_plan(cfg, view, contract, witness)
    sources, target_file = _replay_sources(view, task_dir)
    return ReplayInputs(view, task_dir, contract, plan, sources, _target_spec(view, contract), target_file)


def run_replay(cfg: Config, task_ref: str | None, witness_file: str, out_dir: Path | None = None,
               with_anvil: bool | None = None) -> dict:
    from patchwarden.replay.anvil_replay import anvil_replay
    from patchwarden.replay.foundry_replay import replay_witness

    rc = RunContext.create(cfg, "replay", out_dir)
    handler = add_jsonl_handler(rc.run_dir / "run.log.jsonl")
    try:
        witness = read_json(witness_file)
        ri = load_replay_inputs(cfg, task_ref, witness)
        task_ref = task_ref or witness.get("task_id")
        mode = witness.get("mode", "blind")
        plan = ri.plan

        workdir = rc.run_dir / "replay_workspace"
        fr = replay_witness(cfg, workdir, ri.sources, ri.spec, plan, witness, ri.target_file)
        out = {"schema": "patchwarden.replay_run/2", "run_id": rc.run_id, "task_id": ri.view.task_id, "mode": mode,
               "witness_file": str(witness_file), "property_id": witness.get("property_id"),
               "check_id": witness.get("check_id"), "sequence": witness.get("sequence"),
               "foundry_replay": fr.as_dict()}
        do_anvil = cfg.get("replay.anvil", True) if with_anvil is None else with_anvil
        if do_anvil:
            ar = anvil_replay(cfg, workdir, plan, witness, ri.target_file)
            out["anvil_replay"] = ar.as_dict()
        out["confirmation"] = _confirmation(out)
        from patchwarden.properties.model import Property
        req = Property.model_validate(witness["property_spec"]).evidence.provenance_record()
        out["finding"] = classify_findings([{"property_id": witness.get("property_id"), "requirement": req}],
                                           [out])[0]
        out["provenance"] = provenance(cfg, {"command": "replay", "task_ref": task_ref, "witness": witness_file})
        write_json(rc.run_dir / "replay.json", out)
        out["_path"] = str(rc.run_dir / "replay.json")
        log.info("replay: %s", out["confirmation"])
        return out
    finally:
        remove_handler(handler)


def _confirmation(out: dict) -> dict:
    fr = out.get("foundry_replay", {})
    ar = out.get("anvil_replay", {})
    return {
        "status": fr.get("status"),
        "foundry": fr.get("status"),
        "anvil": ar.get("status"),
        "independently_reproduced": fr.get("status") == "CONFIRMED" and ar.get("status") == "reproduced",
    }


def unreplayable_record(property_id: str, sc: dict, reason: str) -> dict:
    """Replay record for a VIOLATED sequence check that could not be replayed at all: it is
    reported (and classified as an unconfirmed counterexample), never dropped."""
    return {"property_id": property_id, "check_id": sc.get("check_id"), "sequence": sc.get("sequence"),
            "witness_file": sc.get("witness_file"), "foundry_replay": None,
            "confirmation": {"status": "UNCONFIRMED", "foundry": None, "anvil": None,
                             "independently_reproduced": False, "reason": reason}}


def _replay_all(cfg: Config, view: DetectorView, task_dir: Path, contract: ContractFacts,
                results: list[dict], witness_dir: Path, run_dir: Path) -> list[dict]:
    from patchwarden.replay.anvil_replay import anvil_replay
    from patchwarden.replay.foundry_replay import replay_witness

    src_map, target_file = _replay_sources(view, task_dir)
    spec = _target_spec(view, contract)
    out = []
    i = 0
    for r in results:
        if r["status"] != C.VIOLATED:
            continue
        for sc in r["sequence_checks"]:
            if (sc.get("classification") or {}).get("status") != C.VIOLATED:
                continue
            witness = sc.get("witness")
            if not witness:  # a counterexample that cannot be replayed is never confirmed
                why = (sc.get("classification") or {}).get("witness_error") or "no witness was extracted"
                out.append(unreplayable_record(r["property_id"], sc, f"no replayable witness: {why}"))
                continue
            try:
                plan = _rebuild_plan(cfg, view, contract, witness)
            except PatchWardenError as exc:
                out.append(unreplayable_record(r["property_id"], sc, f"replay plan could not be rebuilt: {exc}"))
                continue
            i += 1
            wd = run_dir / f"replay_{i}"
            fr = replay_witness(cfg, wd, src_map, spec, plan, witness, target_file)
            rec = {"property_id": r["property_id"], "check_id": sc["check_id"], "sequence": sc["sequence"],
                   "witness_file": sc.get("witness_file"), "foundry_replay": fr.as_dict()}
            if cfg.get("replay.anvil", True):
                rec["anvil_replay"] = anvil_replay(cfg, wd, plan, witness, target_file).as_dict()
            rec["confirmation"] = _confirmation(rec)
            out.append(rec)
    return out


# ---------------------------------------------------------------------------------------
# exploit tests (known-exploit reproduction)
# ---------------------------------------------------------------------------------------

def run_exploit_tests(cfg: Config, task_ref: str, out_dir: Path | None = None) -> dict:
    from patchwarden.replay.exploit_tests import run_exploit_tests as _run

    rc = RunContext.create(cfg, "exploit-tests", out_dir)
    task_dir = resolve_task(cfg, task_ref)
    task = load_task(task_dir)
    dataset_root = cfg.dataset_dir(task.dataset.name)
    res = _run(cfg, task_dir, dataset_root)
    out = {"schema": "patchwarden.exploit_run/1", "run_id": rc.run_id, "task_id": task.task_id,
           "result": res.as_dict(), "provenance": provenance(cfg, {"command": "exploit-tests"})}
    write_json(rc.run_dir / "exploit_tests.json", out)
    out["_path"] = str(rc.run_dir / "exploit_tests.json")
    return out
