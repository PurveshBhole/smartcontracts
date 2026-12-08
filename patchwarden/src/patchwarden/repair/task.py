"""Repair tasks and repair eligibility (Phase 4, Tasks 2 and 6).

A repair task is built from ONE record of a discovery run (``discovery.json``). It is self-contained: the
detector-visible source text and its hash, the exact compiler settings, the violated requirement (the full
property spec with its validation evidence), the complete witness, the replay evidence (Foundry and the
independent Anvil reproduction, with the observed pre/post state), the per-sequence verification results
(including the non-vacuity covers), and the properties that held on the original contract (used later as
regression obligations). It never contains benchmark labels, ground truth or reference fixes: discovery
runs blind, and nothing else is read.

Eligibility (default, ``established``): the record's conclusion is ``confirmed_security_finding``, which
already means VIOLATED + replay CONFIRMED + a requirement that is ``independently_established`` with
explicit validation evidence; in addition the violation must have been reproduced on the independent Anvil
node. Research mode (``research_unreviewed=True``, explicit opt-in) also admits replay-confirmed violations of
unreviewed or unresolved hypotheses and of unreviewed user properties; every output of such a task is marked
provisional and research-only. A requirement that review *rejected* (intended behaviour) and label-derived
properties are never eligible.
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from patchwarden.config import Config
from patchwarden.errors import PatchWardenError
from patchwarden.util.jsonio import read_json, write_json
from patchwarden.util.paths import portable, resolve

REPAIR_TASK_SCHEMA = "patchwarden.repair_task/1"

ESTABLISHED = "confirmed_security_finding"
RESEARCH_ADMISSIBLE = {"confirmed_violation_inferred_hypothesis", "confirmed_violation_unresolved_hypothesis",
                       "confirmed_violation_unreviewed_user_property"}
NEVER = {"confirmed_violation_rejected_property": "the requirement was reviewed and rejected (the behaviour is "
                                                  "intended); there is nothing to repair",
         "confirmed_violation_label_hypothesis": "the property was derived from dataset labels; labels must not "
                                                 "drive blind repair"}


class RepairTaskError(PatchWardenError):
    pass


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Eligibility(_M):
    eligible: bool
    mode: Literal["established", "research_unreviewed", "ineligible"]
    provisional: bool  # True for every research-mode task
    research_only: bool
    conclusion: str
    requirement_status: str | None
    foundry_confirmed: bool
    anvil_reproduced: bool
    reasons: list[str] = Field(default_factory=list)


class ReplayEvidence(_M):
    foundry_status: str | None
    anvil_status: str | None
    pre_state: dict[str, Any] = Field(default_factory=dict)
    post_state: dict[str, Any] = Field(default_factory=dict)
    property_holds_on_replay: bool | None = None
    step_txs: list[dict] = Field(default_factory=list)
    replay_file: str | None = None


class RelatedProperty(_M):
    candidate_id: str
    template: str
    title: str
    conclusion: str
    functions: list[str] = Field(default_factory=list)
    variables: list[str] = Field(default_factory=list)
    property: dict


class RepairTask(_M):
    schema_: str = Field(REPAIR_TASK_SCHEMA, alias="schema")
    created_utc: str
    task_id: str
    mode: str
    contract: str
    source_file: str  # workspace-relative name of the editable file (e.g. "Target.sol")
    source_sha256: str
    source_text: str
    compiler: dict  # version, optimizer, optimizer_runs, evm_version
    candidate_id: str
    candidate_functions: list[str] = Field(default_factory=list)  # functions the candidate property is about
    candidate_variables: list[str] = Field(default_factory=list)  # storage variables it observes
    requirement: dict  # id, title, template, params, statements, requirement_status, origin
    property: dict  # full property spec (patchwarden.property/1) incl. validation evidence
    conclusion: str
    verification: dict  # status, refined status, per-sequence checks with covers
    witness: dict
    replay: ReplayEvidence
    related_properties: list[RelatedProperty] = Field(default_factory=list)
    discovery: dict  # run_id, path, rules_hash, strategy, seed, time limit
    allowed_files: list[str]
    regression_tests: list[str] = Field(default_factory=list)  # Foundry test files (paths)
    eligibility: Eligibility
    notes: list[str] = Field(default_factory=list)

    def dump(self) -> dict:
        return self.model_dump(mode="json", by_alias=True)


def assess_eligibility(rec: dict, research_unreviewed: bool = False) -> Eligibility:
    concl = rec.get("conclusion") or ""
    prov = rec.get("provenance") or {}
    req_status = prov.get("requirement_status") or prov.get("validation_status")
    replay = rec.get("replay") or {}
    foundry = replay.get("status") == "CONFIRMED"
    anvil = any((r.get("confirmation") or {}).get("status") == "CONFIRMED" and r.get("anvil_status") == "reproduced"
                for r in replay.get("records") or [])
    base = dict(conclusion=concl, requirement_status=req_status, foundry_confirmed=foundry, anvil_reproduced=anvil)
    reasons: list[str] = []
    if concl in NEVER:
        return Eligibility(eligible=False, mode="ineligible", provisional=False, research_only=False,
                           reasons=[NEVER[concl]], **base)
    if not foundry:
        reasons.append("no replay-confirmed violation (the Foundry replay did not confirm the counterexample)")
    if concl == ESTABLISHED:
        if req_status != "independently_established":
            reasons.append(f"requirement status is {req_status!r}, not independently_established")
        if not anvil:
            reasons.append("the violation was not reproduced on the independent Anvil node")
        if reasons:
            return Eligibility(eligible=False, mode="ineligible", provisional=False, research_only=False,
                               reasons=reasons, **base)
        return Eligibility(eligible=True, mode="established", provisional=False, research_only=False,
                           reasons=["replay-confirmed (Foundry + Anvil) violation of an independently established "
                                    "requirement"], **base)
    if concl in RESEARCH_ADMISSIBLE:
        if not research_unreviewed:
            return Eligibility(eligible=False, mode="ineligible", provisional=False, research_only=False,
                               reasons=reasons + [f"{concl}: the violated property is an unreviewed hypothesis, not an "
                                                  "established requirement; repair requires an independently "
                                                  "established requirement (or the explicit research mode)"], **base)
        if reasons:
            return Eligibility(eligible=False, mode="ineligible", provisional=False, research_only=True,
                               reasons=reasons, **base)
        return Eligibility(eligible=True, mode="research_unreviewed", provisional=True, research_only=True,
                           reasons=["research mode: replay-confirmed violation of an UNREVIEWED hypothesis; every "
                                    "output is provisional and must not be presented as a vulnerability repair"],
                           **base)
    return Eligibility(eligible=False, mode="ineligible", provisional=False, research_only=False,
                       reasons=reasons + [f"conclusion {concl!r} is not a replay-confirmed violation"], **base)


def _sha_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def requirement_view(rec: dict) -> dict:
    prop = rec.get("property") or {}
    prov = rec.get("provenance") or {}
    statements = [e.get("statement") for e in prov.get("validation_evidence") or [] if e.get("statement")]
    return {"id": prop.get("id"), "title": prop.get("title") or rec.get("title"), "template": prop.get("template"),
            "params": prop.get("params") or {}, "kind": prop.get("kind"), "statements": statements,
            "requirement_status": prov.get("requirement_status"), "origin": prov.get("origin"),
            "assumptions": prop.get("assumptions") or {}, "bounds": prop.get("bounds") or {}}


def build_repair_task(cfg: Config, discovery_file: str | Path, candidate_id: str, *, research_unreviewed: bool = False,
                      regression_tests: list[str] | None = None, require_eligible: bool = True) -> RepairTask:
    from patchwarden.datasets.registry import resolve_task
    from patchwarden.pipeline import _open_view

    dpath = resolve(discovery_file)
    if dpath is None or not dpath.is_file():
        raise RepairTaskError(f"discovery file not found: {discovery_file}")
    disc = read_json(dpath)
    if disc.get("mode") != "blind":
        raise RepairTaskError(f"discovery run {disc.get('run_id')} ran in {disc.get('mode')!r} mode; repair tasks are "
                              "built from blind runs only (no labels or guidance)")
    recs = [r for r in disc.get("records") or [] if r.get("candidate_id") == candidate_id]
    if not recs:
        known = [r["candidate_id"] for r in disc.get("records") or []]
        raise RepairTaskError(f"candidate {candidate_id!r} not in {dpath}; candidates: {known}")
    rec = recs[0]
    elig = assess_eligibility(rec, research_unreviewed)
    if require_eligible and not elig.eligible:
        raise RepairTaskError("not eligible for repair: " + "; ".join(elig.reasons))
    task_dir = resolve_task(cfg, disc["task_id"])
    view = _open_view(cfg, task_dir, "blind")
    if view.task.detector_source.location != "task_dir":
        raise RepairTaskError("repair supports single-file tasks whose detector source is copied into the task dir")
    entry = view.entry_path()
    text = entry.read_text(encoding="utf-8")
    comp = view.task.compiler
    witness = rec.get("witness") or (read_json(resolve(rec["witness_file"])) if rec.get("witness_file") else None)
    if not witness:
        raise RepairTaskError("the record has no witness")
    replay = rec.get("replay") or {}
    rfile = resolve(replay.get("file")) if replay.get("file") else None
    reps = read_json(rfile) if rfile and rfile.is_file() else []
    best = next((r for r in reps if (r.get("confirmation") or {}).get("independently_reproduced")),
                next((r for r in reps if (r.get("confirmation") or {}).get("status") == "CONFIRMED"), {}))
    a = best.get("anvil_replay") or {}
    ev = ReplayEvidence(foundry_status=(best.get("confirmation") or {}).get("foundry"),
                        anvil_status=a.get("status"), pre_state=a.get("pre_state") or {},
                        post_state=a.get("post_state") or {}, property_holds_on_replay=a.get("property_holds"),
                        step_txs=[{"function": t.get("function"), "status": t.get("status"),
                                   "caller": t.get("from") or t.get("caller"),
                                   "block": t.get("block_number")} for t in a.get("step_txs") or []],
                        replay_file=portable(rfile) if rfile else None)
    ver = dict(rec.get("verification") or {})
    related = [RelatedProperty(candidate_id=r["candidate_id"], template=r.get("template") or "",
                               title=r.get("title") or "", conclusion=r["conclusion"], functions=r.get("functions") or [],
                               variables=r.get("variables") or [], property=r["property"])
               for r in disc.get("records") or []
               if r["candidate_id"] != candidate_id and r.get("conclusion") == "holds_within_bounds" and r.get("property")]
    notes = []
    if elig.provisional:
        notes.append("RESEARCH-ONLY: the violated property is an unreviewed hypothesis; outputs are provisional")
    return RepairTask(schema=REPAIR_TASK_SCHEMA, created_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      task_id=disc["task_id"], mode="blind", contract=rec.get("contract") or disc.get("contract"),
                      source_file=entry.name, source_sha256=_sha_text(text), source_text=text,
                      compiler={"version": comp.version, "optimizer": comp.optimizer,
                                "optimizer_runs": comp.optimizer_runs, "evm_version": comp.evm_version},
                      candidate_id=candidate_id, candidate_functions=list(rec.get("functions") or []),
                      candidate_variables=list(rec.get("variables") or []),
                      requirement=requirement_view(rec), property=rec["property"],
                      conclusion=rec["conclusion"], verification=ver, witness=witness, replay=ev,
                      related_properties=related,
                      discovery={"run_id": disc.get("run_id"), "path": portable(dpath), "rules_hash": disc.get("rules_hash"),
                                 "strategy": disc.get("strategy"), "seed": disc.get("seed"),
                                 "time_limit_s": disc.get("time_limit_s"), "reviews_file": disc.get("reviews_file")},
                      allowed_files=[entry.name],
                      regression_tests=[portable(Path(t).resolve()) for t in regression_tests or []],
                      eligibility=elig, notes=notes)


def load_repair_task(path: str | Path) -> RepairTask:
    data = read_json(path)
    if data.get("schema") != REPAIR_TASK_SCHEMA:
        raise RepairTaskError(f"{path}: not a repair task (schema {data.get('schema')!r})")
    return RepairTask.model_validate(data)


def save_repair_task(task: RepairTask, path: str | Path) -> Path:
    p = Path(path)
    write_json(p, task.dump())
    return p
