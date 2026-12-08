"""Independent property verification of a patched contract (Phase 5, Task 2).

Obligations are reconstructed from the ORIGINAL evidence only: the repair task's established requirement and its
property specification, the discovery records of the original contract (every confirmed violation, every
property that held, each with its requirement-review status), optional additional requirement reviews, and the
verifier's own diff of the two sources. Nothing comes from the patch generator.

Each property is re-verified on the PATCHED contract with the existing Halmos/Z3 infrastructure: EVERY call
sequence of length 1..depth over every state-mutating entry point (the detector's enumeration; excluded entry
points and truncation are coverage gaps), symbolic callers and inputs. A counterexample is always FRESH (found
by the solver on the patched contract) and is confirmed by concrete Foundry replay on the patched contract and,
for attribution, replayed on the original. The original witness is never the only evidence.

Outcomes (see :mod:`patchwarden.verification.obligations`): VERIFIED_COMPLETE_WITHIN_DEPTH, VERIFIED_BOUNDED,
VIOLATED, INCOMPLETE, UNSUPPORTED. Solver timeouts, incomplete exploration and vacuity without per-function
reachability evidence are INCOMPLETE, never a proof.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from patchwarden.verification.obligations import (
    BOUNDED,
    COMPLETE,
    INCOMPLETE,
    OUTCOME_STATUS,
    UNSUPPORTED_OUTCOME,
    VIOLATED,
    Obligation,
)

CONFIRMED_PREFIX = "confirmed_"


@dataclass
class PropertyItem:
    id: str
    category: str  # security | hypothesis | regression
    blocking: bool
    spec: dict
    origin: str
    requirement_status: str | None
    statements: list[str] = field(default_factory=list)
    original_conclusion: str | None = None
    why: str = ""


def _status_of(rec: dict, reviews: list[dict]) -> tuple[str | None, list[str]]:
    from patchwarden.discovery.run import review_for

    prov = rec.get("provenance") or {}
    st = prov.get("requirement_status") or prov.get("validation_status")
    stm = [e.get("statement") for e in prov.get("validation_evidence") or [] if e.get("statement")]
    rev = review_for(rec, reviews) if reviews else None
    if rev:
        v = rev.get("validation") or {}
        st = v.get("status") or st
        stm = [e.get("statement") for e in v.get("evidence") or [] if e.get("statement")] or stm
    return st, stm


def reconstruct(task, discovery: dict | None, reviews: list[dict], changed_functions: set[str],
                changed_variables: set[str], *, max_alternatives: int = 6, max_regressions: int = 6,
                required: set[str] | None = None) -> tuple[list[PropertyItem], list[str]]:
    """(property items, notes). The main item is the task's violated, independently established requirement.
    Items whose id is in ``required`` (the task's obligation manifest) are never dropped by the limits; the limits
    apply to the remaining (optional) items only."""
    required = set(required or ())
    notes = []
    req = task.requirement or {}
    items = [PropertyItem("security.main", "security", True, task.property, f"repair task {task.candidate_id}",
                          req.get("requirement_status"), list(req.get("statements") or []), task.conclusion,
                          "the original independently established violation")]
    if discovery is None:
        notes.append("the original discovery record is unavailable: only the violated requirement and the task's "
                     "related properties are verified")
        recs = []
    else:
        recs = discovery.get("records") or []
    alts, regs = [], []
    for r in recs:
        if r.get("candidate_id") == task.candidate_id or not r.get("property"):
            continue
        st, stm = _status_of(r, reviews)
        concl = str(r.get("conclusion") or "")
        if concl.startswith(CONFIRMED_PREFIX):
            if st == "rejected":
                notes.append(f"{r['candidate_id']}: confirmed on the original but the requirement was reviewed and "
                             "rejected; not an obligation")
                continue
            est = st == "independently_established"
            alts.append(PropertyItem(f"{'security' if est else 'hypothesis'}.alt.{r['candidate_id']}",
                                     "security" if est else "hypothesis", est, r["property"],
                                     f"discovery {r['candidate_id']}", st, stm, concl,
                                     "a relevant alternative violation of the original (" +
                                     ("established requirement" if est else "UNREVIEWED hypothesis: reported, never "
                                      "decides correctness") + ")"))
        elif concl == "holds_within_bounds":
            fns = set(r.get("functions") or [])
            vs = set(r.get("variables") or [])
            overlap = len(fns & changed_functions) + len(vs & changed_variables)
            if overlap or not changed_functions:
                regs.append((overlap, PropertyItem(f"regression.{r['candidate_id']}", "regression", True, r["property"],
                                                   f"discovery {r['candidate_id']}", st, stm, concl,
                                                   "held on the original and shares a function or variable with the "
                                                   "changed code")))
    seen = {i.spec.get("id") for i in items}
    req_alts = [a for a in alts if a.id in required]
    opt_alts = [a for a in alts if a.id not in required]
    for a in req_alts + opt_alts[:max_alternatives]:
        if a.spec.get("id") not in seen:
            items.append(a)
            seen.add(a.spec.get("id"))
    if len(opt_alts) > max_alternatives:
        notes.append(f"{len(opt_alts) - max_alternatives} further optional alternative(s) not verified (limit)")
    for rp in task.related_properties or []:  # selected at task time with the same rule
        if rp.property.get("id") not in seen and not any(x.spec.get("id") == rp.property.get("id") for _, x in regs):
            regs.append((1, PropertyItem(f"regression.{rp.candidate_id}", "regression", True, rp.property,
                                         f"repair task related property {rp.candidate_id}", None, [], rp.conclusion,
                                         "held on the original (repair task related property)")))
    regs.sort(key=lambda x: -x[0])
    req_regs = [rg for _, rg in regs if rg.id in required]
    opt_regs = [rg for _, rg in regs if rg.id not in required]
    for rg in req_regs + opt_regs[:max(0, max_regressions - len(req_regs))]:
        if rg.spec.get("id") not in seen:
            items.append(rg)
            seen.add(rg.spec.get("id"))
    dropped = len(opt_regs) - max(0, max_regressions - len(req_regs))
    if dropped > 0:
        notes.append(f"{dropped} further optional regression candidate(s) not verified (limit)")
    return items, notes


def _dynamic_or_payable(contract, sigs: list[str]) -> list[str]:
    out = []
    by = {f.signature: f for f in contract.functions if f.signature}
    for s in sigs:
        f = by.get(s)
        if f is None:
            continue
        if f.state_mutability == "payable":
            out.append(f"{s} is payable (ether values bounded)")
        if any(p.type in ("bytes", "string") or p.type.endswith("]") for p in f.params):
            out.append(f"{s} takes dynamic data (lengths bounded)")
    return out


def classify_result(res: dict, ref: dict, binding_bounds: list[str]) -> tuple[str, str, dict]:
    """Pure outcome decision for a detector result on the PATCHED contract (before counterexample confirmation):
    (outcome, reason, details). VIOLATED here means 'the solver found a validated counterexample'; the caller
    confirms it concretely (else INCOMPLETE)."""
    status = res.get("status")
    checks = res.get("sequence_checks") or []
    cov = res.get("coverage") or {}
    det = {"detector_status": status, "refined_status": ref.get("refined_status"),
           "sequences_required": cov.get("sequences_required"), "sequences_checked": len(checks),
           "effective_depth": ref.get("effective_depth"), "requested_depth": ref.get("requested_depth"),
           "conditions": {c["id"]: c["holds"] for c in ref.get("conditions") or []}}
    if res.get("unsupported"):
        return UNSUPPORTED_OUTCOME, "property outside the verification model: " + "; ".join(res["unsupported"])[:300], det
    if cov.get("excluded_entry_points") or cov.get("truncated"):
        return UNSUPPORTED_OUTCOME, ("coverage gap: " + ("entry points not modelled: " + ", ".join(
            e.get("signature", "?") for e in cov.get("excluded_entry_points") or []) if cov.get("excluded_entry_points")
            else "sequence enumeration truncated"))[:300], det
    gen_fail = [c for c in checks if "harness could not be generated" in str((c.get("classification") or {}).get("reason"))]
    if gen_fail:
        return UNSUPPORTED_OUTCOME, f"{len(gen_fail)} sequence harness(es) could not be generated", det
    if status == "VIOLATED":
        return VIOLATED, "the solver found a validated counterexample on the patched contract", det
    if status == "PROVED_BOUNDED":
        if binding_bounds:
            return BOUNDED, "no violation within the bounds (" + "; ".join(binding_bounds)[:200] + ")", det
        return COMPLETE, ("no violation for every sequence up to the depth bound, every caller and input, from the "
                          "documented initial state (complete exploration; all non-vacuity covers reachable)"), det
    conds = det["conditions"]
    if status == "UNKNOWN" and conds.get("C1_coverage_complete") and conds.get("C2_only_vacuity") and \
            conds.get("C3_per_function_reachability"):
        return BOUNDED, ("no violation within the bounds; sequences in which no step can succeed are discharged by "
                         "per-function reachability evidence (refinement R1); effective depth "
                         f"{ref.get('effective_depth')} of {ref.get('requested_depth')}"), det
    reasons = [str((c.get("classification") or {}).get("reason") or "")[:120] for c in checks
               if (c.get("classification") or {}).get("status") != "PROVED_BOUNDED"]
    return INCOMPLETE, ("no verdict (timeouts, incomplete exploration or missing reachability are not a proof): "
                        + "; ".join(r for r in reasons[:3] if r) or str(res.get("reason") or ""))[:400], det


def _replay(cfg, wd: Path, sources: dict, spec, contract, witness: dict, target_file: str) -> dict:
    from patchwarden.errors import PatchWardenError
    from patchwarden.pipeline import _rebuild_plan
    from patchwarden.replay.foundry_replay import replay_witness

    try:
        plan = _rebuild_plan(cfg, None, contract, witness)
    except PatchWardenError as exc:
        return {"status": "NOT_RUN", "reason": f"plan could not be rebuilt: {str(exc)[:200]}"}
    r = replay_witness(cfg, wd, sources, spec, plan, witness, target_file)
    return {"status": r.status, "reason": (r.reason or "")[:300], "violation_reproduced": r.violation_reproduced}


def _cex_summary(w: dict) -> dict:
    return {"kind": "symbolic counterexample (fresh, from the patched contract)", "sequence": w.get("sequence"),
            "steps": [{"function": s.get("function"), "caller": s.get("caller"), "value": s.get("value"),
                       "args": [{"name": a.get("name"), "value": a.get("value")} for a in s.get("args") or []]}
                      for s in w.get("steps") or []],
            "check_id": w.get("check_id")}


def verify_item(cfg, ws: Path, task, item: PropertyItem, patched_text: str, patched_contract, original_contract,
                spec, depth_override: int | None = None) -> Obligation:
    from patchwarden.discovery.conclude import refinement
    from patchwarden.properties.model import Property
    from patchwarden.symbolic.detect import Detector

    t0 = time.monotonic()
    safe = "".join(ch if ch.isalnum() else "_" for ch in item.id)[:60]
    wd = Path(ws) / safe
    tool = {"name": "halmos+z3 (bounded symbolic execution)", "replay": "foundry"}
    try:
        prop = Property.model_validate(item.spec)
    except Exception as exc:  # the stored spec is not valid for this version
        return Obligation(item.id, item.category, item.why, "UNSUPPORTED", UNSUPPORTED_OUTCOME, item.blocking,
                          tool=tool, runtime_s=round(time.monotonic() - t0, 2),
                          evidence={"error": f"property specification invalid: {str(exc)[:300]}"})
    det = Detector(cfg, wd / "work", {f"src/{task.source_file}": patched_text}, spec, task.source_file,
                   task_id=task.task_id, mode="blind")
    (wd / "witnesses").mkdir(parents=True, exist_ok=True)
    try:
        res = det.detect_property(patched_contract, prop, wd / "witnesses", depth_override).as_dict()
    except Exception as exc:  # recorded, never hidden
        return Obligation(item.id, item.category, item.why, "UNKNOWN", INCOMPLETE, item.blocking, tool=tool,
                          runtime_s=round(time.monotonic() - t0, 2), evidence={"error": f"{type(exc).__name__}: {exc}"[:400]})
    ref = refinement(res)
    entry = (res.get("coverage") or {}).get("entry_points") or []
    outcome, reason, d = classify_result(res, ref, _dynamic_or_payable(patched_contract, entry))
    cov = res.get("coverage") or {}
    # the entry points the bounded exploration enumerated (Phase 6, A.1: new entry points must be among them)
    d["coverage"] = {k: cov.get(k) for k in ("entry_points", "excluded_entry_points", "restricted_to",
                                             "sequences_required", "sequences_enumerated", "truncated")}
    d.update(property_id=item.spec.get("id"), template=item.spec.get("template"), origin=item.origin,
             requirement_status=item.requirement_status, requirement_statements=item.statements,
             original_conclusion=item.original_conclusion,
             sequences=[{"sequence": sc.get("sequence"), "status": (sc.get("classification") or {}).get("status"),
                         "reason": str((sc.get("classification") or {}).get("reason") or "")[:160],
                         "covers": {c["id"]: c["status"] for c in (sc.get("classification") or {}).get("covers") or []},
                         "halmos_s": (sc.get("halmos") or {}).get("duration_s"),
                         "halmos_returncode": (sc.get("halmos") or {}).get("returncode"),
                         "halmos_timed_out": (sc.get("halmos") or {}).get("timed_out")}
                        for sc in res.get("sequence_checks") or []])
    hal = [x for x in d["sequences"]]
    tool.update(halmos_runs=len(hal), halmos_nonzero_exits=sum(1 for x in hal if x["halmos_returncode"] not in (0, None)),
                halmos_timeouts=sum(1 for x in hal if x["halmos_timed_out"]))
    cex = None
    if outcome == VIOLATED:
        viol = [sc for sc in res.get("sequence_checks") or [] if sc.get("witness")]
        if not viol:
            outcome, reason = INCOMPLETE, "a counterexample was reported but no replayable witness could be extracted"
        else:
            w = viol[0]["witness"]
            cex = _cex_summary(w)
            on_p = _replay(cfg, wd / "replay_patched", {f"src/{task.source_file}": patched_text}, spec, patched_contract,
                           w, task.source_file)
            on_o = _replay(cfg, wd / "replay_original", {f"src/{task.source_file}": task.source_text}, spec,
                           original_contract, w, task.source_file)
            cex.update(confirmed_on_patched=on_p, replayed_on_original=on_o)
            if on_p.get("status") != "CONFIRMED":
                outcome, reason = INCOMPLETE, ("the solver's counterexample was not confirmed by concrete replay on the "
                                               "patched contract (" + on_p.get("reason", "")[:160] + ")")
            elif item.category == "regression" and on_o.get("status") == "CONFIRMED":
                outcome, reason = INCOMPLETE, ("the fresh counterexample also violates the ORIGINAL (a pre-existing "
                                               "violation the original's bounded result did not cover), so it is not "
                                               "a regression introduced by the patch")
            else:
                reason = ("a fresh counterexample violates the property on the patched contract, confirmed by "
                          "concrete replay" + (" (it does not violate the original: a regression introduced by the "
                                               "patch)" if on_o.get("status") != "CONFIRMED" else ""))
    bounds = res.get("bounds") or {}
    return Obligation(item.id, item.category, item.why + f" [{item.spec.get('template')}: "
                      f"{item.spec.get('title') or item.spec.get('id')}]", OUTCOME_STATUS[outcome], outcome,
                      item.blocking, bounds=bounds, tool=tool, runtime_s=round(time.monotonic() - t0, 2),
                      evidence={**d, "reason": reason}, counterexample=cex)
