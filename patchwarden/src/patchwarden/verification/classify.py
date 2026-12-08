"""Repair result classification (Phase 5, Task 1).

Phase 4/4.1 labelled a candidate ``provisionally_validated`` (run: ``provisionally_repaired``) when every REQUIRED
stage passed and every other stage passed *or was skipped*. A behaviour check that never ran (no probe could be
built) or a missing test suite therefore produced the same label as a fully checked candidate: an unexecuted
preservation check read as successful preservation. This module replaces that single label with six, computed
from obligations, and never counts a skipped, unsupported or unknown obligation as satisfied:

``incorrect_repair``                         some obligation FAILED with evidence: a confirmed fresh counterexample
                                             of an established requirement, a verified regression, a confirmed
                                             difference on a legitimate execution, a failing regression test, or a
                                             patch that does not compile / changes the interface;
``unsupported_verification``                 the established violation cannot be verified in the model (or there is
                                             no established requirement to verify against: rejected requirement);
``inconclusive_repair``                      no failure, but a security obligation has no verdict (timeout,
                                             incomplete exploration, unconfirmed counterexample, missing reachability);
``security_passed_preservation_unassessed``  every security obligation passed (bounded), but no preservation
                                             obligation was executed with a result;
``security_passed_partial_preservation``     security passed; some preservation evidence passed, but some
                                             configured obligation is unknown, unsupported or not run;
``bounded_verified``                         ALL configured bounded verification obligations are satisfied (security,
                                             regression and preservation): still bounded, not functional equivalence.

Hypothesis obligations (unreviewed alternatives) are reported but never change the label. The detailed Phase 4.1
statuses are preserved alongside (``from_validation_report`` keeps them verbatim).
"""

from __future__ import annotations

from patchwarden.verification.obligations import FAIL, NOT_RUN, PASS, SKIPPED, UNKNOWN, UNSUPPORTED

LABELS = {
    "incorrect_repair": "Incorrect repair",
    "unsupported_verification": "Unsupported verification",
    "inconclusive_repair": "Inconclusive repair",
    "security_passed_preservation_unassessed": "Security obligations passed, preservation unassessed",
    "security_passed_partial_preservation": "Security obligations passed, partial preservation evidence",
    "bounded_verified": "All configured bounded verification obligations satisfied",
}
CLASSIFICATION_SCHEMA = "patchwarden.repair_classification/1"
ACCEPTING = {"bounded_verified"}  # what a repair loop may stop on by default


def _g(o, k):
    return o.get(k) if isinstance(o, dict) else getattr(o, k)


ESTABLISHED = "independently_established"


def assessment(label: str, requirement_status: str | None, research: bool) -> dict:
    """The four separate fields of a verdict (Phase 5 finalization, Task 4):

    ``technical_outcome``          the bounded-verification label computed from the obligations alone;
    ``requirement_validation``     the semantic status of the violated requirement (``independently_established``,
                                   ``unreviewed``, ``rejected`` or ``not_recorded``) - a technical pass against a
                                   requirement that is not independently established says nothing about correctness;
    ``research_only``/``provisional_outcome``  set when the requirement is an unreviewed inferred hypothesis (or the
                                   task is research-only): the outcome is provisional;
    ``correct_repair_evaluation``  ``eligible`` only with an independently established requirement outside research
                                   mode; ``verified_correct_repair`` only when eligible AND the technical outcome is
                                   accepting. Research-only acceptance is ``acceptance = provisional_research_only``
                                   and is never an independently confirmed correct repair."""
    est = requirement_status == ESTABLISHED
    eligible = est and not research
    acc = label in ACCEPTING
    if eligible:
        why = "the violated requirement is independently established"
    elif research:
        why = ("research mode: the violated requirement is an unreviewed inferred hypothesis (or the task is "
               "research-only); a technical pass is provisional, never an independently validated correct repair")
    elif requirement_status == "rejected":
        why = "the requirement was reviewed and rejected"
    else:
        why = f"requirement validation status {requirement_status or 'not_recorded'!r} is not independently_established"
    return {"technical_outcome": label,
            "requirement_validation": {"status": requirement_status or "not_recorded", "independently_established": est},
            "research_only": bool(research), "provisional_outcome": label if research else None,
            "correct_repair_evaluation": {"eligible": eligible, "reason": why, "verified_correct_repair": eligible and acc},
            "acceptance": ("verified" if eligible and acc else "provisional_research_only" if acc and research
                           else "technical_only" if acc else "not_accepted")}


def classify(obligations: list, *, requirement_status: str | None = None, research: bool = False,
             required: list[str] | None = None) -> dict:
    """The repair classification from obligations (dicts or :class:`Obligation`). ``required`` (Phase 6, A.3): the
    obligation ids the task's manifest requires; each one that is absent is added as a blocking NOT_RUN obligation
    (``MISSING_REQUIRED_OBLIGATION``), so an incomplete run can never be ``bounded_verified``."""
    ob = [{"id": _g(o, "id"), "category": _g(o, "category"), "status": _g(o, "status"),
           "blocking": _g(o, "blocking"), "outcome": _g(o, "outcome")} for o in obligations]
    missing = []
    if required is not None:
        present = {o["id"] for o in ob}
        for rid in required:
            if rid not in present:
                cat = rid.split(".")[0] if rid.split(".")[0] in ("sanity", "security", "regression", "preservation") \
                    else "preservation"
                ob.append({"id": rid, "category": cat, "status": NOT_RUN, "blocking": True,
                           "outcome": "MISSING_REQUIRED_OBLIGATION"})
                missing.append(rid)
    manifest_check = None if required is None else {"required": len(required), "missing": missing,
                                                    "complete": not missing}
    by = lambda cat: [o for o in ob if o["category"] == cat]  # noqa: E731
    counts = {}
    for o in ob:
        counts.setdefault(o["category"], {}).setdefault(o["status"], 0)
        counts[o["category"]][o["status"]] += 1
    notes = []
    hyp = [o for o in by("hypothesis") if o["status"] != PASS]
    if hyp:
        notes.append("unreviewed hypotheses without a pass (reported, not decisive): " +
                     ", ".join(f"{o['id']}={o['status']}" for o in hyp))
    if research:
        notes.append("the violated requirement is an UNREVIEWED hypothesis (research mode): every label is provisional")

    def out(label, reason, code):
        return {"schema": CLASSIFICATION_SCHEMA, "label": label,
                "title": LABELS[label] + (" (PROVISIONAL: unreviewed requirement)" if research else ""),
                "reason": reason, "reason_code": code, "counts": counts, "notes": notes,
                "accepted": label in ACCEPTING, "statement": "bounded verification; not complete functional equivalence",
                "manifest_check": manifest_check, **assessment(label, requirement_status, research)}
    if requirement_status == "rejected":
        return out("unsupported_verification", "the requirement was reviewed and rejected: there is no independently "
                   "established requirement to verify a repair against", "requirement_rejected")
    failed = [o for o in ob if o["status"] == FAIL and o["blocking"] and o["category"] != "hypothesis"]
    if failed:
        cats = sorted({o["category"] for o in failed})
        return out("incorrect_repair", "failed obligation(s): " + ", ".join(o["id"] for o in failed)[:400],
                   "failed_" + "_".join(cats))
    sec = [o for o in by("security") if o["blocking"]]
    main = next((o for o in sec if o["id"] == "security.main"), None)
    if main is None or main["status"] in (UNSUPPORTED,):
        return out("unsupported_verification", "the violated requirement cannot be verified within the supported model"
                   + (f" ({main['outcome']})" if main else " (no security obligation)"), "security_unsupported")
    open_sec = [o for o in sec if o["status"] != PASS]
    if open_sec:
        return out("inconclusive_repair", "security obligation(s) without a verdict: " +
                   ", ".join(f"{o['id']}={o['status']}" for o in open_sec)[:400], "security_open")
    # Behavioural preservation evidence comes ONLY from preservation obligations (relational, differential, tests):
    # regression properties are a separate obligation group and never stand in for preservation. SKIPPED means
    # "not configured" (e.g. the task supplies no tests); NOT_RUN (e.g. preservation disabled) is never satisfied.
    pres = by("preservation")
    regs = by("regression")
    executed = [o for o in pres if o["status"] in (PASS, FAIL, UNKNOWN)]
    passed = [o for o in pres if o["status"] == PASS]
    if not passed:
        reg_note = (f"; regression properties: {sum(1 for o in regs if o['status'] == PASS)} of {len(regs)} passed "
                    "(not behavioural-preservation evidence)") if regs else ""
        return out("security_passed_preservation_unassessed", "every security obligation passed, but no behavioural-"
                   "preservation obligation was executed with a pass" + (f" ({len(executed)} executed without a pass)"
                                                                       if executed else "") + reg_note,
                   "preservation_unassessed")
    configured = [o for o in pres + regs if o["status"] != SKIPPED]
    # every other blocking obligation (e.g. a sanity check that did not run or is missing from the manifest) must be
    # satisfied too (Phase 6, A.3)
    other = [o for o in ob if o["blocking"] and o["category"] not in ("hypothesis", "liveness", "preservation",
                                                                      "regression", "security")
             and o["status"] not in (PASS, SKIPPED)]
    not_ok = [o for o in configured if o["status"] != PASS] + other
    if not_ok:
        return out("security_passed_partial_preservation", "security passed; preservation evidence is partial: " +
                   ", ".join(f"{o['id']}={o['status']}" for o in not_ok)[:400], "preservation_partial")
    return out("bounded_verified", f"all {len(configured)} configured preservation/regression obligation(s) and all "
               f"{len(sec)} security obligation(s) are satisfied within the stated bounds", "all_satisfied")


# ------------------------------------------------------------------------------------------ Phase 4.1 adapter
_SECURITY_STAGES = ("counterexample_replay", "symbolic_recheck")


def from_validation_report(report: dict, research: bool = False, requirement_status: str | None = None) -> dict:
    """Classify a Phase 4.1 validation report (``patchwarden.repair_validation/1``) with the Phase 5 labels. The
    report's own ``candidate_status`` and stages are returned unchanged under ``phase4_1``."""
    stages = {s["name"]: s for s in report.get("stages") or []}
    obs = []

    def st(name):
        return (stages.get(name) or {}).get("status", NOT_RUN)
    for n in ("compile", "interface", "anchors", "policy"):
        if n in stages:
            s = st(n)
            obs.append({"id": f"sanity.{n}", "category": "sanity", "status": s if s != "SKIPPED" else NOT_RUN,
                        "blocking": True, "outcome": s})
    for n in _SECURITY_STAGES:
        s = st(n)
        obs.append({"id": "security.main" if n == "symbolic_recheck" else f"security.{n}", "category": "security",
                    "status": {"SKIPPED": NOT_RUN}.get(s, s), "blocking": True, "outcome": s})
    rp = st("related_properties")
    obs.append({"id": "regression.related_properties", "category": "regression",
                "status": {"SKIPPED": SKIPPED}.get(rp, rp), "blocking": True, "outcome": rp})
    rt = st("regression_tests")
    obs.append({"id": "preservation.regression_tests", "category": "preservation",
                "status": {"SKIPPED": SKIPPED}.get(rt, rt), "blocking": True, "outcome": rt})
    bh = stages.get("behaviour_preservation") or {}
    bob = (bh.get("details") or {}).get("obligations") or {}
    if bh.get("status") in (None, "SKIPPED") or not bob:
        obs.append({"id": "preservation.behaviour", "category": "preservation",
                    "status": NOT_RUN if bh.get("status") in (None, "SKIPPED") else UNKNOWN, "blocking": True,
                    "outcome": bh.get("status") or NOT_RUN})
    for k, o in bob.items():
        s = o.get("status")
        s = UNSUPPORTED if (s == "UNKNOWN" and o.get("unsupported")) else s
        obs.append({"id": f"preservation.behaviour.{k}", "category": "preservation", "status": s, "blocking": True,
                    "outcome": o.get("status")})
    fl = st("functionality")
    if fl != NOT_RUN:  # liveness is recorded, never counted as preservation evidence
        obs.append({"id": "liveness.function_liveness", "category": "liveness",
                    "status": {"SKIPPED": NOT_RUN}.get(fl, fl), "blocking": fl == "FAIL", "outcome": fl})
    c = classify(obs, research=research, requirement_status=requirement_status)
    # a Phase 4.1 security stage that never ran keeps the candidate inconclusive, not unsupported
    if c["label"] == "unsupported_verification" and st("symbolic_recheck") in ("SKIPPED", NOT_RUN):
        c.update(label="inconclusive_repair", title=LABELS["inconclusive_repair"], reason_code="security_not_run",
                 reason="the symbolic security re-check did not run", accepted=False)
    c["phase4_1"] = {"candidate_status": report.get("candidate_status"), "failed_stage": report.get("failed_stage"),
                     "stages": {k: v.get("status") for k, v in stages.items()}}
    c["obligations"] = obs
    return c
