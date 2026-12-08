"""Strict classification of discovery candidates (Phase 2, task 8).

Axes kept separate for every candidate:

  candidate status     proposed | rejected_not_applicable
  verification status  VIOLATED | PROVED_BOUNDED | UNKNOWN | UNSUPPORTED | NOT_CHECKED
                       (UNSUPPORTED = the property could not be compiled/modelled at all;
                       UNKNOWN = it was checked but the result is inconclusive)
  replay status        CONFIRMED | UNCONFIRMED | NOT_REPLAYED
  origin               inferred_from_code | user_supplied | dataset_label
  validation status    unreviewed | independently_established | rejected

and combined into exactly one ``conclusion``:

  not_applicable                          applicability conditions failed (never checked)
  not_checked                             outside the checking budget
  unsupported                             could not be checked by the pipeline
  inconclusive                            checked, UNKNOWN (incl. after refinement)
  holds_within_bounds                     PROVED_BOUNDED (Phase 1.1 or Phase 2 refinement)
  unconfirmed_counterexample              VIOLATED, concrete replay did not confirm it
  confirmed_violation_inferred_hypothesis VIOLATED + CONFIRMED, unreviewed inferred property
  confirmed_violation_unreviewed_user_property  (user-supplied, unreviewed)
  confirmed_violation_label_hypothesis    (dataset label, unreviewed)
  confirmed_violation_rejected_property   VIOLATED + CONFIRMED, review rejected the property
  confirmed_security_finding              VIOLATED + CONFIRMED + independently established

Only ``confirmed_security_finding`` is a vulnerability claim.
"""

from __future__ import annotations

from patchwarden.pipeline import (
    FINDING_INFERRED,
    FINDING_UNRESOLVED,
    FINDING_LABEL,
    FINDING_REJECTED,
    FINDING_SECURITY,
    FINDING_UNCONFIRMED,
    FINDING_UNREVIEWED_USER,
    finding_class,
)
from patchwarden.symbolic import classify as C

NOT_APPLICABLE = "not_applicable"
NOT_CHECKED = "not_checked"
UNSUPPORTED = "unsupported"
INCONCLUSIVE = "inconclusive"
HOLDS = "holds_within_bounds"
CONCLUSIONS = [NOT_APPLICABLE, NOT_CHECKED, UNSUPPORTED, INCONCLUSIVE, HOLDS, FINDING_UNCONFIRMED, FINDING_INFERRED,
               FINDING_UNRESOLVED,
               FINDING_UNREVIEWED_USER, FINDING_LABEL, FINDING_REJECTED, FINDING_SECURITY]


def verification_status(result: dict) -> str:
    if result.get("unsupported"):
        return "UNSUPPORTED"
    return result["status"]


def _complete(cl: dict) -> bool:
    return (cl.get("main_exitcode") == 0 and not cl.get("incomplete_signals") and not cl.get("run_signals")
            and not cl.get("modelling_blockers"))


def _covers(sc: dict) -> dict[str, dict]:
    return {c["id"]: c for c in (sc.get("classification") or {}).get("covers", [])}


def reachability(result: dict) -> dict:
    """Per-function vs complete-sequence reachability of a Phase 1.1 property result.

    * ``per_function[f]``: the first checked sequence in which ``f`` returns successfully as the
      *last* step for some caller (``last_step_success``, property assumptions dropped). This shows
      the harness can execute ``f``; it says nothing about which sequences can run.
    * ``sequences[seq]``: ``complete`` (every step can succeed together under the property
      assumptions: ``sequence_executable`` / ``all_steps_success``), ``partial`` (some step succeeds
      for some caller but not all together), ``none`` (no step can succeed: ``function_reachable``
      UNREACHABLE) or ``undetermined`` (the covers needed to decide were not computed or inconclusive).
    * ``effective_depth``: the longest checked sequence that executes completely — the number of
      successful transactions the exploration actually reached. ``None`` if not measured.
    """
    per_function: dict[str, dict] = {}
    seqs: dict[str, dict] = {}
    measured = False
    for sc in result.get("sequence_checks") or []:
        cov = _covers(sc)
        seq = sc.get("sequence") or []
        any_step = (cov.get("function_reachable") or {}).get("status")
        last = (cov.get("last_step_success") or {}).get("status")
        comp_cov = cov.get("sequence_executable") or cov.get("all_steps_success") or (
            cov.get("first_step_success") if len(seq) == 1 else None)
        complete = (comp_cov or {}).get("status")
        measured = measured or complete is not None
        if complete == "REACHABLE":
            state = "complete"
        elif any_step == "UNREACHABLE":
            state = "none"
        elif complete == "UNREACHABLE" and (any_step == "REACHABLE" or last == "REACHABLE"):
            state = "partial"
        else:
            state = "undetermined"
        seqs[" -> ".join(seq)] = {"check_id": sc.get("check_id"), "length": len(seq), "reachability": state,
                                  "any_step": any_step, "last_step": last, "complete": complete}
        if last == "REACHABLE" and seq and seq[-1] not in per_function:
            per_function[seq[-1]] = {"reachable": True, "evidence": sc.get("check_id"),
                                     "via_sequence": " -> ".join(seq)}
    complete_lengths = [v["length"] for v in seqs.values() if v["reachability"] == "complete"]
    return {"per_function": per_function, "sequences": seqs,
            "effective_depth": (max(complete_lengths) if complete_lengths else 0) if measured else None,
            "complete_sequences": sum(1 for v in seqs.values() if v["reachability"] == "complete"),
            "vacuous_sequences": [k for k, v in seqs.items() if v["reachability"] == "none"]}


def refinement(result: dict) -> dict:
    """Audited Phase 2 refinement record for one property result (never overwrites Phase 1.1).

    Rule R1 — vacuous-sequence discharge. The property-level transition UNKNOWN -> PROVED_BOUNDED is
    applied iff ALL conditions hold (each is recorded with its evidence):

    C1 coverage: no excluded entry points, no truncation, every required sequence has a result.
    C2 only-vacuity: every check that is not PROVED_BOUNDED is UNKNOWN with a complete exploration
       (main PASS, no incompleteness/run signals, no modelling blockers, no unmodeled behaviour)
       and its ONLY failed required cover is ``function_reachable`` = UNREACHABLE.
    C3 per-function reachability: every function of every such vacuous sequence executes
       successfully as the last step of another checked sequence (``last_step_success``).
    C4 effective depth: complete-sequence reachability was measured and at least one checked
       sequence executes completely under the property assumptions (effective depth >= 1).

    Justification (see docs/PHASE2_1.md §2):
    L1 (soundness) a complete-exploration PASS of sequence s establishes the assertion for every
       execution of s within the bounds; reachability affects only how informative it is.
    L2 (state invariance) ``function_reachable`` UNREACHABLE (property assumptions dropped) means no
       step of s returns successfully in any execution; reverted calls do not change storage or
       balances, so every execution of s ends in the post-setup state and the PASS is a statement
       about that state.
    L3 (harness faithfulness is per function) calldata, value, caller funding and environment for a
       call to f are generated identically at every position; if f succeeds as the last step of some
       other checked sequence, f's reverts in s are caused by contract state, not by the harness.
    Hence (C1-C3) every sequence up to the bound is soundly proved and none is vacuous because of a
    harness defect, which is the PROVED_BOUNDED claim. C4 guards the *strength* of that claim:
    per-function reachability does not imply that any sequence can run completely, so the record
    states the effective depth, and the claim is restricted to it when it is below the bound.
    """
    status = result.get("status")
    reach = reachability(result)
    depth = len(max(((sc.get("sequence") or []) for sc in result.get("sequence_checks") or []), key=len, default=[]))
    rec = {"original_status": status, "refined_status": status, "rule": None, "applied": False,
           "conditions": [], "requested_depth": depth or None, "effective_depth": reach["effective_depth"],
           "reachability": reach, "claim": None}
    if status != C.UNKNOWN or result.get("unsupported"):
        if status == C.PROVED_BOUNDED and reach["effective_depth"] is not None and depth and \
                reach["effective_depth"] < depth:
            rec["claim"] = (f"PROVED_BOUNDED for sequences up to {depth} transaction(s), but no checked sequence "
                            f"longer than {reach['effective_depth']} executes completely under the property "
                            "assumptions (effective depth)")
        return rec
    cov = result.get("coverage") or {}
    checks = result.get("sequence_checks") or []

    def cond(cid: str, holds, detail: str) -> None:
        rec["conditions"].append({"id": cid, "holds": holds, "detail": detail})

    c1 = not cov.get("excluded_entry_points") and not cov.get("truncated") and \
        len(checks) == cov.get("sequences_required")
    cond("C1_coverage_complete", c1, f"{len(checks)} of {cov.get('sequences_required')} sequences checked; "
                                     f"excluded={len(cov.get('excluded_entry_points') or [])}, "
                                     f"truncated={bool(cov.get('truncated'))}")
    bad, vacuous = [], []
    for sc in checks:
        cl = sc.get("classification") or {}
        if cl.get("status") == C.PROVED_BOUNDED:
            continue
        cv = _covers(sc)
        failed = [cid for cid, c in cv.items() if c["required"] and c["status"] != "REACHABLE"]
        ok = (cl.get("status") == C.UNKNOWN and _complete(cl) and not sc.get("unmodeled_behaviours")
              and failed == ["function_reachable"] and cv["function_reachable"]["status"] == "UNREACHABLE")
        (vacuous if ok else bad).append(" -> ".join(sc.get("sequence") or []))
    cond("C2_only_vacuity", not bad and bool(vacuous),
         f"vacuous sequences {vacuous}" if not bad else f"checks inconclusive for other reasons: {bad[:4]}")
    missing = sorted({f for s in vacuous for f in s.split(" -> ") if f not in reach["per_function"]})
    cond("C3_per_function_reachability", not missing and bool(vacuous),
         "every function of a vacuous sequence succeeds as the last step of another sequence: "
         + str({f: reach["per_function"][f]["via_sequence"] for s in vacuous for f in s.split(" -> ")
                if f in reach["per_function"]}) if not missing else f"no reachability evidence for {missing}")
    e = reach["effective_depth"]
    cond("C4_effective_depth_measured_and_positive", e is not None and e >= 1,
         "complete-sequence reachability not measured (no sequence_executable covers)" if e is None else
         f"effective depth {e} of requested {depth} ({reach['complete_sequences']} complete sequence(s))")
    if all(c["holds"] for c in rec["conditions"]):
        rec.update({"refined_status": C.PROVED_BOUNDED, "rule": "R1_vacuous_sequence_discharge", "applied": True})
        rec["claim"] = (f"PROVED_BOUNDED for every sequence of up to {depth} transaction(s); {len(vacuous)} "
                        f"sequence(s) cannot execute any step and hold in the unchanged post-setup state; "
                        f"effective depth {e}"
                        + ("" if e == depth else f" (no sequence longer than {e} executes completely, so the "
                                                 f"explored states are those of at most {e} successful transactions)"))
    return rec


def refine(result: dict) -> tuple[str, str | None]:
    """Backward-compatible wrapper: (refined status, reason) from :func:`refinement`."""
    rec = refinement(result)
    return rec["refined_status"], (rec["claim"] if rec["applied"] else None)


def conclude(candidate: dict, result: dict | None, refined: str | None, replay_status: str | None,
             provenance: dict | None) -> tuple[str, str]:
    """(conclusion, reason). ``result`` is the Phase 1.1 property result (None if not checked)."""
    if candidate["status"] not in ("proposed", "unresolved"):
        return NOT_APPLICABLE, f"rejected before checking: {candidate.get('rejection_reason')}"
    if result is None:
        return NOT_CHECKED, "outside the checking budget of the selected prioritization strategy"
    vs = verification_status(result)
    if vs == "UNSUPPORTED":
        return UNSUPPORTED, "cannot be checked by the pipeline: " + "; ".join(result.get("unsupported") or [])
    final = refined or vs
    if final == C.PROVED_BOUNDED:
        how = "after Phase 2 per-function non-vacuity refinement" if vs != C.PROVED_BOUNDED else "Phase 1.1 bounded proof"
        return HOLDS, f"no violation within the stated bounds and assumptions ({how})"
    if final == C.UNKNOWN:
        return INCONCLUSIVE, f"inconclusive: {result.get('reason', '')[:300]}"
    # VIOLATED
    if replay_status != "CONFIRMED":
        return FINDING_UNCONFIRMED, "symbolic counterexample not confirmed by concrete replay"
    cls = finding_class(True, provenance)
    if cls == FINDING_INFERRED and candidate["status"] == "unresolved":
        cls = FINDING_UNRESOLVED
    reasons = {
        FINDING_SECURITY: "replay-confirmed violation of a requirement with explicit validation evidence: accepted "
                          "as a confirmed security finding",
        FINDING_INFERRED: "replay-confirmed violation of an inferred hypothesis; NOT accepted as a vulnerability "
                          "until the property is independently established (review required)",
        FINDING_UNREVIEWED_USER: "replay-confirmed violation of an unreviewed user-supplied property; review required",
        FINDING_UNRESOLVED: "replay-confirmed violation of an inferred hypothesis whose applicability is unresolved "
                            "(the code does not show the behaviour is forbidden); review required, not a vulnerability",
        FINDING_LABEL: "replay-confirmed violation of a dataset-label-derived property; labels are unverified",
        FINDING_REJECTED: "replay-confirmed violation of a property that review rejected as a requirement "
                          "(intended behaviour): not a vulnerability",
    }
    return cls, reasons[cls]
