"""Evaluation of discovery runs against labels established independently of the detector output
(evaluation-only; ground truth is never read by blind discovery).

Two label sources, always reported separately:

* ``author_specification`` — the controlled examples' annotations (``examples/phase2``): written by
  the author before the runs and hidden from discovery, but NOT independent of the rule designer.
* ``benchmark`` — the external validation set's labels (SmartBugs-curated via sb-heists: category,
  vulnerable lines, exploitability notes), independent of patchwarden.

Detection (per labeled case; a case is an annotated property, or a benchmark-labeled defect):

  outcome          meaning
  flagged          a replay-confirmed violation of an APPLICABLE hypothesis matches the case
  flagged_unresolved  only an UNRESOLVED hypothesis (applicability undecided) was violated
  cleared          the matching property holds within bounds (a proved negative)
  not_inferred     no candidate matches the case (no alarm, no claim)
  rejected         the matching candidate was rejected by its applicability conditions
  unknown          inconclusive, unconfirmed counterexample, or not checked within budget
  unsupported      could not be checked (compilation / unsupported features / out-of-model category)

  cells: TP = defect & flagged; FP = no defect & flagged; FN = defect & (cleared | not_inferred |
  rejected); TN = no defect & (cleared | not_inferred | rejected). ``flagged_unresolved``,
  ``unknown`` and ``unsupported`` are separate buckets. An inconclusive verification is NEVER a
  negative (the Phase 2 evaluation counted it as "no violation"; fixed in Phase 2.1).

  The validated matrix uses ``confirmed_security_finding`` (explicit validation evidence) as the
  only positive prediction; replay-confirmed but unvalidated violations go to ``awaiting_validation``.

Property-inference quality (separate from detection), over controlled annotations:

  precision            applicable candidates matching a requirement / those matching any annotation
  false_hypothesis_rate  applicable candidates matching an invalid property / those matching any
  recall               requirements matched by >= 1 applicable candidate / all requirements
                       (also over expressible requirements only)
  validation_coverage  applicable candidates whose requirement is independently established /
                       applicable candidates
  plus counts of unresolved and rejected candidates by what they match.

Nothing here is a precision/recall estimate for real-world code: the sets are small.
"""

from __future__ import annotations

from patchwarden.config import Config
from patchwarden.datasets.registry import resolve_task
from patchwarden.discovery.run import CONFIRMED_CONCLUSIONS
from patchwarden.util.jsonio import read_json

EVAL_SCHEMA = "patchwarden.discovery_evaluation/2"
CELLS = ["TP", "FP", "FN", "TN", "unresolved", "unknown", "unsupported"]
_UNKNOWN = {"inconclusive", "unconfirmed_counterexample", "not_checked"}
# SmartBugs-curated categories that the EOA, single-contract model cannot express at all.
OUT_OF_MODEL = {"reentrancy", "unchecked_low_level_calls", "front_running", "time_manipulation", "bad_randomness",
                "denial_of_service", "short_addresses", "other"}


def _matches(rec: dict, match: dict) -> bool:
    for k, v in match.items():
        if k == "params":
            pp = (rec.get("property") or {}).get("params") or {}
            if any(pp.get(pk) != pv for pk, pv in v.items()):
                return False
        elif rec.get(k) != v:
            return False
    return True


def record_outcome(rec: dict) -> str:
    if rec.get("candidate_status") == "rejected_not_applicable":
        return "rejected"
    c = rec.get("conclusion")
    if c == "confirmed_violation_rejected_property":
        return "rejected"  # explicit validation rejected the hypothesis: no flag, like an applicability rejection
    if c in CONFIRMED_CONCLUSIONS:
        return "flagged_unresolved" if c == "confirmed_violation_unresolved_hypothesis" else "flagged"
    if c == "holds_within_bounds":
        return "cleared"
    if c == "unsupported":
        return "unsupported"
    return "unknown"


_STRENGTH = ["flagged", "flagged_unresolved", "cleared", "unknown", "unsupported", "rejected", "not_inferred"]


def _best(recs: list[dict]) -> tuple[str, dict | None]:
    if not recs:
        return "not_inferred", None
    scored = sorted(((record_outcome(r), r) for r in recs), key=lambda x: _STRENGTH.index(x[0]))
    return scored[0]


def cell(defect: bool, outcome: str) -> str:
    if outcome == "flagged":
        return "TP" if defect else "FP"
    if outcome in ("cleared", "not_inferred", "rejected"):
        return "FN" if defect else "TN"
    return {"flagged_unresolved": "unresolved", "unknown": "unknown", "unsupported": "unsupported"}[outcome]


def validated_cell(defect: bool, outcome: str, rec: dict | None) -> str:
    if outcome in ("flagged", "flagged_unresolved"):
        if rec and rec.get("conclusion") == "confirmed_security_finding":
            return "TP" if defect else "FP"
        return "awaiting_validation"
    return cell(defect, outcome)


def _empty() -> dict:
    return {k: 0 for k in CELLS}


def evaluate_discovery(cfg: Config, discovery: dict) -> dict:
    """Controlled-set evaluation (author-specified annotations)."""
    gt = read_json(resolve_task(cfg, discovery["task_id"]) / "ground_truth.json")
    meta = gt.get("metadata") or {}
    anns = meta.get("annotations") or []
    records = discovery["records"]
    cases, confusion, validated = [], _empty(), {**_empty(), "awaiting_validation": 0}
    for a in anns:
        hits = [r for r in records if _matches(r, a["match"])]
        outcome, rec = _best(hits)
        c, vc = cell(a["defect"], outcome), validated_cell(a["defect"], outcome, rec)
        confusion[c] += 1
        validated[vc] += 1
        cases.append({"annotation": a["id"], "kind": a["kind"], "defect": a["defect"], "statement": a.get("statement"),
                      "expressible": a.get("expressible", True), "label_source": a.get("label_source"),
                      "outcome": outcome, "cell": c, "validated_cell": vc,
                      "candidate_id": rec["candidate_id"] if rec else None,
                      "conclusion": rec["conclusion"] if rec else None,
                      "verification": ((rec or {}).get("verification") or {}).get("status"),
                      "refined": ((rec or {}).get("verification") or {}).get("refined_status")})
    return {"schema": EVAL_SCHEMA, "task_id": discovery["task_id"], "run_id": discovery.get("run_id"),
            "example": meta.get("example_id"), "variant": meta.get("variant"), "family": meta.get("family"),
            "label_source": "author_specification", "cases": cases, "confusion": confusion,
            "validated_confusion": validated, "inference": inference_quality(records, anns),
            "global_checks": global_checks(records, cases)}


def global_checks(records: list[dict], cases: list[dict]) -> dict:
    unvalidated = [r["candidate_id"] for r in records if r.get("accepted_as_security_finding")
                   and not (r.get("provenance") or {}).get("validation_evidence")]
    invalid_finding = [c["annotation"] for c in cases if c["kind"] == "invalid_property"
                       and c["conclusion"] == "confirmed_security_finding"]
    return {"no_security_finding_without_validation_evidence": not unvalidated,
            "no_security_finding_for_invalid_properties": not invalid_finding}


def inference_quality(records: list[dict], anns: list[dict]) -> dict:
    def kind_of(rec: dict) -> str | None:
        kinds = {a["kind"] for a in anns if _matches(rec, a["match"])}
        if "requirement" in kinds:
            return "requirement"
        return "invalid_property" if "invalid_property" in kinds else None

    out = {"applicable": 0, "applicable_valid": 0, "applicable_invalid": 0, "applicable_unannotated": 0,
           "unresolved": 0, "unresolved_valid": 0, "unresolved_invalid": 0, "unresolved_unannotated": 0,
           "rejected": 0, "rejected_valid": 0, "rejected_invalid": 0, "rejected_unannotated": 0,
           "validated_applicable": 0}
    for r in records:
        st = {"proposed": "applicable", "unresolved": "unresolved"}.get(r.get("candidate_status"), "rejected")
        k = kind_of(r)
        out[st] += 1
        out[f"{st}_{'valid' if k == 'requirement' else 'invalid' if k == 'invalid_property' else 'unannotated'}"] += 1
        if st == "applicable" and (r.get("provenance") or {}).get("validation_status") == "independently_established":
            out["validated_applicable"] += 1
    reqs = [a for a in anns if a["kind"] == "requirement"]
    applicable = [r for r in records if r.get("candidate_status") == "proposed"]
    matched = [a for a in reqs if any(_matches(r, a["match"]) for r in applicable)]
    out.update({"requirements": len(reqs), "requirements_matched": len(matched),
                "requirements_expressible": sum(1 for a in reqs if a.get("expressible", True)),
                "requirements_expressible_matched": sum(1 for a in matched if a.get("expressible", True)),
                "invalid_properties": sum(1 for a in anns if a["kind"] == "invalid_property")})
    return out


def ratios(q: dict) -> dict:
    """Inference-quality ratios from (summed) counts; None when the denominator is zero."""
    judged = q["applicable_valid"] + q["applicable_invalid"]
    div = (lambda a, b: round(a / b, 4) if b else None)
    return {"precision": div(q["applicable_valid"], judged),
            "false_hypothesis_rate": div(q["applicable_invalid"], judged),
            "recall": div(q["requirements_matched"], q["requirements"]),
            "recall_expressible": div(q["requirements_expressible_matched"], q["requirements_expressible"]),
            "validation_coverage": div(q["validated_applicable"], q["applicable"]),
            "unannotated_share": div(q["applicable_unannotated"], q["applicable"])}


def detection_ratios(conf: dict) -> dict:
    div = (lambda a, b: round(a / b, 4) if b else None)
    return {"precision": div(conf["TP"], conf["TP"] + conf["FP"]),
            "recall": div(conf["TP"], conf["TP"] + conf["FN"]),
            "decided_cases": conf["TP"] + conf["FP"] + conf["FN"] + conf["TN"],
            "undecided_cases": conf["unresolved"] + conf["unknown"] + conf["unsupported"]}


def aggregate(evals: list[dict]) -> dict:
    conf, vconf = _empty(), {**_empty(), "awaiting_validation": 0}
    q: dict = {}
    for e in evals:
        for k, v in e["confusion"].items():
            conf[k] = conf.get(k, 0) + v
        for k, v in e.get("validated_confusion", {}).items():
            vconf[k] = vconf.get(k, 0) + v
        for k, v in (e.get("inference") or {}).items():
            q[k] = q.get(k, 0) + v
    out = {"examples": len(evals), "confusion": conf, "detection_ratios": detection_ratios(conf),
           "validated_confusion": vconf}
    if q:
        out["inference_counts"], out["inference_ratios"] = q, ratios(q)
    return out


# ---------------------------------------------------------------------------------------------
# external validation set (benchmark labels)
# ---------------------------------------------------------------------------------------------

def _function_lines(sdg: dict) -> dict[str, set[int]]:
    out = {}
    for n in sdg.get("nodes", []):
        if n.get("kind") == "function" and n.get("entry_point"):
            name = n["id"][3:]
            name = {"fallback()": "fallback", "receive()": "receive"}.get(name, name)
            out[name] = set(n.get("lines") or [])
    return out


_SPECIAL = {"<fallback>": "fallback", "<receive>": "receive", "fallback()": "fallback", "receive()": "receive"}


def involved_functions(r: dict) -> set[str]:
    """Entry points a record's evidence exercises: the witness steps of a counterexample; otherwise
    the target functions plus every function in the checked sequences. Contract-wide properties
    (no target function, e.g. authority_integrity) exercise every entry point they check; the
    first Phase 2.1 external evaluation missed these and reported such cases as not_inferred."""
    steps = (r.get("witness") or {}).get("steps") or []
    if steps:
        return {_SPECIAL.get(s["function"], s["function"]) for s in steps}
    fns = {_SPECIAL.get(f, f) for f in r.get("functions") or []}
    for c in (r.get("verification") or {}).get("sequence_checks") or []:
        fns |= {_SPECIAL.get(f, f) for f in c.get("sequence") or []}
    return fns


def excluded_functions(r: dict) -> set[str]:
    """Entry points a record's check had to leave out (e.g. unsupported parameter types)."""
    cov = (r.get("verification") or {}).get("coverage") or {}
    return {_SPECIAL.get(e["signature"], e["signature"]) for e in cov.get("excluded_entry_points") or []}


def labeled_checks(labeled: list[str], records: list[dict]) -> list[dict]:
    """Per-sequence statuses of every check that executed a labeled function (transparency only)."""
    out = []
    for r in records:
        for c in (r.get("verification") or {}).get("sequence_checks") or []:
            seq = [_SPECIAL.get(f, f) for f in c.get("sequence") or []]
            if set(seq) & set(labeled):
                out.append({"candidate_id": r["candidate_id"], "template": r["template"], "sequence": seq,
                            "status": c.get("status"), "record_conclusion": r.get("conclusion")})
    return out


def external_outcome(category: str | None, labeled: list[str], records: list[dict]):
    """(outcome, reason, matched, unmatched_confirmed) for one benchmark-labeled defect, given the
    entry points containing labeled lines and the discovery records."""
    involve = involved_functions
    matched, unmatched, involved, excluded = [], [], [], []
    for r in records:
        fns = involve(r)
        touches = bool(fns & set(labeled))
        if touches:
            involved.append(r)
        if excluded_functions(r) & set(labeled):
            excluded.append(r)  # a relevant check could not model the labeled entry point
        if r.get("conclusion") in CONFIRMED_CONCLUSIONS:
            (matched if touches else unmatched).append({"candidate_id": r["candidate_id"], "conclusion": r["conclusion"],
                                                        "functions": sorted(fns)})
    if any(m["conclusion"] != "confirmed_violation_unresolved_hypothesis" for m in matched):
        outcome = "flagged"
    elif matched:
        outcome = "flagged_unresolved"
    elif category in OUT_OF_MODEL:
        outcome = "unsupported"
    elif not labeled or any(record_outcome(r) == "unknown" for r in involved):
        outcome = "unknown"
    elif excluded or any(record_outcome(r) == "unsupported" for r in involved):
        outcome = "unsupported"
    else:
        outcome = "cleared" if any(record_outcome(r) == "cleared" for r in involved) else "not_inferred"
    reason = {"flagged": "a replay-confirmed violation of an applicable hypothesis exercises a labeled function",
              "flagged_unresolved": "only unresolved hypotheses were violated on a labeled function",
              "unsupported": f"category '{category}' is outside the EOA single-contract model" if category in OUT_OF_MODEL
              else ("a labeled entry point could not be modelled by the harness: " + "; ".join(sorted(
                  {f"{e['signature']} ({e['reason']})" for r in excluded
                   for e in (r.get("verification") or {}).get("coverage", {}).get("excluded_entry_points") or []
                   if _SPECIAL.get(e["signature"], e["signature"]) in labeled})) if excluded
                    else "a relevant property could not be checked"),
              "unknown": "relevant checks inconclusive or not run" if labeled else
              "labeled lines are not inside an entry point the analysis exposes",
              "cleared": "every candidate exercising a labeled function holds within bounds",
              "not_inferred": "no candidate exercises a labeled function"}[outcome]
    return outcome, reason, matched, unmatched


def evaluate_external(cfg: Config, task_ref: str, discovery: dict | None, error: str | None = None) -> dict:
    """One benchmark-labeled defect per contract (SmartBugs-curated labels via sb-heists)."""
    tdir = resolve_task(cfg, task_ref)
    gt = read_json(tdir / "ground_truth.json")
    category = (gt.get("labels") or [{}])[0].get("category")
    lines = set(gt.get("vulnerable_lines") or [])
    base = {"task_id": gt["task_id"], "dataset_path": (gt.get("dataset_relative_paths") or [None])[0],
            "category": category, "vulnerable_lines": sorted(lines), "label_source": "benchmark",
            "exploitability": gt.get("exploitability")}
    if discovery is None:
        return {**base, "outcome": "unsupported", "cell": "unsupported", "reason": error or "discovery did not run",
                "labeled_functions": [], "matched": [], "unmatched_confirmed": []}
    labeled = sorted(f for f, ls in _function_lines(read_json(discovery["artifacts"]["sdg"])).items() if ls & lines)
    outcome, reason, matched, unmatched = external_outcome(category, labeled, discovery["records"])
    return {**base, "outcome": outcome, "cell": cell(True, outcome), "reason": reason, "labeled_functions": labeled,
            "matched": matched, "unmatched_confirmed": unmatched, "run_id": discovery.get("run_id"),
            "labeled_checks": labeled_checks(labeled, discovery["records"]),
            "contract": discovery.get("contract"), "summary": discovery.get("summary")}
