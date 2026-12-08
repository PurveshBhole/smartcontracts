"""Case cells, adjudication records and confusion matrices (Phase 3, tasks 1, 2, 6).

Per (case, tool) the scorer derives an AUTOMATIC cell from the label, the tool's run status, its
claimed findings (root-cause verdicts) and its reported checks; adjudication records can then set
an ADJUDICATED cell. Both are kept. Cells: TP, FP, FN, TN, UNKNOWN, UNSUPPORTED.

Rules (identical for every tool; the tool's declared scope is fixed before its run):

vulnerable case (one labeled defect, possibly several lines)
  UNSUPPORTED  category outside the tool's declared scope, or the run reports the case unsupported
               (could not compile / deploy / model), or every relevant check was unsupported
  TP           some claimed finding is a root-cause match (statement or header) — automatic,
               subject to adjudication
  UNKNOWN      no match but: the run failed or was cut by its time limit before every relevant check
               ran, a relevant check (compatible family over a labeled function) was inconclusive,
               or a same-function finding awaits review
  FN           otherwise (the tool completed and did not find the defect)
benign case (independently justified absence of a defect in the tested families)
  UNSUPPORTED  as above
  FP           some claimed finding in a tested family (automatic; adjudication may record it as an
               unlabeled defect, which is reported and removes the case from the decided set)
  UNKNOWN      no finding but a relevant check was inconclusive / not run
  TN           otherwise

Coverage is reported separately from precision/recall: ``coverage = decided / all`` and
``supported = (all - UNSUPPORTED) / all``; precision and recall use decided cells only.
"""

from __future__ import annotations

import datetime as _dt

from patchwarden.bench.codemap import labeled_functions, norm_fn
from patchwarden.bench.rootcause import CATEGORY_FAMILIES, PROTOCOL_VERSION, match_finding

ADJ_SCHEMA = "patchwarden.adjudication/1"
CELLS = ["TP", "FP", "FN", "TN", "UNKNOWN", "UNSUPPORTED"]
DECISIONS = set(CELLS) | {"UNLABELED_DEFECT", "LABEL_INVALID"}


def _relevant_checks(findings: dict, families: set[str], functions: set[str]) -> list[dict]:
    out = []
    for c in findings.get("checks") or []:
        if c.get("family") not in families:
            continue
        if functions and not ({norm_fn(f) for f in c.get("functions") or []} & functions):
            continue
        out.append(c)
    return out


def automatic_cell(label: dict, findings: dict, codemap: dict | None, scope: set[str]) -> dict:
    """Automatic cell with every reason and every finding verdict recorded."""
    run = findings.get("run") or {}
    contract = findings.get("contract")
    cmap = ((codemap or {}).get("contracts") or {}).get(contract) if contract else None
    claimed = [f for f in findings.get("findings") or [] if f.get("claim") == "finding"]
    reported = findings.get("findings") or []
    out = {"cell": None, "reason": None, "verdicts": [], "unmatched_findings": []}
    category = label.get("category")
    if label["label"] == "vulnerable":
        defect = {"category": category, "lines": label.get("lines") or []}
        verdicts = [match_finding(defect, f, cmap) for f in reported]
        out["verdicts"] = verdicts
        out["unmatched_findings"] = [v["finding_id"] for v in verdicts
                                     if v["claim"] == "finding" and v["automatic"] == "NO_MATCH"]
        fams = CATEGORY_FAMILIES.get(category, set())
        lab_fns = set(labeled_functions(cmap, defect["lines"])) if cmap else set()
        checks = _relevant_checks(findings, fams, lab_fns)
        if category not in scope:
            out.update(cell="UNSUPPORTED", reason=f"category '{category}' outside the tool's declared scope")
        elif run.get("status") == "unsupported":
            out.update(cell="UNSUPPORTED", reason=run.get("error") or "the tool reports the case unsupported")
        elif any(v["automatic"] == "TP" for v in verdicts):
            out.update(cell="TP", reason="a claimed finding matches the labeled root cause")
        elif run.get("status") == "error":
            out.update(cell="UNKNOWN", reason=f"run failed: {run.get('error')}")
        elif any(v["automatic"] == "REVIEW" for v in verdicts):
            out.update(cell="UNKNOWN", reason="a same-function finding awaits root-cause review")
        elif checks and all(c["status"] == "unsupported" for c in checks):
            out.update(cell="UNSUPPORTED", reason="every relevant check was unsupported")
        elif any(c["status"] in ("inconclusive", "not_checked") for c in checks):
            out.update(cell="UNKNOWN", reason="a relevant check was inconclusive or not run")
        elif run.get("status") == "time_limited" and not checks:
            out.update(cell="UNKNOWN", reason="time limit reached before a relevant check ran")
        else:
            out.update(cell="FN", reason="completed without a root-cause match")
        out["relevant_checks"] = [{"candidate_id": c.get("candidate_id"), "family": c["family"],
                                   "status": c["status"]} for c in checks]
    else:  # benign
        fams = set(label.get("families") or [])
        bad = [f for f in claimed if not fams or f.get("family") in fams]
        out["verdicts"] = [{"finding_id": f.get("id"), "family": f.get("family"), "claim": f.get("claim"),
                            "automatic": "FP" if f in bad else "OUT_OF_TESTED_FAMILIES"} for f in reported]
        checks = [c for c in findings.get("checks") or [] if not fams or c.get("family") in fams]
        if run.get("status") == "unsupported":
            out.update(cell="UNSUPPORTED", reason=run.get("error") or "the tool reports the case unsupported")
        elif category and category not in scope and label.get("scope_required", True):
            out.update(cell="UNSUPPORTED", reason=f"category '{category}' outside the tool's declared scope")
        elif bad:
            out.update(cell="FP", reason="a claimed finding on an independently justified benign case")
        elif run.get("status") == "error":
            out.update(cell="UNKNOWN", reason=f"run failed: {run.get('error')}")
        elif checks and all(c["status"] == "unsupported" for c in checks):
            out.update(cell="UNSUPPORTED", reason="every relevant check was unsupported")
        elif any(c["status"] in ("inconclusive", "not_checked") for c in checks) or run.get("status") == "time_limited":
            out.update(cell="UNKNOWN", reason="a relevant check was inconclusive or not run")
        else:
            out.update(cell="TN", reason="completed without a claimed finding")
        out["relevant_checks"] = [{"candidate_id": c.get("candidate_id"), "family": c["family"],
                                   "status": c["status"]} for c in checks]
    return out


def adjudication_record(case: dict, label: dict, findings: dict, auto: dict, source_lines: dict | None) -> dict:
    """A reviewable record; adjudications are appended later (author or independent reviewers)."""
    reasons = []
    if auto["cell"] == "TP":
        reasons.append("claimed true positive: root-cause match must be checked")
    if auto["cell"] == "FP":
        reasons.append("finding on a benign case: false alarm or label error")
    if any(v.get("automatic") == "REVIEW" for v in auto["verdicts"]):
        reasons.append("same-function finding: root cause ambiguous")
    if auto.get("unmatched_findings"):
        reasons.append("claimed finding matching no labeled defect: false alarm or unlabeled defect")
    return {"schema": ADJ_SCHEMA, "protocol": PROTOCOL_VERSION, "case_id": case["case_id"],
            "task_id": case["task_id"], "tool": findings["tool"], "label": label,
            "automatic": auto, "review_required": bool(reasons), "review_reasons": reasons,
            "evidence": {"labeled_code": {str(k): v for k, v in (source_lines or {}).items()},
                         "findings": [{k: f.get(k) for k in ("id", "family", "requirement", "claim", "sites",
                                                             "functions", "evidence")}
                                      for f in findings.get("findings") or []],
                         "run": findings.get("run")},
            "adjudications": [], "final": {"cell": auto["cell"], "basis": "automatic"}}


def add_adjudication(record: dict, adjudicator: str, independent: bool, cell: str, rationale: str,
                     finding_decisions: dict | None = None, date: str | None = None) -> dict:
    if cell not in DECISIONS:
        raise ValueError(f"unknown decision {cell!r}")
    record["adjudications"].append({"adjudicator": adjudicator, "independent": independent, "cell": cell,
                                    "finding_decisions": finding_decisions or {}, "rationale": rationale,
                                    "date": date or _dt.date.today().isoformat()})
    record["final"] = final_decision(record)
    return record


def final_decision(record: dict) -> dict:
    """Independent adjudications take precedence (agreement required, else UNKNOWN/conflict);
    otherwise the author's adjudication (marked non-independent); otherwise automatic."""
    ind = [a for a in record["adjudications"] if a["independent"]]
    auth = [a for a in record["adjudications"] if not a["independent"]]
    if ind:
        cells = {a["cell"] for a in ind}
        if len(cells) == 1:
            return {"cell": cells.pop(), "basis": "independent_adjudication", "n": len(ind)}
        return {"cell": "UNKNOWN", "basis": "conflict", "cells": sorted(cells)}
    if auth:
        return {"cell": auth[-1]["cell"], "basis": "author_adjudication", "n": len(auth)}
    return {"cell": record["automatic"]["cell"], "basis": "automatic"}


def matrix(cells: list[str]) -> dict:
    m = {c: 0 for c in CELLS}
    other = {}
    for c in cells:
        if c in m:
            m[c] += 1
        else:
            other[c] = other.get(c, 0) + 1
    n = len(cells)
    tp, fp, fn, tn = m["TP"], m["FP"], m["FN"], m["TN"]
    decided = tp + fp + fn + tn
    div = (lambda a, b: round(a / b, 4) if b else None)
    prec, rec = div(tp, tp + fp), div(tp, tp + fn)
    return {"cells": m, "other": other, "n": n, "decided": decided,
            "coverage_decided": div(decided, n), "supported": div(n - m["UNSUPPORTED"], n),
            "precision_decided": prec, "recall_decided": rec,
            "f1_decided": round(2 * prec * rec / (prec + rec), 4) if prec and rec else (0.0 if prec == 0 or rec == 0
                                                                                         else None),
            "specificity_decided": div(tn, tn + fp)}


# ---------------------------------------------------------------------------------------------
# Phase 3.1: protocol v2 (stricter negatives, reason codes, check breakdown, result tiers)
# ---------------------------------------------------------------------------------------------

PROTOCOL_V2 = "patchwarden.bench_protocol/2"
NOT_DONE = {"inconclusive", "timed_out", "not_run", "violated_unconfirmed", "violated_unresolved"}
OUTCOMES = ("held", "violated_confirmed", "violated_unresolved", "violated_unconfirmed", "inconclusive",
            "timed_out", "not_run", "unsupported")


def _outcome_of(check: dict) -> str:
    """Findings from older adapters have no ``outcome``; derive it from ``status``."""
    if check.get("outcome"):
        return check["outcome"]
    return {"decided": "held", "violated": "violated_confirmed", "not_checked": "not_run"}.get(check.get("status"),
                                                                                            check.get("status"))


def check_breakdown(findings: dict, families: set[str] | None, functions: set[str] | None = None) -> dict:
    """Relevant checks by outcome, kept apart from applicability rejections (Phase 3.1, task 2)."""
    def relevant(c: dict) -> bool:
        if families and c.get("family") not in families:
            return False
        if functions and not ({norm_fn(f) for f in c.get("functions") or []} & functions):
            return False
        return True
    out = {k: [] for k in OUTCOMES}
    for c in findings.get("checks") or []:
        if relevant(c):
            out.setdefault(_outcome_of(c), []).append(c.get("candidate_id"))
    rej = [r for r in findings.get("applicability_rejections") or [] if relevant(r)]
    return {"by_outcome": {k: v for k, v in out.items() if v},
            "counts": {k: len(v) for k, v in out.items()},
            "applicability_rejections": [{"candidate_id": r.get("candidate_id"), "template": r.get("template"),
                                          "reason": r.get("reason")} for r in rej],
            "negative_verifications": len(out.get("held", []))}


def automatic_cell_v2(label: dict, findings: dict, codemap: dict | None, scope: set[str]) -> dict:
    """Protocol v2 automatic cell (Phase 3.1, task 1). Differences from v1 (``automatic_cell``):

    * TN requires positive negative verification: at least one relevant check held within bounds and
      no relevant check left undone (inconclusive, timed out, not run, unconfirmed or unresolved
      violation). A benign case with no relevant check at all is UNKNOWN (``not_exercised``), never TN.
    * A relevant confirmed violation of an *unresolved* hypothesis is UNKNOWN (``hypothesis_only``),
      not FN: the tool does not claim it.
    * Every cell carries a ``reason_code``; FN distinguishes ``missed_after_check`` (relevant checks held
      but the labeled defect exists: a bound or model limit) from ``no_relevant_check``.
    * The relevant-check breakdown and the applicability rejections are recorded separately."""
    run = findings.get("run") or {}
    contract = findings.get("contract")
    cmap = ((codemap or {}).get("contracts") or {}).get(contract) if contract else None
    claimed = [f for f in findings.get("findings") or [] if f.get("claim") == "finding"]
    reported = findings.get("findings") or []
    out = {"protocol": PROTOCOL_V2, "cell": None, "reason": None, "reason_code": None, "verdicts": [],
           "unmatched_findings": []}

    def done(cell: str, code: str, reason: str) -> dict:
        out.update(cell=cell, reason_code=code, reason=reason)
        return out

    category = label.get("category")
    if label["label"] == "vulnerable":
        defect = {"category": category, "lines": label.get("lines") or []}
        verdicts = [match_finding(defect, f, cmap) for f in reported]
        out["verdicts"] = verdicts
        out["unmatched_findings"] = [v["finding_id"] for v in verdicts
                                     if v["claim"] == "finding" and v["automatic"] == "NO_MATCH"]
        fams = CATEGORY_FAMILIES.get(category, set())
        lab_fns = set(labeled_functions(cmap, defect["lines"])) if cmap else set()
        bd = check_breakdown(findings, fams, lab_fns or None)
        out["check_breakdown"] = bd
        n = bd["counts"]
        relevant = sum(n.values())
        if category not in scope:
            return done("UNSUPPORTED", "out_of_scope", f"category '{category}' outside the tool's declared scope")
        if run.get("status") == "unsupported":
            return done("UNSUPPORTED", "run_unsupported", run.get("error") or "the tool reports the case unsupported")
        if any(v["automatic"] == "TP" for v in verdicts):
            return done("TP", "root_cause_match", "a claimed finding matches the labeled root cause")
        if run.get("status") == "error":
            return done("UNKNOWN", "run_failed", f"run failed: {run.get('error')}")
        if any(v["automatic"] == "REVIEW" for v in verdicts):
            return done("UNKNOWN", "review_pending", "a same-function finding awaits root-cause review")
        if relevant and n["unsupported"] == relevant:
            return done("UNSUPPORTED", "all_relevant_unsupported", "every relevant check was unsupported")
        for code in ("timed_out", "not_run", "inconclusive", "violated_unconfirmed", "violated_unresolved"):
            if n[code]:
                rc = {"violated_unconfirmed": "unconfirmed", "violated_unresolved": "hypothesis_only"}.get(code, code)
                return done("UNKNOWN", rc, f"a relevant check is {code.replace('_', ' ')}")
        if run.get("status") == "time_limited" and not relevant:
            return done("UNKNOWN", "time_limited", "time limit reached before a relevant check ran")
        if relevant:
            return done("FN", "missed_after_check", "relevant checks held within bounds but the labeled defect exists")
        return done("FN", "no_relevant_check", "completed without any check relevant to the labeled defect")
    # benign
    fams = set(label.get("families") or [])
    bad = [f for f in claimed if not fams or f.get("family") in fams]
    out["verdicts"] = [{"finding_id": f.get("id"), "family": f.get("family"), "claim": f.get("claim"),
                        "automatic": "FP" if f in bad else "OUT_OF_TESTED_FAMILIES"} for f in reported]
    bd = check_breakdown(findings, fams or None)
    out["check_breakdown"] = bd
    n = bd["counts"]
    relevant = sum(n.values())
    if run.get("status") == "unsupported":
        return done("UNSUPPORTED", "run_unsupported", run.get("error") or "the tool reports the case unsupported")
    if category and category not in scope and label.get("scope_required", True):
        return done("UNSUPPORTED", "out_of_scope", f"category '{category}' outside the tool's declared scope")
    if bad:
        return done("FP", "claimed_finding", "a claimed finding on an independently justified benign case")
    if run.get("status") == "error":
        return done("UNKNOWN", "run_failed", f"run failed: {run.get('error')}")
    if relevant and n["unsupported"] == relevant:
        return done("UNSUPPORTED", "all_relevant_unsupported", "every relevant check was unsupported")
    for code in ("timed_out", "not_run", "inconclusive", "violated_unconfirmed", "violated_unresolved"):
        if n[code]:
            rc = {"violated_unconfirmed": "unconfirmed", "violated_unresolved": "hypothesis_only"}.get(code, code)
            return done("UNKNOWN", rc, f"a relevant check is {code.replace('_', ' ')}")
    if not n["held"]:
        return done("UNKNOWN", "not_exercised",
                    "no relevant property was checked (none inferred or all rejected at applicability); "
                    "absence of a finding is not a negative verification")
    return done("TN", "negative_verified", f"{n['held']} relevant check(s) held within bounds; no claimed finding")


def tier_matrices(records: list[dict]) -> dict:
    """Three result tiers kept apart (Phase 3.1, task 1):

    * ``automatic``: the automatic cells (benchmark labels as given, root-cause matcher);
    * ``author_adjudicated``: the author's decision where one exists, else the automatic cell;
      LABEL_INVALID cases are excluded and listed;
    * ``independently_validated``: only cases with an independent adjudication (consensus required;
      disagreement is UNKNOWN). Cases without one are counted as ``pending``, never filled in."""
    auto = [r["automatic"]["cell"] for r in records]
    author_cells, excluded = [], []
    for r in records:
        auth = [a for a in r.get("adjudications") or [] if not a.get("independent")]
        cell = auth[-1]["cell"] if auth else r["automatic"]["cell"]
        if cell == "LABEL_INVALID":
            excluded.append(r["case_id"])
        else:
            author_cells.append(cell)
    ind_cells, pending = [], []
    for r in records:
        ind = [a for a in r.get("adjudications") or [] if a.get("independent")]
        if not ind:
            pending.append(r["case_id"])
            continue
        cells = {a["cell"] for a in ind}
        cell = cells.pop() if len(cells) == 1 else "UNKNOWN"
        if cell != "LABEL_INVALID":
            ind_cells.append(cell)
    return {"automatic": matrix(auto),
            "author_adjudicated": dict(matrix(author_cells), label_invalid_excluded=sorted(excluded)),
            "independently_validated": dict(matrix(ind_cells), pending=len(pending),
                                            validated=len(records) - len(pending))}
