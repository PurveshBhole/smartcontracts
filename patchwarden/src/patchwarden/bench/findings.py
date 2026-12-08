"""Tool-agnostic findings format (``patchwarden.findings/1``) and the patchwarden adapter.

Every tool scored by the benchmark (patchwarden of any version, or a baseline such as SmartInv,
PropertyGPT or ItyFuzz) is converted to the same per-case record:

    {"schema": "patchwarden.findings/1", "tool": {"name", "version", "config"}, "case_id", "task_id",
     "run": {"status": completed | time_limited | error | unsupported, "wall_s", "error"},
     "findings": [{"id", "claim": finding | hypothesis | candidate, "family", "requirement",
                   "confirmed": bool, "functions": [...], "sites": [{"line", "function", "role", ...}],
                   "evidence": {...}}],
     "checks": [{"family", "functions": [...], "status"}]}

* ``claim``: what the tool itself asserts. Only ``finding`` counts as a detection in the primary
  scoring; ``hypothesis`` (e.g. patchwarden's unresolved violations) and ``candidate`` (unconfirmed)
  are kept for transparency.
* ``sites``: the source lines the finding is about. A static tool reports its warning lines; a
  dynamic tool reports the lines of the effect it triggered. For patchwarden the sites are computed by
  the evaluator from the witness with :func:`patchwarden.bench.codemap.effect_sites` (the same code map
  for every patchwarden version).
* ``checks``: optional per-family coverage (decided / inconclusive) so that a miss can be scored
  UNKNOWN instead of FN when the tool itself reports the relevant check as inconclusive. Tools that
  report no checks are scored on the run status only.
"""

from __future__ import annotations

from patchwarden.bench.codemap import effect_sites, norm_fn

FINDINGS_SCHEMA = "patchwarden.findings/1"
TEMPLATE_FAMILY = {
    "authority_integrity": "authorization", "ether_outflow_bounded": "asset_outflow",
    "account_isolation": "account_isolation", "ledger_credit": "accounting",
    "equivalent_operations": "accounting", "single_use": "single_use", "idempotent": "idempotency",
    "step_transitions": "state_transition", "terminal_absorbing": "state_transition",
    "no_wraparound": "arithmetic", "transfer_conservation": "asset_conservation",
    "supply_conservation": "asset_conservation",
}
ETHER_TEMPLATES = {"ether_outflow_bounded"}
FINDING_CONCLUSIONS = {"confirmed_violation_inferred_hypothesis", "confirmed_security_finding",
                       "confirmed_violation_label_hypothesis", "confirmed_violation_unreviewed_user_property"}
HYPOTHESIS_CONCLUSIONS = {"confirmed_violation_unresolved_hypothesis"}
CANDIDATE_CONCLUSIONS = {"unconfirmed_counterexample"}
STATUS_OF = {"holds_within_bounds": "decided", "inconclusive": "inconclusive", "unsupported": "unsupported",
             "not_checked": "not_checked", "not_applicable": "not_applicable"}


def _steps(rec: dict) -> list[str]:
    return [norm_fn(s["function"]) for s in ((rec.get("witness") or {}).get("steps") or [])]


def _check_functions(rec: dict) -> list[str]:
    fns = {norm_fn(f) for f in rec.get("functions") or []}
    for c in (rec.get("verification") or {}).get("sequence_checks") or []:
        fns |= {norm_fn(f) for f in c.get("sequence") or []}
    return sorted(fns)


def from_patchwarden_discovery(disc: dict | None, codemap: dict | None, case_id: str, task_id: str,
                           tool_version: str, wall_s: float | None = None, error: str | None = None,
                           config: dict | None = None) -> dict:
    out = {"schema": FINDINGS_SCHEMA, "tool": {"name": "patchwarden", "version": tool_version, "config": config or {}},
           "case_id": case_id, "task_id": task_id, "findings": [], "checks": [],
           "run": {"status": "error" if error else "completed", "wall_s": wall_s, "error": error}}
    if disc is None:
        return out
    contract = disc.get("contract")
    cmap = ((codemap or {}).get("contracts") or {}).get(contract) if contract else None
    out["contract"] = contract
    if any(r.get("skipped_reason") for r in disc["records"]):
        out["run"]["status"] = "time_limited"
    for r in disc["records"]:
        fam = TEMPLATE_FAMILY.get(r["template"], r["template"])
        c = r.get("conclusion")
        if c in FINDING_CONCLUSIONS | HYPOTHESIS_CONCLUSIONS | CANDIDATE_CONCLUSIONS:
            steps = _steps(r)
            observed = list(r.get("variables") or [])
            sites = effect_sites(cmap, steps, observed, r["template"] in ETHER_TEMPLATES) if cmap else []
            out["findings"].append({
                "id": r["candidate_id"], "family": fam, "template": r["template"],
                "requirement": r.get("title"),
                "claim": "finding" if c in FINDING_CONCLUSIONS else "hypothesis" if c in HYPOTHESIS_CONCLUSIONS
                else "candidate",
                "confirmed": c not in CANDIDATE_CONCLUSIONS, "applicability": r.get("applicability_status"),
                "functions": steps or [norm_fn(f) for f in r.get("functions") or []], "observed": observed,
                "sites": sites,
                "evidence": {"conclusion": c, "replay": (r.get("replay") or {}).get("status"),
                             "witness_steps": [{"function": norm_fn(s["function"]), "caller": s.get("caller")}
                                               for s in ((r.get("witness") or {}).get("steps") or [])],
                             "verification": (r.get("verification") or {}).get("status")}})
        status = ("violated" if c in FINDING_CONCLUSIONS | HYPOTHESIS_CONCLUSIONS
                  else "inconclusive" if c in CANDIDATE_CONCLUSIONS else STATUS_OF.get(c, "inconclusive"))
        if status != "not_applicable":
            out["checks"].append({"family": fam, "template": r["template"], "candidate_id": r["candidate_id"],
                                  "functions": _check_functions(r), "status": status,
                                  # Phase 3.1: finer outcome + why a check did not complete
                                  "outcome": _outcome(r, status), "budget_status": r.get("budget_status"),
                                  "reason": (r.get("reason") or "")[:300]})
        else:  # Phase 3.1: applicability rejections are recorded, never mixed with negative verification
            out.setdefault("applicability_rejections", []).append(
                {"family": fam, "template": r["template"], "candidate_id": r["candidate_id"],
                 "functions": [norm_fn(f) for f in r.get("functions") or []],
                 "reason": (r.get("rejection_reason") or r.get("applicability_reason") or r.get("reason") or "")[:300]})
    out.setdefault("applicability_rejections", [])
    return out


def _outcome(r: dict, status: str) -> str:
    """held (negative verification within bounds) / violated_confirmed / violated_unresolved /
    violated_unconfirmed / inconclusive / timed_out / not_run / unsupported."""
    c = r.get("conclusion")
    if c in FINDING_CONCLUSIONS:
        return "violated_confirmed"
    if c in HYPOTHESIS_CONCLUSIONS:
        return "violated_unresolved"
    if c in CANDIDATE_CONCLUSIONS:
        return "violated_unconfirmed"
    if status == "decided":
        return "held"
    if status == "unsupported":
        return "unsupported"
    if status == "not_checked" or r.get("budget_status") == "not_run":
        return "not_run"
    if r.get("budget_status") == "timed_out":
        return "timed_out"
    return "inconclusive"
