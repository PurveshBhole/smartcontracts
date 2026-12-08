"""Root-cause-aware matching of findings to benchmark-labeled defects (Phase 3, task 1).

A finding is a true positive for a labeled defect only if it is about the labeled ROOT CAUSE, not
merely about the same function. The procedure is fixed before any evaluation run
(``PROTOCOL_VERSION``) and identical for every tool:

1. **Requirement compatibility** — the finding's requirement family must be able to express the
   labeled category (``CATEGORY_FAMILIES``). An unrelated violation (e.g. an idempotency or
   authorization violation on a function labeled for an arithmetic defect) never matches.
2. **Location** — at least one of:
   * ``statement_match``: a finding site line is a labeled line (the labeled statement produces
     or enables the violation's effect);
   * ``header_match``: the labeled line is the header (first line) of a function and a finding
     site lies in that function or the finding's witness step is that function (the SmartBugs
     style for a missing guard / misnamed constructor labels the declaration line).
3. **Evidence** — the finding is claimed by the tool (``claim == "finding"``); for patchwarden that
   means a replay-confirmed violation of an applicable hypothesis.

Anything else is reported, never silently counted:

* ``same_function_other_site`` — the finding touches a labeled function but its sites are
  elsewhere: **needs human review** (it may be the same defect seen from another statement, or an
  unrelated violation);
* ``category_mismatch`` — incompatible requirement family (not the labeled root cause);
* ``no_location_match`` — unrelated location.
"""

from __future__ import annotations

from patchwarden.bench.codemap import function_of_line, header_functions, labeled_functions, norm_fn

PROTOCOL_VERSION = "patchwarden.bench_protocol/1"

# benchmark category -> requirement families whose violation can manifest that root cause
CATEGORY_FAMILIES: dict[str, set[str]] = {
    "access_control": {"authorization", "asset_outflow", "account_isolation", "accounting", "single_use",
                       "state_transition", "asset_conservation"},
    "arithmetic": {"arithmetic", "asset_conservation", "accounting", "asset_outflow", "account_isolation"},
    "reentrancy": {"asset_outflow", "accounting", "account_isolation", "asset_conservation"},
    "unchecked_low_level_calls": {"accounting", "asset_outflow", "asset_conservation", "unchecked_call"},
    "denial_of_service": {"liveness"},
    "bad_randomness": {"randomness"},
    "front_running": {"transaction_ordering"},
    "time_manipulation": {"environment_dependence"},
    "short_addresses": {"input_validation"},
    "other": set(),
    # Phase 3.1 (protocol v2): seeded missing-state-check faults (a required state/phase guard removed)
    "state_transition": {"state_transition", "single_use", "idempotency", "authorization", "asset_outflow",
                         "accounting"},
}
MATCHING = ("statement_match", "header_match")


def match_finding(defect: dict, finding: dict, cmap_contract: dict | None) -> dict:
    """Root-cause verdict of one finding against one labeled defect.

    defect: {"category", "lines": [...]}; finding: findings-format entry; cmap_contract: the code
    map of the contract the finding is about (None if unavailable -> location by lines only)."""
    lines = set(defect.get("lines") or [])
    fam_ok = finding.get("family") in CATEGORY_FAMILIES.get(defect.get("category"), set())
    site_lines = {s["line"] for s in finding.get("sites") or [] if s.get("line") is not None}
    site_lines |= set(finding.get("lines") or [])  # tools that report plain lines
    site_fns = {norm_fn(s["function"]) for s in finding.get("sites") or [] if s.get("function")} | \
               {norm_fn(s["step_function"]) for s in finding.get("sites") or [] if s.get("step_function")}
    fns = {norm_fn(f) for f in finding.get("functions") or []}
    headers, labeled = set(), set()
    if cmap_contract:
        headers = set(header_functions(cmap_contract, sorted(lines)))
        labeled = set(labeled_functions(cmap_contract, sorted(lines)))
        site_fns |= {function_of_line(cmap_contract, ln) for ln in site_lines} - {None}
    stmt = sorted(lines & site_lines)
    head = sorted(headers & (site_fns | fns))
    same = sorted(labeled & (site_fns | fns))
    if stmt:
        loc = "statement_match"
    elif head:
        loc = "header_match"
    elif same:
        loc = "same_function_other_site"
    else:
        loc = "no_location_match"
    verdict = loc if fam_ok else ("category_mismatch" if loc != "no_location_match" else "no_location_match")
    if verdict in MATCHING and finding.get("claim") == "finding":
        auto = "TP"
    elif verdict == "same_function_other_site" and finding.get("claim") == "finding":
        auto = "REVIEW"
    else:
        auto = "NO_MATCH"
    return {"finding_id": finding.get("id"), "family": finding.get("family"), "claim": finding.get("claim"),
            "family_compatible": fam_ok, "location": loc, "verdict": verdict, "automatic": auto,
            "matched_lines": stmt, "matched_header_functions": head, "labeled_functions": sorted(labeled),
            "site_lines": sorted(site_lines)}
