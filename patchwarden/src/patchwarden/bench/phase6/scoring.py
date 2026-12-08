"""Common evaluation (Phase 6, Part E): the same rules for every tool.

Detection. Each (tool, case) gets two cells, both from the frozen root-cause matcher
(:func:`patchwarden.bench.rootcause.match_finding`: requirement-family compatibility and a statement or header match):

``strict``        the frozen Phase 3.1 protocol (:func:`patchwarden.bench.score.automatic_cell_v2`): TN needs positive
                  negative verification (a relevant check that held). A tool that reports no checks can never earn
                  TN, and a missing relevant check is UNKNOWN;
``conventional``  the usual tool-comparison convention: for a completed run, no claimed finding is a negative (TN on a
                  benign case, FN on a vulnerable one). A same-function finding at another site is UNKNOWN until a
                  human reviews it, and an out-of-scope category or unsupported run is UNSUPPORTED.

Both are reported side by side for every tool. Only CLAIMED findings count (Slither: High/Medium impact; ItyFuzz:
every reported bug; SymGPT: every reported ERC-rule violation; patchwarden: replay-confirmed violations of applicable
requirements). A tool with a restricted applicable subset (SymGPT: ERC contracts it recognises, and a labeled root
cause in an ERC-specified function) is UNSUPPORTED outside it, never FN or TN. UNKNOWN and UNSUPPORTED are
never counted as TP/TN. A tool that was not executed has no cells: it is listed, never scored.

Metrics per tool: TP, FP, FN, TN, UNKNOWN, UNSUPPORTED; precision = TP/(TP+FP), recall = TP/(TP+FN),
F1; coverage = decided cells (TP+FP+FN+TN) / cases; runtime (wall, CPU); root-cause match types. Reported on
the complete eligible set (every case the tool ran on), on the common supported subset (cases every compared tool
ran on, with the category in every compared tool's declared scope and no tool's cell UNSUPPORTED), and pairwise
(patchwarden and one baseline: the same rule for the two tools).

Repair. From independent verification records (the same verifier and the same task obligation manifest for every
tool): patch produced, compiles, security fix (``security.main`` PASS), verified correct repair, partial
preservation, incorrect, unresolved, verification cost and patch size. Automated bounded verification is kept apart
from blinded human adjudication (:func:`patchwarden.verification.protocol.adjudication`).
"""

from __future__ import annotations

from collections import Counter

from patchwarden.bench.rootcause import CATEGORY_FAMILIES, match_finding
from patchwarden.bench.score import automatic_cell_v2

# Phase 6 categories absent from the frozen Phase 3 table. ADDITIVE ONLY, fixed before any Phase 6 run: no existing
# category's family set changes, so every Phase 3 / 3.1 result is unaffected.
PHASE6_CATEGORY_FAMILIES = {
    "accounting": {"accounting", "asset_conservation", "account_isolation", "asset_outflow", "authorization"},
    "multi_transaction": {"single_use", "idempotency", "state_transition", "accounting", "asset_outflow"},
}
for _k, _v in PHASE6_CATEGORY_FAMILIES.items():
    if _k in CATEGORY_FAMILIES and CATEGORY_FAMILIES[_k] != _v:  # pragma: no cover - never redefine a frozen key
        raise RuntimeError(f"category {_k!r} already has a different frozen family set")
    CATEGORY_FAMILIES.setdefault(_k, set(_v))

DECIDED = ("TP", "FP", "FN", "TN")
CELLS = DECIDED + ("UNKNOWN", "UNSUPPORTED")


def _cmap(findings: dict, codemap: dict | None) -> dict | None:
    c = findings.get("contract")
    return ((codemap or {}).get("contracts") or {}).get(c) if c else None


def conventional_cell(label: dict, findings: dict, codemap: dict | None, scope: set[str]) -> dict:
    run = findings.get("run") or {}
    cmap = _cmap(findings, codemap)
    claimed = [f for f in findings.get("findings") or [] if f.get("claim") == "finding"]
    cat = label.get("category")

    def done(cell, code, why, **kw):
        return {"cell": cell, "reason_code": code, "reason": why, **kw}
    if run.get("status") == "unsupported":
        return done("UNSUPPORTED", "run_unsupported", run.get("error") or "the tool reports the case unsupported")
    if label["label"] == "vulnerable":
        if cat not in scope:
            return done("UNSUPPORTED", "out_of_scope", f"category {cat!r} outside the tool's declared scope")
        verdicts = [match_finding({"category": cat, "lines": label.get("lines") or []}, f, cmap) for f in claimed]
        if any(v["automatic"] == "TP" for v in verdicts):
            m = next(v for v in verdicts if v["automatic"] == "TP")
            return done("TP", "root_cause_match", "a claimed finding matches the labeled root cause",
                        match=m.get("verdict"), verdicts=verdicts)
        if run.get("status") == "error":
            return done("UNKNOWN", "run_failed", f"run failed: {run.get('error')}")
        if any(v["automatic"] == "REVIEW" for v in verdicts):
            return done("UNKNOWN", "review_pending", "a same-function finding awaits root-cause review",
                        verdicts=verdicts)
        if not label.get("lines"):
            return done("UNKNOWN", "no_line_labels", "the case has no line labels: human adjudication needed")
        return done("FN", "no_matching_finding", "completed without a claimed finding at the labeled root cause",
                    verdicts=verdicts)
    fams = set(label.get("families") or []) or {f for c in scope for f in CATEGORY_FAMILIES.get(c, set())}
    bad = [f for f in claimed if f.get("family") in fams]
    if bad:
        return done("FP", "claimed_finding", f"{len(bad)} claimed finding(s) on a benign case",
                    findings=[f.get("id") for f in bad])
    if run.get("status") == "error":
        return done("UNKNOWN", "run_failed", f"run failed: {run.get('error')}")
    return done("TN", "no_claimed_finding", "completed without a claimed finding in the tested families")


def cells_for(label: dict, findings: dict, codemap: dict | None, scope: set[str],
              applicable: tuple[bool, str | None] | None = None) -> dict:
    """Both cells of one (tool, case). ``applicable`` = ``(False, why)`` puts a case outside the tool's applicable
    subset (evaluation side, e.g. SymGPT's ERC-specified functions): UNSUPPORTED in both conventions."""
    if applicable is not None and not applicable[0]:
        cell = {"cell": "UNSUPPORTED", "reason_code": "outside_applicable_subset"}
        return {"strict": dict(cell), "conventional": dict(cell, reason=applicable[1])}
    lab = {"label": label["label"], "category": label.get("category"), "lines": label.get("lines") or [],
           "families": label.get("families") or [], "scope_required": label.get("scope_required", True)}
    strict = automatic_cell_v2(lab, findings, codemap, scope)
    return {"strict": {"cell": strict["cell"], "reason_code": strict["reason_code"]},
            "conventional": conventional_cell(lab, findings, codemap, scope)}


# The functions the ERC20 / ERC721 / ERC1155 specifications (and their metadata, enumerable and receiver extensions)
# define: the functions SymGPT's rules check.
ERC_FUNCTIONS = frozenset({
    "totalSupply", "balanceOf", "transfer", "transferFrom", "approve", "allowance", "name", "symbol", "decimals",
    "ownerOf", "safeTransferFrom", "setApprovalForAll", "getApproved", "isApprovedForAll", "tokenURI", "tokenByIndex",
    "tokenOfOwnerByIndex", "supportsInterface", "onERC721Received", "safeBatchTransferFrom", "balanceOfBatch", "uri",
    "onERC1155Received", "onERC1155BatchReceived"})


def erc_applicability(label: dict, labeled_functions: list[str], findings: dict) -> tuple[bool, str | None] | None:
    """SymGPT's applicable ERC subset (evaluation side; the tool never sees labels). None when the run itself
    decides (not completed: unsupported / error); a benign case is applicable when SymGPT audited an ERC contract;
    a vulnerable one also needs its labeled root cause in an ERC-specified function."""
    if (findings.get("run") or {}).get("status") != "completed":
        return None
    if label.get("label") != "vulnerable":
        return (True, None)
    fns = {f.split("(")[0] for f in labeled_functions or []}
    if fns & ERC_FUNCTIONS:
        return (True, None)
    return (False, f"the labeled root cause ({', '.join(sorted(fns)) or 'no function'}) is outside the "
                   f"ERC-specified functions SymGPT checks")


def metrics(cells: list[str]) -> dict:
    n = Counter(cells)
    tp, fp, fn = n["TP"], n["FP"], n["FN"]
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p is not None and r is not None and p + r else (0.0 if p == 0 or r == 0 else None)
    return {**{c: n[c] for c in CELLS}, "cases": len(cells), "precision": _r(p), "recall": _r(r), "f1": _r(f1),
            "coverage": _r(sum(n[c] for c in DECIDED) / len(cells)) if cells else None}


def _r(x):
    return None if x is None else round(x, 4)


def _supported(by: dict, tools, labels: dict, scopes: dict, c: str) -> bool:
    """Every tool ran on the case, its category is in every tool's declared scope (benign cases always are), and no
    tool's cell is UNSUPPORTED (an unsupported run, or a case outside a tool's applicable subset)."""
    for t in tools:
        r = by.get((t, c))
        if r is None or r["cells"]["conventional"]["cell"] == "UNSUPPORTED" or r["cells"]["strict"]["cell"] == \
                "UNSUPPORTED":
            return False
        if labels[c]["label"] != "benign" and labels[c].get("category") not in scopes.get(t, set()):
            return False
    return True


def detection_report(rows: list[dict], scopes: dict[str, set[str]], labels: dict, reference: str = "patchwarden") -> dict:
    """``rows``: one per (tool, case) EXECUTED run: ``{"tool", "case_id", "cells": cells_for(...), "wall_s",
    "cpu_s", "match"}``. Complete eligible set and common supported subset (:func:`_supported` for EVERY tool), both
    conventions; plus, for each other tool, the pairwise common supported subset with ``reference``."""
    tools = sorted({r["tool"] for r in rows})
    by = {(r["tool"], r["case_id"]): r for r in rows}
    cases = sorted({r["case_id"] for r in rows})
    common = [c for c in cases if _supported(by, tools, labels, scopes, c)]
    out = {"tools": tools, "common_supported_subset": common, "per_tool": {}, "pairwise": {}}
    if reference in tools:
        for t in tools:
            if t == reference:
                continue
            sub = [c for c in cases if _supported(by, (reference, t), labels, scopes, c)]
            out["pairwise"][f"{reference}|{t}"] = {
                "cases": sub, **{x: {conv: metrics([by[(x, c)]["cells"][conv]["cell"] for c in sub])
                                     for conv in ("conventional", "strict")} for x in (reference, t)}}
    for t in tools:
        mine = [r for r in rows if r["tool"] == t]
        res = {}
        for conv in ("conventional", "strict"):
            res[conv] = {"complete_eligible": metrics([r["cells"][conv]["cell"] for r in mine]),
                         "common_supported_subset": metrics([by[(t, c)]["cells"][conv]["cell"] for c in common])}
        res["runtime"] = {"wall_s_total": round(sum(r.get("wall_s") or 0 for r in mine), 1),
                          "wall_s_median": _median([r.get("wall_s") or 0 for r in mine]),
                          "cpu_s_total": round(sum(r.get("cpu_s") or 0 for r in mine), 1)}
        res["root_cause_match_types"] = dict(Counter(
            (r["cells"]["conventional"].get("match") or r["cells"]["conventional"]["reason_code"]) for r in mine))
        out["per_tool"][t] = res
    return out


def _median(xs):
    xs = sorted(xs)
    return round(xs[len(xs) // 2], 2) if xs else None


# ------------------------------------------------------------------------------------------ repair
def repair_row(tool: str, case_id: str, run: dict, record: dict | None) -> dict:
    """One (tool, case) repair outcome from the tool run and its independent verification record."""
    row = {"tool": tool, "case_id": case_id, "tool_outcome": run.get("outcome") or run.get("status"),
           "patch_produced": run.get("outcome") == "PATCHED", "tool_wall_s": (run.get("process") or {}).get("wall_s")}
    if not record:
        return dict(row, verified=False, label=None)
    obs = {o["id"]: o for o in record.get("obligations") or []}
    cl = record.get("classification") or {}
    d = record.get("diff") or {}
    from patchwarden.verification.protocol import adjudication

    return dict(row, verified=True, label=cl.get("label"),
                compiles=(obs.get("sanity.compile") or {}).get("status") == "PASS",
                security_fix=(obs.get("security.main") or {}).get("status") == "PASS",
                verified_correct_repair=bool((cl.get("correct_repair_evaluation") or {}).get("verified_correct_repair")),
                manifest_complete=(record.get("manifest_check") or {}).get("complete"),
                verification_s=record.get("runtime_s"),
                patch_lines=(d.get("lines_added") or 0) + (d.get("lines_removed") or 0),
                human=adjudication(record.get("reviews") or []), record=record.get("_path"))


def repair_report(rows: list[dict]) -> dict:
    out = {}
    for t in sorted({r["tool"] for r in rows}):
        mine = [r for r in rows if r["tool"] == t]
        ver = [r for r in mine if r.get("verified")]
        lab = Counter(r["label"] for r in ver)
        hum = Counter(r["human"]["status"] for r in ver)
        out[t] = {"cases": len(mine), "patches_produced": sum(r["patch_produced"] for r in mine),
                  "tool_outcomes": dict(Counter(r["tool_outcome"] for r in mine)),
                  "verified": len(ver), "compiles": sum(bool(r.get("compiles")) for r in ver),
                  "security_fix": sum(bool(r.get("security_fix")) for r in ver),
                  "verified_correct_repair": sum(bool(r.get("verified_correct_repair")) for r in ver),
                  "partial_preservation": lab["security_passed_partial_preservation"] +
                  lab["security_passed_preservation_unassessed"],
                  "incorrect": lab["incorrect_repair"],
                  "unresolved": lab["inconclusive_repair"] + lab["unsupported_verification"],
                  "labels": dict(lab), "verification_s_total": round(sum(r.get("verification_s") or 0 for r in ver), 1),
                  "patch_lines_median": _median([r.get("patch_lines") or 0 for r in ver]),
                  "human_adjudication": dict(hum),
                  "note": "automated bounded verification; human correctness only where >= 2 independent blinded "
                          "reviews agree or an adjudicator resolved them"}
    return out
