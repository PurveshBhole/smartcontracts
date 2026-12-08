"""Externally callable functions added by a patch (Phase 6 preparation, Part A.1).

A repair may add public/external functions. The relational (preservation) check never calls them, since they are
not entry points of the original. Properties with a pinned target sequence or a fixed function, such as
``no_wraparound`` and ``single_use`` templates, explore only those functions. A new entry point could therefore
escape every security check. The obligation ``security.new_entry_points`` (category security, blocking) makes this
explicit:

* every new STATE-CHANGING entry point (non-view: nonpayable, payable, fallback, receive) must be explored by EVERY
  blocking security obligation (``security.main`` and each established ``security.alt.*``): its signature must be
  among the entry points the obligation's bounded exploration enumerated;
* and it must be explicitly APPROVED by a human review bound to this exact patched source
  (``patchwarden.entry_point_reviews/1``), because no established requirement specifies the new function's own
  intended behaviour.

Decision, in order: no new state-changing entry point -> PASS; a review rejected one -> FAIL; one is unmodelled
(excluded from exploration) -> UNSUPPORTED; one is not explored by some blocking security obligation -> UNKNOWN
(``NEW_ENTRY_POINT_NOT_COVERED``); one has no approving review -> UNKNOWN (``NEW_ENTRY_POINT_REVIEW_REQUIRED``);
otherwise PASS. New view/pure functions are listed but cannot change state.
"""

from __future__ import annotations

import json
from pathlib import Path

from patchwarden.verification.obligations import FAIL, PASS, UNKNOWN, UNSUPPORTED, Obligation

OBLIGATION_ID = "security.new_entry_points"
REVIEW_SCHEMA = "patchwarden.entry_point_reviews/1"
DECISIONS = ("approved", "rejected")


def _sig(f) -> str:
    return f.signature or ("fallback()" if f.is_fallback else "receive()" if f.is_receive else f.name)


def _external(f) -> bool:
    return not f.is_constructor and f.visibility in ("public", "external")


def new_entry_points(original, patched) -> list[dict]:
    """Externally callable functions of the PATCHED contract that the ORIGINAL does not have."""
    have = {_sig(f) for f in original.functions if _external(f)}
    out = []
    for f in patched.functions:
        if not _external(f) or _sig(f) in have:
            continue
        out.append({"signature": _sig(f), "state_changing": not f.is_view, "mutability": f.state_mutability,
                    "payable": f.state_mutability == "payable" or f.is_receive,
                    "params": [p.type for p in f.params], "lines": [min(f.lines), max(f.lines)] if f.lines else None,
                    "fallback_or_receive": bool(f.is_fallback or f.is_receive)})
    return out


def load_reviews(path: str | Path | None) -> list[dict]:
    if not path:
        return []
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if d.get("schema") != REVIEW_SCHEMA:
        raise ValueError(f"{path}: not an {REVIEW_SCHEMA} file")
    out = []
    for r in d.get("reviews") or []:
        if r.get("decision") not in DECISIONS or not r.get("reviewer") or not r.get("signature"):
            raise ValueError(f"{path}: every review needs a signature, a reviewer and a decision in {list(DECISIONS)}")
        out.append(r)
    return out


def _coverage(ob: dict) -> dict | None:
    return ((ob.get("evidence") or {}).get("coverage")) if isinstance(ob, dict) else None


def decide(new_eps: list[dict], security_obligations: list[dict], reviews: list[dict], *, contract: str,
           patched_sha256: str) -> Obligation:
    """``security.new_entry_points`` from the new entry points, the blocking security obligations (with their
    exploration coverage) and the entry-point reviews (pure)."""
    desc = ("externally callable functions added by the patch are explored by every blocking security obligation "
            "and explicitly approved by a review of this patched source")
    sc = [e for e in new_eps if e["state_changing"]]
    ev = {"new_entry_points": new_eps, "state_changing": [e["signature"] for e in sc],
          "view_or_pure": [e["signature"] for e in new_eps if not e["state_changing"]], "per_entry_point": []}
    if not sc:
        return Obligation(OBLIGATION_ID, "security", desc, PASS, "NO_NEW_STATE_CHANGING_ENTRY_POINTS", evidence=ev,
                          notes=[] if not new_eps else ["new view/pure function(s) only: they cannot change state"])
    blocking = [o for o in security_obligations if o.get("blocking", True) and o.get("category") == "security"
                and o.get("id") != OBLIGATION_ID]
    rv = [r for r in reviews if r.get("contract") in (None, contract) and r.get("patched_sha256") == patched_sha256]
    rejected, unmodelled, uncovered, unreviewed = [], [], [], []
    for e in sc:
        sig = e["signature"]
        covered_by, missing_from, excluded_in = [], [], []
        for o in blocking:
            cov = _coverage(o) or {}
            if any(x.get("signature") == sig for x in cov.get("excluded_entry_points") or []):
                excluded_in.append(o["id"])
            elif sig in (cov.get("entry_points") or []):
                covered_by.append(o["id"])
            else:
                missing_from.append(o["id"] + (f" (restricted to {cov.get('restricted_to')})"
                                               if cov.get("restricted_to") else "" if cov else " (no coverage record)"))
        decs = [r for r in rv if r.get("signature") == sig]
        dec = "rejected" if any(r["decision"] == "rejected" for r in decs) else \
            "approved" if any(r["decision"] == "approved" for r in decs) else None
        ev["per_entry_point"].append({"signature": sig, "covered_by": covered_by, "not_covered_by": missing_from,
                                      "excluded_in": excluded_in, "review": dec,
                                      "reviewers": sorted({r["reviewer"] for r in decs})})
        if dec == "rejected":
            rejected.append(sig)
        if excluded_in:
            unmodelled.append(sig)
        elif missing_from or not blocking:
            uncovered.append(sig)
        if dec != "approved":
            unreviewed.append(sig)
    if rejected:
        return Obligation(OBLIGATION_ID, "security", desc, FAIL, "NEW_ENTRY_POINT_REJECTED", evidence=ev,
                          notes=[f"a reviewer rejected the new entry point(s): {', '.join(rejected)}"])
    if unmodelled:
        return Obligation(OBLIGATION_ID, "security", desc, UNSUPPORTED, "NEW_ENTRY_POINT_UNMODELLED", evidence=ev,
                          notes=[f"not modelled by the security verification: {', '.join(unmodelled)}"])
    if uncovered:
        return Obligation(OBLIGATION_ID, "security", desc, UNKNOWN, "NEW_ENTRY_POINT_NOT_COVERED", evidence=ev,
                          notes=[f"not explored by every blocking security obligation: {', '.join(uncovered)}"])
    if unreviewed:
        return Obligation(OBLIGATION_ID, "security", desc, UNKNOWN, "NEW_ENTRY_POINT_REVIEW_REQUIRED", evidence=ev,
                          notes=[f"no approving review of this patched source for: {', '.join(unreviewed)}"])
    return Obligation(OBLIGATION_ID, "security", desc, PASS, "NEW_ENTRY_POINTS_COVERED_AND_REVIEWED", evidence=ev)
