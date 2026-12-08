"""The common repair-verification protocol (Phase 5, Task 6): records, blinded adjudication and scoring.

A verification record (``patchwarden.repair_verification/1``, written by
:class:`patchwarden.verification.verifier.IndependentVerifier`) holds the original and patched source hashes, the
compiler, harness and solver/tool versions, the rules hash, the requirement evidence (statements, review status,
eligibility, witness hash, replay evidence, discovery reference), every obligation (tests and symbolic) with its
PASS/FAIL/UNKNOWN/UNSUPPORTED status, outcome, bounds, tool status and runtime, the classification, the structured
feedback and the independent review decisions. The same record format serves any candidate source: patchwarden
(scripted or a user-selected SLM), a reference fix, or an EXTERNAL repair baseline (``--provenance external:<tool>``).

Blinded human adjudication: :func:`export_blinded` writes one item per candidate with a random identifier: the
requirement statements, the original source, the patched source and the diff. It omits the provenance, the
generator identity and (by default) the automated verdicts, so a reviewer judges independently. The key that maps
blinded ids back to records is written to a separate file that must not be given to reviewers.
:func:`import_reviews` merges each evaluator's completed form into the records as a separate review entry (at least
two distinct evaluators per candidate; :func:`adjudication` resolves agreement / disagreement explicitly, with an
optional adjudicator for disagreements); :func:`score` keeps automated verification, independently adjudicated
correctness and unresolved cases apart, and never counts research-only acceptance as a correct repair.
"""

from __future__ import annotations

import hashlib
import json
import random
import secrets
import time
from pathlib import Path

from patchwarden.util.jsonio import read_json, write_json

BLIND_SCHEMA = "patchwarden.blinded_adjudication/1"
KEY_SCHEMA = "patchwarden.blinded_adjudication_key/1"
REVIEW_SCHEMA = "patchwarden.repair_reviews/1"
SCORE_SCHEMA = "patchwarden.repair_verification_score/1"
DECISIONS = ("correct", "incorrect", "over_restrictive", "ineffective", "unsure")
ROLES = ("reviewer", "adjudicator")
MIN_REVIEWERS = 2


def load_records(paths: list[str | Path]) -> list[dict]:
    out = []
    for p in paths:
        p = Path(p)
        files = sorted(p.rglob("verification.json")) if p.is_dir() else [p]
        for f in files:
            r = read_json(f)
            if r.get("schema") == "patchwarden.repair_verification/1":
                r["_path"] = str(f)
                out.append(r)
    return out


def export_blinded(records: list[dict], out_dir: str | Path, key_file: str | Path, *, include_automated: bool = False,
                   seed: int | None = None, evaluators: int = MIN_REVIEWERS) -> dict:
    """Write the blinded package: one item per candidate (random id; requirement statements, original, patched,
    diff; no provenance, generator identity or - by default - automated verdict) and ``evaluators`` (at least
    two) SEPARATE review forms, each listing the items in its own random order. Every evaluator fills in their own
    form with a distinct reviewer id. The key (blinded id -> record) goes to ``key_file`` outside the package."""
    out_dir, key_file = Path(out_dir), Path(key_file)
    if key_file.resolve().is_relative_to(out_dir.resolve()):
        raise ValueError("the key file must be written outside the package given to reviewers")
    if evaluators < MIN_REVIEWERS:
        raise ValueError(f"blinded review needs at least {MIN_REVIEWERS} separate evaluators")
    rng = random.Random(seed if seed is not None else secrets.randbits(64))
    order = list(range(len(records)))
    rng.shuffle(order)
    items, key = [], {}
    for k in order:
        r = records[k]
        bid = "B" + "".join(rng.choice("0123456789ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(8))
        idir = out_dir / "items" / bid
        idir.mkdir(parents=True, exist_ok=True)
        patched = Path(r["candidate"]["patched_file"]).read_text(encoding="utf-8")
        (idir / "patched.sol").write_text(patched, encoding="utf-8")
        (idir / "diff.patch").write_text((r.get("diff") or {}).get("unified_diff", ""), encoding="utf-8")
        req = r.get("requirement_evidence") or {}
        item = {"blinded_id": bid, "contract": (r.get("original") or {}).get("contract"),
                "requirement": {"title": (req.get("requirement") or {}).get("title"),
                                "statements": req.get("statements") or [], "status": req.get("status")},
                "files": {"patched": "patched.sol", "diff": "diff.patch", "original": "original.sol"}}
        if include_automated:
            item["automated"] = {"label": (r.get("classification") or {}).get("label"),
                                 "obligations": {o["id"]: o["status"] for o in r.get("obligations") or []}}
        orig_path = (r.get("original") or {}).get("source_file")
        if orig_path and Path(orig_path).is_file():
            (idir / "original.sol").write_text(Path(orig_path).read_text(encoding="utf-8"), encoding="utf-8")
        write_json(idir / "item.json", item)
        items.append(item)
        key[bid] = {"record": r.get("_path"), "candidate_id": r["candidate"]["id"],
                    "provenance": r["candidate"].get("provenance")}
    forms = []
    for e in range(1, evaluators + 1):
        ids = [i["blinded_id"] for i in items]
        rng.shuffle(ids)  # every evaluator sees the items in a different order
        form = {"schema": REVIEW_SCHEMA, "role": "reviewer", "evaluator_slot": e, "reviewer": "",
                "instructions": _INSTRUCTIONS, "decisions": [{"blinded_id": b, "decision": "", "rationale": ""}
                                                             for b in ids]}
        f = out_dir / "review_forms" / f"evaluator_{e}.json"
        write_json(f, form)
        forms.append(str(f))
    write_json(out_dir / "package.json", {"schema": BLIND_SCHEMA, "created_utc": _utc(), "items": len(items),
                                          "includes_automated_verdicts": include_automated, "evaluators": evaluators,
                                          "review_forms": [str(Path(f).relative_to(out_dir)) for f in forms],
                                          "min_reviewers": MIN_REVIEWERS, "decisions": list(DECISIONS)})
    write_json(key_file, {"schema": KEY_SCHEMA, "created_utc": _utc(), "key": key,
                          "note": "do NOT give this file to reviewers"})
    return {"items": len(items), "package": str(out_dir), "key": str(key_file), "review_forms": forms}


_INSTRUCTIONS = (
    "Fill in this form ON YOUR OWN: do not discuss items with the other evaluators before submitting. Put your own "
    "reviewer id in 'reviewer' (it must differ from every other evaluator's). For each item, read the requirement "
    "statements, the original contract and the patched contract, and decide one of " + str(list(DECISIONS)) + ": "
    "correct (fixes the requirement and keeps legitimate behaviour), incorrect, over_restrictive (fixes it by "
    "blocking legitimate behaviour), ineffective (does not fix it), unsure. Give a short rationale. Do not try to "
    "identify which tool produced a patch.")


def adjudication(reviews: list[dict], min_reviewers: int = MIN_REVIEWERS) -> dict:
    """Pure resolution of the independent review decisions of ONE candidate (Phase 5 finalization, Task 8).

    Only the first decision of each distinct reviewer id counts. ``insufficient_reviews``: fewer than
    ``min_reviewers`` reviewers. ``unresolved``: enough reviewers but fewer than ``min_reviewers`` definite (not
    ``unsure``) decisions. ``disagreement``: the definite decisions differ on correctness (correct vs any not-correct
    decision). ``agreed``: at least ``min_reviewers`` definite decisions, all agreeing on correctness (the category,
    e.g. incorrect vs over_restrictive, may still differ: ``category_agreement``). A disagreement or an unresolved case
    is resolved only by a definite decision of an ``adjudicator`` who is not one of its reviewers (``adjudicated``)."""
    by: dict[str, dict] = {}
    for r in reviews or []:
        if (r.get("role") or "reviewer") == "reviewer" and r.get("decision") in DECISIONS and r.get("reviewer"):
            by.setdefault(r["reviewer"], r)
    definite = {k: v["decision"] for k, v in by.items() if v["decision"] != "unsure"}
    binary = {d == "correct" for d in definite.values()}
    out = {"reviewers": sorted(by), "decisions": {k: v["decision"] for k, v in sorted(by.items())},
           "n_reviewers": len(by), "n_definite": len(definite), "min_reviewers": min_reviewers,
           "category_agreement": len(set(definite.values())) <= 1, "adjudicator": None}
    if len(by) < min_reviewers:
        status, why = "insufficient_reviews", f"{len(by)} of the {min_reviewers} required independent reviewers"
    elif len(definite) < min_reviewers:
        status, why = "unresolved", "fewer than two definite decisions (unsure)"
    elif len(binary) > 1:
        status, why = "disagreement", "the reviewers disagree on correctness: " + ", ".join(
            f"{k}={v}" for k, v in sorted(definite.items()))
    else:
        status, why = "agreed", "the reviewers agree on correctness"
    correct = next(iter(binary)) if status == "agreed" else None
    if status in ("disagreement", "unresolved"):
        adj = [r for r in reviews or [] if r.get("role") == "adjudicator" and r.get("decision") in DECISIONS
               and r.get("decision") != "unsure" and r.get("reviewer") and r["reviewer"] not in by]
        if adj:
            status, correct = "adjudicated", adj[0]["decision"] == "correct"
            why = f"resolved by adjudicator {adj[0]['reviewer']}: {adj[0]['decision']}"
            out["adjudicator"] = adj[0]["reviewer"]
    out.update(status=status, reason=why, resolved=status in ("agreed", "adjudicated"), correct=correct)
    return out


def import_reviews(form_file: str | Path, key_file: str | Path) -> dict:
    """Merge one evaluator's completed form into the records. Each evaluator is a SEPARATE record entry (reviewer
    id, role, decision, rationale, the form's sha256). The reviewer id must be non-empty; a reviewer's decision for
    a candidate is recorded once (a second form from the same id is skipped, never merged or overwritten). An
    ``adjudicator`` form is applied only to candidates whose reviews are in disagreement or unresolved, and only by
    someone who did not review that candidate. The record's ``adjudication`` is recomputed after every merge."""
    raw = Path(form_file).read_bytes()
    form, key = json.loads(raw), read_json(key_file)
    if form.get("schema") != REVIEW_SCHEMA or key.get("schema") != KEY_SCHEMA:
        raise ValueError("not a review form / adjudication key")
    reviewer = str(form.get("reviewer") or "").strip()
    role = form.get("role") or "reviewer"
    if not reviewer:
        raise ValueError("the review form names no reviewer: every evaluator must give a distinct, non-empty id")
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r} (expected one of {list(ROLES)})")
    sha = hashlib.sha256(raw).hexdigest()
    merged, skipped = 0, []
    for d in form.get("decisions") or []:
        bid, dec = d.get("blinded_id"), d.get("decision")
        if dec not in DECISIONS:
            skipped.append(f"{bid}: no valid decision")
            continue
        k = (key.get("key") or {}).get(bid)
        if not k or not k.get("record") or not Path(k["record"]).is_file():
            skipped.append(f"{bid}: unknown blinded id or missing record")
            continue
        rec = read_json(k["record"])
        revs = rec.setdefault("reviews", [])
        if any(r.get("reviewer") == reviewer for r in revs):
            skipped.append(f"{bid}: already has a decision by {reviewer!r} (one record per evaluator)")
            continue
        if role == "adjudicator" and adjudication(revs)["status"] not in ("disagreement", "unresolved"):
            skipped.append(f"{bid}: adjudication applies only to disagreements and unresolved cases "
                           f"({adjudication(revs)['status']})")
            continue
        revs.append({"reviewer": reviewer, "role": role, "blinded": True, "blinded_id": bid, "decision": dec,
                     "rationale": d.get("rationale", ""), "form_sha256": sha,
                     "evaluator_slot": form.get("evaluator_slot"), "imported_utc": _utc()})
        rec["adjudication"] = adjudication(revs)
        write_json(k["record"], rec)
        merged += 1
    return {"reviewer": reviewer, "role": role, "merged": merged, "skipped": skipped}


def adjudication_form(records: list[dict], key_file: str | Path, out_file: str | Path) -> dict:
    """The adjudicator's form: the candidates whose independent reviews disagree (or are unresolved), with the
    reviewers' decisions and rationales under neutral labels (evaluator A, B, ...). Still blinded: no provenance,
    no generator identity, no automated verdict."""
    key = read_json(key_file).get("key") or {}
    by_rec = {v.get("record"): b for b, v in key.items()}
    items = []
    for r in records:
        a = adjudication(r.get("reviews") or [])
        bid = by_rec.get(r.get("_path"))
        if bid is None or a["status"] not in ("disagreement", "unresolved"):
            continue
        revs = [x for x in r.get("reviews") or [] if (x.get("role") or "reviewer") == "reviewer"]
        items.append({"blinded_id": bid, "status": a["status"], "decision": "", "rationale": "",
                      "reviews": [{"evaluator": chr(65 + i), "decision": x.get("decision"),
                                   "rationale": x.get("rationale", "")} for i, x in enumerate(revs)]})
    form = {"schema": REVIEW_SCHEMA, "role": "adjudicator", "reviewer": "", "instructions": (
        "You resolve the listed disagreements. You must not have reviewed these items yourself. Read the item in the "
        "blinded package and both reviews, then give one decision and a rationale. Put your own id in 'reviewer'."),
            "decisions": items}
    write_json(out_file, form)
    return {"items": len(items), "form": str(out_file)}


def evaluation(rec: dict) -> dict:
    """The record's separate verdict fields (Task 4). Records written before these fields existed are assessed
    conservatively from their label, requirement status and research notes."""
    c = rec.get("classification") or {}
    if "correct_repair_evaluation" in c:
        return {k: c.get(k) for k in ("technical_outcome", "requirement_validation", "research_only",
                                      "provisional_outcome", "correct_repair_evaluation", "acceptance")}
    from patchwarden.verification.classify import assessment

    st = (rec.get("requirement_evidence") or {}).get("status")
    research = any("provisional" in n or "research" in n for n in c.get("notes") or []) or st not in (
        "independently_established", "rejected")
    return assessment(c.get("label") or "none", st, research)


def score(records: list[dict]) -> dict:
    """Score verification records with three strictly separate parts (Phase 5 finalization, Tasks 4 and 8):

    ``automated_verification``   per candidate source: technical labels; ``verified_correct_repair`` counts ONLY an
                                 accepting technical outcome against an independently established requirement outside
                                 research mode; research-only (provisional) acceptance is counted apart and never as a
                                 correct repair; UNKNOWN / unsupported verification are never correct;
    ``adjudicated_correctness``  per source: candidates whose independent blinded reviews are resolved (agreed by at
                                 least two reviewers, or adjudicated), with the human correctness verdict, and the
                                 agreement between automated verified acceptance and that verdict (eligible records);
    ``unresolved``               per source: insufficient reviews, unresolved and unadjudicated disagreements.

    No external-baseline result is produced here: the provenance labels only group whatever records are given."""
    auto: dict[str, dict] = {}
    adj: dict[str, dict] = {}
    unres: dict[str, dict] = {}
    research: list[dict] = []
    agree = {"verified_correct": 0, "verified_not_correct": 0, "not_verified_correct": 0,
             "not_verified_not_correct": 0}
    for r in records:
        src = (r.get("candidate") or {}).get("provenance") or "unspecified"
        e = evaluation(r)
        lab = e.get("technical_outcome") or "none"
        cre = e.get("correct_repair_evaluation") or {}
        g = auto.setdefault(src, {"candidates": 0, "labels": {}, "technical_accepted": 0,
                                  "verified_correct_repair": 0, "provisional_research_only": 0,
                                  "not_eligible_for_correct_repair_evaluation": 0})
        g["candidates"] += 1
        g["labels"][lab] = g["labels"].get(lab, 0) + 1
        g["technical_accepted"] += 1 if (r.get("classification") or {}).get("accepted") else 0
        g["verified_correct_repair"] += 1 if cre.get("verified_correct_repair") else 0
        g["provisional_research_only"] += 1 if e.get("acceptance") == "provisional_research_only" else 0
        g["not_eligible_for_correct_repair_evaluation"] += 0 if cre.get("eligible") else 1
        if e.get("research_only"):
            research.append({"candidate": (r.get("candidate") or {}).get("id"), "provenance": src,
                             "provisional_outcome": e.get("provisional_outcome"), "acceptance": e.get("acceptance"),
                             "requirement_status": (e.get("requirement_validation") or {}).get("status")})
        a = adjudication(r.get("reviews") or [])
        if a["resolved"]:
            h = adj.setdefault(src, {"resolved": 0, "correct": 0, "not_correct": 0, "agreed": 0, "adjudicated": 0})
            h["resolved"] += 1
            h["correct" if a["correct"] else "not_correct"] += 1
            h[a["status"]] += 1
            if cre.get("eligible"):
                v = "verified" if cre.get("verified_correct_repair") else "not_verified"
                agree[f"{v}_{'correct' if a['correct'] else 'not_correct'}"] += 1
        else:
            u = unres.setdefault(src, {"insufficient_reviews": 0, "unresolved": 0, "disagreement": 0})
            u[a["status"]] += 1
    n = sum(agree.values())
    return {"schema": SCORE_SCHEMA, "created_utc": _utc(), "candidates": len(records),
            "automated_verification": auto, "adjudicated_correctness": adj, "unresolved": unres,
            "research_only_provisional": research,
            "agreement_on_eligible_resolved": {**agree, "n": n, "accuracy": round(
                (agree["verified_correct"] + agree["not_verified_not_correct"]) / n, 4) if n else None},
            "min_reviewers": MIN_REVIEWERS,
            "notes": ["verified_correct_repair = bounded_verified against an independently established requirement "
                      "outside research mode; research-only acceptance is provisional and never counted as correct",
                      "UNKNOWN and unsupported verification never count as correct",
                      "human correctness counts only when at least two independent blinded reviewers agree or an "
                      "adjudicator resolved their disagreement; everything else is unresolved"]}


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def dumps(obj) -> str:
    return json.dumps(obj, indent=1, default=str)
