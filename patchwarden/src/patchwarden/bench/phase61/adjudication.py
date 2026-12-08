"""Blinded two-evaluator review packages (Phase 6.1, Task 5).

Item kinds, each with its own question and decision set:

``ambiguous_finding``       a claimed finding in the labelled function but not at the labelled line (UNKNOWN: review)
``root_cause_match``        an automatic root-cause match (TP) to confirm
``apparent_false_positive`` a claimed finding on a case the benchmark labels benign, or an additional claimed finding
                            on a vulnerable case that matches no label. It is NOT false by default: an evaluator may
                            judge it a genuine vulnerability the benchmark does not report
``repair_security``         does a patch eliminate the vulnerability of the oracle's requirement?
``repair_preservation``     does a patch keep the legitimate behaviour?
``oracle_requirement``      is an independent repair oracle's requirement correct, justified and faithfully tested?

Blinding: items get random ids; the tool that produced a finding or a patch is never shown, nor the automated verdict
(the evaluators judge the evidence, not the tool or the score); the item order differs per evaluator. The key
(blinded id -> item) is written next to, never inside, the package. Each evaluator returns one form; an item is
``agreed`` when at least two evaluators give the same decision, ``disagreement`` otherwise, and ``adjudicated`` once
an adjudicator who is neither evaluator decides it. Nothing is filled in automatically: without forms every item is
``insufficient_reviews``.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import time
from pathlib import Path

PACKAGE_SCHEMA = "patchwarden.phase61_review_package/1"
FORM_SCHEMA = "patchwarden.phase61_review_form/1"
KEY_SCHEMA = "patchwarden.phase61_review_key/1"
STATUS_SCHEMA = "patchwarden.phase61_review_status/1"
DECISIONS = {
    "ambiguous_finding": ("same_root_cause", "different_issue", "not_a_vulnerability", "unsure"),
    "root_cause_match": ("confirmed", "not_the_root_cause", "unsure"),
    "apparent_false_positive": ("genuine_vulnerability", "false_alarm", "unsure"),
    "repair_security": ("secure", "insecure", "unsure"),
    "repair_preservation": ("preserved", "broken", "over_restrictive", "unsure"),
    "oracle_requirement": ("valid", "invalid", "needs_change", "unsure"),
}
QUESTIONS = {
    "ambiguous_finding": "Does the reported finding identify the labelled root cause (same defect), a different issue, "
                         "or no vulnerability?",
    "root_cause_match": "Does the reported finding identify the labelled root cause?",
    "apparent_false_positive": "Is the reported issue a genuine vulnerability in this code? (The benchmark may not "
                               "list every vulnerability; judge the code.)",
    "repair_security": "Does the patch eliminate the vulnerability stated in the requirement, for every caller and "
                       "state, not only for the tests?",
    "repair_preservation": "Does the patch keep the legitimate behaviour listed, without restricting legitimate use?",
    "oracle_requirement": "Is the requirement correct and justified by the cited references, and do the tests check "
                          "it faithfully (security tests demonstrate the defect; preservation tests are legitimate)?",
}


def _bid(seed: str, n: int) -> str:
    return "rv-" + hashlib.sha256(f"{seed}:{n}".encode()).hexdigest()[:10]


def build_package(items: list[dict], out_dir: Path, *, seed: int = 61, evaluators: int = 2) -> dict:
    """Write the blinded package (``items/<id>.json`` + one form per evaluator) and return the key. ``items``:
    ``{"kind", "evidence": {...shown to evaluators...}, "ref": {...hidden: tool, case, record...}}``."""
    if evaluators < 2:
        raise ValueError("at least two independent evaluators are required")
    out_dir = Path(out_dir)
    (out_dir / "items").mkdir(parents=True, exist_ok=True)
    (out_dir / "forms").mkdir(parents=True, exist_ok=True)
    key = {"schema": KEY_SCHEMA, "created_utc": _utc(), "items": {}}
    shown = []
    for n, it in enumerate(items):
        if it["kind"] not in DECISIONS:
            raise ValueError(f"unknown item kind {it['kind']!r}")
        bid = _bid(f"phase6.1:{seed}", n)
        body = {"id": bid, "kind": it["kind"], "question": QUESTIONS[it["kind"]],
                "decisions": list(DECISIONS[it["kind"]]), "evidence": it["evidence"]}
        _assert_blind(body)
        (out_dir / "items" / f"{bid}.json").write_text(json.dumps(body, indent=1, sort_keys=True) + "\n")
        key["items"][bid] = {"kind": it["kind"], **it["ref"]}
        shown.append(bid)
    for e in range(1, evaluators + 1):
        order = sorted(shown)
        random.Random(seed * 1000 + e).shuffle(order)
        form = {"schema": FORM_SCHEMA, "evaluator_slot": e, "evaluator": "", "independence_statement": "",
                "instructions": "Judge each item from its evidence only, without consulting other evaluators. Give "
                                "one decision from the item's list and a short rationale. Leave 'unsure' when the "
                                "evidence does not decide it.",
                "items": [{"id": b, "decision": "", "rationale": ""} for b in order]}
        (out_dir / "forms" / f"evaluator_{e}.json").write_text(json.dumps(form, indent=1) + "\n")
    pkg = {"schema": PACKAGE_SCHEMA, "created_utc": _utc(), "items": len(shown), "evaluators": evaluators,
           "kinds": {k: sum(1 for i in items if i["kind"] == k) for k in DECISIONS},
           "blinding": "tool identity and automated verdicts withheld; item order differs per evaluator"}
    (out_dir / "package.json").write_text(json.dumps(pkg, indent=1) + "\n")
    return key


_HIDDEN = ("tool", "verdict", "label", "automatic", "oracle_label", "cell", "score")
TOOL_WORDS = ("patchwarden", "slither", "ityfuzz", "symgpt", "sguard", "ollama")
_TOOL_IDENT = re.compile(r"\b\w*(?:" + "|".join(TOOL_WORDS) + r")\w*\b", re.I)


def neutralize_code(text: str, neutral: str = "PatchHelper") -> tuple[str, list[str]]:
    """The review copy of a patch: every identifier or word that names a tool (e.g. the ``contract sGuard`` helper
    that sGuard adds) is replaced by one neutral name, consistently, so the code still reads as code. Returns the copy
    and the replaced spellings (recorded in the key, never shown). Pure; the stored patch is not changed. The code
    style of a patch can still suggest its origin; that residual is disclosed, not hidden."""
    found = sorted({m.group(0) for m in _TOOL_IDENT.finditer(text)})
    names = {w: neutral if len(found) == 1 else f"{neutral}{i}" for i, w in enumerate(found, 1)}
    return _TOOL_IDENT.sub(lambda m: names[m.group(0)], text), found


def _assert_blind(body: dict) -> None:
    text = json.dumps(body["evidence"]).lower()
    for w in TOOL_WORDS:
        if w in text:
            raise ValueError(f"item evidence names a tool ({w}): not blinded")
    for k in _HIDDEN:
        if k in body["evidence"]:
            raise ValueError(f"item evidence carries {k!r}: not blinded")


def read_forms(forms: list[dict], key: dict) -> dict[str, list[dict]]:
    """{blinded id: [reviews]} from completed forms; incomplete entries are ignored, a decision outside the item's
    set is refused, and a form without an evaluator name is refused (pure)."""
    out: dict[str, list[dict]] = {}
    seen = set()
    for f in forms:
        if f.get("schema") != FORM_SCHEMA or not f.get("evaluator"):
            raise ValueError("a review form needs the schema and the evaluator's name")
        if f["evaluator"] in seen:
            raise ValueError(f"two forms from {f['evaluator']}: one form per evaluator")
        seen.add(f["evaluator"])
        for it in f.get("items") or []:
            d = (it.get("decision") or "").strip()
            if not d:
                continue
            kind = (key["items"].get(it["id"]) or {}).get("kind")
            if kind is None or d not in DECISIONS[kind]:
                raise ValueError(f"{it['id']}: decision {d!r} is not allowed for {kind}")
            out.setdefault(it["id"], []).append({"evaluator": f["evaluator"], "decision": d,
                                                 "rationale": it.get("rationale", "")})
    return out


def status(key: dict, reviews: dict[str, list[dict]], adjudications: dict[str, dict] | None = None) -> dict:
    """Per item: insufficient_reviews / agreed / disagreement / adjudicated, with the resolved decision (pure)."""
    adjudications = adjudications or {}
    items = {}
    for bid, ref in key["items"].items():
        rv = reviews.get(bid) or []
        decided = [r for r in rv if r["decision"] != "unsure"]
        adj = adjudications.get(bid)
        if adj and adj.get("adjudicator") and adj["adjudicator"] not in {r["evaluator"] for r in rv}:
            st, final = "adjudicated", adj.get("decision")
        elif len(rv) < 2:
            st, final = "insufficient_reviews", None
        elif len({r["decision"] for r in decided}) == 1 and len(decided) >= 2:
            st, final = "agreed", decided[0]["decision"]
        else:
            st, final = "disagreement", None
        items[bid] = {"kind": ref["kind"], "status": st, "decision": final, "reviews": rv}
    counts: dict[str, dict[str, int]] = {}
    for x in items.values():
        counts.setdefault(x["kind"], {}).setdefault(x["status"], 0)
        counts[x["kind"]][x["status"]] += 1
    return {"schema": STATUS_SCHEMA, "created_utc": _utc(), "counts": counts, "items": items}


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
