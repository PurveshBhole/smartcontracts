"""CGT track, exploratory and after scoring: why a contract was not flagged, and what each arm's flags rest on.

Reads only our own records (results/cgt/score.json, results/cgt/detection/*) and writes
results/cgt/exploratory_coverage.json. It changes no score, label or input, and none of its numbers replaces a
pre-registered one. The labels are CGT's, used only to tabulate.

For each patchwarden unit without a primary (arithmetic) flag it reports whether an arithmetic check was made. When none
was, it reads the unit's dependency graph (raw/<unit>/discovery/sdg.json) for read-modify-write updates of contract
state (``+=``, ``-=``, ``*=``, outside the constructor) and says why none fits the v1 ``no_wraparound`` rule
(``discovery/infer.py``: a caller-supplied parameter as operand, an entry keyed by the caller or a parameter, in a
function that neither sends ether nor calls out). It also tabulates Slither's arithmetic detectors, patchwarden's
arithmetic templates and witness callers, the unreplayed tiers' arithmetic entries, and the metrics without SolidiFI.

Usage: .venv/bin/python -I scripts/cgt_coverage.py [--write]
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results/cgt/exploratory_coverage.json"
DEPLOYER = "0x00000000000000000000000000000000000de910"  # properties/templates.py: the deploying account


def wilson(k: int, n: int, z: float = 1.959964) -> list | None:
    if n == 0:
        return None
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [round(c - h, 4), round(c + h, 4)]


def rmw_reasons(sdg: dict) -> collections.Counter:
    """Why each read-modify-write update outside the constructor does or does not fit the v1 rule's pattern."""
    out = collections.Counter()
    fsum = sdg["summaries"]["functions"]
    for e in sdg["edges"]:
        if e.get("kind") != "writes" or e["src"] == "fn:constructor":
            continue
        fs = fsum.get(e["src"]) or {}
        for x in e.get("effects") or []:
            if not (x.get("op") == "rmw" and x.get("operator") in ("+", "-", "*")):
                continue
            keys = x.get("keys") or []
            operand = str(x.get("operand") or "")
            if fs.get("sends_eth") or fs.get("external_interactions"):
                out["in a function that sends ether or calls out"] += 1
            elif not operand.startswith("param:"):
                out["operand not a parameter (" + (operand.split(":")[0] or "none") + ")"] += 1
            elif len(keys) > 1 or (keys and not (keys[0] == "msg.sender" or str(keys[0]).startswith("param:"))):
                out["entry key not the caller or a parameter"] += 1
            else:
                out["fits the rule's pattern"] += 1
    return out


def no_check_class(reasons: collections.Counter) -> str:
    if not reasons:
        return "no +=, -= or *= update of contract state outside the constructor"
    send = any(k.startswith("in a function that sends") for k in reasons)
    oper = any(k.startswith("operand not a parameter") for k in reasons)
    if reasons.get("fits the rule's pattern"):
        return "an update fits the rule's pattern, but no candidate was proposed"
    if send and oper:
        return "updates only outside the pattern: in functions that send ether or call out, or with an operand that is not a parameter"
    if send:
        return "updates only in functions that send ether or call out"
    if oper:
        return "updates only with an operand that is not a parameter"
    return "updates only on entries keyed by something other than the caller or a parameter"


def checked_class(checks: list[dict]) -> str:
    outs = collections.Counter(c.get("outcome") for c in checks)
    if outs.get("violated_unconfirmed"):
        return "a violation found symbolically but not confirmed by replay"
    if set(outs) <= {"timed_out"}:
        return "every arithmetic check timed out"
    if set(outs) <= {"held"}:
        return "every arithmetic check held within bounds"
    if outs.get("held") and not (set(outs) - {"held", "timed_out", "inconclusive", "not_run"}):
        return "some checks held, the others inconclusive or not run"
    return "checks inconclusive (timed out, inconclusive or not run)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    score = json.loads((ROOT / "results/cgt/score.json").read_text())
    rows = score["rows"]
    det = ROOT / "results/cgt/detection/patchwarden_v4"

    units, cls = {}, collections.Counter()
    operand_kinds = collections.Counter()
    tier_arith = collections.Counter()
    witness = collections.Counter()
    templates = collections.Counter()
    for r in rows:
        uid, lab = r["unit_id"], r["label"]
        rec = json.loads((det / f"{uid}.json").read_text())
        fr = rec["findings_record"]
        checks = [c for c in fr.get("checks") or [] if c.get("family") == "arithmetic"]
        for x in (rec.get("tiers") or {}).get("modular") or []:
            if x.get("family") == "arithmetic":
                why = ("held within bounds" if x.get("status") == "PROVED_BOUNDED" else
                       "violated" if x.get("status") == "VIOLATED" else
                       "tier budget reached" if "budget" in str(x.get("reason") or "") else
                       "checked, inconclusive" if x.get("checks") else "no single-call sequence to check")
                tier_arith[("modular", why)] += 1
        for k in ("symbolic_state", "static"):
            for x in (rec.get("tiers") or {}).get(k) or []:
                if x.get("family") == "arithmetic" or x.get("template") in ("no_wraparound", "no_overflow_expr"):
                    tier_arith[(k, str(x.get("status")))] += 1
        flagged = r["patchwarden_v4"]["primary"]
        entry = {"label": lab, "datasets": r["datasets"], "run_status": r["patchwarden_v4"]["status"],
                 "primary_flag": flagged, "arithmetic_checks": dict(collections.Counter(
                     f"{c.get('template')}:{c.get('outcome')}" for c in checks))}
        if flagged:
            k = "flagged"
            for x in fr.get("findings") or []:
                if x.get("claim") == "finding" and x.get("family") == "arithmetic":
                    templates[(lab, ",".join(r["datasets"]), x.get("template"))] += 1
            steps_dep = []
            for x in fr.get("findings") or []:
                if x.get("claim") == "finding" and x.get("family") == "arithmetic":
                    steps = (x.get("evidence") or {}).get("witness_steps") or []
                    steps_dep.append(any(str(s.get("caller", "")).lower() == DEPLOYER for s in steps))
            witness[(lab, ",".join(r["datasets"]),
                     "every witness has a call from the deploying account" if all(steps_dep)
                     else "some witness has no call from the deploying account")] += 1
        elif checks:
            k = "arithmetic checks made, none confirmed: " + checked_class(checks)
        else:
            sdg = json.loads((det / "raw" / uid / "discovery" / "sdg.json").read_text())
            reasons = rmw_reasons(sdg)
            for kk, n in reasons.items():
                if kk.startswith("operand not a parameter"):
                    operand_kinds[kk[len("operand not a parameter "):]] += n
            entry["updates_outside_constructor"] = dict(reasons)
            k = "no arithmetic check: " + no_check_class(reasons)
        entry["class"] = k
        cls[(lab, k)] += 1
        units[uid] = entry

    slither_dets = collections.Counter()
    for r in rows:
        if r["slither"]["primary"]:
            dets = sorted({f["requirement"] for f in r["slither"]["arithmetic_findings"]})
            slither_dets[(r["label"], ",".join(r["datasets"]), "+".join(dets))] += 1

    def metrics(sub: list[dict]) -> dict:
        out = {}
        for arm in ("slither", "patchwarden_v4"):
            out[arm] = {}
            for an in ("primary", "category", "any"):
                tp = sum(1 for r in sub if r["label"] == "vulnerable" and r[arm][an])
                fn = sum(1 for r in sub if r["label"] == "vulnerable") - tp
                fp = sum(1 for r in sub if r["label"] != "vulnerable" and r[arm][an])
                tn = sum(1 for r in sub if r["label"] != "vulnerable") - fp
                out[arm][an] = {"TP": tp, "FP": fp, "FN": fn, "TN": tn,
                                "precision": round(tp / (tp + fp), 4) if tp + fp else None,
                                "precision_ci": wilson(tp, tp + fp), "recall": round(tp / (tp + fn), 4),
                                "recall_ci": wilson(tp, tp + fn),
                                "f1": round(2 * tp / (2 * tp + fp + fn), 4) if tp else 0.0}
        return out

    no_solidifi = [r for r in rows if "SolidiFI" not in r["datasets"]]
    out = {
        "schema": "patchwarden.cgt_coverage/1",
        "nature": "exploratory, after scoring: reads our records only; changes no score, label or input; "
                  "no number here replaces a pre-registered one",
        "score_scored_utc": score["scored_utc"], "protocol_sha256": score["protocol_sha256"],
        "patchwarden_unit_classes": [{"label": lab, "class": k, "units": n} for (lab, k), n in sorted(cls.items())],
        "operands_not_a_parameter": dict(operand_kinds.most_common()),
        "patchwarden_flag_templates": [{"label": l, "datasets": d, "template": t, "claimed_findings": n}
                                   for (l, d, t), n in sorted(templates.items())],
        "patchwarden_flag_witness_callers": [{"label": l, "datasets": d, "witnesses": w, "units": n}
                                         for (l, d, w), n in sorted(witness.items())],
        "unreplayed_tier_arithmetic_entries": [{"tier": t, "status": s, "entries": n}
                                               for (t, s), n in sorted(tier_arith.items())],
        "slither_arithmetic_detectors": [{"label": l, "datasets": d, "detectors": x, "units": n}
                                         for (l, d, x), n in sorted(slither_dets.items())],
        "without_solidifi": {"note": "derived from the per-dataset results, not a pre-registered analysis; "
                                     "Wilson intervals; F1 without interval",
                             "units": len(no_solidifi),
                             "vulnerable": sum(1 for r in no_solidifi if r["label"] == "vulnerable"),
                             **metrics(no_solidifi)},
        "units": units,
    }
    txt = json.dumps(out, indent=1, ensure_ascii=False) + "\n"
    if a.write:
        if OUT.exists():
            print(f"refusing to overwrite {OUT}", file=sys.stderr)
            return 1
        OUT.write_text(txt)
        print("wrote", OUT.relative_to(ROOT))
    for x in out["patchwarden_unit_classes"]:
        print(f"{x['units']:4d}  {x['label']:15s} {x['class']}")
    print("operands not a parameter:", out["operands_not_a_parameter"])
    for x in out["unreplayed_tier_arithmetic_entries"]:
        print("tier", x)
    for x in out["patchwarden_flag_witness_callers"]:
        print("witness", x)
    return 0


if __name__ == "__main__":
    sys.exit(main())
