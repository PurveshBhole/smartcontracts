"""Exploratory, after scoring: what happened to rules v5's new checks on CGT sample 2.

Descriptive only. It reads the scored rows (results/cgt2/score.json) and the v5 run records (results/cgt2/detection/
patchwarden_v5, including each run's discovery record) and changes no pre-registered number. Not part of the
pre-registration (bench/cgt2/protocol.json); written after the run had been scored. Output:
results/cgt2/exploratory_new_checks.json.

Usage: .venv/bin/python -I scripts/cgt2_new_checks.py
"""
import json
import time
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "results/cgt2"
DET = OUT / "detection/patchwarden_v5"


def operand_kind(rec: dict) -> str:
    """The class of the update the check is about, from the write effect rules v5 recorded (operand and operator)."""
    if "A3" in (((rec.get("property") or {}).get("evidence") or {}).get("justification") or ""):
        if not any(e.get("kind") == "write_effect" for e in rec.get("evidence") or []):
            return "a - b (rule A3)"
    effs = [(e.get("effect") or {}) for e in rec.get("evidence") or [] if e.get("kind") == "write_effect"]
    if not effs:
        return "a - b (rule A3)"
    e = effs[0]
    operand, op = str(e.get("operand")), e.get("operator")
    if operand == "constant:0":
        return "a local variable recorded as the constant 0 (classifier defect)"
    if operand.startswith("constant:"):
        return "adds a constant" if op == "+" else "subtracts a constant"
    if operand == "msg.value":
        return "adds msg.value" if op == "+" else "subtracts msg.value"
    return {"param": "a parameter the caller passes", "storage": "a stored value", "expr": "a computed value",
            "other": "another operand (not classified)"}.get(operand.split(":")[0], "unclassified: " + operand[:40])


def seq_reason(s: dict) -> str:
    st, rs = s.get("status"), s.get("reason") or ""
    if st == "VIOLATED":
        return "violation found"
    if st == "PROVED_BOUNDED":
        return "no violation within the bounds"
    if "non-vacuity cover" in rs:
        return "no successful execution of the sequence (vacuous)"
    if "wall-clock timeout" in rs and "property held" not in rs:
        return "solver time limit"
    if rs.startswith("property held on explored paths"):
        return "held on explored paths; bounded claim not justified"
    if "EXCEPTION" in rs:
        return "Halmos exception"
    if "harness build failed" in rs:
        return "harness did not compile"
    return "other: " + rs[:80]


def main() -> int:
    sc = json.loads((OUT / "score.json").read_text())
    rows = sc["rows"]
    per_check, per_seq, operand_outcome, contracts = Counter(), Counter(), Counter(), []
    proposed_by_label = Counter()
    for r in rows:
        d = json.loads((DET / f"{r['unit_id']}.json").read_text())
        r5 = (d.get("tiers") or {}).get("rules_v5") or {}
        newp = {c["id"]: c["rule"] for c in r5.get("new_candidates") or [] if c.get("status") == "proposed"}
        if not newp:
            continue
        proposed_by_label[r["label"]] += 1
        checks = {c["candidate_id"]: c for c in d["findings_record"].get("checks") or [] if c.get("candidate_id") in newp}
        disc_f = DET / "raw" / r["unit_id"] / "discovery" / "discovery.json"
        disc = json.loads(disc_f.read_text()) if disc_f.is_file() else {"records": []}
        kinds = {}
        for rec in disc.get("records") or []:
            prop = rec.get("property") or {}
            cid = ((prop.get("evidence") or {}).get("details") or {}).get("candidate_id") or prop.get("id")
            if cid not in newp:
                continue
            kinds[cid] = operand_kind(rec)
            for s in (rec.get("verification") or {}).get("sequence_checks") or []:
                per_seq[seq_reason(s)] += 1
        outcomes = Counter()
        for cid, rule in newp.items():
            o = (checks.get(cid) or {}).get("outcome", "no check record")
            per_check[(rule, o)] += 1
            operand_outcome[(kinds.get(cid, "no property record"), o)] += 1
            outcomes[o] += 1
        tail = r5.get("tail") or {}
        contracts.append({"unit_id": r["unit_id"], "label": r["label"], "new_checks_proposed": len(newp),
                          "new_check_outcomes": dict(outcomes), "new_check_runs": tail.get("tail_units_checked", 0),
                          "new_phase_started_s": tail.get("tail_started_s"),
                          "v4_flag": r["patchwarden_v4"]["primary"], "v5_flag": r["patchwarden_v5"]["primary"],
                          "slither_flag": r["slither"]["primary"], "v5_status": r["patchwarden_v5"]["status"]})
    by_outcome = Counter()
    for (_rule, o), n in per_check.items():
        by_outcome[o] += n
    missed = [r for r in rows if r["label"] == "vulnerable" and not r["patchwarden_v5"]["primary"]]
    by_id = {c["unit_id"]: c for c in contracts}

    def missed_class(r) -> str:
        c = by_id.get(r["unit_id"])
        if not c:
            return "no new check proposed"
        if not c["new_check_runs"]:
            return "new checks proposed, none ran before the budget was spent"
        return "new checks ran, no replayed violation"

    out = {"schema": "patchwarden.cgt2_exploratory_new_checks/1",
           "nature": "exploratory and descriptive, computed after scoring; changes no pre-registered number",
           "written_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "score_scored_utc": sc["scored_utc"], "protocol_sha256": sc["protocol_sha256"],
           "contracts_with_proposed_new_checks_by_label": dict(proposed_by_label),
           "new_checks_by_rule_and_outcome": [{"rule": k[0], "outcome": k[1], "checks": n}
                                              for k, n in sorted(per_check.items())],
           "new_checks_by_outcome": dict(by_outcome.most_common()),
           "new_checks_by_operand_and_outcome": [{"operand": k[0], "outcome": k[1], "checks": n}
                                                 for k, n in sorted(operand_outcome.items())],
           "new_sequence_checks_by_result": dict(per_seq.most_common()),
           "missed_vulnerable_contracts": {"total": len(missed), **dict(Counter(missed_class(r) for r in missed))},
           "secondary_analyses_v4_v5_differences": [
               {"unit_id": r["unit_id"], "label": r["label"], "analysis": k,
                "patchwarden_v4": {"flag": r["patchwarden_v4"][k], "families": r["patchwarden_v4"]["families"],
                               "status": r["patchwarden_v4"]["status"]},
                "patchwarden_v5": {"flag": r["patchwarden_v5"][k], "families": r["patchwarden_v5"]["families"],
                               "status": r["patchwarden_v5"]["status"]}}
               for r in rows for k in ("category", "any") if r["patchwarden_v4"][k] != r["patchwarden_v5"][k]],
           "contracts": contracts}
    (OUT / "exploratory_new_checks.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: v for k, v in out.items() if k != "contracts"}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
