"""Independently reviewable root-cause annotations (Phase 3.1, task 1).

For every scored (case, framework) the evaluator writes annotations that link, with the evidence for
each link, the four things a reviewer must check before accepting a result:

    requirement  ->  affected statement  ->  execution effect  ->  ground-truth evidence

* ``claimed_finding`` — one per finding the tool claims (replay-confirmed violation of an applicable
  hypothesis): the violated requirement and its origin/validation status, the statement the witness
  drives (code map site, with source text), the concrete effect observed on the independent Anvil
  replay (state before/after, transactions), and the benchmark label it is scored against.
* ``missed_defect`` — one per labeled defect without a matching finding: the labeled statement and
  label evidence, plus every relevant check with its outcome and every applicability rejection, so a
  reviewer can see *why* it was missed (not checked, inconclusive, or checked and held).
* ``negative_evidence`` — for benign cases: each relevant property that held within bounds (with its
  bounds), kept apart from inconclusive checks and applicability rejections.

Each annotation carries the automatic verdict, the author's decision (if any) and an empty
``independent_review`` block with the questions an independent reviewer answers; the evaluator never
fills it. ``review_sheet`` renders the same content as Markdown for reviewers.
"""

from __future__ import annotations

from pathlib import Path

from patchwarden.bench.codemap import norm_fn
from patchwarden.util.jsonio import read_json, write_json
from patchwarden.util.paths import portable, resolve

ANNOTATION_SCHEMA = "patchwarden.rootcause_annotation/1"
REVIEW_QUESTIONS = {
    "claimed_finding": [
        "Requirement: is the violated requirement a correct statement of the contract's intended behaviour?",
        "Statement: does the cited statement cause the observed effect (and not only lie on the path)?",
        "Effect: does the replayed state change show the requirement being violated?",
        "Ground truth: is this effect the labeled defect (same root cause), an unlabeled defect, or a false alarm?",
    ],
    "missed_defect": [
        "Is the label correct (the labeled statement is defective under the case's compiler/semantics)?",
        "Could any relevant check listed here have expressed the defect?",
    ],
    "negative_evidence": [
        "Are the verified properties relevant to the defect families the case is benign for?",
        "Are the bounds and assumptions reasonable for a negative verification?",
    ],
}


def _code(source_lines: list[str] | None, lines) -> dict:
    if not source_lines:
        return {}
    return {str(n): source_lines[n - 1].strip() for n in sorted(set(lines)) if 1 <= n <= len(source_lines)}


def _discovery_record(disc: dict | None, cid: str) -> dict:
    for r in (disc or {}).get("records") or []:
        if r["candidate_id"] == cid:
            return r
    return {}


def _requirement(r: dict, finding: dict) -> dict:
    prov = r.get("provenance") or {}
    return {"property_id": finding.get("id"), "template": finding.get("template") or r.get("template"),
            "family": finding.get("family"), "statement": finding.get("requirement") or r.get("title"),
            "origin": prov.get("origin") or prov.get("evidence_source") or "inferred",
            "validation_status": prov.get("validation_status") or prov.get("requirement_status"),
            "established": bool(prov.get("established")),
            "applicability": [{"name": c.get("name"), "holds": c.get("holds"), "detail": c.get("detail")}
                              for c in r.get("applicability") or []],
            "assumptions": list(r.get("assumptions") or []),
            "accepted_automatically": False,
            "note": "an inferred requirement is a hypothesis about intended behaviour; it is not accepted "
                    "as correct until reviewed"}


def _effect(r: dict) -> dict:
    w = r.get("witness") or {}
    steps = [{"function": s.get("function"), "caller": s.get("caller"), "value": s.get("value"),
              "args": {a.get("name"): a.get("value") for a in s.get("args") or []},
              "block": s.get("block_number")} for s in w.get("steps") or []]
    out = {"witness_steps": steps, "foundry": None, "anvil": None, "observed_state": {},
           "property_holds_on_replay": None, "replay_file": portable((r.get("replay") or {}).get("file"))}
    rf = resolve((r.get("replay") or {}).get("file"))  # recorded absolute paths are re-rooted at read time
    if rf and Path(rf).is_file():
        try:
            reps = read_json(rf)
        except Exception:
            reps = []
        best = next((x for x in reps if (x.get("confirmation") or {}).get("status") == "CONFIRMED"),
                    reps[0] if reps else None)
        if best:
            a = best.get("anvil_replay") or {}
            out.update(foundry=(best.get("confirmation") or {}).get("status"), anvil=a.get("status"),
                       observed_state={**(a.get("pre_state") or {}), **(a.get("post_state") or {})},
                       property_holds_on_replay=a.get("property_holds"),
                       transactions=[{"function": t.get("function"), "status": t.get("status"),
                                      "block": t.get("block_number"), "hash": t.get("hash")}
                                     for t in a.get("step_txs") or []])
    return out


def _ground_truth(rec: dict, source_lines: list[str] | None) -> dict:
    lab = rec.get("label") or {}
    return {"label": lab.get("label"), "category": lab.get("category"), "lines": lab.get("lines") or [],
            "code": _code(source_lines, lab.get("lines") or []) or (rec.get("evidence") or {}).get("labeled_code"),
            "source": lab.get("label_source"), "justification": lab.get("justification"),
            "markers": lab.get("annotations") or [], "families": lab.get("families")}


def _decisions(rec: dict, finding_id: str | None) -> dict:
    author = [a for a in rec.get("adjudications") or [] if not a.get("independent")]
    indep = [a for a in rec.get("adjudications") or [] if a.get("independent")]

    def pick(a):
        return {"adjudicator": a.get("adjudicator"), "cell": a.get("cell"),
                "finding_decision": (a.get("finding_decisions") or {}).get(finding_id) if finding_id else None,
                "rationale": a.get("rationale"), "date": a.get("date")}
    return {"automatic_cell": (rec.get("automatic") or {}).get("cell"),
            "author": pick(author[-1]) if author else None,
            "independent": [pick(a) for a in indep]}


def annotate_case(rec: dict, disc: dict | None, source_lines: list[str] | None = None) -> list[dict]:
    """Annotations for one adjudication record (``patchwarden.adjudication/1``) and its discovery."""
    out: list[dict] = []
    case, fw = rec.get("case_id"), rec.get("framework") or rec.get("tool", {}).get("name")
    base = {"schema": ANNOTATION_SCHEMA, "case_id": case, "task_id": rec.get("task_id"), "framework": fw,
            "tool_version": (rec.get("tool") or {}).get("version")}
    auto = rec.get("automatic") or {}
    verdicts = {v.get("finding_id"): v for v in auto.get("verdicts") or []}
    gt = _ground_truth(rec, source_lines)
    claimed = [f for f in (rec.get("evidence") or {}).get("findings") or [] if f.get("claim") == "finding"]
    for f in claimed:
        r = _discovery_record(disc, f["id"])
        v = verdicts.get(f["id"]) or {}
        sites = f.get("sites") or []
        lines = sorted({s["line"] for s in sites if s.get("line")})
        stmt = {"contract": rec.get("contract") or (disc or {}).get("contract"),
                "functions": sorted({norm_fn(s["function"]) for s in sites if s.get("function")}),
                "lines": lines, "code": _code(source_lines, lines),
                "sites": [{k: s.get(k) for k in ("line", "function", "role", "kind", "expression", "variable")}
                          for s in sites],
                "match_verdict": v.get("verdict"), "matched_labeled_lines": v.get("matched_lines")}
        eff = _effect(r)
        out.append(dict(base, annotation_id=f"{case}:{fw}:{f['id']}", kind="claimed_finding",
                        requirement=_requirement(r, f), affected_statement=stmt, execution_effect=eff,
                        ground_truth=gt,
                        links={"requirement_to_statement": f"the witness for {f['id']} executes "
                                                          f"{', '.join(stmt['functions']) or 'the cited functions'}; "
                                                          f"direct/enabling sites at lines {lines}",
                               "statement_to_effect": "replayed on a fresh Anvil node: property holds = "
                                                      f"{eff.get('property_holds_on_replay')} "
                                                      f"(Foundry {eff.get('foundry')}, Anvil {eff.get('anvil')})",
                               "effect_to_ground_truth": f"automatic root-cause verdict {v.get('verdict')} "
                                                         f"({v.get('automatic')}) against labeled lines "
                                                         f"{gt['lines']}"},
                        decisions=_decisions(rec, f["id"]),
                        independent_review={"reviewer": None, "decision": None, "rationale": None, "date": None,
                                            "questions": REVIEW_QUESTIONS["claimed_finding"]}))
    bd = auto.get("check_breakdown") or {}
    lab = rec.get("label") or {}
    if lab.get("label") == "vulnerable" and auto.get("cell") != "TP":
        out.append(dict(base, annotation_id=f"{case}:{fw}:labeled-defect", kind="missed_defect",
                        ground_truth=gt, cell=auto.get("cell"), reason_code=auto.get("reason_code"),
                        reason=auto.get("reason"),
                        relevant_checks=bd.get("by_outcome") or {}, applicability_rejections=
                        bd.get("applicability_rejections") or [],
                        decisions=_decisions(rec, None),
                        independent_review={"reviewer": None, "decision": None, "rationale": None, "date": None,
                                            "questions": REVIEW_QUESTIONS["missed_defect"]}))
    if lab.get("label") == "benign":
        held = []
        for cid in (bd.get("by_outcome") or {}).get("held", []):
            r = _discovery_record(disc, cid)
            ver = r.get("verification") or {}
            held.append({"candidate_id": cid, "template": r.get("template"), "requirement": r.get("title"),
                         "bounds": ver.get("bounds"), "sequences_checked": len(ver.get("sequence_checks") or []),
                         "refined_status": ver.get("refined_status"), "assumptions": r.get("assumptions")})
        out.append(dict(base, annotation_id=f"{case}:{fw}:negative-evidence", kind="negative_evidence",
                        ground_truth=gt, cell=auto.get("cell"), reason_code=auto.get("reason_code"),
                        negative_verifications=held,
                        not_done={k: v for k, v in (bd.get("by_outcome") or {}).items() if k != "held"},
                        applicability_rejections=bd.get("applicability_rejections") or [],
                        decisions=_decisions(rec, None),
                        independent_review={"reviewer": None, "decision": None, "rationale": None, "date": None,
                                            "questions": REVIEW_QUESTIONS["negative_evidence"]}))
    return out


def review_sheet(annotations: list[dict]) -> str:
    """Markdown review sheet for one case (all frameworks' annotations)."""
    if not annotations:
        return ""
    a0 = annotations[0]
    L = [f"# Review sheet — {a0['case_id']} ({a0.get('task_id')})", "",
         "Fill in the *Independent review* fields; do not edit the evidence. A decision is one of TP, FP, "
         "FN, TN, UNKNOWN, UNSUPPORTED, UNLABELED_DEFECT, LABEL_INVALID.", ""]
    gt = a0.get("ground_truth") or {}
    L += ["## Ground truth", f"* label: **{gt.get('label')}**, category: {gt.get('category')}, "
                             f"source: {gt.get('source')}",
          f"* labeled lines: {gt.get('lines')}", *[f"  * L{k}: `{v}`" for k, v in (gt.get('code') or {}).items()],
          f"* justification: {gt.get('justification')}", ""]
    for a in annotations:
        L.append(f"## {a['framework']} — {a['kind']} — `{a['annotation_id']}`")
        if a["kind"] == "claimed_finding":
            req, st, ef = a["requirement"], a["affected_statement"], a["execution_effect"]
            L += [f"* **Requirement** ({req['origin']}, validation: {req.get('validation_status')}): "
                  f"{req['statement']}",
                  f"* **Affected statement**: {st['functions']} lines {st['lines']} "
                  f"(verdict: {st['match_verdict']})", *[f"  * L{k}: `{v}`" for k, v in st["code"].items()],
                  f"* **Execution effect**: Foundry {ef.get('foundry')}, Anvil {ef.get('anvil')}, property "
                  f"holds on replay = {ef.get('property_holds_on_replay')}",
                  *[f"  * step {i}: {s['function']} args={s['args']} value={s['value']}"
                    for i, s in enumerate(ef.get("witness_steps") or [])],
                  *[f"  * observed `{k}` = {v}" for k, v in (ef.get("observed_state") or {}).items()]]
        elif a["kind"] == "missed_defect":
            L += [f"* cell {a['cell']} ({a['reason_code']}): {a['reason']}",
                  f"* relevant checks by outcome: {a['relevant_checks']}",
                  f"* applicability rejections: {[r['template'] + ': ' + (r.get('reason') or '')[:80] for r in a['applicability_rejections']]}"]
        else:
            L += [f"* cell {a['cell']} ({a['reason_code']})",
                  *[f"* held: {h['template']} — {h['requirement']} ({h['sequences_checked']} sequence checks)"
                    for h in a["negative_verifications"]],
                  f"* not done: {a['not_done']}",
                  f"* applicability rejections: {len(a['applicability_rejections'])}"]
        d = a["decisions"]
        L += [f"* automatic cell: {d['automatic_cell']}; author: "
              f"{(d['author'] or {}).get('cell')} — {(d['author'] or {}).get('rationale') or ''}"[:600],
              "* **Independent review** — reviewer: ____  decision: ____  date: ____",
              *[f"  * [ ] {q}" for q in a["independent_review"]["questions"]], ""]
    return "\n".join(L)


def write_case_annotations(out_dir: Path, case_id: str, per_framework: list[tuple[dict, dict | None]],
                           source_lines: list[str] | None) -> list[dict]:
    """Annotate one case for every framework; write JSON + a Markdown review sheet."""
    out_dir = Path(out_dir)
    anns: list[dict] = []
    for rec, disc in per_framework:
        anns += annotate_case(rec, disc, source_lines)
    write_json(out_dir / f"{case_id}.json", {"schema": ANNOTATION_SCHEMA + "-set", "case_id": case_id,
                                             "annotations": anns})
    (out_dir / f"{case_id}.md").write_text(review_sheet(anns), encoding="utf-8")
    return anns
