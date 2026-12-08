"""Readiness gate for the final held-out run (Phase 6.1, Task 7).

``gate(root)`` checks every obligation that must hold before the held-out comparison may start. It reads
evaluation-side records only, and reports each obligation as met or unmet with its evidence. It fails closed: a
missing or unreadable record counts as an unmet obligation. ``scripts/phase61_pilot.py --split final_heldout`` refuses
to start unless the gate reports ``ready``.

Nothing here marks an obligation as met on its own. The decisions the gate looks for are written by people (benchmark
maintainers, independent evaluators, the researcher) in the files named below.

``detector_frozen``               the detection rules hash equals the Phase 3.1 freeze record
                                  (``results/phase3_1/freeze_record.json``)
``oracles_unchanged``             every oracle's content hash equals ``bench/phase6_1/oracles/FREEZE.json``
``blind_projection``              the detector-input projection passes the leakage check
``heldout_inputs``                every held-out case has a blind input that re-verifies against its recorded hashes
                                  now, or a benchmark-maintainer decision excludes it (:data:`EXCLUSIONS`)
``heldout_projects_buildable``    every screened held-out project (FORGE-Curated, EVMbench) resolves all of its sources
                                  and imports from pinned origins, or is excluded; otherwise every tool would fail to
                                  compile it and the case would carry no information
``heldout_repair_oracles``        every repair-eligible held-out case that is not excluded has a frozen oracle whose
                                  validation and self-checks are clean
``oracle_requirements_reviewed``  every frozen oracle's requirement has two agreeing independent reviews, or an
                                  independent adjudication that accepts it
``screening_confirmed``           every candidate in-scope finding of the screened held-out projects has the same
                                  decision from at least two independent evaluators, or an adjudication
                                  (:data:`CONFIRMATIONS`)
``pilot_review_complete``         every item of the pilot's blinded review package is agreed or adjudicated
``slm_arms``                      the real Ollama experiment ran with the researcher's model, or the researcher recorded
                                  that the SLM arms are left out of the final comparison (:data:`SLM_DECISION`)
"""

from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path

SCHEMA = "patchwarden.phase61_readiness/1"
EXCLUSIONS = "bench/phase6_1/decisions/exclusions.json"  # {"decided_by", "cases": {case_id: reason}}
SLM_DECISION = "bench/phase6_1/decisions/slm_arms.json"  # {"decided_by", "decision": "exclude_slm_arms", "reason"}
CONFIRMATIONS = "bench/phase6_1/screening/confirmations.json"  # {"findings": {"<case>:<id>": {"reviews": [...]}}}
ACCEPTED_REVIEW = ("independently_reviewed", "adjudicated_valid")


def _rj(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _ob(name: str, met, evidence: dict, needed: str) -> dict:
    return {"obligation": name, "met": bool(met), "evidence": evidence, "needed": None if met else needed}


def exclusions(root: Path) -> dict[str, str]:
    """Held-out cases a benchmark maintainer excluded, with the reason. An unsigned file, or an entry without a
    reason, excludes nothing."""
    d = _rj(Path(root) / EXCLUSIONS) or {}
    if not str(d.get("decided_by") or "").strip():
        return {}
    return {c: r for c, r in (d.get("cases") or {}).items() if str(r or "").strip()}


def _confirmed(entry: dict) -> bool:
    reviews = [r for r in (entry or {}).get("reviews") or [] if r.get("evaluator") and r.get("decision")]
    if (entry or {}).get("adjudication", {}).get("decision"):
        return True
    return len({r["evaluator"] for r in reviews}) >= 2 and len({r["decision"] for r in reviews}) == 1


def gate(root: Path) -> dict:
    """Every obligation, met or not, with its evidence; ``ready`` only when all are met (fail closed)."""
    from patchwarden.bench.phase61 import blind as B
    from patchwarden.bench.phase61 import oracle as O
    from patchwarden.discovery.run import rules_hash

    root = Path(root)
    b61 = root / "bench" / "phase6_1"
    obs = []

    frozen_rules = ((_rj(root / "results" / "phase3_1" / "freeze_record.json") or {}).get("new") or {}).get("rules_hash")
    current_rules = rules_hash()
    obs.append(_ob("detector_frozen", frozen_rules and current_rules == frozen_rules,
                   {"frozen": frozen_rules, "current": current_rules},
                   "restore the frozen detection rules (no detector change is allowed before the held-out run)"))

    frozen = (_rj(b61 / "oracles" / "FREEZE.json") or {}).get("oracles") or {}
    present = sorted(p.parent.name for p in (b61 / "oracles").glob("*/oracle.json"))
    loaded, changed = {}, []
    for c in present:
        try:
            loaded[c] = O.load_oracle(b61 / "oracles" / c)
            ok = frozen.get(c) == O.oracle_sha(loaded[c])
        except (OSError, ValueError, KeyError):
            ok = False
        if not ok:
            changed.append(c)
    obs.append(_ob("oracles_unchanged", frozen and not changed,
                   {"frozen": len(frozen), "present": len(present), "changed_or_unfrozen": changed},
                   "validate and re-freeze the oracles (scripts/phase61_oracles.py validate, then freeze) before any "
                   "patch is evaluated"))

    proj = _rj(b61 / "detector_inputs.v1.json")
    idx = (_rj(b61 / "evaluation_index.v1.json") or {}).get("cases") or {}
    err = None
    try:
        B.check_blind(proj, case_ids=list(idx))
    except Exception as exc:  # any failure (missing file included) leaves the obligation unmet
        err = f"{type(exc).__name__}: {exc}"[:300]
    obs.append(_ob("blind_projection", proj and idx and err is None,
                   {"inputs": len((proj or {}).get("inputs") or {}), "error": err},
                   "rebuild the projection (scripts/phase61_build_projection.py) until the leakage check passes"))

    held = sorted(c for c, e in idx.items() if e.get("split") == "final_heldout")
    exc_cases = exclusions(root)
    missing, unverified = Counter(), []
    for c in held:
        if c in exc_cases:
            continue
        e = idx[c]
        if not e.get("materialized"):
            missing[e.get("subset")] += 1
            continue
        try:
            B.BlindInput.from_projection(proj, e["blind_id"], root / "data" / "materialized" / "phase6_1")
        except Exception:
            unverified.append(c)
    obs.append(_ob("heldout_inputs", held and not missing and not unverified,
                   {"heldout": len(held), "excluded_by_decision": len(set(exc_cases) & set(held)),
                    "without_blind_input_by_subset": dict(missing), "failed_reverification": unverified[:20]},
                   "materialize and project every held-out case (multi-file projects need a project-level adapter "
                   f"input), or record a benchmark-maintainer exclusion with its reason in {EXCLUSIONS}"))

    screening = {name: _rj(b61 / "screening" / name) for name in ("forge_curated.v1.json", "evmbench.v1.json")}
    unbuildable, n_proj = Counter(), 0
    for name, rec in screening.items():
        for pr in (rec or {}).get("projects") or []:
            if pr.get("case_id") in exc_cases:
                continue
            n_proj += 1
            if not (pr.get("reconstructible") or {}).get("source_level"):
                unbuildable[pr.get("subset") or name] += 1
    obs.append(_ob("heldout_projects_buildable", all(screening.values()) and not unbuildable,
                   {"screened_projects": n_proj, "not_source_level_reconstructible_by_subset": dict(unbuildable)},
                   "pin every missing dependency (or the commit) at the version the project was audited with, so that "
                   f"the project builds from pinned sources, or record a benchmark-maintainer exclusion in {EXCLUSIONS}"))

    val = (_rj(root / "results" / "phase6_1" / "oracles" / "validation.json") or {}).get("oracles") or {}
    elig = [c for c in held if idx[c].get("repair_eligible") and c not in exc_cases]
    covered = [c for c in elig if c in frozen and (val.get(c) or {}).get("clean")
               and (val.get(c) or {}).get("oracle_sha256") == frozen[c]]
    obs.append(_ob("heldout_repair_oracles", held and len(covered) == len(elig),  # an empty index is never ready
                   {"repair_eligible": len(elig), "with_frozen_clean_oracle": len(covered)},
                   "write, validate and freeze an independent oracle for every repair-eligible held-out case"))

    review = Counter()
    for c in present:
        review[O.review_status(loaded[c])["status"] if c in loaded else "unreadable"] += 1
    accepted = sum(review[s] for s in ACCEPTED_REVIEW)
    obs.append(_ob("oracle_requirements_reviewed", present and accepted == len(present),
                   {"oracles": len(present), "review_status": dict(review)},
                   "two independent evaluators review every oracle requirement (oracle.json review block), with an "
                   "independent adjudicator for disagreements"))

    conf = (_rj(root / CONFIRMATIONS) or {}).get("findings") or {}
    screened, cands = True, []
    for name, rec in screening.items():
        if rec is None:
            screened = False
            continue
        for pr in rec.get("projects") or []:
            if pr.get("case_id") in exc_cases:
                continue
            cands += [f"{pr['case_id']}:{f['id']}" for f in pr.get("findings") or []
                      if f.get("genuine_in_scope_candidate")]
    unconfirmed = [k for k in cands if not _confirmed(conf.get(k))]
    obs.append(_ob("screening_confirmed", screened and not unconfirmed,
                   {"screening_records": screened, "candidate_findings": len(cands),
                    "confirmed": len(cands) - len(unconfirmed)},
                   f"two independent evaluators confirm each candidate in-scope finding in {CONFIRMATIONS}"))

    st = _rj(root / "results" / "phase6_1" / "adjudication" / "status.json")
    counts = (st or {}).get("counts") or {}
    total = sum(v for c in counts.values() for v in c.values())
    pending = sum(v for c in counts.values() for s, v in c.items() if s not in ("agreed", "adjudicated"))
    obs.append(_ob("pilot_review_complete", total and not pending, {"items": total, "pending": pending},
                   "two independent evaluators complete the pilot review forms; merge them with "
                   "scripts/phase61_adjudication.py status"))

    summary = _rj(root / "results" / "phase6_1" / "ollama" / "summary.json") or {}
    status = _rj(root / "results" / "phase6_1" / "ollama" / "status.json") or {}
    dec = _rj(root / SLM_DECISION) or {}
    excluded = dec.get("decision") == "exclude_slm_arms" and str(dec.get("decided_by") or "").strip() \
        and str(dec.get("reason") or "").strip()
    executed = summary.get("status") == "EXECUTED" and bool((summary.get("model") or {}).get("digest"))
    obs.append(_ob("slm_arms", executed or excluded,
                   {"experiment": summary.get("status") or status.get("status"), "model_digest":
                    (summary.get("model") or {}).get("digest"), "decision": dec.get("decision")},
                   "run the six SLM arms with the researcher's installed model, or have the researcher record in "
                   f"{SLM_DECISION} that they are left out of the final comparison"))

    return {"schema": SCHEMA, "checked_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "ready": all(o["met"] for o in obs), "unmet": [o["obligation"] for o in obs if not o["met"]],
            "obligations": obs}


def require_ready(root: Path, *, confirm: bool) -> dict:
    """Refuse (SystemExit) unless every obligation is met AND the researcher explicitly confirmed the final run."""
    g = gate(root)
    if not g["ready"]:
        raise SystemExit("refusing to start the final held-out run; unmet obligations: " + ", ".join(g["unmet"]))
    if not confirm:
        raise SystemExit("every obligation is met; the final held-out run starts only with --confirm-final")
    return g
