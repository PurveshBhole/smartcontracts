"""Task-specific obligation manifests (Phase 6 preparation, Part A.3).

A manifest states, for ONE repair task and BEFORE any candidate is verified, which verification obligations a
candidate must satisfy. The verifier checks every record against it: an obligation that the manifest requires but
the run did not produce (a crash, a budget cap, a disabled check, a skipped alternative) is recorded explicitly as
``MISSING_REQUIRED_OBLIGATION`` (status NOT_RUN, blocking) and can never be satisfied, so the candidate cannot be
``bounded_verified``. All tools evaluated on a task are scored against the same manifest.

Contents (``patchwarden.obligation_manifest/1``):

``task``        task id, candidate id and the ORIGINAL source sha256 (a manifest for another task is refused);
``required``    exact obligation ids with their category: ``sanity.compile``, ``sanity.interface``,
                ``security.main``, ``security.alt.<id>`` for EVERY independently established confirmed alternative
                violation of the original (never capped), ``security.new_entry_points``, and the preservation
                obligations (relational symbolic, relational coverage, model coverage, differential, and the
                regression tests when the task configures tests);
``regression``  the rule and the full candidate list for regression obligations: every property that held on the
                original (and the task's related properties) whose functions or variables overlap the code the
                verifier's own diff finds changed is required (resolved per candidate patch, never capped);
``optional``    unreviewed hypotheses (reported, never decisive).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from patchwarden.verification.properties import CONFIRMED_PREFIX, _status_of

MANIFEST_SCHEMA = "patchwarden.obligation_manifest/1"
PRESERVATION_REQUIRED = ("preservation.relational_symbolic", "preservation.relational_coverage",
                         "preservation.model_coverage", "preservation.differential")


def content_sha256(m: dict) -> str:
    """The manifest's identity: every field except the bookkeeping ones (source, path, the hash itself)."""
    body = {k: v for k, v in m.items() if k not in ("source", "path", "manifest_sha256")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def derive(task, discovery: dict | None, reviews: list[dict] | None = None) -> dict:
    """The manifest of a repair task, derived from the ORIGINAL evidence only (task, discovery, reviews)."""
    reviews = reviews or []
    req: list[dict] = [{"id": "sanity.compile", "category": "sanity", "why": "the patched source must compile"},
                       {"id": "sanity.interface", "category": "sanity", "why": "the public interface is kept"},
                       {"id": "security.main", "category": "security",
                        "why": "the original independently established violation"},
                       {"id": "security.new_entry_points", "category": "security",
                        "why": "externally callable functions added by a patch are covered and reviewed"}]
    optional, reg = [], []
    for r in (discovery or {}).get("records") or []:
        if r.get("candidate_id") == task.candidate_id or not r.get("property"):
            continue
        st, _ = _status_of(r, reviews)
        concl = str(r.get("conclusion") or "")
        if concl.startswith(CONFIRMED_PREFIX) and st != "rejected":
            if st == "independently_established":
                req.append({"id": f"security.alt.{r['candidate_id']}", "category": "security",
                            "why": "an independently established alternative violation of the original"})
            else:
                optional.append({"id": f"hypothesis.alt.{r['candidate_id']}", "category": "hypothesis",
                                 "why": "an UNREVIEWED hypothesis (reported, never decisive)"})
        elif concl == "holds_within_bounds":
            reg.append({"id": f"regression.{r['candidate_id']}", "functions": sorted(r.get("functions") or []),
                        "variables": sorted(r.get("variables") or [])})
    for rp in task.related_properties or []:
        if not any(x["id"] == f"regression.{rp.candidate_id}" for x in reg):
            reg.append({"id": f"regression.{rp.candidate_id}", "functions": [], "variables": [], "related": True})
    req += [{"id": i, "category": "preservation", "why": "behavioural preservation"} for i in PRESERVATION_REQUIRED]
    tests = bool(task.regression_tests)
    if tests:
        req.append({"id": "preservation.regression_tests", "category": "preservation",
                    "why": "the task's regression tests"})
    m = {"schema": MANIFEST_SCHEMA, "source": "derived",
         "task": {"task_id": task.task_id, "candidate_id": task.candidate_id,
                  "original_sha256": hashlib.sha256(task.source_text.encode("utf-8")).hexdigest()},
         "required": req, "optional": optional,
         "regression": {"rule": "every listed property whose functions or variables overlap the verifier's own diff "
                                "(changed functions, variables written by changed functions) is required; a task "
                                "related property is required whenever any code changed; never capped",
                        "candidates": reg},
         "tests_configured": tests, "discovery_available": discovery is not None}
    m["manifest_sha256"] = content_sha256(m)
    return m


def load(path: str | Path, task) -> dict:
    """An explicit manifest file for ``task`` (refused when it belongs to another task or source)."""
    m = json.loads(Path(path).read_text(encoding="utf-8"))
    if m.get("schema") != MANIFEST_SCHEMA:
        raise ValueError(f"{path}: not an {MANIFEST_SCHEMA} manifest")
    t = m.get("task") or {}
    want = hashlib.sha256(task.source_text.encode("utf-8")).hexdigest()
    if t.get("task_id") != task.task_id or t.get("candidate_id") != task.candidate_id or t.get("original_sha256") != want:
        raise ValueError(f"{path}: the manifest belongs to another task ({t.get('task_id')}, {t.get('candidate_id')})")
    for r in m.get("required") or []:
        if not r.get("id") or not r.get("category"):
            raise ValueError(f"{path}: every required obligation needs an id and a category")
    m = dict(m, source="explicit", path=str(path))
    m["manifest_sha256"] = content_sha256(m)  # recomputed: a hand-edited manifest gets its own identity
    return m


def resolve(manifest: dict, changed_functions: set[str] | None, changed_variables: set[str] | None) -> list[dict]:
    """The required obligations of the manifest for one candidate patch: the static entries plus the regression
    candidates that overlap the verifier's own diff (``None`` = the diff is unknown: no regression is resolved)."""
    req = [dict(r) for r in manifest.get("required") or []]
    if changed_functions is None:
        return req
    cf, cv = set(changed_functions), set(changed_variables or ())
    for c in (manifest.get("regression") or {}).get("candidates") or []:
        if (c.get("related") and (cf or cv)) or set(c.get("functions") or []) & cf or set(c.get("variables") or []) & cv:
            req.append({"id": c["id"], "category": "regression",
                        "why": "held on the original and overlaps the changed code"})
    return req


def check(required: list[dict], obligations: list[dict]) -> dict:
    present = {o["id"]: o.get("status") for o in obligations}
    missing = [r["id"] for r in required if r["id"] not in present]
    return {"required": [r["id"] for r in required], "present": sorted(i for i in present if i in
                                                                          {r["id"] for r in required}),
            "missing": missing, "complete": not missing}
