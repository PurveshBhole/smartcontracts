"""Semantic hypothesis prioritization (Phase 2) with a deterministic baseline.

Two strategies rank the *proposed* candidates (rejected candidates are never checked):

``semantic``  greedy ranking by a weighted score of three explicit features, each in [0, 1]:

    dependency_relevance   SDG-derived: security relevance; unguarded entry-point writers of the
                           observed state; value flow (payable / ether-sending functions);
                           cross-account write keys; state-transition (``enables``) dependencies
    evidence_quality       strength of the supporting evidence: authorization predicates and
                           guards on the observed state are strong; enum ordering medium; a bare
                           write effect weak; a generalisation step lowers it
    uncovered_states       relevant states not yet covered: multi-transaction depth needed, and
                           the share of the candidate's (function, variable) pairs not covered by
                           candidates ranked before it (recomputed after every pick)

    score = 0.45 * relevance + 0.35 * evidence + 0.20 * uncovered; ties -> candidate id.

``baseline``  deterministic and feature-free: family order, then the declaration order of the
              first function involved, then candidate id. It exists so the semantic strategy
              can later be evaluated against an independent ordering.

Both rankings are always recorded; the selected strategy decides check order and the budget cut.
Weights are fixed design choices, not tuned on any dataset.
"""

from __future__ import annotations

import math
import random

from patchwarden.analysis.facts import ContractFacts
from patchwarden.discovery.infer import CHECKABLE, FAMILY_ORDER, UNRESOLVED, Candidate

WEIGHTS = {"dependency_relevance": 0.45, "evidence_quality": 0.35, "uncovered_states": 0.20}
STRATEGIES = ("semantic", "cost_aware", "baseline", "random")
_EVIDENCE_STRENGTH = {"auth_predicate": 0.9, "guard": 0.8, "enum": 0.6, "sdg_edge": 0.5, "write_effect": 0.5}


def _fid(sig: str) -> str:
    return f"fn:{sig}()" if sig in ("fallback", "receive") else f"fn:{sig}"


def static_features(cand: Candidate, sdg: dict) -> dict:
    variables = sdg["summaries"]["variables"]
    functions = sdg["summaries"]["functions"]
    unguarded = sorted({w for v in cand.variables for w in variables.get(v, {}).get("unguarded_entry_writers", [])})
    value_flow = any(functions.get(_fid(f), {}).get("payable") or functions.get(_fid(f), {}).get("sends_eth")
                     for f in cand.functions)
    cross_keys = any(ev.get("kind") == "write_effect" and (ev.get("effect") or {}).get("keys")
                     and ev["effect"]["keys"][0] not in ("msg.sender",) for ev in cand.evidence)
    enabling = sum(len(functions.get(_fid(f), {}).get("enabled_by", [])) for f in cand.functions)
    relevance = (0.35 * cand.security_relevant + 0.25 * min(len(unguarded), 2) / 2 + 0.15 * value_flow
                 + 0.15 * cross_keys + 0.10 * min(enabling, 3) / 3)
    kinds = [ev.get("kind") for ev in cand.evidence]
    strongest = max((_EVIDENCE_STRENGTH.get(k, 0.3) for k in kinds), default=0.0)
    breadth = min(math.log2(1 + len(kinds)) / 3, 1.0)
    generalised = "generalised" in cand.rationale
    evidence = max(0.0, min(1.0, 0.7 * strongest + 0.3 * breadth - (0.1 if generalised else 0.0)
                            - (0.2 if cand.status == UNRESOLVED else 0.0)))
    needs_depth = 1.0 if cand.depth >= 2 or any(functions.get(_fid(f), {}).get("needs_prior_transaction")
                                                  for f in cand.functions) else 0.0
    return {"dependency_relevance": round(relevance, 4), "evidence_quality": round(evidence, 4),
            "needs_multi_transaction": needs_depth, "unguarded_writers": unguarded, "value_flow": value_flow,
            "cross_account_keys": cross_keys, "enabling_dependencies": enabling}


def _pairs(c: Candidate) -> set[tuple[str, str]]:
    return {(f, v) for f in (c.functions or ["*"]) for v in (c.variables or ["*"])}


def rank_semantic(cands: list[Candidate], sdg: dict) -> list[dict]:
    pool = [c for c in cands if c.status in CHECKABLE]
    feats = {c.id: static_features(c, sdg) for c in pool}
    covered: set[tuple[str, str]] = set()
    ranked: list[dict] = []
    while pool:
        best = None
        for c in pool:
            pairs = _pairs(c)
            novelty = len(pairs - covered) / len(pairs) if pairs else 0.0
            uncovered = round(0.5 * feats[c.id]["needs_multi_transaction"] + 0.5 * novelty, 4)
            score = round(WEIGHTS["dependency_relevance"] * feats[c.id]["dependency_relevance"]
                          + WEIGHTS["evidence_quality"] * feats[c.id]["evidence_quality"]
                          + WEIGHTS["uncovered_states"] * uncovered, 4)
            key = (-score, c.id)
            if best is None or key < best[0]:
                best = (key, c, uncovered, score)
        _, c, uncovered, score = best
        ranked.append({"candidate_id": c.id, "rank": len(ranked) + 1, "score": score,
                       "features": {**feats[c.id], "uncovered_states": uncovered}})
        covered |= _pairs(c)
        pool.remove(c)
    return ranked


def rank_baseline(cands: list[Candidate], contract: ContractFacts) -> list[dict]:
    order = {f.signature or ("fallback" if f.is_fallback else "receive" if f.is_receive else f.name): i
             for i, f in enumerate(contract.functions)}
    pool = [c for c in cands if c.status in CHECKABLE]

    def key(c: Candidate):
        first = min((order.get(f, 10**6) for f in c.functions), default=10**6)
        return (FAMILY_ORDER.index(c.family) if c.family in FAMILY_ORDER else 99, first, c.id)

    return [{"candidate_id": c.id, "rank": i + 1, "score": None,
             "features": {"family": c.family, "first_function_declaration_index": key(c)[1]}}
            for i, c in enumerate(sorted(pool, key=key))]


def rank_random(cands: list[Candidate], seed: int) -> list[dict]:
    """Seeded uniform random order of the checkable candidates (a reference for the other two)."""
    pool = sorted((c for c in cands if c.status in CHECKABLE), key=lambda c: c.id)
    random.Random(seed).shuffle(pool)
    return [{"candidate_id": c.id, "rank": i + 1, "score": None, "features": {"seed": seed}} for i, c in enumerate(pool)]


# Expected per-candidate verification cost model (Phase 3, task 4). The coefficients below were SET BY
# HAND before the Phase 3 TEST run, from rough per-sequence runtimes observed on development runs; they
# were NOT fitted. bench/costmodel.fit_from_runs computes a least-squares fit on development runs as a
# post-hoc diagnostic only (docs/PHASE3.md). The coefficients are frozen and never fitted on a TEST
# set. The model is a transparent linear function of code-only features, so a ranking can be computed
# before any Halmos run.
COST_MODEL = {
    "intercept": 6.0,
    "per_sequence_second": 2.3,   # seconds per enumerated fixed sequence (depth, entry-point count)
    "relational_multiplier": 1.8,  # two-execution (metamorphic) templates run the sequence twice
    "contract_wide_entry": 2.0,   # a contract-wide property enumerates every entry point
}
# templates whose harness runs the call sequence twice (metamorphic / relational)
_RELATIONAL = {"idempotent", "equivalent_operations"}
_CONTRACT_WIDE = {"authority_integrity", "ether_outflow_bounded"}


def expected_cost(cand: Candidate, sdg: dict, n_entry_points: int) -> float:
    """Transparent estimate of the verification cost (seconds) of checking ``cand``, from code-only
    features: the number of sequences its harness enumerates and whether it runs them twice."""
    m = COST_MODEL
    depth = max(cand.depth or 1, 1)
    seq = (cand.property or {}).get("target", {}).get("sequence") if cand.property else None
    if seq:
        sequences = 1.0  # a pinned sequence is one Halmos run per depth position already fixed
    elif cand.template in _CONTRACT_WIDE:
        sequences = sum(max(n_entry_points, 1) ** d for d in range(1, depth + 1))
    else:
        sequences = float(depth)
    cost = m["intercept"] + m["per_sequence_second"] * sequences
    if cand.template in _RELATIONAL:
        cost *= m["relational_multiplier"]
    if cand.template in _CONTRACT_WIDE:
        cost += m["contract_wide_entry"] * max(n_entry_points - 1, 0)
    return round(cost, 2)


def rank_cost_aware(cands: list[Candidate], sdg: dict, contract: ContractFacts) -> list[dict]:
    """Greedy ranking by semantic value per expected second: the same per-pick semantic score as
    ``rank_semantic`` divided by the expected cost (a benefit/cost ratio). Ties -> candidate id."""
    pool = [c for c in cands if c.status in CHECKABLE]
    feats = {c.id: static_features(c, sdg) for c in pool}
    n_ep = len(contract.mutating_entry_points())
    cost = {c.id: max(expected_cost(c, sdg, n_ep), 0.1) for c in pool}
    covered: set[tuple[str, str]] = set()
    ranked: list[dict] = []
    while pool:
        best = None
        for c in pool:
            pairs = _pairs(c)
            novelty = len(pairs - covered) / len(pairs) if pairs else 0.0
            uncovered = round(0.5 * feats[c.id]["needs_multi_transaction"] + 0.5 * novelty, 4)
            value = (WEIGHTS["dependency_relevance"] * feats[c.id]["dependency_relevance"]
                     + WEIGHTS["evidence_quality"] * feats[c.id]["evidence_quality"]
                     + WEIGHTS["uncovered_states"] * uncovered)
            ratio = round(value / cost[c.id], 6)
            key = (-ratio, c.id)
            if best is None or key < best[0]:
                best = (key, c, uncovered, value, ratio)
        _, c, uncovered, value, ratio = best
        ranked.append({"candidate_id": c.id, "rank": len(ranked) + 1, "score": round(value, 4),
                       "features": {**feats[c.id], "uncovered_states": uncovered,
                                    "expected_cost_s": cost[c.id], "value_per_second": ratio}})
        covered |= _pairs(c)
        pool.remove(c)
    return ranked


def prioritize(cands: list[Candidate], sdg: dict, contract: ContractFacts, seed: int = 0) -> dict:
    """All rankings (always recorded) keyed by strategy; ``random`` uses ``seed``."""
    return {"semantic": rank_semantic(cands, sdg), "cost_aware": rank_cost_aware(cands, sdg, contract),
            "baseline": rank_baseline(cands, contract), "random": rank_random(cands, seed),
            "random_seed": seed, "weights": WEIGHTS, "cost_model": COST_MODEL}
