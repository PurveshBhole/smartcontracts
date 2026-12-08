"""Diagnostic least-squares fit of the expected-cost model (Phase 3, task 4).

:data:`patchwarden.discovery.prioritize.COST_MODEL` predicts a candidate's verification+replay seconds
from code-only features. Its coefficients were set by hand before the TEST run; they were not fitted.
This module fits the same linear form by ordinary least squares on the measured runtimes of
DEVELOPMENT runs only (the Phase 2.1 controlled and external sets), as a post-hoc diagnostic of how far
the hand-set coefficients are from a fit. It is evaluation/analysis tooling, never on the
blind-discovery path, and it never overwrites the frozen coefficients."""

from __future__ import annotations

from pathlib import Path

from patchwarden.discovery.prioritize import COST_MODEL, _CONTRACT_WIDE, _RELATIONAL
from patchwarden.util.jsonio import read_json


def _features(rec: dict, n_entry_points: int) -> dict:
    tmpl = rec.get("template")
    seq = ((rec.get("property") or {}).get("target") or {}).get("sequence")
    depth = max(len(seq) if seq else (rec.get("depth") or 1), 1)
    if seq:
        sequences = 1.0
    elif tmpl in _CONTRACT_WIDE:
        sequences = sum(max(n_entry_points, 1) ** d for d in range(1, depth + 1))
    else:
        sequences = float(depth)
    return {"sequences": sequences, "relational": tmpl in _RELATIONAL,
            "contract_wide_extra": max(n_entry_points - 1, 0) if tmpl in _CONTRACT_WIDE else 0}


def samples_from_discovery(disc: dict) -> list[dict]:
    """(features, measured cost seconds) for every checked candidate of a discovery run."""
    n_ep = len({f for r in disc["records"] for f in (r.get("functions") or [])}) or 1
    out = []
    for r in disc["records"]:
        rt = r.get("runtime") or {}
        if not r.get("checked") or rt.get("verification_s") is None:
            continue
        cost = (rt.get("verification_s") or 0) + (rt.get("replay_s") or 0)
        out.append({**_features(r, n_ep), "cost": round(cost, 3), "template": r.get("template"),
                    "candidate_id": r.get("candidate_id")})
    return out


def fit_from_runs(discovery_paths: list[str | Path]) -> dict:
    """Least-squares fit of cost ~ intercept + a*sequences(+contract-wide), with a separate
    multiplier for relational templates. Returns the fitted coefficients and simple diagnostics;
    does not mutate the frozen COST_MODEL."""
    xs = [s for p in discovery_paths for s in samples_from_discovery(read_json(p))]
    if len(xs) < 3:
        return {"n": len(xs), "note": "too few samples to fit", "frozen": COST_MODEL}
    # design: cost = b0 + b1*sequences + b2*contract_wide_extra, fitted on non-relational samples;
    # the relational multiplier is the ratio of mean residual-scaled cost on relational samples.
    base = [s for s in xs if not s["relational"]]
    import statistics as st

    def ols(rows, keys):
        # normal equations for a small design matrix (keys + intercept)
        cols = ["1"] + keys
        n = len(rows)
        X = [[1.0] + [float(r[k]) for k in keys] for r in rows]
        y = [r["cost"] for r in rows]
        XtX = [[sum(X[i][a] * X[i][b] for i in range(n)) for b in range(len(cols))] for a in range(len(cols))]
        Xty = [sum(X[i][a] * y[i] for i in range(n)) for a in range(len(cols))]
        # Gaussian elimination
        M = [row[:] + [Xty[a]] for a, row in enumerate(XtX)]
        m = len(cols)
        for i in range(m):
            piv = M[i][i] or 1e-9
            M[i] = [v / piv for v in M[i]]
            for j in range(m):
                if j != i:
                    f = M[j][i]
                    M[j] = [a - f * b for a, b in zip(M[j], M[i])]
        return dict(zip(cols, [M[i][m] for i in range(m)]))

    coef = ols(base or xs, ["sequences", "contract_wide_extra"])
    rel = [s for s in xs if s["relational"]]
    mult = None
    if rel:
        pred = [coef["1"] + coef["sequences"] * s["sequences"] for s in rel]
        obs = [s["cost"] for s in rel]
        mult = round(st.mean(o / p for o, p in zip(obs, pred) if p > 0), 3) if any(p > 0 for p in pred) else None
    return {"n": len(xs), "n_relational": len(rel),
            "fitted": {"intercept": round(coef["1"], 3), "per_sequence_second": round(coef["sequences"], 3),
                       "contract_wide_entry": round(coef["contract_wide_extra"], 3), "relational_multiplier": mult},
            "frozen": COST_MODEL, "samples": xs}
