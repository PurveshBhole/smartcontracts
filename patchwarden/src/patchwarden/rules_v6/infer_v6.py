"""Rules v6 inference: v5's candidates, then one wrap-probe candidate per state-mutating entry point.

P1  ``no_wrap_probe`` (arithmetic): a successful call to entry point ``f`` executes no unchecked ``+``, ``-`` or ``*``
    on unsigned integers that wraps (any caller, including the deployer, as v1's ``no_wraparound``; earlier calls
    may set the contract up: sequences of up to 3 calls ending with ``f``). Proposed for every entry point that can
    execute at least one probe site (:mod:`.probe`). It is checked on the instrumented copy, where each site adds
    to a counter when it wraps; a violation is a successful call to ``f`` that changes the counter. A violation
    becomes a finding only if its witness replays on the instrumented copy AND the same transactions, replayed on the
    original contract, succeed and fail exactly as on the copy (:mod:`.explore_v6`).

The v1-v5 candidates are unchanged (same ids, same order). No label and no contract, function or variable name is
used as evidence.
"""

from __future__ import annotations

from patchwarden.discovery.infer import (
    ADVERSARY,
    ANY_CALLER,
    PROPOSED,
    Candidate,
    _cid,
    _sig,
)
from patchwarden.logging_utils import get_logger
from patchwarden.rules_v5.infer_v5 import InferenceV5

log = get_logger("rules_v6")
PROBE_IDS: dict[str, list[str]] = {}  # this process: contract name -> probe candidate ids
STASH: dict[str, dict] = {}


def _cond(condition: str, holds: bool, detail: str) -> dict:
    return {"condition": condition, "holds": holds, "detail": detail}


class InferenceV6(InferenceV5):
    """v5 inference, then the v6 probe candidates."""

    def run(self) -> list:
        out = super().run()
        new: list[Candidate] = []
        errors: list[dict] = []
        try:
            new = self.wrap_probes()
        except Exception as exc:  # logged, never hidden; the v5 candidates stay valid
            errors.append({"rule": "P1_no_wrap_probe", "error": f"{type(exc).__name__}: {exc}"[:300]})
            log.warning("rules v6: probe rule failed on %s: %s", self.c.name, exc)
        seen = {c.id for c in out}
        new = [c for c in new if c.id not in seen]
        PROBE_IDS[self.c.name] = [c.id for c in new]
        v6 = getattr(self.c, "v6", None) or {}
        STASH[self.c.name] = {"probe_candidates": [{"id": c.id, "function": c.functions[0],
                                                    "sites": len((c.property or {}).get("params", {}).get("sites", []))}
                                                   for c in new],
                              "sites": len(v6.get("sites") or []), "skipped_sites": len(v6.get("skipped") or []),
                              "facts_error": getattr(self.c, "v6_error", None), "rule_errors": errors}
        return out + new

    def wrap_probes(self) -> list[Candidate]:
        v6 = getattr(self.c, "v6", None)
        if not v6 or not v6.get("sites"):
            return []
        by_id = {s["id"]: s for s in v6["sites"]}
        out = []
        for f in self.entries:
            if not self._supported(f) or f.selfdestruct:
                continue
            fv6 = getattr(f, "v6", None) or {}
            ids = list(fv6.get("sites") or [])
            if not ids:
                continue
            sig = _sig(f)
            ops = sorted({by_id[i]["op"] for i in ids if i in by_id})
            cand = Candidate(
                id=_cid("arithmetic", "no_wrap_probe", sig), family="arithmetic", template="no_wrap_probe",
                relation=None, status=PROPOSED,
                title=f"a successful call to {sig} wraps no unchecked arithmetic operation",
                rationale=f"{sig} can execute {len(ids)} unchecked unsigned operation(s) ({', '.join(ops)}) that "
                          "wrap instead of reverting",
                functions=[sig], variables=sorted({by_id[i]["stored"] for i in ids if by_id.get(i, {}).get("stored")}))
            cand.applicability = [
                _cond("wrapping_arithmetic", True,
                      f"solc 0.{v6.get('solc_minor')} < 0.8" if (v6.get("solc_minor") or 8) < 8
                      else "inside an unchecked block"),
                _cond("reachable_from_entry_point", True,
                      f"{len(ids)} site(s) in {sig}, its modifiers, or the internal and library functions it calls"),
            ]
            cand.evidence = [{"kind": "probe_sites", "function": sig,
                              "sites": [{k: by_id[i].get(k) for k in ("id", "op", "contract", "function", "line",
                                                                      "expression", "left", "right", "bits")}
                                        for i in ids[:40] if i in by_id]}]
            cand.depth = 1
            cand.assumptions = [ADVERSARY, ANY_CALLER,
                                ("checked on a copy of the contract in which each site also counts its wraps; a "
                                 "finding needs the witness to replay on that copy and the same transactions to "
                                 "behave identically on the original contract"),
                                ("measured at the LAST call; earlier calls (by any account, including the deployer) "
                                 "may set the contract up")]
            params = {"function": sig, "sites": ids, "counter": "all"}
            cand.property = self._property(cand, kind="function_contract", params=params,
                                           target={"sequence": [sig]}, caller_unauthorized=False,
                                           deployer_caller=True)
            self._add(cand)
            out.append(cand)
        return out


def infer_candidates(c, sdg: dict) -> list:
    from patchwarden.rules_v3 import env_v3

    env_v3.register(c)
    return InferenceV6(c, sdg).run()
