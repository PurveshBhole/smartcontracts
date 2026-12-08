"""Verification obligations: the unit of every Phase 5 verdict.

Every obligation has a *category* (what it protects), a *status* (PASS, FAIL, UNKNOWN, UNSUPPORTED, SKIPPED or
NOT_RUN), an *outcome* (the precise technical result), the bounds it holds within, the tool and its status, the
runtime and the evidence. Categories:

``security``     the original independently established violation (and established alternative violations)
                 must not exist on the patched contract within the bounds;
``hypothesis``   a confirmed violation of an UNREVIEWED hypothesis on the original; its result is reported but
                 never decides correctness (the hypothesis may be wrong);
``regression``   a property that held on the original must still hold (a fresh counterexample that does not
                 violate the original is a verified regression);
``preservation`` legitimate behaviour must be preserved (relational symbolic check, concrete differential tests,
                 the task's regression tests, compilation and interface);
``sanity``       the patched source compiles and keeps the interface.

Outcomes of property obligations (Task 2), kept strictly apart:

``VERIFIED_COMPLETE_WITHIN_DEPTH``  no violation for every sequence of up to ``depth`` calls, every caller and
                                    every input; complete exploration; non-vacuous; no other bound applied (no
                                    loop/array/bytes bound was binding, no ether value bound);
``VERIFIED_BOUNDED``                no violation within the stated bounds, where some bound other than the depth
                                    applies, or sequences were discharged by per-function reachability evidence
                                    (refinement R1; the effective depth is recorded);
``VIOLATED``                        a FRESH counterexample on the patched contract, confirmed by concrete replay;
``INCOMPLETE``                      no verdict: solver timeout or unknown, incomplete exploration, budget cut,
                                    unconfirmed counterexample, or missing reachability evidence (vacuity);
``UNSUPPORTED``                     the property or contract is outside the verification model.

Timeouts and missing reachability are never a proof.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

PASS, FAIL, UNKNOWN, UNSUPPORTED, SKIPPED, NOT_RUN = "PASS", "FAIL", "UNKNOWN", "UNSUPPORTED", "SKIPPED", "NOT_RUN"
COMPLETE = "VERIFIED_COMPLETE_WITHIN_DEPTH"
BOUNDED = "VERIFIED_BOUNDED"
VIOLATED = "VIOLATED"
INCOMPLETE = "INCOMPLETE"
UNSUPPORTED_OUTCOME = "UNSUPPORTED"
OUTCOME_STATUS = {COMPLETE: PASS, BOUNDED: PASS, VIOLATED: FAIL, INCOMPLETE: UNKNOWN, UNSUPPORTED_OUTCOME: UNSUPPORTED}
CATEGORIES = ("sanity", "security", "hypothesis", "regression", "preservation")


@dataclass
class Obligation:
    id: str
    category: str
    description: str
    status: str
    outcome: str
    blocking: bool = True
    bounds: dict = field(default_factory=dict)
    tool: dict = field(default_factory=dict)
    runtime_s: float = 0.0
    evidence: dict = field(default_factory=dict)
    counterexample: dict | None = None
    differences: list[dict] = field(default_factory=list)
    location: dict | None = None
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)
