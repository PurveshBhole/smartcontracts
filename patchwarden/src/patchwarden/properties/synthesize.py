"""Deterministically synthesize candidate properties from static-analysis hypotheses.

This is template instantiation from code-derived facts, not natural-language synthesis: each
property names the template, target and parameters, and records the hypothesis it came from as
its evidence. Synthesized properties are candidate checks, never findings.

Every synthesized property is an **inferred hypothesis** about intended behaviour
(``requirement_basis = inferred_from_code``): patchwarden guessed the requirement from the same code it
is checking. A violation of such a property demonstrates a real execution, but it is only a
security finding once the requirement is independently established (by a user or a
specification). Results keep these two classes apart.
"""

from __future__ import annotations

from patchwarden.analysis.facts import ContractFacts
from patchwarden.analysis.hypotheses import Hypothesis, derive
from patchwarden.properties.model import (
    Evidence,
    EvidenceSource,
    Property,
    PropertyKind,
    RequirementBasis,
    Target,
)

AREA_PREFIX = {"access_control": "ac", "accounting": "acct", "state_transition": "st"}


def _evidence(h: Hypothesis | None, extra: dict | None = None) -> Evidence:
    details = {"rule": h.kind if h else "authority_variable_shape"}
    if h:
        details["rationale"] = h.rationale
    if extra:
        details.update(extra)
    basis_note = ("Inferred from code (not an independently established requirement): "
                  + (h.rationale if h else "the variable is compared against msg.sender/tx.origin in an "
                                            "authorization check, so its integrity is assumed to matter"))
    return Evidence(source=EvidenceSource.STATIC_ANALYSIS,
                    requirement_basis=RequirementBasis.INFERRED_FROM_CODE,
                    justification=basis_note, details=details,
                    derived_from_hypotheses=[h.id] if h else [])


def synthesize(contract: ContractFacts, hypotheses: list[Hypothesis] | None = None,
               include_controls: bool = True) -> list[Property]:
    """Return candidate properties for a contract. ``include_controls`` adds benign checks
    (expected to hold) so that a run also exercises PROVED_BOUNDED paths."""
    hyps = hypotheses if hypotheses is not None else derive(contract)
    props: list[Property] = []
    seen: set[tuple] = set()
    c = contract.name

    def add(pid: str, title: str, kind: PropertyKind, template: str, params: dict, h: Hypothesis | None,
            functions: list[str] | None = None) -> None:
        key = (template, repr(sorted((k, repr(v)) for k, v in (params or {}).items())),
               tuple(functions or ["*"]))
        if key in seen:
            return
        seen.add(key)
        props.append(Property(
            id=pid, title=title, kind=kind, template=template,
            target=Target(contract=c, functions=functions or ["*"]),
            params=params, evidence=_evidence(h)))

    idx = 0
    for h in hyps:
        area = AREA_PREFIX.get(h.area, "p")
        if h.kind in ("unguarded_authority_write", "reinitializable_initializer"):
            for var in h.variables:
                idx += 1
                add(f"{area}_authority_{var}_{idx}", f"authority variable '{var}' integrity under unauthorized callers",
                    PropertyKind.ACCESS_CONTROL, "authority_integrity", {"variable": var}, h)
        elif h.kind == "unguarded_selfdestruct":
            idx += 1
            add(f"{area}_no_unauth_selfdestruct_{idx}",
                "contract cannot be self-destructed / drained by unauthorized callers",
                PropertyKind.ACCOUNTING, "ether_outflow_bounded", {}, h)
        elif h.kind in ("unprivileged_ether_outflow",):
            idx += 1
            ledger = h.variables[0] if h.variables else None
            params = {"ledger": ledger} if ledger else {}
            add(f"{area}_ether_outflow_{idx}", "target ether cannot be drained beyond caller entitlement",
                PropertyKind.ACCOUNTING, "ether_outflow_bounded", params, h)
        elif h.kind == "constructor_only_variables":
            idx += 1
            add(f"{area}_constructor_only_{idx}", f"constructor-only variables {h.variables} stay constant",
                PropertyKind.STATE_TRANSITION, "constructor_only", {"variables": h.variables}, h)

    # Contract-shape properties independent of a specific hypothesis.
    for var in contract.authority_variables():
        sv = contract.var(var)
        if sv is None or not sv.observable or sv.is_mapping:
            continue
        idx += 1
        add(f"ac_authority_{var}_shape_{idx}", f"authority variable '{var}' integrity",
            PropertyKind.ACCESS_CONTROL, "authority_integrity", {"variable": var}, None)
    return props


def control_properties(contract: ContractFacts) -> list[Property]:
    """Benign properties expected to hold for a contract (used for control tasks)."""
    return synthesize(contract)
