"""Deterministic vulnerability hypotheses derived from static facts.

A hypothesis is *not* a finding: it is a code-derived reason to check a property. Every
hypothesis names the property families that could confirm or refute it. Only a VIOLATED
property with a confirmed concrete replay becomes a confirmed finding.

Phase-1 focus areas:
  * access_control     — authority variables writable without authorization, unguarded
                         privileged operations, tx.origin authorization, untrusted delegatecall
  * accounting         — ether outflow from unprivileged entry points, ledger variables,
                         unchecked ledger arithmetic on pre-0.8 compilers
  * state_transition   — re-initialisable initialisers, constructor-only variables
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from patchwarden.analysis.facts import ContractFacts, FunctionFacts
from patchwarden.toolchain.pragma import Version

INIT_NAME_PREFIXES = ("init", "initialize", "initialise", "setup", "set_up", "configure")


@dataclass
class Hypothesis:
    id: str
    area: str
    kind: str
    contract: str
    functions: list[str]
    variables: list[str]
    rationale: str
    evidence: list[dict] = field(default_factory=list)
    property_families: list[str] = field(default_factory=list)
    status: str = "HYPOTHESIS"

    def to_dict(self) -> dict:
        return asdict(self)


def _fname(f: FunctionFacts) -> str:
    if f.is_fallback:
        return "fallback()"
    if f.is_receive:
        return "receive()"
    return f.signature or f.name


def ledger_variables(c: ContractFacts) -> list[str]:
    """address-keyed integer mappings credited in payable functions (deposit ledgers) or used
    as per-caller balance checks."""
    out = set()
    for v in c.state_vars:
        if not (v.is_mapping and v.type.startswith("mapping(address =>")):
            continue
        value_t = v.type.split("=>", 1)[1].strip().rstrip(")").strip()
        if not (value_t.startswith("uint") or value_t.startswith("int")):
            continue
        for f in c.functions:
            if v.name in f.state_writes and f.payable:
                out.add(v.name)
            if any(lc["variable"] == v.name for lc in f.ledger_checks):
                out.add(v.name)
    return sorted(out)


def constructor_only_variables(c: ContractFacts) -> list[str]:
    written_by_ctor = set()
    written_elsewhere = set()
    for f in c.functions:
        (written_by_ctor if f.is_constructor else written_elsewhere).update(f.state_writes)
    return sorted(v.name for v in c.state_vars
                  if v.slot is not None and v.name in written_by_ctor and v.name not in written_elsewhere)


def derive(c: ContractFacts) -> list[Hypothesis]:
    hyps: list[Hypothesis] = []
    n = 0

    def add(**kw) -> None:
        nonlocal n
        n += 1
        hyps.append(Hypothesis(id=f"H{n:03d}", contract=c.name, **kw))

    authority = set(c.authority_variables())
    ledgers = ledger_variables(c)
    legacy = False
    if c.solc_version:
        try:
            legacy = Version.parse(c.solc_version) < Version(0, 8, 0)
        except ValueError:
            legacy = False

    for f in c.mutating_entry_points():
        name = _fname(f)
        # --- access control -----------------------------------------------------------
        unguarded_writes = sorted(set(f.state_writes) & authority) if not f.guarded else []
        if unguarded_writes:
            guard_on_self = set(unguarded_writes) & set(f.conditions_read_vars)
            add(area="access_control", kind="unguarded_authority_write", functions=[name],
                variables=unguarded_writes,
                rationale=f"{name} writes authority variable(s) {unguarded_writes} (used in msg.sender/tx.origin "
                          f"checks elsewhere) without any authorization check of its own"
                          + (f"; it does read {sorted(guard_on_self)} in a condition" if guard_on_self else ""),
                evidence=[{"authority_predicates": [asdict(p) for p in c.authority_predicates()]},
                          {"function_lines": f.lines}],
                property_families=["access_control.authority_integrity"])
            lowered = f.name.lower()
            if lowered == c.name.lower() or lowered.startswith(INIT_NAME_PREFIXES):
                add(area="state_transition", kind="reinitializable_initializer", functions=[name],
                    variables=unguarded_writes,
                    rationale=f"{name} looks like an initializer/constructor (name) but is a public function "
                              "that can be called after deployment"
                              + ("" if guard_on_self else " and has no guard on the variables it initializes"),
                    evidence=[{"function_lines": f.lines, "conditions_read_vars": f.conditions_read_vars}],
                    property_families=["access_control.authority_integrity", "state_transition.write_once"])
        if f.selfdestruct and not f.guarded:
            add(area="access_control", kind="unguarded_selfdestruct", functions=[name], variables=[],
                rationale=f"{name} can self-destruct the contract without an authorization check",
                evidence=[{"function_lines": f.lines}],
                property_families=["accounting.ether_outflow_bounded"])
        if f.sends_eth and not f.guarded:
            checks = [lc for lc in f.ledger_checks if lc["principal"] == "msg.sender"]
            add(area="accounting", kind="unprivileged_ether_outflow", functions=[name],
                variables=sorted({lc["variable"] for lc in checks}),
                rationale=f"{name} can send ether and has no authorization check"
                          + (f"; amount is checked against ledger(s) {sorted({lc['variable'] for lc in checks})}"
                             if checks else "; no per-caller ledger check was found"),
                evidence=[{"external_calls": [asdict(e) for e in f.external_calls if e.sends_value]},
                          {"ledger_checks": checks}],
                property_families=["accounting.ether_outflow_bounded"])
        for p in f.authorization:
            if p.principal == "tx.origin":
                add(area="access_control", kind="tx_origin_authorization", functions=[name], variables=[p.variable],
                    rationale=f"{name} authorizes with tx.origin == {p.variable} (SWC-115). For direct calls from "
                              "EOAs this behaves like msg.sender; the risk only materialises for contract-mediated "
                              "calls, which are outside the Phase 1 EOA adversary model",
                    evidence=[asdict(p)],
                    property_families=["out_of_scope_phase1"])
        for ec in f.external_calls:
            if ec.kind in ("delegatecall", "callcode") and ec.destination_kind not in ("constant", "this"):
                add(area="access_control", kind="untrusted_delegatecall", functions=[name], variables=[],
                    rationale=f"{name} performs {ec.kind} to a {ec.destination_kind}-controlled address; callee code "
                              "runs with this contract's storage",
                    evidence=[asdict(ec)],
                    property_families=["state_transition.constructor_only", "access_control.authority_integrity"])
            elif ec.forwards_all_gas and ec.kind in ("call", "high_level") and ec.destination_kind in ("parameter", "msg.sender", "other"):
                add(area="accounting", kind="external_call_to_untrusted_address", functions=[name], variables=[],
                    rationale=f"{name} makes a gas-forwarding {ec.kind} to a {ec.destination_kind}-derived address; "
                              "callee code (re-entrancy) is outside the EOA attacker model",
                    evidence=[asdict(ec)],
                    property_families=["accounting.ether_outflow_bounded"])
    if ledgers:
        add(area="accounting", kind="ledger_variables", functions=[], variables=ledgers,
            rationale=f"address-keyed integer mapping(s) {ledgers} act as per-user ledgers",
            evidence=[], property_families=["accounting.ether_outflow_bounded"])
        if legacy:
            add(area="accounting", kind="unchecked_ledger_arithmetic", functions=[], variables=ledgers,
                rationale=f"compiler {c.solc_version} has no checked arithmetic; ledger updates may wrap",
                evidence=[], property_families=["accounting.ether_outflow_bounded"])
    ctor_only = constructor_only_variables(c)
    if ctor_only:
        add(area="state_transition", kind="constructor_only_variables", functions=[], variables=ctor_only,
            rationale=f"{ctor_only} are written only by the constructor; any later change is unexpected",
            evidence=[], property_families=["state_transition.constructor_only"])
    return hyps
