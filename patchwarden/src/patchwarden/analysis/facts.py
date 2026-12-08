"""Typed analysis facts shared by hypothesis rules, property templates and harness generation.

Facts are produced by :mod:`patchwarden.analysis.slither_runner` and serialised into
``analysis.json``; downstream stages re-load them with :func:`ContractFacts.from_dict` so that
detection can run from a saved analysis without re-running Slither.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class StateVar:
    name: str
    type: str  # Solidity type string as reported by Slither (e.g. "mapping(address => uint256)")
    visibility: str
    slot: int | None
    offset: int | None
    size_bytes: int | None
    declared_in: str
    constant: bool = False
    immutable: bool = False
    # ABI-level value type of the (innermost) stored value, if it is an elementary value type
    # (contract types -> address, enums -> uint8). None = not observable in Phase 1.
    value_abi: str | None = None
    # Key types for (nested) mappings, outermost first.
    key_abis: list[str] = field(default_factory=list)
    # Member names if the variable is an enum (index = stored value).
    enum_values: list[str] = field(default_factory=list)

    @property
    def is_mapping(self) -> bool:
        return self.type.startswith("mapping(")

    @property
    def observable(self) -> bool:
        """Can the harness read this variable from storage? (slot known, value type elementary,
        every mapping key type elementary; ``all([])`` is True for scalars)."""
        if self.slot is None or self.value_abi is None:
            return False
        return all(self.key_abis)


@dataclass
class AuthPredicate:
    """An authorization check found in a condition guarding a function.

    kind: ``equals``          principal == <state var> (address)
          ``mapping_nonzero`` <mapping>[principal] != 0 / true (address- or bool-valued mapping)
    principal: ``msg.sender`` or ``tx.origin``
    """

    kind: str
    principal: str
    variable: str
    via: str  # "function" | "modifier:<name>" | "internal:<name>"
    expression: str
    lines: list[int] = field(default_factory=list)


@dataclass
class ExternalCall:
    kind: str  # call | delegatecall | callcode | staticcall | transfer | send | high_level
    destination: str
    destination_kind: str  # constant | msg.sender | parameter | storage | this | other
    forwards_all_gas: bool
    sends_value: bool
    expression: str
    lines: list[int] = field(default_factory=list)


@dataclass
class Param:
    name: str
    type: str  # canonical ABI type


@dataclass
class FunctionFacts:
    name: str
    signature: str  # canonical, e.g. "transfer(address,uint256)"; "" for fallback/receive
    selector: str | None
    visibility: str
    state_mutability: str  # pure | view | payable | nonpayable
    is_constructor: bool
    is_fallback: bool
    is_receive: bool
    is_entry_point: bool
    modifiers: list[str]
    params: list[Param]
    abi_supported: bool
    state_reads: list[str]
    state_writes: list[str]
    direct_state_writes: list[str]
    internal_calls: list[str]
    external_calls: list[ExternalCall]
    sends_eth: bool
    selfdestruct: bool
    authorization: list[AuthPredicate]
    ledger_checks: list[dict]
    conditions_read_vars: list[str]
    lines: list[int]
    unsupported_reasons: list[str] = field(default_factory=list)
    cfg: dict | None = None
    # Block/transaction environment read transitively (e.g. "block.timestamp", "block.coinbase",
    # "blockhash", "gasleft", "tx.gasprice"). Used to flag environment dependencies.
    env_reads: list[str] = field(default_factory=list)
    # Phase 2 (patchwarden.analysis.effects): storage writes with key/value provenance, and storage
    # comparisons inside require/assert guards.
    write_effects: list[dict] = field(default_factory=list)
    guard_comparisons: list[dict] = field(default_factory=list)

    @property
    def payable(self) -> bool:
        return self.state_mutability == "payable"

    @property
    def is_view(self) -> bool:
        return self.state_mutability in ("view", "pure")

    @property
    def guarded(self) -> bool:
        return any(p.kind in ("equals", "mapping_nonzero") for p in self.authorization)


@dataclass
class ContractFacts:
    name: str
    kind: str  # contract | library | interface | abstract
    file: str
    lines: list[int]
    inheritance: list[str]
    state_vars: list[StateVar]
    functions: list[FunctionFacts]
    deployable: bool
    constructor_params: list[Param]
    constructor_payable: bool
    solc_version: str | None = None
    # Authority predicates found anywhere in the contract (every function body and every modifier
    # DEFINITION, including modifiers not applied to any state-mutating function). This lets the
    # detector recognise a variable such as `owner` as security-relevant even when the guard that
    # would use it is missing/commented out (the SmartBugs access-control bug pattern).
    authority_candidates: list[AuthPredicate] = field(default_factory=list)

    # ---- helpers --------------------------------------------------------------------
    def var(self, name: str) -> StateVar | None:
        return next((v for v in self.state_vars if v.name == name), None)

    def entry_points(self) -> list[FunctionFacts]:
        return [f for f in self.functions if f.is_entry_point and not f.is_constructor]

    def mutating_entry_points(self, include_view_for_legacy: bool = True) -> list[FunctionFacts]:
        """Entry points that may change state. For solc < 0.5, ``view``/``constant`` is not
        enforced by the EVM (no STATICCALL), so view functions that Slither sees writing state
        are kept."""
        out = []
        for f in self.entry_points():
            if not f.is_view:
                out.append(f)
            elif include_view_for_legacy and (f.state_writes or f.sends_eth or f.selfdestruct):
                out.append(f)
        return out

    def authority_predicates(self) -> list[AuthPredicate]:
        seen = {}
        for p in self.authority_candidates:
            if p.kind in ("equals", "mapping_nonzero"):
                seen.setdefault((p.kind, p.principal, p.variable), p)
        for f in self.functions:
            for p in f.authorization:
                if p.kind in ("equals", "mapping_nonzero"):
                    seen.setdefault((p.kind, p.principal, p.variable), p)
        return list(seen.values())

    def authority_variables(self) -> list[str]:
        return sorted({p.variable for p in self.authority_predicates()})

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "ContractFacts":
        d = dict(d)
        d["state_vars"] = [StateVar(**v) for v in d.get("state_vars", [])]
        d["constructor_params"] = [Param(**p) for p in d.get("constructor_params", [])]
        d["authority_candidates"] = [AuthPredicate(**a) for a in d.get("authority_candidates", [])]
        funcs = []
        for f in d.get("functions", []):
            f = dict(f)
            f["params"] = [Param(**p) for p in f.get("params", [])]
            f["external_calls"] = [ExternalCall(**c) for c in f.get("external_calls", [])]
            f["authorization"] = [AuthPredicate(**a) for a in f.get("authorization", [])]
            funcs.append(FunctionFacts(**f))
        d["functions"] = funcs
        return ContractFacts(**d)
