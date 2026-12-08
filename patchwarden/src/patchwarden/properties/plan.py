"""Intermediate representation produced by property templates and consumed by the harness
generator, the witness extractor and the replay backends.

Phase 1.1: a plan describes one *fixed call sequence* (a list of steps, each calling one entry
point) together with an explicit, deterministic environment schedule. The same plan drives the
symbolic harness, the Foundry replay and the Anvil replay, so all three execute identical
transactions in identical blocks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from patchwarden.properties.dsl import Observation

FALLBACK_SIG = "<fallback>"
RECEIVE_SIG = "<receive>"


@dataclass
class AllowedFunction:
    signature: str  # canonical, e.g. "changeOwner(address)"; "<fallback>" / "<receive>" for specials
    name: str
    param_types: list[str]
    selector: str  # "0x...." for functions; "" for fallback/receive
    payable: bool = False
    kind: str = "function"  # function | fallback | receive
    param_names: list[str] = field(default_factory=list)
    # Calldata used for fallback/receive steps (hex without 0x; "" = empty calldata).
    raw_calldata: str = ""

    @property
    def is_special(self) -> bool:
        return self.kind != "function"


@dataclass
class StepPlan:
    """One transaction of the sequence."""

    index: int
    function: AllowedFunction | None  # None => symbolic calldata (legacy, not replayable)
    caller_local: str  # "caller" (single adversary) or "caller<i>"
    value_local: str | None  # "val<i>" when the step's function is payable, else None (0 wei)
    arg_locals: list[str]  # "s<i>arg<j>"
    block_number: int
    block_timestamp: int


@dataclass
class EnvironmentPlan:
    """Deterministic block schedule shared by every backend.

    Transaction index 0 is the deployment, 1..K the setup calls, K+1.. the sequence steps. Each
    transaction is mined in its own block: ``block = block_number + index`` and
    ``timestamp = block_timestamp + index * block_interval``.
    """

    chain_id: int
    block_number: int
    block_timestamp: int
    block_interval: int
    caller_balance: int  # wei credited to each adversary account before its first transaction

    def block_of(self, tx_index: int) -> tuple[int, int]:
        return self.block_number + tx_index, self.block_timestamp + tx_index * self.block_interval

    def as_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class ConcreteCall:
    """A setup transaction, rendered both as Solidity and (when possible) as concrete values so
    an independent backend (Anvil) can send the identical transaction."""

    index: int  # transaction index in the environment schedule
    caller_sol: str
    caller_addr: int | None
    function: AllowedFunction | None  # None => fallback/empty calldata
    args_sol: list[str]
    args_values: list[Any] | None
    calldata_hex: str | None  # full calldata (selector + args) when concrete
    value: int
    block_number: int
    block_timestamp: int

    def as_dict(self) -> dict:
        return {
            "index": self.index, "caller": self.caller_sol,
            "caller_addr": None if self.caller_addr is None else "0x" + f"{self.caller_addr:040x}",
            "function": self.function.signature if self.function else FALLBACK_SIG,
            "args": self.args_sol, "calldata": None if self.calldata_hex is None else "0x" + self.calldata_hex,
            "value": str(self.value), "block_number": self.block_number, "block_timestamp": self.block_timestamp,
        }


@dataclass
class Cover:
    id: str
    condition_sol: str  # Solidity bool expression expected to be REACHABLE
    required: bool
    description: str
    observations: list[Observation] = field(default_factory=list)
    # "all": keep every property assumption; "none": drop property assumptions (environment
    # assumptions are always kept), e.g. to prove the exercised function is reachable by *some*
    # caller, guarding against a broken harness/selector.
    assumptions_mode: str = "all"


@dataclass
class CheckPlan:
    """A fully-resolved, bounded property check for one call sequence."""

    property_id: str
    title: str
    kind: str
    template: str
    contract: str
    deploy_contract: str
    # "fixed_sequence" (replayable: every step has a known function and named symbolic args) or
    # "symbolic_any" (legacy: symbolic calldata per step; witnesses are not reconstructable).
    strategy: str
    allowed_functions: list[AllowedFunction]
    steps: list[StepPlan]
    callers_mode: str  # "single" | "per_step"
    msg_value_max: str
    # Environment assumptions (adversary/environment model) — always emitted.
    env_assumptions_sol: list[str]
    # Property assumptions over the pre-state, callers and arguments.
    assumptions_sol: list[str]
    # Assumptions evaluated after the sequence (e.g. "the call succeeded" for pre/post).
    post_assumptions_sol: list[str]
    observations: list[Observation]
    assertion_sol: str
    covers: list[Cover]
    # Bounds
    loop: int
    array_lengths: list[int]
    bytes_lengths: list[int]
    solver_timeout_assertion: str
    timeout_seconds: int
    # Environment and deployment
    env: EnvironmentPlan
    initial_target_balance: str
    deployer: str
    deployer_addr: int | None
    constructor_args_sol: list[str]
    constructor_args_values: list[Any] | None
    constructor_calldata_hex: str | None  # ABI-encoded constructor args (no bytecode) when concrete
    constructor_value: str
    setup_calls: list[ConcreteCall] = field(default_factory=list)
    # Coverage / modelling information used by classification.
    excluded_entry_points: list[dict] = field(default_factory=list)
    unmodeled_behaviours: list[str] = field(default_factory=list)
    environment_dependencies: list[str] = field(default_factory=list)
    input_locals: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    # Phase 3: dynamic-array parameters (T[] of elementary T) are modelled with exactly this many
    # symbolic elements (a recorded bound).
    dynamic_array_length: int = 2

    @property
    def supported(self) -> bool:
        return not self.unsupported

    @property
    def sequence_depth(self) -> int:
        return len(self.steps)

    @property
    def sequence_signature(self) -> list[str]:
        return [s.function.signature if s.function else "<symbolic>" for s in self.steps]

    @property
    def fixed_function(self) -> AllowedFunction | None:
        """Backward-compatible accessor: the function of a single-step plan."""
        if len(self.steps) == 1:
            return self.steps[0].function
        return None

    @property
    def caller_locals(self) -> list[str]:
        seen: list[str] = []
        for s in self.steps:
            if s.caller_local not in seen:
                seen.append(s.caller_local)
        return seen or ["caller"]

    @property
    def uses_probe(self) -> bool:
        return any("probe" in o.text for o in self.observations) or any(
            "probe" in a for a in self.assumptions_sol)


@dataclass
class SequenceEnumeration:
    """All call sequences a property must be checked on, and why coverage may be incomplete."""

    depth: int
    entry_points: list[AllowedFunction]
    sequences: list[list[AllowedFunction]]
    excluded_entry_points: list[dict]
    truncated: bool
    total_possible: int
    max_sequences: int
    restricted_to: list[str] | None = None  # user-declared function subset (a declared bound)
