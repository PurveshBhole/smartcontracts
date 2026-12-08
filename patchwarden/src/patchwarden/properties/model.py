"""Structured property specifications.

A property states *what must hold*, *under which assumptions*, *for which target*, *within
which bounds*, and *why it is justified* (evidence). Properties are compiled by
:mod:`patchwarden.properties.templates` into bounded call-sequence checks and by
:mod:`patchwarden.properties.harness` into Halmos/Foundry Solidity harnesses.

Property expressions use a small, validated DSL (see :mod:`patchwarden.properties.dsl`); there is
no unrestricted natural-language property synthesis in Phase 1.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from patchwarden.errors import PropertyError
from patchwarden.util.jsonio import read_json

PROPERTY_SCHEMA = "patchwarden.property/1"
PROPERTY_SET_SCHEMA = "patchwarden.property_set/1"


class PropertyKind(str, Enum):
    ACCESS_CONTROL = "access_control"
    ACCOUNTING = "accounting"
    STATE_TRANSITION = "state_transition"
    STATE_INVARIANT = "state_invariant"
    FUNCTION_CONTRACT = "function_contract"  # pre/postconditions
    ASSERTION = "assertion"  # user-provided Solidity assertion (DSL)


# template name -> kind it belongs to
TEMPLATES: dict[str, PropertyKind] = {
    "authority_integrity": PropertyKind.ACCESS_CONTROL,
    "ether_outflow_bounded": PropertyKind.ACCOUNTING,
    "write_once": PropertyKind.STATE_TRANSITION,
    "constructor_only": PropertyKind.STATE_TRANSITION,
    "allowed_transitions": PropertyKind.STATE_TRANSITION,
    "invariant": PropertyKind.STATE_INVARIANT,
    "pre_post": PropertyKind.FUNCTION_CONTRACT,
    "assertion": PropertyKind.ASSERTION,
    # Phase 2 inference / relational (metamorphic) templates
    "single_use": PropertyKind.STATE_TRANSITION,
    "step_transitions": PropertyKind.STATE_TRANSITION,
    "terminal_absorbing": PropertyKind.STATE_TRANSITION,
    "idempotent": PropertyKind.FUNCTION_CONTRACT,
    "ledger_credit": PropertyKind.ACCOUNTING,
    "account_isolation": PropertyKind.ACCOUNTING,
    "equivalent_operations": PropertyKind.ACCOUNTING,
    # Phase 3 arithmetic / asset-conservation templates
    "no_wraparound": PropertyKind.FUNCTION_CONTRACT,
    "transfer_conservation": PropertyKind.ACCOUNTING,
}
# Relational templates whose relation is defined over an explicit call sequence.
SEQUENCE_TEMPLATES = {"single_use": 2, "idempotent": 2, "ledger_credit": 1, "equivalent_operations": 2,
                     "no_wraparound": 2, "transfer_conservation": 1}


class EvidenceSource(str, Enum):
    USER = "user"  # written by a person in a property file
    STATIC_ANALYSIS = "static_analysis"  # template instantiated from Slither facts
    DATASET_GUIDANCE = "dataset_guidance"  # derived from a guided-mode finding (still unverified)


class RequirementBasis(str, Enum):
    """What the property's author *claims* the requirement rests on (origin-side metadata).

    Phase 2: the claimed basis no longer decides whether a requirement is established. A
    user-supplied property is *unreviewed* until explicit validation evidence is attached (see
    :class:`Validation`); only an independently established requirement can turn a confirmed
    violation into a confirmed security finding.
    """

    INFERRED_FROM_CODE = "inferred_from_code"
    USER_SPECIFIED = "user_specified"
    EXTERNAL_SPECIFICATION = "external_specification"
    DATASET_LABEL = "dataset_label"


_ALLOWED_BASES = {
    EvidenceSource.STATIC_ANALYSIS: {RequirementBasis.INFERRED_FROM_CODE},
    EvidenceSource.DATASET_GUIDANCE: {RequirementBasis.DATASET_LABEL},
    EvidenceSource.USER: {RequirementBasis.USER_SPECIFIED, RequirementBasis.EXTERNAL_SPECIFICATION},
}
_DEFAULT_BASIS = {
    EvidenceSource.STATIC_ANALYSIS: RequirementBasis.INFERRED_FROM_CODE,
    EvidenceSource.DATASET_GUIDANCE: RequirementBasis.DATASET_LABEL,
    EvidenceSource.USER: RequirementBasis.USER_SPECIFIED,
}


class PropertyOrigin(str, Enum):
    """Who proposed the property (independent of whether it is a validated requirement)."""

    USER_SUPPLIED = "user_supplied"
    INFERRED_FROM_CODE = "inferred_from_code"
    DATASET_LABEL = "dataset_label"


_ORIGIN_OF_SOURCE = {
    EvidenceSource.USER: PropertyOrigin.USER_SUPPLIED,
    EvidenceSource.STATIC_ANALYSIS: PropertyOrigin.INFERRED_FROM_CODE,
    EvidenceSource.DATASET_GUIDANCE: PropertyOrigin.DATASET_LABEL,
}


class ValidationStatus(str, Enum):
    """Semantic validation status of the requirement a property encodes."""

    UNREVIEWED = "unreviewed"  # default for every origin, including user-supplied properties
    INDEPENDENTLY_ESTABLISHED = "independently_established"  # explicit validation evidence attached
    REJECTED = "rejected"  # reviewed and found not to be a requirement (e.g. intended behaviour)


class ValidationEvidenceKind(str, Enum):
    SPECIFICATION = "specification"  # protocol / standard specification section
    DESIGN_DOCUMENT = "design_document"  # documented intended design
    AUDIT_REQUIREMENT = "audit_requirement"  # requirement stated in an audit scope or report
    REVIEWER_ATTESTATION = "reviewer_attestation"  # a named reviewer's recorded judgement


# Human-facing validation statuses (values of ``requirement_status`` in every result).
UNREVIEWED = ValidationStatus.UNREVIEWED.value
INDEPENDENTLY_ESTABLISHED = ValidationStatus.INDEPENDENTLY_ESTABLISHED.value
REJECTED = ValidationStatus.REJECTED.value


class AttackerModel(str, Enum):
    """Phase 1 supports a single, explicit adversary model.

    EOA: the adversary controls externally owned accounts only (msg.sender == tx.origin), no
    adversary-deployed contract code exists, and calls to non-deployed addresses execute no code.
    Behaviour that depends on contract-mediated calls (re-entrancy, tx.origin confusion) is
    outside this model and is reported as UNKNOWN / out-of-scope rather than as safe.
    """

    EOA = "eoa"


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class Authorization(_M):
    """A caller is *authorized* if ANY authorization predicate holds in the pre-state."""

    kind: Literal["equals", "mapping_nonzero"]
    principal: Literal["msg.sender", "tx.origin"] = "msg.sender"
    variable: str


class Target(_M):
    contract: str
    # Entry-point signatures ("transfer(address,uint256)", "fallback") or "*" for all
    # state-mutating public/external functions including the fallback.
    functions: list[str] = Field(default_factory=lambda: ["*"])
    exclude_functions: list[str] = Field(default_factory=list)
    # Phase 2: check exactly this ordered call sequence (signatures, "fallback"/"receive") instead
    # of enumerating every sequence over ``functions``. Relational templates require it.
    sequence: list[str] | None = None

    @field_validator("sequence")
    @classmethod
    def _seq(cls, v: list[str] | None) -> list[str] | None:
        if v is not None and not 1 <= len(v) <= 4:
            raise ValueError("target.sequence must contain 1..4 calls")
        return v


class Deployment(_M):
    # ABI values for the constructor; tokens "@deployer", "@user1".."@user9" are allowed.
    constructor_args: list[Any] = Field(default_factory=list)
    value: str = "0"
    deployer: str | None = None


class SetupCall(_M):
    caller: str = "@deployer"
    function: str  # signature, or "fallback"
    args: list[Any] = Field(default_factory=list)
    value: str = "0"


class InitialState(_M):
    target_balance: str | None = None  # wei credited to the target after deployment (None = config default)
    setup_calls: list[SetupCall] = Field(default_factory=list)


class Assumptions(_M):
    attacker_model: AttackerModel = AttackerModel.EOA
    # Require each attacker caller to satisfy NONE of the authorization predicates (pre-state).
    caller_unauthorized: bool = True
    # Authorization predicates; empty = use the predicates found by static analysis.
    authorization: list[Authorization] = Field(default_factory=list)
    authorization_from_analysis: bool = True
    # "single": one attacker address for every transaction; "per_step": independent callers.
    callers: Literal["single", "per_step"] = "single"
    # Extra DSL assumptions over the pre-state, arguments and callers.
    extra: list[str] = Field(default_factory=list)
    # Phase 2: functional (non-adversarial) relations may let the deployer act as the caller.
    # Security properties keep the default (caller != deployer).
    caller_may_be_deployer: bool = False
    msg_value_max: str | None = None  # wei (None = config default)


class Bounds(_M):
    sequence_depth: int | None = None  # None = template/config default
    loop: int | None = None
    array_lengths: list[int] | None = None
    bytes_lengths: list[int] | None = None
    dynamic_array_length: int | None = None  # Phase 3: elements per dynamic-array argument (None = config)
    solver_timeout_assertion: str | None = None
    timeout_seconds: int | None = None
    max_sequences: int = 400

    @field_validator("sequence_depth")
    @classmethod
    def _depth(cls, v: int | None) -> int | None:
        if v is not None and not 1 <= v <= 4:
            raise ValueError("sequence_depth must be between 1 and 4 in Phase 1")
        return v


class NonVacuity(_M):
    """A cover query that is expected to be REACHABLE for the property to be meaningful."""

    id: str
    kind: Literal["assumptions_satisfiable", "function_reachable", "observer_live", "attacker_success",
                  "outflow_observable", "call_success", "observer_nondefault", "first_step_success",
                  "all_steps_success", "last_step_success", "sequence_executable", "custom"]
    description: str = ""
    required: bool = True
    condition: str | None = None  # DSL condition (custom covers), may use pre./post./s0.*
    caller_unauthorized: bool | None = None


class ValidationEvidence(_M):
    """One piece of explicit evidence that a property is (or is not) a real requirement."""

    kind: ValidationEvidenceKind
    reference: str  # where it can be checked: document + section, ticket, signed review record
    statement: str  # the requirement as stated by that source
    reviewer: str | None = None  # mandatory for reviewer_attestation
    date: str | None = None

    @model_validator(mode="after")
    def _complete(self) -> "ValidationEvidence":
        if not self.reference.strip() or not self.statement.strip():
            raise ValueError("validation evidence needs a non-empty reference and statement")
        if self.kind == ValidationEvidenceKind.REVIEWER_ATTESTATION and not (self.reviewer or "").strip():
            raise ValueError("reviewer_attestation evidence must name the reviewer")
        return self


class Validation(_M):
    status: ValidationStatus = ValidationStatus.UNREVIEWED
    evidence: list[ValidationEvidence] = Field(default_factory=list)
    reason: str | None = None  # why a requirement was rejected (or notes on a pending review)

    @model_validator(mode="after")
    def _status_needs_evidence(self) -> "Validation":
        if self.status == ValidationStatus.INDEPENDENTLY_ESTABLISHED and not self.evidence:
            raise ValueError("validation status 'independently_established' requires at least one explicit "
                             "validation evidence item (kind, reference, statement)")
        if self.status == ValidationStatus.REJECTED and not ((self.reason or "").strip() or self.evidence):
            raise ValueError("validation status 'rejected' requires a reason or evidence")
        return self


class Evidence(_M):
    source: EvidenceSource  # the property's origin
    justification: str
    details: dict[str, Any] = Field(default_factory=dict)
    # Defaults from ``source`` when omitted (static_analysis -> inferred_from_code, user ->
    # user_specified, dataset_guidance -> dataset_label); inconsistent combinations are rejected.
    requirement_basis: RequirementBasis | None = None
    # Citation for the claimed requirement (spec section, audit item, ticket). Mandatory for
    # external_specification. A citation alone does NOT establish the requirement.
    reference: str | None = None
    # Hypothesis ids (from static analysis) a property was instantiated from.
    derived_from_hypotheses: list[str] = Field(default_factory=list)
    # Semantic validation (Phase 2): unreviewed unless explicit evidence establishes/rejects it.
    validation: Validation = Field(default_factory=Validation)

    @model_validator(mode="after")
    def _basis_consistent(self) -> "Evidence":
        if self.requirement_basis is None:
            self.requirement_basis = _DEFAULT_BASIS[self.source]
        if self.requirement_basis not in _ALLOWED_BASES[self.source]:
            raise ValueError(
                f"evidence source {self.source.value!r} cannot have requirement_basis "
                f"{self.requirement_basis.value!r} (allowed: "
                f"{sorted(b.value for b in _ALLOWED_BASES[self.source])})")
        if self.requirement_basis == RequirementBasis.EXTERNAL_SPECIFICATION and not (self.reference or "").strip():
            raise ValueError("requirement_basis 'external_specification' requires a non-empty 'reference'")
        if self.derived_from_hypotheses and self.source != EvidenceSource.STATIC_ANALYSIS:
            raise ValueError("derived_from_hypotheses is only meaningful for static_analysis evidence")
        return self

    @property
    def origin(self) -> str:
        return _ORIGIN_OF_SOURCE[self.source].value

    @property
    def validation_status(self) -> str:
        return self.validation.status.value

    @property
    def established(self) -> bool:
        return self.validation.status == ValidationStatus.INDEPENDENTLY_ESTABLISHED

    @property
    def requirement_status(self) -> str:
        """Backward-compatible name for :attr:`validation_status`."""
        return self.validation_status

    def provenance_record(self) -> dict[str, Any]:
        """Machine-readable provenance carried into every result: origin and validation are
        separate axes."""
        return {
            "origin": self.origin,
            "validation_status": self.validation_status,
            "requirement_status": self.validation_status,
            "established": self.established,
            "validation_evidence": [e.model_dump(mode="json") for e in self.validation.evidence],
            "validation_reason": self.validation.reason,
            "requirement_basis": self.requirement_basis.value if self.requirement_basis else None,
            "evidence_source": self.source.value,
            "reference": self.reference,
            "derived_from_hypotheses": list(self.derived_from_hypotheses),
            "justification": self.justification,
        }


class Property(_M):
    schema_: str = Field(PROPERTY_SCHEMA, alias="schema")
    id: str
    title: str
    kind: PropertyKind
    template: str
    target: Target
    params: dict[str, Any] = Field(default_factory=dict)
    deployment: Deployment = Field(default_factory=Deployment)
    initial_state: InitialState = Field(default_factory=InitialState)
    assumptions: Assumptions = Field(default_factory=Assumptions)
    bounds: Bounds = Field(default_factory=Bounds)
    # Empty list = template defaults. Explicit entries override/extend them.
    non_vacuity: list[NonVacuity] = Field(default_factory=list)
    evidence: Evidence

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not v or len(v) > 120:
            raise ValueError("property id must be 1..120 characters")
        return v

    @model_validator(mode="after")
    def _template_matches_kind(self) -> "Property":
        if self.template not in TEMPLATES:
            raise ValueError(f"unknown template {self.template!r}; available: {sorted(TEMPLATES)}")
        if TEMPLATES[self.template] != self.kind:
            raise ValueError(f"template {self.template!r} belongs to kind {TEMPLATES[self.template].value!r}, "
                             f"not {self.kind.value!r}")
        required = {
            "authority_integrity": ["variable"],
            "write_once": ["variable"],
            "constructor_only": ["variables"],
            "allowed_transitions": ["variable", "allowed"],
            "invariant": ["invariant"],
            "pre_post": ["function"],
            "step_transitions": ["variable", "allowed"],
            "terminal_absorbing": ["variable", "terminal"],
            "idempotent": ["observe"],
            "ledger_credit": ["ledger"],
            "account_isolation": ["ledger", "victim"],
            "equivalent_operations": ["ledger"],
            "no_wraparound": ["variable", "direction"],
            "transfer_conservation": ["ledger", "recipient_param"],
        }.get(self.template, [])
        missing = [k for k in required if k not in self.params]
        if missing:
            raise ValueError(f"template {self.template!r} requires params {missing}")
        if self.template == "assertion" and not (self.params.get("assert") or self.params.get("assert_each_step")):
            raise ValueError("template 'assertion' requires params.assert and/or params.assert_each_step")
        n = SEQUENCE_TEMPLATES.get(self.template)
        if n is not None and (self.target.sequence is None or len(self.target.sequence) != n):
            raise ValueError(f"template {self.template!r} requires target.sequence with exactly {n} call(s)")
        if self.template == "equivalent_operations" and self.assumptions.callers != "per_step":
            raise ValueError("template 'equivalent_operations' compares two accounts: assumptions.callers must be "
                             "'per_step'")
        return self

    @property
    def requirement_status(self) -> str:
        """Validation status: ``unreviewed`` | ``independently_established`` | ``rejected``."""
        return self.evidence.requirement_status

    @property
    def origin(self) -> str:
        """``user_supplied`` | ``inferred_from_code`` | ``dataset_label``."""
        return self.evidence.origin


class PropertySet(_M):
    schema_: str = Field(PROPERTY_SET_SCHEMA, alias="schema")
    description: str = ""
    properties: list[Property]


def load_properties(path: str | Path) -> list[Property]:
    """Load a property file: a single property object or a property set."""
    data = read_json(path)
    try:
        if isinstance(data, dict) and "properties" in data:
            return PropertySet.model_validate(data).properties
        if isinstance(data, list):
            return [Property.model_validate(p) for p in data]
        return [Property.model_validate(data)]
    except Exception as exc:  # pydantic ValidationError -> uniform error type
        raise PropertyError(f"invalid property file {path}: {exc}") from exc


def dump_property(p: Property) -> dict:
    return p.model_dump(mode="json", by_alias=True, exclude_none=False)
