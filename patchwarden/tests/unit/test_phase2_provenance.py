"""Phase 2, task 1: property origin is separate from semantic validation status, and a replayed
violation is a confirmed security finding only with explicit validation evidence."""

import pytest

from patchwarden.pipeline import (
    FINDING_INFERRED,
    FINDING_REJECTED,
    FINDING_SECURITY,
    FINDING_UNCONFIRMED,
    FINDING_UNREVIEWED_USER,
    finding_class,
)
from patchwarden.properties.model import Evidence, Validation

SPEC = {"kind": "specification", "reference": "Vault spec v2 §4.1", "statement": "only the owner may sweep"}


def test_user_supplied_property_is_not_automatically_established():
    ev = Evidence(source="user", justification="operator wrote it", requirement_basis="user_specified")
    rec = ev.provenance_record()
    assert rec["origin"] == "user_supplied" and rec["validation_status"] == "unreviewed"
    assert rec["established"] is False
    assert finding_class(True, rec) == FINDING_UNREVIEWED_USER


def test_established_requires_explicit_evidence():
    with pytest.raises(Exception):
        Validation(status="independently_established")
    with pytest.raises(Exception):  # evidence must say where and what
        Validation(status="independently_established", evidence=[{"kind": "specification", "reference": " ",
                                                                    "statement": "x"}])
    with pytest.raises(Exception):  # an attestation must name its reviewer
        Validation(status="independently_established",
                   evidence=[{"kind": "reviewer_attestation", "reference": "review-12", "statement": "x"}])
    v = Validation(status="independently_established", evidence=[SPEC])
    assert v.evidence[0].reference == "Vault spec v2 §4.1"


def test_rejected_requires_reason_or_evidence():
    with pytest.raises(Exception):
        Validation(status="rejected")
    assert Validation(status="rejected", reason="anyone may restart a closed round by design").status.value == "rejected"


def test_validation_not_origin_decides_security_findings():
    inferred_reviewed = Evidence(source="static_analysis", justification="inferred",
                                 validation={"status": "independently_established", "evidence": [SPEC]})
    assert inferred_reviewed.origin == "inferred_from_code"
    assert finding_class(True, inferred_reviewed.provenance_record()) == FINDING_SECURITY
    user_rejected = Evidence(source="user", justification="x",
                             validation={"status": "rejected", "reason": "intended behaviour"})
    assert finding_class(True, user_rejected.provenance_record()) == FINDING_REJECTED
    inferred = Evidence(source="static_analysis", justification="inferred").provenance_record()
    assert finding_class(True, inferred) == FINDING_INFERRED


def test_unconfirmed_is_never_a_finding_even_if_established():
    rec = Evidence(source="user", justification="x",
                   validation={"status": "independently_established", "evidence": [SPEC]}).provenance_record()
    assert finding_class(False, rec) == FINDING_UNCONFIRMED


def test_status_without_evidence_in_record_is_not_trusted():
    """A hand-edited result claiming establishment without evidence is not a security finding."""
    forged = {"origin": "user_supplied", "validation_status": "independently_established", "validation_evidence": []}
    assert finding_class(True, forged) == FINDING_UNREVIEWED_USER
