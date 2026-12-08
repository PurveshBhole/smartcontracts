"""Issue 5 regressions (updated for Phase 2): properties distinguish their origin (user, inferred,
dataset label) from their semantic validation status, and findings carry both. Since Phase 2 a
user-supplied property is *unreviewed* until explicit validation evidence is attached."""

import pytest

from patchwarden.analysis.hypotheses import derive
from patchwarden.pipeline import (
    FINDING_INFERRED,
    FINDING_LABEL,
    FINDING_SECURITY,
    FINDING_UNCONFIRMED,
    FINDING_UNREVIEWED_USER,
    classify_findings,
)
from patchwarden.properties.model import (
    INDEPENDENTLY_ESTABLISHED,
    UNREVIEWED,
    Evidence,
    RequirementBasis,
)

VALIDATED = {"status": "independently_established",
             "evidence": [{"kind": "specification", "reference": "SPEC §3.1", "statement": "only the owner may ..."}]}
from patchwarden.properties.synthesize import synthesize

from tests.unit.factories import authority_property, contract, fn


def test_defaults_follow_source():
    assert Evidence(source="static_analysis", justification="x").requirement_basis == RequirementBasis.INFERRED_FROM_CODE
    # origin follows the source; validation is unreviewed for every origin (Phase 2)
    assert [Evidence(source=s, justification="x").origin for s in ("user", "dataset_guidance", "static_analysis")] == [
        "user_supplied", "dataset_label", "inferred_from_code"]
    for s in ("user", "dataset_guidance", "static_analysis"):
        assert Evidence(source=s, justification="x").requirement_status == UNREVIEWED


def test_inferred_property_cannot_claim_to_be_established():
    with pytest.raises(Exception):
        Evidence(source="static_analysis", justification="x", requirement_basis="user_specified")
    with pytest.raises(Exception):
        Evidence(source="dataset_guidance", justification="x", requirement_basis="external_specification",
                 reference="spec")


def test_external_specification_requires_reference():
    with pytest.raises(Exception):
        Evidence(source="user", justification="x", requirement_basis="external_specification")
    ev = Evidence(source="user", justification="x", requirement_basis="external_specification", reference="SPEC §3.1")
    # a citation alone does not establish the requirement (Phase 2)
    assert ev.requirement_status == UNREVIEWED and ev.provenance_record()["established"] is False
    ev2 = Evidence(source="user", justification="x", requirement_basis="external_specification",
                   reference="SPEC §3.1", validation=VALIDATED)
    assert ev2.requirement_status == INDEPENDENTLY_ESTABLISHED and ev2.provenance_record()["established"] is True


def test_hypothesis_links_only_for_static_analysis():
    with pytest.raises(Exception):
        Evidence(source="user", justification="x", derived_from_hypotheses=["H001"])


def test_synthesized_properties_are_inferred_hypotheses_with_their_origin():
    c = contract([fn("setOwner", [("o", "address")], writes=["owner"]),
                  fn("guarded", writes=[])], auth_vars=["owner"])
    props = synthesize(c, derive(c))
    assert props
    for p in props:
        assert p.origin == "inferred_from_code" and p.requirement_status == UNREVIEWED
        assert p.evidence.justification.startswith("Inferred from code")
    hyp_linked = [p for p in props if p.evidence.derived_from_hypotheses]
    assert hyp_linked and all(h.startswith("H") for p in hyp_linked for h in p.evidence.derived_from_hypotheses)


def test_user_property_is_unreviewed_without_validation_evidence():
    assert authority_property().requirement_status == UNREVIEWED
    assert authority_property().origin == "user_supplied"


def test_findings_keep_origin_and_validation_apart():
    def req(origin, status=UNREVIEWED, evidence=()):
        return {"origin": origin, "validation_status": status, "validation_evidence": list(evidence)}
    ev = [{"kind": "specification", "reference": "SPEC", "statement": "x"}]
    results = [{"property_id": "est", "requirement": req("user_supplied", INDEPENDENTLY_ESTABLISHED, ev)},
               {"property_id": "usr", "requirement": req("user_supplied")},
               {"property_id": "inf", "requirement": req("inferred_from_code")},
               {"property_id": "lab", "requirement": req("dataset_label")},
               {"property_id": "unc", "requirement": req("user_supplied", INDEPENDENTLY_ESTABLISHED, ev)}]
    ok = {"confirmation": {"status": "CONFIRMED"}}
    replays = [{"property_id": "est", **ok}, {"property_id": "usr", **ok}, {"property_id": "inf", **ok},
               {"property_id": "lab", **ok}, {"property_id": "unc", "confirmation": {"status": "UNCONFIRMED"}}]
    f = {x["property_id"]: x for x in classify_findings(results, replays)}
    assert f["est"]["finding_class"] == FINDING_SECURITY and f["est"]["is_security_finding"]
    assert f["usr"]["finding_class"] == FINDING_UNREVIEWED_USER and not f["usr"]["is_security_finding"]
    assert f["inf"]["finding_class"] == FINDING_INFERRED and not f["inf"]["is_security_finding"]
    assert f["lab"]["finding_class"] == FINDING_LABEL and not f["lab"]["is_security_finding"]
    assert f["unc"]["finding_class"] == FINDING_UNCONFIRMED and not f["unc"]["is_security_finding"]


def test_violation_without_replayable_witness_is_an_unconfirmed_finding():
    """A VIOLATED check whose witness could not be extracted is reported as an unconfirmed
    counterexample instead of disappearing from the findings."""
    from patchwarden.pipeline import unreplayable_record

    results = [{"property_id": "est", "requirement": {"origin": "user_supplied", "validation_status": "independently_established",
                                                       "validation_evidence": [{"kind": "specification"}]}}]
    sc = {"check_id": "est__q4", "sequence": ["deposit()", "claimOwnership(address)"],
          "classification": {"status": "VIOLATED", "witness_error": "failed to ABI-encode"}}
    rec = unreplayable_record("est", sc, "no replayable witness: failed to ABI-encode")
    assert rec["confirmation"]["status"] == "UNCONFIRMED" and rec["foundry_replay"] is None
    (f,) = classify_findings(results, [rec])
    assert f["finding_class"] == FINDING_UNCONFIRMED and f["is_security_finding"] is False
    assert f["sequence"] == sc["sequence"]
