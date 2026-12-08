"""Phase 5, Task 2: independent property verification (pure parts): obligation reconstruction from the original
evidence, the outcome classes (complete / bounded / violated / incomplete / unsupported) and the verifier's own diff."""

from __future__ import annotations

from patchwarden.verification import sources as S
from patchwarden.verification.obligations import BOUNDED, COMPLETE, INCOMPLETE, UNSUPPORTED_OUTCOME, VIOLATED
from patchwarden.verification.properties import classify_result, reconstruct
from tests.unit.phase4_fixtures import OWNED_VAULT, owned_vault_facts, owned_vault_task


def sc(status, reason="", covers=None, main="PASS"):
    return {"sequence": ["f()"], "classification": {"status": status, "reason": reason, "main_exitcode_name": main,
                                                    "covers": covers or []}}


def res(status, checks, **kw):
    return {"status": status, "sequence_checks": checks, "coverage": {"sequences_required": len(checks),
                                                                     "excluded_entry_points": [], "truncated": False},
            **kw}


def ref(c1=True, c2=True, c3=True, eff=1):
    return {"refined_status": "UNKNOWN", "effective_depth": eff, "requested_depth": 2,
            "conditions": [{"id": "C1_coverage_complete", "holds": c1}, {"id": "C2_only_vacuity", "holds": c2},
                           {"id": "C3_per_function_reachability", "holds": c3}]}


def test_outcome_classes_are_kept_apart():
    assert classify_result(res("PROVED_BOUNDED", [sc("PROVED_BOUNDED")]), ref(), [])[0] == COMPLETE
    assert classify_result(res("PROVED_BOUNDED", [sc("PROVED_BOUNDED")]), ref(), ["f() is payable"])[0] == BOUNDED
    assert classify_result(res("VIOLATED", [sc("VIOLATED")]), ref(), [])[0] == VIOLATED
    o, why, det = classify_result(res("UNKNOWN", [sc("UNKNOWN")]), ref(eff=0), [])
    assert o == BOUNDED and "refinement R1" in why and det["effective_depth"] == 0
    assert classify_result(res("UNKNOWN", [sc("UNKNOWN", "solver timeout")]), ref(c2=False), [])[0] == INCOMPLETE


def test_timeouts_and_missing_reachability_are_not_a_proof():
    o, why, _ = classify_result(res("UNKNOWN", [sc("UNKNOWN", "solver timeout/unknown; exploration incomplete")]),
                                ref(c1=True, c2=False, c3=True), [])
    assert o == INCOMPLETE and "not a proof" in why
    # vacuity without per-function reachability evidence (C3 fails): not a proof
    o, _, _ = classify_result(res("UNKNOWN", [sc("UNKNOWN", "required non-vacuity cover(s) not satisfied")]),
                              ref(c3=False), [])
    assert o == INCOMPLETE


def test_unsupported_and_coverage_gaps():
    assert classify_result(res("UNKNOWN", [], unsupported=["mapping key type"]), ref(), [])[0] == UNSUPPORTED_OUTCOME
    r = res("UNKNOWN", [sc("UNKNOWN")])
    r["coverage"]["excluded_entry_points"] = [{"signature": "g(uint256[][])", "reason": "nested array"}]
    assert classify_result(r, ref(), [])[0] == UNSUPPORTED_OUTCOME
    assert classify_result(res("UNKNOWN", [sc("UNKNOWN", "harness could not be generated: x")]), ref(), [])[0] == \
        UNSUPPORTED_OUTCOME


def _rec(cid, concl, status, fns=(), vs=(), template="t"):
    return {"candidate_id": cid, "conclusion": concl, "functions": list(fns), "variables": list(vs),
            "template": template, "contract": "OwnedVault",
            "property": {"id": cid, "template": template, "title": cid},
            "provenance": {"requirement_status": status}}


def test_obligations_are_reconstructed_from_the_original_evidence():
    task = owned_vault_task()
    disc = {"records": [
        _rec(task.candidate_id, "confirmed_security_finding", "independently_established"),
        _rec("alt.established", "confirmed_security_finding", "independently_established", ["acceptOwnership()"]),
        _rec("alt.unreviewed", "confirmed_violation_inferred_hypothesis", "unreviewed", ["proposeOwner(address)"]),
        _rec("alt.rejected", "confirmed_violation_rejected_property", "rejected"),
        _rec("held.touching", "holds_within_bounds", "unreviewed", ["proposeOwner(address)"], ["pendingOwner"]),
        _rec("held.elsewhere", "holds_within_bounds", "unreviewed", ["setFee(uint256)"], ["feeBps"]),
        _rec("open", "inconclusive", "unreviewed", ["setFee(uint256)"])]}
    items, notes = reconstruct(task, disc, [], {"proposeOwner(address)"}, {"pendingOwner"})
    by = {i.id: i for i in items}
    assert by["security.main"].blocking and by["security.main"].category == "security"
    assert by["security.alt.alt.established"].blocking
    assert by["hypothesis.alt.alt.unreviewed"].category == "hypothesis" and not by["hypothesis.alt.alt.unreviewed"].blocking
    assert "regression.held.touching" in by and "regression.held.elsewhere" not in by
    assert not any("rejected" in i for i in by) and any("alt.rejected" in n and "rejected" in n for n in notes)
    assert not any("open" in i.split(".")[-1] for i in by)


def test_reviews_can_establish_or_reject_alternatives():
    task = owned_vault_task()
    disc = {"records": [_rec("alt.x", "confirmed_violation_inferred_hypothesis", "unreviewed", ["proposeOwner(address)"],
                             ["pendingOwner"], template="authority_integrity")]}
    disc["records"][0]["template"] = "authority_integrity"
    reviews = [{"match": {"contract": "OwnedVault", "template": "authority_integrity", "variables": ["pendingOwner"]},
                "validation": {"status": "independently_established",
                               "evidence": [{"statement": "Only the owner may propose."}]}}]
    items, _ = reconstruct(task, disc, reviews, set(), set())
    alt = next(i for i in items if i.origin.endswith("alt.x"))
    assert alt.category == "security" and alt.blocking and alt.statements == ["Only the owner may propose."]


def test_the_verifier_computes_its_own_diff():
    patched = OWNED_VAULT.replace("        pendingOwner = next;",
                                  '        require(msg.sender == owner, "not owner");\n        pendingOwner = next;')
    d = S.diff(OWNED_VAULT, patched, owned_vault_facts(), None)
    assert d["functions_changed"] == ["proposeOwner(address)"] and d["lines_added"] == 1 and d["lines_removed"] == 0
    assert d["variables_written_by_changed_functions"] == ["pendingOwner"] and not d["contract_scope_changed"]
    assert d["original_sha256"] == S.sha256_text(OWNED_VAULT) and "+        require(msg.sender == owner" in d["unified_diff"]
    assert S.diff(OWNED_VAULT, OWNED_VAULT)["identical"]
