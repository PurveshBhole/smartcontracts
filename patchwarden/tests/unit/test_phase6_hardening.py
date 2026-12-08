"""Phase 6 preparation, Part A: verification hardening.

A.1  externally callable functions added by a patch cannot silently escape security checking
     (``security.new_entry_points``: coverage by every blocking security obligation + an explicit review);
A.2  every verification execution is uniquely identifiable (stable configuration hash + unique run id);
A.3  a task-specific obligation manifest: a required obligation that a run did not produce prevents
     ``bounded_verified``."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from patchwarden.verification import entry_points as EP
from patchwarden.verification import manifest as MF
from patchwarden.verification import verifier as VF
from patchwarden.verification.classify import classify
from patchwarden.verification.properties import reconstruct
from tests.unit.phase4_fixtures import _fn, owned_vault_facts, owned_vault_task

SHA = "ab" * 32


def ob(i, cat, st, **kw):
    return {"id": i, "category": cat, "status": st, "blocking": True, "outcome": st, **kw}


def sec_main(entry_points, restricted=None, excluded=()):
    return ob("security.main", "security", "PASS", evidence={"coverage": {
        "entry_points": entry_points, "restricted_to": restricted,
        "excluded_entry_points": [{"signature": e, "reason": "unsupported type"} for e in excluded]}})


REST = [ob("sanity.compile", "sanity", "PASS"), ob("sanity.interface", "sanity", "PASS"),
        ob("preservation.relational_symbolic", "preservation", "PASS"),
        ob("preservation.differential", "preservation", "PASS")]


def patched_with(*fns):
    p = owned_vault_facts()
    p.functions = p.functions + list(fns)
    return p


def sweep():
    return _fn("sweep", "sweep()", range(40, 43))


# ----------------------------------------------------------------------------------------------- A.1
def test_new_entry_points_are_detected_with_their_mutability():
    v = _fn("feeOf", "feeOf()", range(44, 45))
    v.state_mutability = "view"
    eps = EP.new_entry_points(owned_vault_facts(), patched_with(sweep(), v))
    assert [(e["signature"], e["state_changing"]) for e in eps] == [("sweep()", True), ("feeOf()", False)]
    assert EP.new_entry_points(owned_vault_facts(), owned_vault_facts()) == []


def test_no_new_state_changing_entry_point_passes_and_views_are_listed():
    assert EP.decide([], [], [], contract="OwnedVault", patched_sha256=SHA).status == "PASS"
    view = [{"signature": "feeOf()", "state_changing": False}]
    o = EP.decide(view, [], [], contract="OwnedVault", patched_sha256=SHA)
    assert o.status == "PASS" and o.evidence["view_or_pure"] == ["feeOf()"]


def test_regression_a_new_entry_point_outside_a_pinned_security_check_is_not_silently_accepted():
    """A pinned property (fixed target sequence) explores only its own functions: a public function added by the
    patch was never explored, yet nothing reported it. It now keeps the candidate inconclusive."""
    eps = EP.new_entry_points(owned_vault_facts(), patched_with(sweep()))
    pinned = sec_main(["proposeOwner(address)"], restricted=["proposeOwner(address)"])
    o = EP.decide(eps, [pinned], [], contract="OwnedVault", patched_sha256=SHA)
    assert (o.status, o.outcome) == ("UNKNOWN", "NEW_ENTRY_POINT_NOT_COVERED")
    assert "restricted to" in o.evidence["per_entry_point"][0]["not_covered_by"][0]
    c = classify(REST + [pinned, o.as_dict()])
    assert c["label"] == "inconclusive_repair" and "security.new_entry_points=UNKNOWN" in c["reason"]
    # approval does not help: a human review cannot replace the missing security exploration
    approved = [{"contract": "OwnedVault", "signature": "sweep()", "patched_sha256": SHA, "decision": "approved",
                 "reviewer": "r1"}]
    assert EP.decide(eps, [pinned], approved, contract="OwnedVault", patched_sha256=SHA).outcome == \
        "NEW_ENTRY_POINT_NOT_COVERED"


def test_covered_new_entry_points_still_need_an_explicit_review_of_this_patch():
    eps = EP.new_entry_points(owned_vault_facts(), patched_with(sweep()))
    full = sec_main(["proposeOwner(address)", "acceptOwnership()", "setFee(uint256)", "sweep()"])
    o = EP.decide(eps, [full], [], contract="OwnedVault", patched_sha256=SHA)
    assert (o.status, o.outcome) == ("UNKNOWN", "NEW_ENTRY_POINT_REVIEW_REQUIRED")
    other_patch = [{"contract": "OwnedVault", "signature": "sweep()", "patched_sha256": "cd" * 32,
                    "decision": "approved", "reviewer": "r1"}]
    assert EP.decide(eps, [full], other_patch, contract="OwnedVault", patched_sha256=SHA).outcome == \
        "NEW_ENTRY_POINT_REVIEW_REQUIRED"  # a review of another patched source does not apply
    ok = [dict(other_patch[0], patched_sha256=SHA)]
    o = EP.decide(eps, [full], ok, contract="OwnedVault", patched_sha256=SHA)
    assert (o.status, o.outcome) == ("PASS", "NEW_ENTRY_POINTS_COVERED_AND_REVIEWED")
    assert classify(REST + [full, o.as_dict()])["label"] == "bounded_verified"
    bad = [dict(ok[0], decision="rejected", reviewer="r2")] + ok
    o = EP.decide(eps, [full], bad, contract="OwnedVault", patched_sha256=SHA)
    assert o.status == "FAIL" and classify(REST + [full, o.as_dict()])["label"] == "incorrect_repair"


def test_every_blocking_security_obligation_must_explore_the_new_entry_point():
    eps = EP.new_entry_points(owned_vault_facts(), patched_with(sweep()))
    main = sec_main(["proposeOwner(address)", "sweep()"])
    alt = dict(sec_main(["proposeOwner(address)"]), id="security.alt.x")
    hyp = dict(sec_main([]), id="hypothesis.alt.y", category="hypothesis", blocking=False)
    o = EP.decide(eps, [main, alt, hyp], [], contract="OwnedVault", patched_sha256=SHA)
    assert o.outcome == "NEW_ENTRY_POINT_NOT_COVERED"
    assert o.evidence["per_entry_point"][0]["covered_by"] == ["security.main"]
    unmodelled = sec_main(["proposeOwner(address)"], excluded=["sweep()"])
    assert EP.decide(eps, [unmodelled], [], contract="OwnedVault", patched_sha256=SHA).status == "UNSUPPORTED"


def test_entry_point_reviews_are_validated(tmp_path):
    f = tmp_path / "r.json"
    f.write_text(json.dumps({"schema": EP.REVIEW_SCHEMA, "reviews": [
        {"contract": "C", "signature": "f()", "patched_sha256": SHA, "decision": "maybe", "reviewer": "r"}]}))
    with pytest.raises(ValueError):
        EP.load_reviews(f)
    f.write_text(json.dumps({"schema": "x", "reviews": []}))
    with pytest.raises(ValueError):
        EP.load_reviews(f)
    assert EP.load_reviews(None) == []


# ----------------------------------------------------------------------------------------------- A.3
def discovery():
    def rec(cid, concl, st, fns=(), vs=()):
        return {"candidate_id": cid, "conclusion": concl, "property": {"id": cid, "template": "authority_integrity"},
                "provenance": {"requirement_status": st}, "functions": list(fns), "variables": list(vs)}
    return {"records": [rec("alt1", "confirmed_security_finding", "independently_established"),
                        rec("alt2", "confirmed_security_finding", "independently_established"),
                        rec("hyp1", "confirmed_hypothesis_violation", "unreviewed"),
                        rec("rej1", "confirmed_hypothesis_violation", "rejected"),
                        rec("reg1", "holds_within_bounds", "unreviewed", fns=["setFee(uint256)"]),
                        rec("reg2", "holds_within_bounds", "unreviewed", vs=["owner"])]}


def test_the_task_manifest_requires_every_established_alternative_and_the_preservation_checks():
    t = owned_vault_task(tests=["examples/phase4/tests/OwnedVaultRegression.t.sol"])
    m = MF.derive(t, discovery())
    req = {r["id"] for r in m["required"]}
    assert {"sanity.compile", "sanity.interface", "security.main", "security.alt.alt1", "security.alt.alt2",
            "security.new_entry_points", "preservation.relational_symbolic", "preservation.model_coverage",
            "preservation.differential", "preservation.regression_tests"} <= req
    assert not any("hyp1" in i or "rej1" in i for i in req)
    assert [o["id"] for o in m["optional"]] == ["hypothesis.alt.hyp1"]
    assert [c["id"] for c in m["regression"]["candidates"]] == ["regression.reg1", "regression.reg2"]
    assert "preservation.regression_tests" not in {r["id"] for r in MF.derive(owned_vault_task(), discovery())["required"]}
    res = {r["id"] for r in MF.resolve(m, {"setFee(uint256)"}, set())}
    assert "regression.reg1" in res and "regression.reg2" not in res
    assert "regression.reg2" in {r["id"] for r in MF.resolve(m, {"proposeOwner(address)"}, {"owner"})}


def test_explicit_manifests_are_bound_to_their_task(tmp_path):
    t = owned_vault_task()
    m = MF.derive(t, discovery())
    f = tmp_path / "m.json"
    f.write_text(json.dumps(m))
    loaded = MF.load(f, t)
    assert loaded["source"] == "explicit" and loaded["manifest_sha256"] == m["manifest_sha256"]
    other = copy.deepcopy(t)
    other.source_text += "\n// changed\n"
    with pytest.raises(ValueError):
        MF.load(f, other)
    f.write_text(json.dumps(dict(m, schema="nope")))
    with pytest.raises(ValueError):
        MF.load(f, t)


def test_regression_a_missing_required_obligation_prevents_bounded_verified():
    full = REST + [ob("security.main", "security", "PASS"), ob("security.new_entry_points", "security", "PASS"),
                   ob("preservation.regression_tests", "preservation", "PASS")]
    req = [o["id"] for o in full]
    c = classify(full, required=req)
    assert c["label"] == "bounded_verified" and c["manifest_check"] == {"required": len(req), "missing": [],
                                                                        "complete": True}
    for gone, label in (("preservation.regression_tests", "security_passed_partial_preservation"),
                        ("sanity.interface", "security_passed_partial_preservation"),
                        ("security.new_entry_points", "inconclusive_repair"),
                        ("security.main", "inconclusive_repair")):
        c = classify([o for o in full if o["id"] != gone], required=req)
        assert c["label"] == label and c["manifest_check"]["missing"] == [gone], gone
        assert not c["accepted"]
    # without a manifest the Phase 5 behaviour is unchanged (and reported as unchecked)
    assert classify(full)["manifest_check"] is None


def test_required_obligations_are_never_dropped_by_the_limits():
    t = owned_vault_task()
    d = discovery()
    m = MF.derive(t, d)
    req = {r["id"] for r in MF.resolve(m, {"setFee(uint256)", "proposeOwner(address)"}, {"owner"})}
    items, notes = reconstruct(t, d, [], {"setFee(uint256)", "proposeOwner(address)"}, {"owner"},
                               max_alternatives=0, max_regressions=0, required=req)
    ids = {i.id for i in items}
    assert {"security.alt.alt1", "security.alt.alt2", "regression.reg1", "regression.reg2"} <= ids
    assert "hypothesis.alt.hyp1" not in ids and any("optional alternative" in n for n in notes)


def test_the_verifier_records_the_manifest_and_flags_missing_obligations(tmp_path):
    t = owned_vault_task()
    t.requirement["requirement_status"] = "independently_established"
    v = VF.IndependentVerifier(NS(get=lambda k, d=None: d), t, tmp_path / "v", obligation_manifest=MF.derive(t, None))
    rd = VF.new_run_dir(tmp_path / "rd")
    rec = {"diff": {"functions_changed": ["proposeOwner(address)"], "variables_written_by_changed_functions": []}}
    present = [VF.Obligation(o["id"], o["category"], "", o["status"], o["outcome"]) for o in
               REST + [ob("security.main", "security", "PASS"), ob("security.new_entry_points", "security", "PASS")]]
    out = v._finish(rd, rec, present, None, None, 0.0, "independently_established")
    assert out["manifest_check"]["missing"] == ["preservation.relational_coverage", "preservation.model_coverage"]
    miss = [o for o in out["obligations"] if o["outcome"] == VF.MISSING]
    assert {o["id"] for o in miss} == {"preservation.relational_coverage", "preservation.model_coverage"}
    assert out["classification"]["label"] == "security_passed_partial_preservation"
    assert out["classification"]["manifest_check"]["complete"] is False
    assert json.loads(Path(out["_path"]).read_text())["manifest_check"]["missing"]


# ----------------------------------------------------------------------------------------------- A.2
def test_run_directories_are_unique_and_the_config_hash_is_stable(tmp_path):
    dirs = {VF.new_run_dir(tmp_path).name for _ in range(25)}
    assert len(dirs) == 25 and all(d.startswith("run-") for d in dirs)
    t = owned_vault_task()
    t.requirement["requirement_status"] = "rejected"  # finishes without running a tool
    cfg = NS(get=lambda k, d=None: d)
    a = VF.IndependentVerifier(cfg, t, tmp_path / "v").verify(t.source_text + "\n", provenance="external:x")
    b = VF.IndependentVerifier(cfg, t, tmp_path / "v").verify(t.source_text + "\n", provenance="external:x")
    c = VF.IndependentVerifier(cfg, t, tmp_path / "v", VF.VerifierOptions(seed=7)).verify(
        t.source_text + "\n", provenance="external:x")
    assert a["config_hash"] == b["config_hash"] != c["config_hash"]
    assert len({a["run_id"], b["run_id"], c["run_id"]}) == 3 and a["_path"] != b["_path"]
    assert a["record_id"].startswith(a["candidate"]["id"] + "/cfg-" + a["config_hash"][:10] + "/run-")
    assert (Path(a["_path"]).parent / "obligation_manifest.json").is_file()
    assert a["config"]["options"]["seed"] == 0 and a["obligation_manifest"]["source"] == "derived"
