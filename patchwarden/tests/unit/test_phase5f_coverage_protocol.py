"""Phase 5 finalization, Tasks 3, 4 and 8.

Task 3: unsupported or unobserved behaviour of the relational model is reported explicitly and, when relevant,
never inferred as full preservation coverage (the bounded result of the supported subset is kept apart).
Task 4: an unreviewed inferred property can never be recorded or scored as an independently validated correct
repair. Task 8: blinded review with at least two separate evaluator records and explicit disagreement handling;
the score keeps automated verification, adjudicated correctness and unresolved cases apart."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from patchwarden.analysis.facts import AuthPredicate, ExternalCall, StateVar
from patchwarden.verification import protocol as P
from patchwarden.verification import relational as R
from patchwarden.verification import verifier as VF
from patchwarden.verification.classify import assessment, classify
from patchwarden.verification.permitted import PermittedDifferences
from tests.unit.phase4_fixtures import _fn, _w, owned_vault_facts


def model_for(facts, patched=None) -> R.RelationalModel:
    pd = PermittedDifferences(template="authority_integrity", supported=True, reason="", kind="D1")
    plan = type("Plan", (), {})()
    plan.env = type("Env", (), {"chain_id": 31337, "block_number": 1, "block_timestamp": 1700000000,
                                "block_interval": 12})()
    plan.deployer, plan.deploy_contract, plan.constructor_calldata_hex = "address(uint160(911632))", facts.name, None
    plan.constructor_args_sol, plan.constructor_value, plan.initial_target_balance, plan.setup_calls = [], 0, 0, []
    return R.build_model(facts, patched or facts, plan, pd)


def kinds(cov, relevant=True):
    return sorted({i["kind"] for i in cov["items"] if i["relevant"] is relevant})


# ----------------------------------------------------------------------------------------------- Task 3
def test_a_fully_modelled_contract_has_complete_coverage():
    f = owned_vault_facts()
    m = model_for(f)
    cov = R.model_coverage(f, f, m, set())
    assert cov["complete"] and cov["relevant"] == 0 and kinds(cov) == []
    ob = VF.model_coverage_obligation(cov)
    assert ob.status == "PASS" and ob.outcome == "MODEL_COVERS_RELEVANT_BEHAVIOUR"


def _token_like():
    f = owned_vault_facts()
    f.state_vars += [StateVar("allowance", "mapping(address => mapping(address => uint256))", "public", 3, 0, 32, "C",
                              value_abi="uint256", key_abis=["address", "address"]),
                     StateVar("holders", "address[]", "internal", 4, 0, 32, "C", value_abi="address"),
                     StateVar("name", "string", "public", 5, 0, 32, "C", value_abi="string")]
    approve = _fn("approve", "approve(address,uint256)", range(40, 43),
                  [_w("allowance", "param:amount", 41, "allowance[msg.sender][spender] = amount",
                      keys=["msg.sender", "param:spender"])], params=[("spender", "address"), ("amount", "uint256")])
    join = _fn("join", "join()", range(44, 46), [_w("holders", None, 45, "holders.push(msg.sender)")])
    view = _fn("allowanceOf", "allowanceOf(address,address)", range(47, 49), params=[("a", "address"), ("b", "address")])
    view.state_mutability = "view"
    f.functions += [approve, join, view]
    return f


def test_nested_mappings_dynamic_arrays_and_long_strings_are_reported_as_uncompared_state():
    f = _token_like()
    m = model_for(f)
    cov = R.model_coverage(f, f, m, {"allowanceOf(address,address)"})
    unc = {i["subject"]: i for i in cov["items"] if i["kind"] == "uncompared_state"}
    assert unc["allowance"]["relevant"] and "entries are not compared" in unc["allowance"]["detail"]
    assert unc["holders"]["relevant"] and "only its length" in unc["holders"]["detail"]
    assert not unc["name"]["relevant"] and "never written" in unc["name"]["why"]  # never written by any function
    view = next(i for i in cov["items"] if i["kind"] == "uncompared_view")
    assert view["relevant"] and view["why"] == "changed by the patch"
    unchanged = next(i for i in R.model_coverage(f, f, m, set())["items"] if i["kind"] == "uncompared_view")
    assert not unchanged["relevant"]
    assert not cov["complete"] and VF.model_coverage_obligation(cov).status == "UNKNOWN"


def test_unsupported_functions_fallback_and_added_entry_points():
    f = owned_vault_facts()
    batch = _fn("batch", "batch(address[][])", range(50, 52), params=[("xs", "address[][]")])
    fb = _fn("fallback", "", range(53, 54))
    fb.is_fallback = True
    f.functions += [batch, fb]
    m = model_for(f)
    assert any("batch(address[][])" in u for u in m.unsupported_functions) and "fallback(): not modelled" in \
        m.unsupported_functions
    cov = R.model_coverage(f, f, m, set())
    assert {"unsupported_function", "fallback"} <= set(kinds(cov))
    p = owned_vault_facts()
    p.functions.append(_fn("pause", "pause()", range(60, 62)))
    cov2 = R.model_coverage(owned_vault_facts(), p, model_for(owned_vault_facts(), p), set())
    added = [i for i in cov2["items"] if i["kind"] == "added_entry_point"]
    assert added and not added[0]["relevant"] and cov2["complete"]  # reported as an assumption, not a gap


def test_retyped_added_and_moved_state_variables():
    o = owned_vault_facts()
    p = copy.deepcopy(o)
    p.state_vars[2] = StateVar("feeBps", "uint128", "public", 2, 0, 16, "OwnedVault", value_abi="uint128")
    cov = R.model_coverage(o, p, model_for(o, p), set())
    assert "retyped_or_absent_state" in kinds(cov)
    p2 = copy.deepcopy(o)
    p2.state_vars = [StateVar("locked", "bool", "internal", 0, 0, 1, "OwnedVault", value_abi="bool")] + [
        StateVar(v.name, v.type, v.visibility, v.slot + 1, v.offset, v.size_bytes, v.declared_in, value_abi=v.value_abi)
        for v in o.state_vars]
    cov2 = R.model_coverage(o, p2, model_for(o, p2), set())
    assert "layout_change" in kinds(cov2) and "added_state" in kinds(cov2, relevant=False)
    p3 = copy.deepcopy(o)
    p3.state_vars.append(StateVar("locked", "bool", "internal", 3, 0, 1, "OwnedVault", value_abi="bool"))
    cov3 = R.model_coverage(o, p3, model_for(o, p3), set())
    assert cov3["complete"] and kinds(cov3, relevant=False) == ["added_state"]  # appended: no layout change


def test_external_calls_and_environment_behaviour():
    o = owned_vault_facts()
    o.functions[3].external_calls = [ExternalCall("transfer", "msg.sender", "msg.sender", False, True,
                                                  "address(msg.sender).transfer(1)")]
    assert R.model_coverage(o, o, model_for(o), set())["complete"]  # a gas stipend to an EOA: an assumption
    p = copy.deepcopy(o)
    p.functions[3].external_calls = [ExternalCall("call", "msg.sender", "msg.sender", True, True,
                                                  "msg.sender.call{value: 1}()")]
    cov = R.model_coverage(o, p, model_for(o, p), set())
    calls = [i for i in cov["items"] if i["kind"] == "external_call" and i["relevant"]]
    assert any("forwarding all gas" in i["detail"] for i in calls)
    assert any("changes how setFee(uint256)" in i["detail"] for i in calls)
    q = copy.deepcopy(o)
    q.functions[1].external_calls = [ExternalCall("high_level", "token", "storage", True, False,
                                                  "token.transferFrom(a, b, c)")]
    q.functions[2].env_reads = ["block.timestamp"]
    q.functions[3].authorization = [AuthPredicate("equals", "tx.origin", "owner", "function", "tx.origin == owner")]
    cov = R.model_coverage(q, q, model_for(q), set())
    env = {i["subject"] for i in cov["items"] if i["kind"] == "environment"}
    assert {"block.timestamp", "tx.origin"} <= env
    assert any(i["kind"] == "external_call" and "callee's behaviour is not modelled" in i["detail"] for i in cov["items"])


def test_relevant_unmodelled_behaviour_keeps_the_subset_result_but_blocks_full_coverage():
    """The supported subset passes (relational + differential + tests) but the model misses relevant behaviour:
    partial preservation, never bounded_verified."""
    f = _token_like()
    cov = R.model_coverage(f, f, model_for(f), set())
    obs = [{"id": "sanity.compile", "category": "sanity", "status": "PASS", "blocking": True, "outcome": ""},
           {"id": "security.main", "category": "security", "status": "PASS", "blocking": True, "outcome": ""},
           {"id": "preservation.relational_symbolic", "category": "preservation", "status": "PASS", "blocking": True,
            "outcome": "EQUIVALENT_ON_MODELLED_SEQUENCES"},
           {"id": "preservation.differential", "category": "preservation", "status": "PASS", "blocking": True,
            "outcome": ""},
           VF.model_coverage_obligation(cov).as_dict()]
    c = classify(obs)
    assert c["label"] == "security_passed_partial_preservation" and "preservation.model_coverage=UNKNOWN" in c["reason"]
    obs[-1] = VF.model_coverage_obligation(R.model_coverage(owned_vault_facts(), owned_vault_facts(),
                                                            model_for(owned_vault_facts()), set())).as_dict()
    assert classify(obs)["label"] == "bounded_verified"


# ----------------------------------------------------------------------------------------------- Task 4
PASSING = [{"id": "sanity.compile", "category": "sanity", "status": "PASS", "blocking": True, "outcome": ""},
           {"id": "security.main", "category": "security", "status": "PASS", "blocking": True, "outcome": ""},
           {"id": "preservation.differential", "category": "preservation", "status": "PASS", "blocking": True,
            "outcome": ""}]


def test_regression_unreviewed_inferred_property_is_never_an_independently_validated_correct_repair():
    c = classify(PASSING, requirement_status="unreviewed", research=True)
    assert c["technical_outcome"] == "bounded_verified" == c["label"]
    assert c["requirement_validation"] == {"status": "unreviewed", "independently_established": False}
    assert c["research_only"] and c["provisional_outcome"] == "bounded_verified" and "PROVISIONAL" in c["title"]
    assert c["correct_repair_evaluation"]["eligible"] is False
    assert c["correct_repair_evaluation"]["verified_correct_repair"] is False
    assert c["acceptance"] == "provisional_research_only"
    e = classify(PASSING, requirement_status="independently_established")
    assert e["acceptance"] == "verified" and e["correct_repair_evaluation"]["verified_correct_repair"]
    assert not e["research_only"] and e["provisional_outcome"] is None
    # a research-only TASK keeps the result provisional even with an established requirement
    r = classify(PASSING, requirement_status="independently_established", research=True)
    assert r["acceptance"] == "provisional_research_only" and not r["correct_repair_evaluation"]["eligible"]
    # no recorded requirement status: never a verified correct repair
    assert classify(PASSING)["correct_repair_evaluation"]["verified_correct_repair"] is False
    rej = classify(PASSING, requirement_status="rejected")
    assert rej["label"] == "unsupported_verification" and rej["acceptance"] == "not_accepted"


def _record(tmp: Path, name: str, provenance: str, label: str, status="independently_established", research=False,
            fields=True) -> Path:
    d = tmp / "records" / name
    d.mkdir(parents=True)
    (d / "patched_Target.sol").write_text(f"contract C {{ uint256 v = {len(name) + ord(name[-1])}; }}")
    (d / "original_Target.sol").write_text("contract C { }")
    cl = {"label": label, "accepted": label == "bounded_verified",
          "notes": ["the violated requirement is an UNREVIEWED hypothesis (research mode): every label is provisional"]
          if research else []}
    if fields:
        cl.update(assessment(label, status, research))
    rec = {"schema": "patchwarden.repair_verification/1",
           "candidate": {"id": name, "provenance": provenance, "patched_file": str(d / "patched_Target.sol")},
           "original": {"contract": "C", "source_file": str(d / "original_Target.sol")},
           "requirement_evidence": {"requirement": {"title": "t"}, "statements": ["only the owner"], "status": status},
           "diff": {"unified_diff": "--- original\n+++ patched\n"}, "classification": cl,
           "obligations": [{"id": "security.main", "status": "PASS"}], "reviews": []}
    (d / "verification.json").write_text(json.dumps(rec))
    return d / "verification.json"


def test_regression_verify_score_never_counts_research_only_acceptance_as_correct(tmp_path):
    _record(tmp_path, "cand-est", "patchwarden:scripted", "bounded_verified")
    _record(tmp_path, "cand-res", "patchwarden:scripted", "bounded_verified", status="unreviewed", research=True)
    _record(tmp_path, "cand-old", "patchwarden:scripted", "bounded_verified", status="unreviewed", research=True,
            fields=False)  # a record written before the separate fields existed
    s = P.score(P.load_records([tmp_path / "records"]))
    g = s["automated_verification"]["patchwarden:scripted"]
    assert g["technical_accepted"] == 3 and g["verified_correct_repair"] == 1
    assert g["provisional_research_only"] == 2 and g["not_eligible_for_correct_repair_evaluation"] == 2
    assert sorted(x["candidate"] for x in s["research_only_provisional"]) == ["cand-old", "cand-res"]


# ----------------------------------------------------------------------------------------------- Task 8
def _package(tmp_path, n=6):
    for i in range(n):
        _record(tmp_path, f"cand-{i}", "external:baseline-tool" if i % 2 else "patchwarden:ollama:some-model",
                "bounded_verified" if i < 3 else "incorrect_repair")
    recs = P.load_records([tmp_path / "records"])
    out = P.export_blinded(recs, tmp_path / "pkg", tmp_path / "key.json", seed=3)
    return out, json.loads((tmp_path / "key.json").read_text())["key"]


def _fill(tmp_path, out, key, slot, reviewer, decide, role="reviewer", form=None):
    f = json.loads(Path(form or out["review_forms"][slot - 1]).read_text())
    f["reviewer"], f["role"] = reviewer, role
    for d in f["decisions"]:
        d["decision"] = decide(key[d["blinded_id"]]["candidate_id"])
        d["rationale"] = "r"
    p = tmp_path / f"{reviewer}-{role}.json"
    p.write_text(json.dumps(f))
    return p


def test_export_writes_at_least_two_separate_blinded_evaluator_forms(tmp_path):
    out, key = _package(tmp_path)
    assert len(out["review_forms"]) == 2
    forms = [json.loads(Path(f).read_text()) for f in out["review_forms"]]
    assert [f["evaluator_slot"] for f in forms] == [1, 2] and all(f["reviewer"] == "" for f in forms)
    assert [d["blinded_id"] for d in forms[0]["decisions"]] != [d["blinded_id"] for d in forms[1]["decisions"]]
    assert sorted(d["blinded_id"] for d in forms[0]["decisions"]) == sorted(key)
    pkg_text = "".join(p.read_text() for p in (tmp_path / "pkg").rglob("*") if p.is_file())
    for leak in ("patchwarden:ollama", "external:baseline", "some-model", "bounded_verified", "incorrect_repair", "cand-"):
        assert leak not in pkg_text
    with pytest.raises(ValueError):
        P.export_blinded(P.load_records([tmp_path / "records"]), tmp_path / "pkg2", tmp_path / "k2.json", evaluators=1)


def test_two_evaluators_agreement_disagreement_and_adjudication(tmp_path):
    out, key = _package(tmp_path)
    truth = {f"cand-{i}": "correct" if i < 3 else "over_restrictive" for i in range(6)}
    assert P.import_reviews(_fill(tmp_path, out, key, 1, "rev-A", truth.get), tmp_path / "key.json")["merged"] == 6
    recs = P.load_records([tmp_path / "records"])
    assert all(r["adjudication"]["status"] == "insufficient_reviews" for r in recs)  # one evaluator is not enough
    s = P.score(recs)
    assert s["adjudicated_correctness"] == {} and sum(u["insufficient_reviews"] for u in s["unresolved"].values()) == 6
    # the second evaluator disagrees on cand-0 (incorrect) and on the category only for cand-4
    second = dict(truth, **{"cand-0": "incorrect", "cand-4": "ineffective", "cand-5": "unsure"})
    assert P.import_reviews(_fill(tmp_path, out, key, 2, "rev-B", second.get), tmp_path / "key.json")["merged"] == 6
    # the same evaluator id cannot be recorded twice; an anonymous form is refused
    again = P.import_reviews(_fill(tmp_path, out, key, 2, "rev-B", truth.get), tmp_path / "key.json")
    assert again["merged"] == 0 and all("already has a decision" in x for x in again["skipped"])
    with pytest.raises(ValueError):
        P.import_reviews(_fill(tmp_path, out, key, 1, "", truth.get), tmp_path / "key.json")
    by = {r["candidate"]["id"]: r for r in P.load_records([tmp_path / "records"])}
    a = {k: r["adjudication"] for k, r in by.items()}
    assert a["cand-0"]["status"] == "disagreement" and not a["cand-0"]["resolved"]
    assert a["cand-4"]["status"] == "agreed" and a["cand-4"]["correct"] is False and not a["cand-4"]["category_agreement"]
    assert a["cand-5"]["status"] == "unresolved"  # one definite decision + unsure
    assert a["cand-1"]["status"] == "agreed" and a["cand-1"]["correct"] is True
    assert len(by["cand-1"]["reviews"]) == 2 and {x["reviewer"] for x in by["cand-1"]["reviews"]} == {"rev-A", "rev-B"}
    s = P.score(list(by.values()))
    resolved = sum(g["resolved"] for g in s["adjudicated_correctness"].values())
    unresolved = sum(sum(u.values()) for u in s["unresolved"].values())
    assert (resolved, unresolved) == (4, 2)
    assert s["agreement_on_eligible_resolved"]["n"] == 4
    # an adjudicator resolves the disputes; a reviewer of the item cannot adjudicate it; agreed items are skipped
    af = P.adjudication_form(list(by.values()), tmp_path / "key.json", tmp_path / "adj_form.json")
    assert af["items"] == 2
    form = json.loads((tmp_path / "adj_form.json").read_text())
    assert all("provenance" not in json.dumps(i) and len(i["reviews"]) == 2 for i in form["decisions"])
    bad = _fill(tmp_path, out, key, 1, "rev-A", lambda c: "correct", role="adjudicator", form=tmp_path / "adj_form.json")
    assert P.import_reviews(bad, tmp_path / "key.json")["merged"] == 0
    good = _fill(tmp_path, out, key, 1, "adj-C", lambda c: "incorrect", role="adjudicator",
                 form=tmp_path / "adj_form.json")
    assert P.import_reviews(good, tmp_path / "key.json")["merged"] == 2
    every = _fill(tmp_path, out, key, 1, "adj-D", lambda c: "incorrect", role="adjudicator")
    assert P.import_reviews(every, tmp_path / "key.json")["merged"] == 0  # nothing left in dispute
    by = {r["candidate"]["id"]: r for r in P.load_records([tmp_path / "records"])}
    assert by["cand-0"]["adjudication"]["status"] == "adjudicated" and by["cand-0"]["adjudication"]["correct"] is False
    assert by["cand-0"]["adjudication"]["adjudicator"] == "adj-C"
    s = P.score(list(by.values()))
    assert sum(g["resolved"] for g in s["adjudicated_correctness"].values()) == 6 and s["unresolved"] == {}


def test_adjudication_rules_are_pure_and_explicit():
    rv = lambda who, d, role="reviewer": {"reviewer": who, "decision": d, "role": role}  # noqa: E731
    assert P.adjudication([])["status"] == "insufficient_reviews"
    assert P.adjudication([rv("a", "correct"), rv("a", "incorrect")])["status"] == "insufficient_reviews"
    assert P.adjudication([rv("a", "correct"), rv("b", "correct")])["correct"] is True
    assert P.adjudication([rv("a", "unsure"), rv("b", "unsure")])["status"] == "unresolved"
    d = P.adjudication([rv("a", "correct"), rv("b", "ineffective"), rv("a", "unsure", "adjudicator")])
    assert d["status"] == "disagreement"  # a reviewer of the item cannot adjudicate it
    d = P.adjudication([rv("a", "correct"), rv("b", "ineffective"), rv("c", "unsure", "adjudicator")])
    assert d["status"] == "disagreement"  # an unsure adjudication resolves nothing
    d = P.adjudication([rv("a", "correct"), rv("b", "ineffective"), rv("c", "correct", "adjudicator")])
    assert (d["status"], d["correct"], d["adjudicator"]) == ("adjudicated", True, "c")
