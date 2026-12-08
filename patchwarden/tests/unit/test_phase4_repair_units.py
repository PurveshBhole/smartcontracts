"""Phase 4 (Tasks 2, 3, 4, 6): eligibility, fault localization, patch schema, anchored application, prompt."""

from __future__ import annotations

import hashlib
import json

import pytest

from patchwarden.repair.apply import apply_proposal, normalized_sha256
from patchwarden.repair.localize import FaultLocalizer, observed_changes
from patchwarden.repair.patch import (
    OllamaPatchGenerator,
    PatchProposal,
    ScriptedPatchGenerator,
    build_prompt,
    proposal_schema,
)
from patchwarden.repair.task import assess_eligibility
from tests.mock_ollama import MockOllama
from tests.unit.phase4_fixtures import (
    ATTACKER,
    OWNED_VAULT,
    discovery_record,
    owned_vault_facts,
    owned_vault_sdg,
    owned_vault_task,
)


# ------------------------------------------------------------------------------------------- Task 6
def test_default_eligibility_needs_an_established_requirement_and_both_replays():
    e = assess_eligibility(discovery_record())
    assert e.eligible and e.mode == "established" and not e.provisional
    e = assess_eligibility(discovery_record(anvil=False))
    assert not e.eligible and "Anvil" in " ".join(e.reasons)
    e = assess_eligibility(discovery_record(status="unreviewed"))
    assert not e.eligible and "independently_established" in " ".join(e.reasons)


def test_unreviewed_hypotheses_only_in_explicit_research_mode():
    rec = discovery_record("confirmed_violation_inferred_hypothesis", status="unreviewed")
    e = assess_eligibility(rec)
    assert not e.eligible and "unreviewed hypothesis" in " ".join(e.reasons)
    e = assess_eligibility(rec, research_unreviewed=True)
    assert e.eligible and e.mode == "research_unreviewed" and e.provisional and e.research_only
    e = assess_eligibility(discovery_record("confirmed_violation_inferred_hypothesis", foundry=False),
                           research_unreviewed=True)
    assert not e.eligible  # research mode still needs a replay-confirmed violation


def test_rejected_label_and_unconfirmed_are_never_eligible():
    for concl in ("confirmed_violation_rejected_property", "confirmed_violation_label_hypothesis",
                  "finding_unconfirmed", "holds_within_bounds", "inconclusive"):
        for research in (False, True):
            assert not assess_eligibility(discovery_record(concl), research).eligible
    assert "intended" in assess_eligibility(discovery_record("confirmed_violation_rejected_property"), True).reasons[0]


# ------------------------------------------------------------------------------------------- Task 2
def _loc(mode):
    return FaultLocalizer(owned_vault_facts(), owned_vault_sdg(), OWNED_VAULT, "Target.sol", mode).localize(
        owned_vault_task())


def test_combined_localization_finds_the_missing_guard_through_the_transaction_dependency():
    loc = _loc("combined")
    top = loc.candidates[0]
    assert (top.function, top.fault_class) == ("proposeOwner(address)", "missing_authorization_guard")
    assert top.cex_steps == [0] and top.focus_lines == [22] and top.heuristic
    assert set(loc.relevant_variables) == {"owner", "pendingOwner"} and loc.violated_variables == ["owner"]
    assert loc.transaction_dependencies[0]["from"] == "proposeOwner(address)"
    assert any("inconsistent guarding" in r for r in top.rationale)
    # the violating write itself is a lower-ranked candidate, not dropped
    assert any(c.function == "acceptOwnership()" and 27 in c.focus_lines for c in loc.candidates[1:])
    a = top.anchor()
    assert a["lines"] == [21, 23] and a["region_sha256"] == hashlib.sha256(
        "\n".join(OWNED_VAULT.split("\n")[20:23]).encode()).hexdigest()
    assert "heuristic" in " ".join(loc.notes)


def test_localization_modes_differ_in_the_evidence_they_use():
    cex = _loc("counterexample")
    assert cex.candidates[0].function == "acceptOwnership()" and cex.transaction_dependencies == []
    static = _loc("static")
    assert all(c.cex_steps == [] for c in static.candidates)
    assert static.candidates[0].function == "proposeOwner(address)"
    none = _loc("none")
    assert none.candidates == [] and none.allowed_regions[0].function == "*"
    assert (none.allowed_regions[0].start_line, none.allowed_regions[0].end_line) == (12, 36)
    with pytest.raises(ValueError):
        FaultLocalizer(owned_vault_facts(), {}, OWNED_VAULT, "Target.sol", "oracle")


def test_observed_changes_parse_replay_observations():
    ch = observed_changes({"pre.owner [o0@0]": "0x1", "pre.x [o3@0]": 5}, {"post.owner [o1@2]": "0x2", "post.x [o4@2]": 5})
    assert ch["owner"]["changed"] and not ch["x"]["changed"]


# ------------------------------------------------------------------------------------------- Task 3/4
def _proposal(edits):
    return PatchProposal.model_validate({"requirement_id": "r", "summary": "s", "edits": [
        {"file": e.get("file", "Target.sol"), "location_id": "L1",
         "anchor": {"contract": "OwnedVault", "function": e.get("fn", "proposeOwner(address)"),
                    "start_line": e.get("line")},
         "original": e["o"], "replacement": e["r"], "explanation": "x",
         **({"original_sha256": e["sha"]} if "sha" in e else {})} for e in edits]})


def test_edits_are_located_by_text_inside_allowed_regions_only():
    regions = _loc("combined").allowed_regions
    ok = apply_proposal(_proposal([{"o": "        pendingOwner = next;",
                                    "r": '        require(msg.sender == owner, "x");\n        pendingOwner = next;'}]),
                        OWNED_VAULT, ["Target.sol"], regions)
    assert ok.ok and ok.edits[0].start_line == 22 and ok.diff.startswith("---")
    assert (ok.size["lines_added"], ok.size["lines_removed"]) == (1, 0)
    ws = apply_proposal(_proposal([{"o": "pendingOwner   =   next;", "r": "pendingOwner = next; require(true);",
                                    "line": 999}]), OWNED_VAULT, ["Target.sol"], regions)
    assert ws.ok and ws.edits[0].matched_by == "whitespace"  # line hints are ignored when the text decides
    # setFee is not an allowed region for this localization
    out = apply_proposal(_proposal([{"o": "        feeBps = bps;", "r": "        feeBps = 0;", "fn": "setFee(uint256)"}]),
                         OWNED_VAULT, ["Target.sol"], regions)
    assert not out.ok and "inside the allowed regions" in out.errors[0]
    miss = apply_proposal(_proposal([{"o": "owner = attacker;", "r": "x"}]), OWNED_VAULT, ["Target.sol"], regions)
    assert not miss.ok and "anywhere in the file" in miss.errors[0]


def test_unsafe_or_meaningless_edits_are_rejected():
    regions = _loc("none").allowed_regions
    cases = [
        ([{"o": "pragma solidity 0.8.28;", "r": "pragma solidity ^0.8.0;"}], "pragma"),
        ([{"o": "        pendingOwner = next;", "r": "        selfdestruct(payable(msg.sender));"}], "selfdestruct"),
        ([{"o": "        pendingOwner = next;", "r": "        if (tx.origin == owner) pendingOwner = next;"}], "tx.origin"),
        ([{"o": "        pendingOwner = next;", "r": "        pendingOwner = next; // fixed"}], "changes no code"),
        ([{"o": "        pendingOwner = next;", "r": "a", "file": "../Other.sol"}], "not editable"),
        ([{"o": "        pendingOwner = next;", "r": "b", "sha": "0" * 64}], "original_sha256"),
        ([{"o": "        pendingOwner = next;", "r": "a"}, {"o": "pendingOwner = next;", "r": "b"}], "overlap"),
    ]
    for edits, needle in cases:
        r = apply_proposal(_proposal(edits), OWNED_VAULT, ["Target.sol"], regions)
        assert not r.ok and needle in " ".join(r.errors), (needle, r.errors)
    amb = apply_proposal(_proposal([{"o": "owner", "r": "x"}]), OWNED_VAULT, ["Target.sol"], regions)
    assert not amb.ok and "ambiguous" in amb.errors[0]


def test_duplicate_detection_ignores_whitespace_comments_and_messages():
    a = OWNED_VAULT.replace("pendingOwner = next;", 'require(msg.sender == owner, "a"); pendingOwner = next;')
    b = OWNED_VAULT.replace("pendingOwner = next;", 'require(msg.sender  ==  owner, "only owner"); /* c */ '
                                                    'pendingOwner = next;')
    assert normalized_sha256(a) == normalized_sha256(b) != normalized_sha256(OWNED_VAULT)


def test_schema_rejects_free_form_and_unbounded_output():
    with pytest.raises(Exception):
        PatchProposal.model_validate({"requirement_id": "r", "summary": "s", "edits": []})
    with pytest.raises(Exception):  # blank original: insertions must anchor on existing text
        _proposal([{"o": "   ", "r": "x"}])
    with pytest.raises(Exception):  # unknown keys are not accepted
        PatchProposal.model_validate({"requirement_id": "r", "summary": "s", "full_file": "...", "edits": []})
    schema = json.dumps(proposal_schema())
    assert "$ref" not in schema and "maxLength" in schema


def test_prompt_carries_the_counterexample_regions_constraints_and_feedback():
    task = owned_vault_task()
    loc = _loc("combined")
    fb = [{"attempt": 1, "outcome": "rejected at functionality",
           "items": ["the patch disables legitimate functionality: proposeOwner(address)"]}]
    msgs = build_prompt(task, loc, fb)
    sys_msg, user = msgs[0]["content"], msgs[1]["content"]
    assert "smallest change" in sys_msg.lower() and "always revert" in sys_msg
    assert "solc 0.8.28" in user and "Only the current owner may start an ownership transfer." in user
    assert "attacker (an arbitrary external account) calls `proposeOwner(address)`" in user
    assert "observed `owner`" in user and "(CHANGED)" in user
    assert "L1 [missing_authorization_guard]" in user and "lines 21-23" in user
    assert "Allowed patch locations" in user and "attempt 1: rejected at functionality" in user
    assert "  22|         pendingOwner = next;" in user
    assert "## Context" in user and "`address owner`" in user and "called by" in user
    for leak in ("seeded", "vulnerable_lines", "reference_fix", "ground_truth"):
        assert leak not in user.lower()


def test_ollama_generator_returns_a_validated_proposal_and_records_the_model():
    from patchwarden.repair.llm import OllamaClient, OllamaSettings, establish_model

    good = {"requirement_id": "r", "summary": "add the owner check", "edits": [
        {"file": "Target.sol", "location_id": "L1", "anchor": {"contract": "OwnedVault", "function": "proposeOwner(address)"},
         "original": "        pendingOwner = next;",
         "replacement": '        require(msg.sender == owner, "not owner");\n        pendingOwner = next;',
         "explanation": "only the owner may propose"}]}
    with MockOllama(chat_script=[{"content": "{\"edits\": 1}"}, {"content": json.dumps(good)}]) as m:
        s = OllamaSettings(base_url=m.base_url)
        client = OllamaClient(m.base_url, backoff_s=0)
        sel = establish_model(s, "mock-coder:1.5b", interactive=False, client=client)
        gen = OllamaPatchGenerator(client, sel)
        r = gen.generate(owned_vault_task(), _loc("combined"), [], 1)
        assert r.proposal is not None and r.proposal.edits[0].location_id == "L1"
        assert len(r.records) == 2 and r.records[0]["error"] and r.records[1]["model_digest"] == "a" * 64
        sent = m.chat_requests()[0]
        assert sent["format"]["properties"]["edits"]["type"] == "array" and sent["options"]["seed"] == 0
        assert gen.describe()["model"] == "mock-coder:1.5b"
    with MockOllama(chat_script=[{"content": "nope"}] * 3) as m:
        client = OllamaClient(m.base_url, backoff_s=0)
        sel = establish_model(OllamaSettings(base_url=m.base_url), "mock-coder:1.5b", interactive=False, client=client)
        r = OllamaPatchGenerator(client, sel, structured_retries=2).generate(owned_vault_task(), _loc("combined"), [], 1)
        assert r.proposal is None and "malformed model output" in r.error and len(r.records) == 3


def test_scripted_generator_is_marked_and_exhausts():
    g = ScriptedPatchGenerator([{"requirement_id": "r", "summary": "s", "edits": [
        {"file": "Target.sol", "location_id": "L1", "anchor": {"contract": "C", "function": "f()"},
         "original": "a", "replacement": "b", "explanation": "e"}]}])
    assert g.describe()["provider"] == "scripted" and "not a language model" in g.describe()["note"]
    assert g.generate(owned_vault_task(), None, [], 1).proposal is not None
    assert g.generate(owned_vault_task(), None, [], 2).error == "script exhausted"
    assert ATTACKER in build_prompt(owned_vault_task(), None)[1]["content"]


def test_generation_never_waits_beyond_the_remaining_inference_budget():
    import time

    from patchwarden.repair.llm import OllamaClient, OllamaSettings, establish_model

    with MockOllama(chat_script=[{"delay": 3, "content": "{}"}]) as m:
        client = OllamaClient(m.base_url, backoff_s=0)
        sel = establish_model(OllamaSettings(base_url=m.base_url), "mock-coder:1.5b", interactive=False, client=client)
        gen = OllamaPatchGenerator(client, sel)
        gen.timeout_cap_s = 1.0
        t0 = time.monotonic()
        r = gen.generate(owned_vault_task(), None, [], 1)
        assert r.proposal is None and "no answer within 1 s" in r.error and time.monotonic() - t0 < 2.5
        assert gen.describe()["selection"]["selected_by"] == "flag"


def test_liveness_evidence_distinguishes_intended_reverts_from_disabled_functions():
    from patchwarden.repair.validate import function_liveness

    R, U = "REACHABLE", "UNREACHABLE"
    # correct access-control fix: proposeOwner still succeeds for some caller; acceptOwnership after a proposal
    fixed = function_liveness([
        {"sequence": ["proposeOwner(address)"], "covers": {"function_reachable": R, "sequence_executable": U}},
        {"sequence": ["acceptOwnership()"], "covers": {"function_reachable": U}},
        {"sequence": ["proposeOwner(address)", "acceptOwnership()"], "covers": {"last_step_success": R}}])
    assert fixed["proposeOwner(address)"]["alive"] and fixed["acceptOwnership()"]["alive"]
    # disabling patch: no caller can make proposeOwner return
    disabled = function_liveness([
        {"sequence": ["proposeOwner(address)"], "covers": {"function_reachable": U, "last_step_success": U}},
        {"sequence": ["proposeOwner(address)", "setFee(uint256)"], "covers": {"function_reachable": R}}])
    assert disabled["proposeOwner(address)"] == {"alive": False, "dead": True}
    # single use: the repeated call SHOULD fail; the first call must still work
    single = function_liveness([{"sequence": ["claim()", "claim()"], "covers": {
        "first_step_success": R, "last_step_success": U, "sequence_executable": U}}])
    assert single["claim()"] == {"alive": True, "dead": False}
    wrap = function_liveness([{"sequence": ["add(uint256)", "add(uint256)"], "classification": {"covers": [
        {"id": "all_steps_success", "status": R}, {"id": "last_step_success", "status": R}]}}])
    assert wrap["add(uint256)"]["alive"]


def test_related_properties_accept_a_complete_no_violation_exploration_only():
    from patchwarden.repair.validate import _complete_no_violation

    ok = {"status": "UNKNOWN", "sequence_checks": [{"classification": {"status": "UNKNOWN", "main_exitcode_name": "PASS",
                                                                        "incomplete_signals": [], "run_signals": [],
                                                                        "modelling_blockers": []}}]}
    assert _complete_no_violation(ok)
    for bad in ({"main_exitcode_name": "TIMEOUT"}, {"incomplete_signals": ["loop bound"]}, {"status": "VIOLATED"}):
        sc = {"classification": {**ok["sequence_checks"][0]["classification"], **bad}}
        assert not _complete_no_violation({"status": "UNKNOWN", "sequence_checks": [sc]})
    assert not _complete_no_violation({"status": "UNKNOWN", "sequence_checks": []})
