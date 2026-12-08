"""Phase 2, task 2: the Semantic Dependency Graph is built deterministically from analysis facts
and persisted as JSON."""

import json

import pytest

from patchwarden.analysis.facts import AuthPredicate, StateVar
from patchwarden.analysis.sdg import SDG_SCHEMA, build_sdg, edges_of, read_sdg, write_sdg

from tests.unit.factories import contract, fn

OWNER_AUTH = AuthPredicate("equals", "msg.sender", "owner", "function", "msg.sender == owner", [9])


def owned_vault(guard_propose: bool = False):
    ctor = fn("constructor", writes=["owner"])
    ctor.is_constructor, ctor.is_entry_point, ctor.signature = True, False, ""
    ctor.write_effects = [{"variable": "owner", "keys": [], "op": "assign", "value": "msg.sender"}]
    propose = fn("proposeOwner", [("next", "address")], writes=["pendingOwner"],
                 auth=[OWNER_AUTH] if guard_propose else [])
    propose.write_effects = [{"variable": "pendingOwner", "keys": [], "op": "assign", "value": "param:next"}]
    accept = fn("acceptOwnership", writes=["owner", "pendingOwner"])
    accept.state_reads = ["pendingOwner"]
    accept.conditions_read_vars = ["pendingOwner"]
    accept.guard_comparisons = [{"variable": "pendingOwner", "keys": [], "op": "==", "other": "msg.sender"}]
    accept.authorization = [AuthPredicate("equals", "msg.sender", "pendingOwner", "function", "", [12])]
    set_fee = fn("setFee", [("bps", "uint256")], writes=["feeBps"], auth=[OWNER_AUTH])
    set_fee.state_reads = ["owner"]
    set_fee.conditions_read_vars = ["owner"]
    svs = [StateVar("owner", "address", "public", 0, 0, 20, "V", value_abi="address"),
           StateVar("pendingOwner", "address", "public", 1, 0, 20, "V", value_abi="address"),
           StateVar("feeBps", "uint256", "public", 2, 0, 32, "V", value_abi="uint256")]
    return contract([ctor, propose, accept, set_fee], state_vars=svs, name="V")


def test_nodes_and_edges_cover_calls_storage_auth_and_transitions():
    g = build_sdg(owned_vault())
    ids = {n["id"] for n in g["nodes"]}
    assert {"fn:proposeOwner(address)", "fn:acceptOwnership()", "var:owner", "var:pendingOwner",
            "auth:equals:msg.sender:owner"} <= ids
    w = edges_of(g, "writes", "fn:proposeOwner(address)", "var:pendingOwner")
    assert w and w[0]["effects"][0]["value"] == "param:next"
    assert edges_of(g, "guard_compares", "fn:acceptOwnership()", "var:pendingOwner")[0]["other"] == "msg.sender"
    assert edges_of(g, "guarded_by", "fn:setFee(uint256)")
    assert edges_of(g, "auth_reads", "auth:equals:msg.sender:owner", "var:owner")
    # state-transition dependency: proposing enables accepting
    en = edges_of(g, "enables", "fn:proposeOwner(address)", "fn:acceptOwnership()")
    assert en and en[0]["variables"] == ["pendingOwner"]


def test_summaries_expose_writers_and_multi_step_needs():
    s = build_sdg(owned_vault())["summaries"]
    owner = s["variables"]["owner"]
    assert owner["entry_writers"] == ["fn:acceptOwnership()"] and owner["constructor_writes"]
    assert s["variables"]["pendingOwner"]["unguarded_entry_writers"] == ["fn:proposeOwner(address)"]
    acc = s["functions"]["fn:acceptOwnership()"]
    assert "fn:proposeOwner(address)" in acc["enabled_by"] and acc["needs_prior_transaction"] is True
    assert s["functions"]["fn:setFee(uint256)"]["guarded"] is True
    # the corrected vault guards proposeOwner: no unguarded writer of pendingOwner remains
    fixed = build_sdg(owned_vault(guard_propose=True))["summaries"]
    assert fixed["variables"]["pendingOwner"]["unguarded_entry_writers"] == []


def test_sdg_is_deterministic_and_round_trips(tmp_path):
    a, b = build_sdg(owned_vault()), build_sdg(owned_vault())
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    path = tmp_path / "sdg.json"
    write_sdg(a, path)
    assert read_sdg(path) == json.loads(json.dumps(a))
    assert a["schema"] == SDG_SCHEMA
    (tmp_path / "bad.json").write_text(json.dumps({"schema": "x"}))
    with pytest.raises(ValueError):
        read_sdg(tmp_path / "bad.json")
