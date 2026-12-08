"""Rules v3 (src/patchwarden/rules_v3) and the model-proposed-properties arm (src/patchwarden/llmprops): install/uninstall,
environment stubs, scheduling order, payload replay, the U9 payee rule, the arm's translation and the D2 column.

Synthetic facts only (no benchmark input, no model call, no tools). Tests that install the overlay restore the frozen
state afterwards, so the v1 and v2 suites are unaffected."""

from __future__ import annotations

import importlib.util
from dataclasses import dataclass
from pathlib import Path

import pytest

from patchwarden.analysis.facts import ExternalCall
from patchwarden.errors import PropertyError

from tests.unit.factories import REPO, cfg, contract, fn, sv


@pytest.fixture
def v3():
    from patchwarden import rules_v3

    h = rules_v3.install()
    try:
        yield h
    finally:
        rules_v3.uninstall()


# ---------------------------------------------------------------- install / uninstall
def test_install_registers_and_uninstall_restores_everything(v3):
    from patchwarden.bench import findings as F
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R
    from patchwarden.properties import model as M
    from patchwarden.properties import templates as T
    from patchwarden.rules_v3 import NEW_TEMPLATE_FAMILY, NEW_TEMPLATES, infer_v3

    assert v3.startswith("f0acc0e40298cddf+v2.") and "+v3." in v3
    assert R.rules_hash() == v3 and R.infer_candidates is infer_v3.infer_candidates
    assert all(t in M.TEMPLATES for t in NEW_TEMPLATES)
    assert all(F.TEMPLATE_FAMILY[t] == f for t, f in NEW_TEMPLATE_FAMILY.items())
    assert "supply_consistency" in X.PREFIX_TEMPLATES and X.order_units.__module__.endswith("explore_v3")
    assert T.resolve_sequence.__module__.endswith("templates_v3")


def test_after_uninstall_the_frozen_v1_state_is_back():
    from patchwarden import rules_v3
    from patchwarden.bench import findings as F
    from patchwarden.discovery import explore as X
    from patchwarden.discovery import run as R
    from patchwarden.properties import model as M
    from patchwarden.properties import templates as T

    rules_v3.install()
    rules_v3.uninstall()
    assert R.rules_hash() == "f0acc0e40298cddf"
    assert "no_overflow_expr" not in M.TEMPLATES and "supply_consistency" not in F.TEMPLATE_FAMILY
    assert X.order_units.__module__ == "patchwarden.discovery.explore"
    assert T.resolve_sequence.__module__ == "patchwarden.properties.templates"
    assert not hasattr(T.TemplateCompiler, "_t_no_overflow_expr")


# ---------------------------------------------------------------- environment stubs
def test_stub_answers_declared_selectors_with_neutral_values():
    from patchwarden.rules_v3.env_v3 import STUB_NAME, stub_source

    src = stub_source({"0xc45a0155": ["address"], "0x12345678": ["bool", "uint256"], "0x0badf00d": []})
    assert f"contract {STUB_NAME}" in src and "receive() external payable {}" in src
    assert "if (s == bytes4(0xc45a0155)) return abi.encode(address(this));" in src
    assert "abi.encode(true, uint256(0))" in src and 'if (s == bytes4(0x0badf00d)) return "";' in src


def test_setup_places_the_stub_at_each_hard_coded_address_and_symbolic_storage_for_tier2(v3):
    from patchwarden.properties import harness as Hm
    from patchwarden.rules_v3 import env_v3

    env_v3.ENV["Tok"] = {"addresses": [0x7A250D5630B4CF539739DF2C5DACB4C659F2488D], "functions": {}, "attacker": True}

    @dataclass
    class Plan:
        deploy_contract: str = "Tok"
        v3_symbolic_storage: bool = True

    orig = env_v3._ORIG["deploy_setup_lines"]
    env_v3._ORIG["deploy_setup_lines"] = lambda plan, target_file, indent="        ": [indent + "DEPLOY;"]
    try:
        lines = [x.strip() for x in Hm.deploy_setup_lines(Plan(), "Target.sol")]
    finally:
        env_v3._ORIG["deploy_setup_lines"] = orig
    assert lines[0] == f"address aegisStub = address(new {env_v3.STUB_NAME}());"
    assert lines[1] == f"vm.etch(address(uint160({0x7A250D5630B4CF539739DF2C5DACB4C659F2488D})), aegisStub.code);"
    assert lines[2] == f"vm.etch(address(uint160({env_v3.ATTACKER_ADDRESS})), aegisStub.code);"
    assert lines[3] == "DEPLOY;" and lines[-1] == "svm.enableSymbolicStorage(target);"


# ---------------------------------------------------------------- scheduling
def test_units_are_checked_shortest_first_keeping_the_frozen_order_within_a_length(v3):
    from patchwarden.discovery.explore import Unit
    from patchwarden.rules_v3 import explore_v3

    us = [Unit("a3", "a", ("f", "g", "h"), [], "prefixed"), Unit("b1", "b", ("g",), [], "enumerated"),
          Unit("a1", "a", ("h",), [], "prefixed"), Unit("c2", "c", ("f", "g"), [], "enumerated"),
          Unit("b2", "b", ("f", "g"), [], "enumerated")]
    orig = explore_v3._ORIG["order_units"]
    explore_v3._ORIG["order_units"] = lambda *a, **k: list(us)
    try:
        got = [u.uid for u in explore_v3.order_units("semantic", {}, {}, {}, None, {})]
    finally:
        explore_v3._ORIG["order_units"] = orig
    assert got == ["b1", "a1", "c2", "b2", "a3"]


# ---------------------------------------------------------------- payload replay
def _batch_contract():
    batch = fn("batch", [("calls", "bytes[]")], selector="0x1e897afb", payable=True)
    commit = fn("commit", selector="0x3c7a3aff", payable=True, writes=["commitments"])
    return contract([batch, commit], state_vars=[sv("commitments", mapping=True, slot=0)], auth_vars=[],
                    name="Batcher")


def _payload_property(data: str = "3c7a3aff"):
    from patchwarden.properties.model import Property

    return Property.model_validate({
        "schema": "patchwarden.property/1", "id": "p", "title": "t", "kind": "accounting",
        "template": "value_counted_once", "target": {"contract": "Batcher", "sequence": [f"payload:batch(bytes[]):{data}"]},
        "params": {"ledger": "commitments", "function": "batch(bytes[])"},
        "evidence": {"source": "static_analysis", "justification": "x"}})


def test_a_pinned_payload_call_is_rebuilt_for_replay(v3):
    from patchwarden.properties import templates as T

    seq = T.resolve_sequence(cfg(), _batch_contract(), _payload_property(), ["batch(bytes[])"])
    assert len(seq) == 1 and seq[0].kind == "payload" and seq[0].raw_calldata == "3c7a3aff" and seq[0].payable
    with pytest.raises(PropertyError):
        T.resolve_sequence(cfg(), _batch_contract(), _payload_property(), ["commit()"])


def test_a_malformed_payload_cannot_be_exercised(v3):
    from patchwarden.properties.templates import TemplateCompiler

    with pytest.raises(PropertyError):
        TemplateCompiler(cfg(), _batch_contract()).fixed_sequence(_payload_property("xyz"))


# ---------------------------------------------------------------- U9: ether paid to an address the caller cannot set
def _payout(guarded_setter: bool | None):
    from patchwarden.analysis.facts import AuthPredicate

    send = ExternalCall("transfer", "owner", "storage", False, True, "owner.transfer(this.balance)")
    fns = [fn("withdraw", selector="0x3ccfd60b", external_calls=[send])]
    if guarded_setter is not None:
        auth = [AuthPredicate("equals", "msg.sender", "admin", "function", "", [])] if guarded_setter else None
        fns.append(fn("setOwner", [("o", "address")], selector="0x13af4035", writes=["owner"], auth=auth))
    return contract(fns, state_vars=[sv("owner", "address", slot=0), sv("admin", "address", slot=1)], auth_vars=[])


@pytest.mark.parametrize("setter,payee", [(None, True), (True, True), (False, False)])
def test_ether_to_an_address_the_caller_cannot_set_is_not_taken(v3, setter, payee):
    from patchwarden.analysis.sdg import build_sdg
    from patchwarden.discovery.infer import Candidate
    from patchwarden.rules_v3.infer_v3 import InferenceV3

    c = _payout(setter)
    cand = Candidate(id="x", family="asset", template="ether_outflow_bounded", relation=None, title="t",
                     status="proposed", rationale="", property={"params": {}})
    InferenceV3(c, build_sdg(c)).ether_to_authority([cand])
    assert (cand.property["params"].get("authority_payees") == ["owner"]) is payee


# ---------------------------------------------------------------- the model-proposed-properties arm
def _tok():
    transfer = fn("transfer", [("to", "address"), ("value", "uint256")], selector="0xa9059cbb", writes=["balances"])
    buy = fn("buy", selector="0xa6f2ae3a", payable=True, writes=["balances"])
    return contract([transfer, buy], state_vars=[sv("balances", mapping=True, slot=0), sv("totalSupply", slot=1)],
                    auth_vars=[], name="Tok")


def test_replies_are_read_from_plain_or_fenced_json():
    from patchwarden.llmprops import ProposalError, parse_reply

    one = '{"properties": [{"kind": "invariant", "invariant": "post.totalSupply >= 0"}]}'
    assert parse_reply(one)[0]["kind"] == "invariant"
    assert len(parse_reply("Here:\n```json\n" + one + "\n```\nthanks")) == 1
    with pytest.raises(ProposalError):
        parse_reply("no json here")


def test_function_properties_are_translated_and_checked_for_the_listed_entry_points():
    from patchwarden.llmprops import property_of

    raw = {"title": "t", "family": "accounting", "kind": "function", "function": "transfer",
           "require": "arg.to != caller", "ensure": "post.balances[caller] == pre.balances[caller] - arg.value"}
    p = property_of(raw, _tok(), 0, "m")
    assert p["template"] == "llm_function" and p["params"]["function"] == "transfer(address,uint256)"
    # pinned as the last call, any entry point allowed before it (setup prefixes; replay of prefixed witnesses)
    assert p["target"] == {"contract": "Tok", "functions": ["*"], "sequence": ["transfer(address,uint256)"]}
    assert p["_functions"] == ["transfer(address,uint256)"]
    assert p["params"]["observes"] == ["balances"] and p["evidence"]["source"] == "user"
    assert p["assumptions"]["caller_unauthorized"] is True and p["assumptions"]["caller_may_be_deployer"] is False
    with pytest.raises(PropertyError):
        property_of({**raw, "ensure": "arg.amount > 0"}, _tok(), 0, "m")  # not a parameter
    with pytest.raises(PropertyError):
        property_of({**raw, "family": "reentrancy-ish"}, _tok(), 0, "m")
    with pytest.raises(PropertyError):
        property_of({**raw, "ensure": "arg.value > 0 ==> post.totalSupply > 0"}, _tok(), 0, "m")
    nonpay = property_of({**raw, "ensure": "post.eth(target) == pre.eth(target) + msg.value"}, _tok(), 0, "m")
    assert "msg.value" not in nonpay["params"]["ensure"]  # transfer is not payable: msg.value is 0


def test_a_contract_with_constructor_parameters_is_deployed_with_synthesized_arguments():
    from patchwarden.analysis.facts import Param
    from patchwarden.llmprops import candidates_of, property_of

    c = _tok()
    raw = {"title": "t", "family": "accounting", "kind": "invariant", "invariant": "post.totalSupply >= 0"}
    assert "deployment" not in property_of(raw, c, 0, "m")  # no constructor parameter: unchanged
    c.constructor_params = [Param("owner_", "address"), Param("supply", "uint256")]
    p = property_of(raw, c, 0, "m")
    assert p["deployment"] == {"constructor_args": ["@deployer", 10 ** 18]}  # as the rule inference synthesizes
    note = p["evidence"]["details"]["deployment"]
    assert "owner_=@deployer" in note and note in candidates_of("u", [p])[0].assumptions
    c.constructor_params = [Param("cb", "function")]
    with pytest.raises(PropertyError):
        property_of(raw, c, 0, "m")


def test_invariants_may_only_use_the_state_after_the_calls():
    from patchwarden.llmprops import property_of

    ok = property_of({"title": "t", "family": "asset_conservation", "kind": "invariant",
                      "invariant": "post.balances[caller] <= post.totalSupply"}, _tok(), 0, "m")
    assert ok["template"] == "llm_invariant" and ok["target"]["functions"] == ["buy()", "transfer(address,uint256)"]
    assert ok["bounds"]["sequence_depth"] == 3
    with pytest.raises(PropertyError):
        property_of({"title": "t", "family": "accounting", "kind": "invariant",
                     "invariant": "post.totalSupply >= pre.totalSupply"}, _tok(), 0, "m")


def _owned():
    from dataclasses import replace

    propose = fn("proposeOwner", [("next", "address")], selector="0x710bf322", writes=["pendingOwner"])
    accept = replace(fn("acceptOwnership", selector="0x79ba5097", writes=["owner", "pendingOwner"]),
                     state_reads=["pendingOwner"], conditions_read_vars=["pendingOwner"])
    fee = fn("setFee", [("bps", "uint256")], selector="0x69fe0e2d", writes=["feeBps"])
    return contract([propose, accept, fee], state_vars=[sv("owner", "address", slot=0),
                                                        sv("pendingOwner", "address", slot=1), sv("feeBps", slot=2)],
                    auth_vars=[], name="Owned")


def test_the_arm_checks_setup_prefixes_that_feed_the_checked_call(v3):
    from patchwarden import llmprops as L
    from patchwarden.discovery import explore as X
    from patchwarden.properties.model import Property

    L.install_templates()
    try:
        c = _owned()
        raw = [{"title": "f", "family": "authorization", "kind": "function", "function": "acceptOwnership()",
                "require": "true", "ensure": "post.owner == deployer"},
               {"title": "i", "family": "authorization", "kind": "invariant", "invariant": "post.owner != caller"}]
        cands = L.candidates_of("u", [L.property_of(r, c, i, "m") for i, r in enumerate(raw)])
        items = [(cd, Property.model_validate(cd.property)) for cd in cands]
        pool, info = X.build_pool(cfg(), c, items, depth=3)
        fsig, isig = ({u.sigs for u in pool[cd.id]} for cd in cands)
        a, p = "acceptOwnership()", "proposeOwner(address)"
        # the function property: its call last, after prefixes that write what a later call reads (setFee writes
        # nothing acceptOwnership reads, so no sequence contains it)
        feeding = {(a,), (p, a), (a, a)} | {(x, y, a) for x in (p, a) for y in (p, a)}
        assert fsig == feeding
        # the invariant: every one-call unit, and longer ones whose last call writes owner and whose calls feed it
        assert {s for s in isig if len(s) == 1} == {(p,), (a,), ("setFee(uint256)",)}
        assert {s for s in isig if len(s) > 1} == feeding - {(a,)}
        assert info[cands[1].id]["llm_pruned_irrelevant_prefix"] > 0
    finally:
        L.uninstall_templates()
    assert X.build_pool is __import__("patchwarden.rules_v3.explore_v3", fromlist=["x"]).build_pool


def test_function_properties_are_anchored_at_the_last_call():
    from patchwarden.llmprops import _anchor

    assert _anchor("pre.balances[arg.to] + msg.value <= post.balances[arg.to]", 2) == \
        "at2.balances[s2.to] + s2.value <= post.balances[s2.to]"


# ---------------------------------------------------------------- the D2 column
def test_logic_error_units_are_scored_by_location_in_the_corrected_column():
    spec = importlib.util.spec_from_file_location("pgpt_v3", REPO / "scripts" / "pgpt_v3.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    pn = m._load("pgpt_native", "scripts/pgpt_native.py")
    f = [{"id": "a", "claim": "finding", "family": "arithmetic", "functions": ["doAirdrop"], "sites": []}]
    logic = m._verdicts(pn, {"benchmark_type": "logic error"}, {"doAirdrop"}, f)
    over = m._verdicts(pn, {"benchmark_type": "access control"}, {"doAirdrop"}, f)
    assert logic["primary"] is False and logic["lenient"] is True and logic["corrected"] is True
    assert over["primary"] is False and over["corrected"] is False and over["lenient"] is True
    assert Path(m.PROTOCOL).name == "protocol_v3.json"


def test_tier_evidence_is_located_by_bare_function_name():
    spec = importlib.util.spec_from_file_location("pgpt_v3", REPO / "scripts" / "pgpt_v3.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    pn = m._load("pgpt_native", "scripts/pgpt_native.py")
    rec = {"tiers": {"symbolic_state": [{"status": "VIOLATED", "title": "iso", "functions": ["approve(address,uint256)"],
                                         "checks": [{"status": "VIOLATED",
                                                     "sequence": ["transferFrom(address,address,uint256)"]},
                                                    {"status": "HOLDS", "sequence": ["burn(uint256)"]}]}],
                     "static": [{"function": "play()", "name": "play"}], "environment": {}}}
    ev = m._tier_evidence(pn, rec, {"transferFrom"})
    assert ev["tier2_in_labeled_function"] == ["iso"] and ev["static_in_labeled_function"] == []
    assert m._tier_evidence(pn, rec, {"approve"})["tier2_in_labeled_function"] == ["iso"]
    assert m._tier_evidence(pn, rec, {"burn"})["tier2_in_labeled_function"] == []  # a sequence that held
    assert m._tier_evidence(pn, rec, {"play"})["static_in_labeled_function"] == ["play()"]


def test_a_recorded_deviation_replaces_the_locked_hash_of_the_files_it_changed():
    spec = importlib.util.spec_from_file_location("pgpt_v3", REPO / "scripts" / "pgpt_v3.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    proto = {"code_sha256": {"a.py": "1", "b.py": "2", "c.py": "3"}, "protocol_sha256": "P"}
    devs = [{"id": "D3", "applies_to": ["u"]},
            {"id": "D4", "files_changed": {"a.py": {"old_sha256": "1", "new_sha256": "9"},
                                           "b.py": {"old_sha256": "x", "new_sha256": "8"}}}]
    want, used = m._locked_hashes(proto, devs)
    # a deviation replaces only the hash it knew; files it does not list stay locked as pre-registered
    assert want == {"a.py": "9", "b.py": "2", "c.py": "3"} and used == ["D4"]
    later = devs + [{"id": "D5", "files_changed": {"a.py": {"old_sha256": "9", "new_sha256": "7"}}}]
    assert m._locked_hashes(proto, later)[0]["a.py"] == "7"  # changes chain in the order recorded
