"""The v4 model-proposed-properties arm (src/patchwarden/llmprops_v4): the knowledge base and its lexical shortlist, the
view-call language, the translation of the three property kinds, and the proposal loop (selection, reference
examples, repair rounds, limits) with a scripted model.

Synthetic data only (a two-row knowledge base written here, contracts built from factories; no benchmark input, no
model call, no tools)."""

from __future__ import annotations

import csv
import json

import pytest

from patchwarden.errors import PropertyError

from tests.unit.factories import cfg, contract, fn, sv

PROPS_HEADER = ["SpecHash", "SpecIndex", "Type", "Name", "StartLine", "EndLine", "MethodsInRule", "RuleContent",
                "RelatedFunctions", "FunctionBodies", "FilePath", "Project", "ContractCode", "StateVarAssignment",
                "RuleContentNL", "Funcitonality"]


def _kb(tmp_path):
    from patchwarden.llmprops_v4 import kb as KB

    d = tmp_path / "kbrepo" / "rule_classification" / "category_of_spec"
    d.mkdir(parents=True)
    rows = [
        {"Type": "rule", "Name": "withdrawDecreasesBalance", "MethodsInRule": "withdraw | balanceOf",
         "RuleContent": "rule withdrawDecreasesBalance(uint256 amount) { withdraw(e, amount); assert true; }",
         "FunctionBodies": "function withdraw(uint256 amount) external { balances[msg.sender] -= amount; }",
         "Project": "vault", "Funcitonality": "Functionality: Withdraw deposited ether from the vault."},
        {"Type": "invariant", "Name": "totalSupplyIsSumOfBalances", "MethodsInRule": "totalSupply",
         "RuleContent": "invariant totalSupplyIsSumOfBalances() totalSupply() == sumOfBalances",
         "FunctionBodies": "function mint(address to, uint256 amount) external { totalSupply += amount; }",
         "Project": "token", "Funcitonality": "Mint tokens and track the total supply."},
    ]
    with (d / "combied_output_train_all_with_functionality.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=PROPS_HEADER)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in PROPS_HEADER})
    with (d / "combied_output_train_all_with_functionality_responses.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["RuleContent", "Response"])
        w.writeheader()
        w.writerow({"RuleContent": rows[0]["RuleContent"], "Response": "Withdrawing lowers the caller's balance."})
    return KB, tmp_path / "kbrepo"


def _token():
    """deposit/withdraw/transfer plus two views; the views carry the v4 return facts."""
    bal = fn("balanceOf", [("account", "address")], selector="0x70a08231", view=True)
    bal.v4, bal.state_reads = {"returns": ["uint256"]}, ["balances"]
    ts = fn("totalSupply", selector="0x18160ddd", view=True)
    ts.v4, ts.state_reads = {"returns": ["uint256"]}, ["supply"]
    pair = fn("pair", selector="0x00000001", view=True)
    pair.v4 = {"returns": ["uint256", "uint256"]}  # two values: not readable
    return contract([fn("deposit", selector="0xd0e30db0", payable=True, writes=["balances", "supply"]),
                     fn("withdraw", [("amount", "uint256")], selector="0x2e1a7d4d", writes=["balances", "supply"]),
                     fn("transfer", [("to", "address"), ("amount", "uint256")], selector="0xa9059cbb",
                        writes=["balances"]),
                     bal, ts, pair],
                    state_vars=[sv("balances", mapping=True, observable=False, slot=0), sv("supply", slot=1),
                                sv("owner", "address", slot=2)])


# ---------------------------------------------------------------- knowledge base
def test_the_knowledge_base_joins_descriptions_and_shortlists_deterministically(tmp_path):
    KB, repo = _kb(tmp_path)
    es = KB.load(repo)
    assert [e.id for e in es] == ["kb000", "kb001"]
    assert es[0].functionality == "Withdraw deposited ether from the vault."  # the "Functionality:" prefix dropped
    assert es[0].verifies == "Withdrawing lowers the caller's balance." and es[1].verifies == ""
    ix = KB.Index(es)
    assert [e.id for e, _ in ix.search(KB.words("withdraw balances"), 2)] == ["kb000", "kb001"]
    assert [e.id for e, _ in ix.search(KB.words("mint totalSupply"), 1)] == ["kb001"]
    assert ix.search(KB.words("withdraw"), 5, exclude_projects={"vault"})[0][0].id == "kb001"
    assert set(KB.fingerprint(repo)["files"]) == set(KB.KB_FILES.values())


def test_identifier_words_split_camel_case_and_drop_keywords():
    from patchwarden.llmprops_v4.kb import words

    assert words("transferFrom(address from, uint256 amount) totalSupply ERC20Token") == \
        ["transfer", "amount", "total", "supply", "erc", "token"]


# ---------------------------------------------------------------- view calls
def _ctx(c, max_point=None):
    from patchwarden.properties.dsl import DslContext, ObservationRegistry

    reg = ObservationRegistry({v.name: v for v in c.state_vars})
    return DslContext({"pre": 0, "post": 1}, {"caller": "caller", "target": "target", "deployer": "DEPLOYER"}, reg,
                      max_point), reg


def test_only_single_value_views_and_public_elementary_getters_are_readable():
    from patchwarden.llmprops_v4.views import views_of

    shown = [v.shown() for v in views_of(_token())]
    assert shown == ["balanceOf(address account) returns uint256", "totalSupply() returns uint256",
                     "supply() returns uint256 [public variable]", "owner() returns address [public variable]"]


def test_view_calls_compile_to_observations_captured_with_a_staticcall():
    from patchwarden.llmprops_v4 import views as V

    c = _token()
    ctx, reg = _ctx(c)
    sol = V.compile_v4("post.balanceOf(caller) >= pre.balanceOf(caller) && post.totalSupply() > 0", ctx,
                       V.views_of(c))
    obs = [o for o in reg.items if o.kind == "view"]
    assert [(o.point, o.var, o.keys) for o in obs] == [(1, "balanceOf(address)", ["address((caller))"]),
                                                       (0, "balanceOf(address)", ["address((caller))"]),
                                                       (1, "totalSupply()", [])]
    assert sol == f"({obs[0].local} >= {obs[1].local} && {obs[2].local} > 0)"
    line = V.capture(obs[0])[0]
    assert line.startswith(f"uint256 {obs[0].local} = abi.decode({V.VIEW_FN}(target, abi.encodeWithSelector("
                           "bytes4(0x70a08231), address((caller))))")
    assert "require(ok && r.length >= 32" in V.FREE_FUNCTION.format()


@pytest.mark.parametrize("expr, msg", [
    ("post.balanceOf() > 0", "no such overload"),
    ("post.allowance(caller, target) > 0", "not a readable view function"),
    ("post.pair() > 0", "not a readable view function"),
])
def test_unusable_view_calls_are_rejected_with_the_reason(expr, msg):
    from patchwarden.llmprops_v4 import views as V

    c = _token()
    ctx, _reg = _ctx(c)
    with pytest.raises(PropertyError, match=msg):
        V.compile_v4(expr, ctx, V.views_of(c))


def test_a_view_call_in_an_assumption_may_only_read_the_state_before():
    from patchwarden.llmprops_v4 import views as V

    c = _token()
    ctx, _reg = _ctx(c, max_point=0)
    with pytest.raises(PropertyError, match="state before"):
        V.compile_v4("post.totalSupply() > 0", ctx, V.views_of(c))


def test_view_calls_nest_inside_ether_balances_and_mapping_keys():
    from patchwarden.llmprops_v4 import views as V

    c = _token()
    ctx, reg = _ctx(c)
    V.compile_v4("post.eth(post.owner()) >= 0", ctx, V.views_of(c))
    assert {o.kind for o in reg.items} == {"view", "eth"}


def test_only_view_functions_and_type_conversions_can_be_called():
    """A call on an argument compiles to Solidity that does not build (seen in the plumbing run: gemma wrote
    ``arg.newMaintainer()``); it is rejected so that the model gets the error in its repair round."""
    from patchwarden.llmprops_v4 import views as V
    from patchwarden.properties.dsl import DslContext, ObservationRegistry

    c = _token()
    reg = ObservationRegistry({v.name: v for v in c.state_vars})
    ctx = DslContext({"pre": 0, "post": 1}, {"caller": "caller", "target": "target", "arg.to": "s0arg0"}, reg)
    V.compile_v4("uint256(post.totalSupply()) <= type(uint256).max && post.owner() != address(0)", ctx,
                 V.views_of(c))
    with pytest.raises(PropertyError, match=r"'arg\.to\(\.\.\.\)' is not callable"):
        V.compile_v4("post.owner() == arg.to()", ctx, V.views_of(c))
    with pytest.raises(PropertyError, match="is not callable"):
        V.compile_v4("post.balanceOf(arg.to()) > 0", ctx, V.views_of(c))


# ---------------------------------------------------------------- translation
def test_the_three_kinds_are_translated_with_their_templates_and_depths():
    from patchwarden.llmprops_v4 import property_of, views_of

    c = _token()
    vs = views_of(c)
    inv = property_of({"title": "t", "family": "asset_conservation", "kind": "invariant",
                       "invariant": "post.totalSupply() >= post.balanceOf(caller)"}, c, 0, "m", vs)
    tr = property_of({"title": "t", "family": "account_isolation", "kind": "transition", "require": "true",
                      "ensure": "post.balanceOf(deployer) >= pre.balanceOf(deployer)"}, c, 1, "m", vs)
    fu = property_of({"title": "t", "family": "accounting", "kind": "function", "function": "withdraw",
                      "require": "arg.amount > 0", "ensure": "post.supply < pre.supply"}, c, 2, "m", vs)
    assert (inv["template"], inv["bounds"]["sequence_depth"]) == ("llm4_invariant", 3)
    assert (tr["template"], tr["bounds"]["sequence_depth"], tr["kind"]) == ("llm4_transition", 2, "state_transition")
    assert fu["template"] == "llm4_function" and fu["target"]["sequence"] == ["withdraw(uint256)"]
    # pruning sees through view calls: balanceOf reads balances, totalSupply reads supply
    assert inv["params"]["observes"] == ["balances", "supply"] and tr["params"]["observes"] == ["balances"]


@pytest.mark.parametrize("raw, msg", [
    ({"kind": "transition", "require": "true", "ensure": "post.supply >= arg.amount"}, "may not reference arguments"),
    ({"kind": "transition", "require": "post.supply > 0", "ensure": "true"}, "may not reference the state after"),
    ({"kind": "invariant", "invariant": "post.supply >= pre.supply"}, "only reference the state after"),
    ({"kind": "rule", "invariant": "true"}, "is not 'invariant', 'function' or 'transition'"),
])
def test_properties_outside_the_language_are_rejected(raw, msg):
    from patchwarden.llmprops_v4 import property_of, views_of

    c = _token()
    with pytest.raises(PropertyError, match=msg):
        property_of({"title": "t", "family": "accounting", **raw}, c, 0, "m", views_of(c))


# ---------------------------------------------------------------- the proposal loop
GOOD = {"title": "supply never exceeded", "family": "asset_conservation", "kind": "invariant",
        "invariant": "post.totalSupply() >= post.balanceOf(caller)"}
BAD = {"title": "bad family", "family": "magic", "kind": "invariant", "invariant": "post.supply >= 0"}
FIXED = {**BAD, "family": "accounting"}


@pytest.fixture
def no_compile(monkeypatch):
    from patchwarden import llmprops_v4 as L

    monkeypatch.setattr(L, "compile_check", lambda cfg_, c, pj: None)
    return L


def _props(*ps):
    return json.dumps({"properties": list(ps)})


def test_retrieval_shows_the_examples_the_model_selected(tmp_path, no_compile):
    from patchwarden.pilot_v2.model import ScriptedModel

    L = no_compile
    KB, repo = _kb(tmp_path)
    m = ScriptedModel([json.dumps({"selected": [{"id": "kb001", "reason": "supply"}, {"id": "kb999"}]}),
                       _props(GOOD)])
    rec = L.propose(m, [("T.sol", "contract T {}")], _token(), cfg(), "u", index=KB.Index(KB.load(repo)))
    assert [c["purpose"] for c in rec["calls"]] == ["select", "propose"]
    assert rec["retrieval"]["source"] == "model" and [s["id"] for s in rec["retrieval"]["selected"]] == ["kb001"]
    prompt = m.seen[1]["messages"][1]["content"]
    assert "reference 1: totalSupplyIsSumOfBalances" in prompt and "withdrawDecreasesBalance" not in prompt
    assert "kb000" in m.seen[0]["messages"][1]["content"] and rec["properties"] == 1


def test_an_unreadable_selection_falls_back_to_the_lexical_shortlist(tmp_path, no_compile):
    from patchwarden.pilot_v2.model import ScriptedModel

    L = no_compile
    KB, repo = _kb(tmp_path)
    m = ScriptedModel(["I would pick the first one.", _props(GOOD)])
    rec = L.propose(m, [("T.sol", "")], _token(), cfg(), "u", index=KB.Index(KB.load(repo)))
    assert rec["retrieval"]["source"] == "fallback_lexical" and len(rec["retrieval"]["selected"]) == 2


def test_without_retrieval_there_is_no_selection_call_and_no_reference_section(no_compile):
    from patchwarden.pilot_v2.model import ScriptedModel

    L = no_compile
    m = ScriptedModel([_props(GOOD)])
    rec = L.propose(m, [("T.sol", "")], _token(), cfg(), "u", index=None)
    assert [c["purpose"] for c in rec["calls"]] == ["propose"] and rec["retrieval"] is None
    assert "Reference properties" not in m.seen[0]["messages"][1]["content"]


def test_rejected_properties_are_repaired_and_accepted_ones_kept(no_compile):
    from patchwarden.pilot_v2.model import ScriptedModel

    L = no_compile
    m = ScriptedModel([_props(GOOD, BAD), _props(FIXED)])
    rec = L.propose(m, [("T.sol", "")], _token(), cfg(), "u", index=None)
    assert [c["purpose"] for c in rec["calls"]] == ["propose", "repair"]
    assert [p["title"] for p in rec["accepted"]] == ["supply never exceeded", "bad family"]
    assert rec["rejected"] == [] and "magic" in m.seen[1]["messages"][-1]["content"]
    assert [p["evidence"]["details"]["round"] for p in rec["accepted"]] == [0, 1]


def test_repairs_stop_after_the_limit_and_duplicates_are_dropped(no_compile):
    from patchwarden.pilot_v2.model import ScriptedModel

    L = no_compile
    m = ScriptedModel([_props(GOOD, GOOD, BAD)] + [_props(BAD)] * L.MAX_REPAIRS)
    rec = L.propose(m, [("T.sol", "")], _token(), cfg(), "u", index=None)
    assert len(rec["calls"]) == 1 + L.MAX_REPAIRS and rec["duplicates"] == 1
    assert rec["properties"] == 1 and len(rec["rejected"]) == 1


def test_an_unreadable_reply_is_answered_with_a_request_for_json(no_compile):
    from patchwarden.pilot_v2.model import ScriptedModel

    L = no_compile
    m = ScriptedModel(["Here are some ideas, no JSON.", _props(GOOD)])
    rec = L.propose(m, [("T.sol", "")], _token(), cfg(), "u", index=None)
    assert rec["properties"] == 1 and "could not be read" in m.seen[1]["messages"][-1]["content"]


def test_at_most_sixteen_properties_are_accepted(no_compile):
    from patchwarden.pilot_v2.model import ScriptedModel

    L = no_compile
    many = [{**GOOD, "title": f"p{i}", "invariant": f"post.supply >= {i}"} for i in range(20)]
    rec = L.propose(ScriptedModel([json.dumps({"properties": many})]), [("T.sol", "")], _token(), cfg(), "u",
                    index=None)
    assert rec["properties"] == L.MAX_PROPERTIES == 16


def test_candidates_carry_the_declared_family_and_the_property_depth():
    from patchwarden.llmprops_v4 import candidates_of, property_of, views_of

    c = _token()
    p = property_of({"title": "t", "family": "account_isolation", "kind": "transition", "require": "true",
                     "ensure": "post.balanceOf(deployer) >= pre.balanceOf(deployer)"}, c, 0, "m", views_of(c))
    (cand,) = candidates_of("unit-x", [p])
    assert cand.id.startswith("llm4.unit-x.") and cand.family == "model_proposed.account_isolation"
    assert cand.depth == 2 and cand.template == "llm4_transition"
