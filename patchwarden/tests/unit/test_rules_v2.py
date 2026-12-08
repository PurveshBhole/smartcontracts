"""Rules v2 (src/patchwarden/rules_v2): inference rules T1-T4, T7, template compilation and the pruning rule.

Synthetic facts only (no benchmark input). Tests that need the overlay installed restore the frozen v1 state
afterwards, so the v1 suite is unaffected."""

import pytest

from patchwarden.analysis.facts import AuthPredicate, ExternalCall, Param
from patchwarden.analysis.sdg import build_sdg
from patchwarden.discovery.infer import Inference
from patchwarden.rules_v2.infer_v2 import InferenceV2

from tests.unit.factories import cfg, contract, fn, sv

OWNER = [AuthPredicate("equals", "msg.sender", "owner", "modifier:onlyOwner", "msg.sender == owner", [])]


def _we(var, keys, op="rmw", operator="+", operand="param:amount", value=None, line=1, expr=""):
    return {"variable": var, "keys": keys, "op": op, "operator": operator if op == "rmw" else None,
            "operand": operand if op == "rmw" else None, "value": value, "via": "function", "line": line,
            "expression": expr}


def _guard(var, keys, op, other):
    return {"variable": var, "keys": keys, "op": op, "other": other, "expression": f"{var} {op} {other}"}


def _infer(c, v2=True):
    return (InferenceV2 if v2 else Inference)(c, build_sdg(c)).run()


def _by(cands, template):
    return [c for c in cands if c.template == template]


def _owner_var():
    from patchwarden.analysis.facts import StateVar
    return StateVar("owner", "address", "public", 5, 0, 20, "C", value_abi="address")


def _token(extra_fns=(), ctor_credit=True, solc="0.8.28"):
    """balances (slot 0), totalSupply (slot 1), rate (slot 2), owner (slot 5)."""
    transfer = fn("transfer", [("to", "address"), ("amount", "uint256")], selector="0xa9059cbb", writes=["balances"])
    transfer.write_effects = [_we("balances", ["msg.sender"], operator="-"), _we("balances", ["param:to"])]
    transfer.guard_comparisons = [_guard("balances", ["msg.sender"], ">=", "param:amount")]
    fns = [transfer, *extra_fns]
    ctor = fn("constructor", [], writes=["balances", "owner"])
    ctor.is_constructor, ctor.is_entry_point = True, False
    ctor.write_effects = ([_we("balances", ["msg.sender"], op="assign", value="constant:1000000")] if ctor_credit
                          else []) + [_we("owner", [], op="assign", value="msg.sender")]
    c = contract(fns + [ctor], state_vars=[sv("balances", mapping=True, slot=0), sv("totalSupply", slot=1),
                                            sv("rate", slot=2), _owner_var()], name="Tok")
    c.solc_version = solc
    return c


# ---------------------------------------------------------------- T1 no_free_credit
def test_unprotected_mint_is_a_no_free_credit_candidate_and_transfer_is_not():
    mint = fn("mint", [("to", "address"), ("amount", "uint256")], selector="0x40c10f19",
              writes=["balances", "totalSupply"])
    mint.write_effects = [_we("balances", ["param:to"]), _we("totalSupply", [])]
    cands = _infer(_token([mint]))
    nfc = {c.functions[0]: c for c in _by(cands, "no_free_credit")}
    assert nfc["mint(address,uint256)"].status == "proposed"
    p = nfc["mint(address,uint256)"].property
    assert p["target"]["sequence"] == ["mint(address,uint256)"]
    assert p["params"]["entries"] == [{"ledger": "balances", "keys": ["s0.arg0"]}]
    assert p["assumptions"]["caller_unauthorized"] is True and p["assumptions"]["caller_may_be_deployer"] is False
    # a transfer writes two entries of the ledger: kept as a rejected near-miss, never checked
    tr = nfc["transfer(address,uint256)"]
    assert tr.status == "rejected_not_applicable" and "credits_a_single_entry_of_a_ledger" in tr.rejection_reason


def test_guarded_payable_or_external_mints_are_not_free_credit():
    guarded = fn("mint", [("to", "address"), ("amount", "uint256")], writes=["balances"], auth=OWNER)
    guarded.write_effects = [_we("balances", ["param:to"])]
    paid = fn("buy", [("amount", "uint256")], payable=True, writes=["balances"], selector="0x22222222")
    paid.write_effects = [_we("balances", ["msg.sender"])]
    ext = fn("wrap", [("amount", "uint256")], writes=["balances"], selector="0x33333333",
             external_calls=[ExternalCall("high_level", "token", "storage", False, False, "token.transferFrom()")])
    ext.write_effects = [_we("balances", ["msg.sender"])]
    cands = _infer(_token([guarded, paid, ext]))
    by = {c.functions[0]: c for c in _by(cands, "no_free_credit")}
    assert by["mint(address,uint256)"].status == "rejected_not_applicable"
    assert "unguarded_entry" in by["mint(address,uint256)"].rejection_reason
    assert "buy(uint256)" not in by and "wrap(uint256)" not in by


def test_no_free_credit_rejects_entries_keyed_by_computed_values():
    f = fn("credit", [("amount", "uint256")], writes=["balances"], selector="0x44444444")
    f.write_effects = [_we("balances", ["expr"])]
    nfc = [x for x in _by(_infer(_token([f])), "no_free_credit") if x.functions == ["credit(uint256)"]]
    assert nfc and nfc[0].status == "rejected_not_applicable" and "ledger_keys_resolved" in nfc[0].rejection_reason


# ---------------------------------------------------------------- T3 config_integrity
def _price_token(setter_auth=None, setter_guards=(), setter_writes_flag=False):
    setp = fn("setRate", [("r", "uint256")], selector="0x34fcf437", writes=["rate"] + (["inited"] * setter_writes_flag),
              auth=setter_auth)
    setp.write_effects = [_we("rate", [], op="assign", value="param:r")] + (
        [_we("inited", [], op="assign", value="constant:true")] if setter_writes_flag else [])
    setp.guard_comparisons = list(setter_guards)
    buy = fn("buy", [], payable=True, selector="0xa6f2ae3a", writes=["balances"])
    buy.state_reads = ["rate"]
    buy.write_effects = [_we("balances", ["msg.sender"], operand="expr")]
    c = _token([setp, buy])
    from patchwarden.analysis.facts import StateVar
    c.state_vars.append(StateVar("inited", "bool", "public", 6, 0, 1, "C", value_abi="bool"))
    return c


def test_unprotected_setter_of_consumed_scalar_is_config_integrity():
    ci = _by(_infer(_price_token()), "config_integrity")
    assert len(ci) == 1 and ci[0].status == "proposed" and ci[0].variables == ["rate"]
    p = ci[0].property
    assert p["kind"] == "access_control" and p["target"]["sequence"] == ["setRate(uint256)"]
    assert "initial_state" not in p  # not an initialiser: checked from the deployed state


def test_guarded_setter_is_not_config_integrity():
    assert not _by(_infer(_price_token(setter_auth=OWNER)), "config_integrity")


def test_one_time_initialiser_is_first_run_by_the_deployer():
    c = _price_token(setter_guards=[_guard("inited", [], "==", "constant:false")], setter_writes_flag=True)
    ci = _by(_infer(c), "config_integrity")[0]
    assert ci.status == "proposed"
    assert ci.property["initial_state"]["setup_calls"] == [
        {"caller": "@deployer", "function": "setRate(uint256)", "args": [10 ** 18], "value": "0"}]


def test_safemath_style_update_of_a_scalar_is_not_config():
    burn = fn("burn", [("amount", "uint256")], selector="0x42966c68", writes=["totalSupply", "balances"])
    burn.state_reads = ["totalSupply", "balances"]
    burn.write_effects = [_we("totalSupply", [], op="assign", value="expr")]
    mint_check = fn("issue", [("amount", "uint256")], selector="0x55555555", writes=["balances"], auth=OWNER)
    mint_check.state_reads = ["totalSupply"]
    mint_check.conditions_read_vars = ["totalSupply"]
    assert not _by(_infer(_token([burn, mint_check])), "config_integrity")


# ---------------------------------------------------------------- T2 account isolation, widened
def _drain(guarded_by_allowance=False):
    tf = fn("transferFrom", [("from", "address"), ("to", "address"), ("amount", "uint256")], selector="0x23b872dd",
            writes=["balances"])
    tf.write_effects = [_we("balances", ["param:from"], operator="-"), _we("balances", ["param:to"])]
    if guarded_by_allowance:
        tf.guard_comparisons = [_guard("allowed", ["param:from", "msg.sender"], ">=", "param:amount")]
    return tf


def test_deployer_funded_isolation_when_v1_cannot_fund():
    c = _token([_drain()])
    v1 = _by(_infer(c, v2=False), "account_isolation")
    assert v1 and v1[0].status == "rejected_not_applicable"  # v1: no parameter-less payable funding
    iso = [x for x in _by(_infer(c), "account_isolation") if x.status != "rejected_not_applicable"]
    assert len(iso) == 1
    p = iso[0].property
    assert p["params"]["victim"] == "@deployer" and p["params"]["focus_functions"] == [
        "transferFrom(address,address,uint256)"]
    assert "initial_state" not in p or not p["initial_state"]["setup_calls"]


def test_no_widened_isolation_when_every_cross_debit_is_authorized_or_unfundable():
    c = _token([_drain(guarded_by_allowance=True)])
    iso = [x for x in _by(_infer(c), "account_isolation") if "v2" in x.title or x.property and
           x.property["params"].get("victim") == "@deployer"]
    assert all(x.status == "rejected_not_applicable" for x in iso)
    c2 = _token([_drain()], ctor_credit=False)  # no constructor credit and no setup funding function
    assert not [x for x in _by(_infer(c2), "account_isolation") if x.status != "rejected_not_applicable"]


def test_setup_funding_by_an_unguarded_credit_function():
    deposit = fn("depositFor", [("who", "address"), ("amount", "uint256")], selector="0x66666666",
                 writes=["balances"])
    deposit.write_effects = [_we("balances", ["param:who"])]
    c = _token([_drain(), deposit], ctor_credit=False)
    iso = [x for x in _by(_infer(c), "account_isolation") if x.status != "rejected_not_applicable"]
    assert len(iso) == 1
    setup = iso[0].property["initial_state"]["setup_calls"]
    assert setup == [{"caller": "@user1", "function": "depositFor(address,uint256)", "args": ["@user1", 10 ** 18],
                      "value": "0"}]


# ---------------------------------------------------------------- T4 deeper wraparound
def test_deep_wraparound_after_two_raising_calls():
    add = fn("addToken", [("who", "address"), ("amount", "uint256")], selector="0x77777777", writes=["balances"])
    add.write_effects = [_we("balances", ["param:who"])]
    tr = fn("transfer", [("to", "address"), ("amount", "uint256")], selector="0xa9059cbb", writes=["balances"])
    tr.write_effects = [_we("balances", ["msg.sender"], operator="-"), _we("balances", ["param:to"])]
    c = contract([add, tr], state_vars=[sv("balances", mapping=True, slot=0)], auth_vars=[], name="Tok")
    c.solc_version = "0.4.24"
    deep = [x for x in _by(_infer(c), "no_wraparound_deep") if x.functions[0] == "transfer(address,uint256)"]
    assert deep and deep[0].status == "proposed"
    assert deep[0].property["target"]["sequence"] == ["addToken(address,uint256)", "addToken(address,uint256)",
                                                       "transfer(address,uint256)"]
    assert deep[0].property["params"]["key_param"] == "to"
    c.solc_version = "0.8.28"  # checked arithmetic: v1 candidate is unresolved, no deep variant
    assert not _by(_infer(c), "no_wraparound_deep")


# ---------------------------------------------------------------- T7 single_use on privileged functions
def test_single_use_not_applied_to_privileged_functions():
    def make(auth):
        f = fn("finish", [], selector="0x88888888", writes=["done"], auth=auth)
        f.write_effects = [_we("done", [], op="assign", value="constant:true")]
        f.guard_comparisons = [_guard("done", [], "==", "constant:false")]
        from patchwarden.analysis.facts import StateVar
        return contract([f], state_vars=[StateVar("done", "bool", "public", 0, 0, 1, "C", value_abi="bool"),
                                         _owner_var()], name="C")
    v1 = _by(_infer(make(OWNER), v2=False), "single_use")[0]
    v2 = _by(_infer(make(OWNER)), "single_use")[0]
    assert v1.status == "proposed" and v2.status == "rejected_not_applicable"
    assert "function_not_privileged" in v2.rejection_reason
    assert _by(_infer(make(None)), "single_use")[0].status == "proposed"


# ---------------------------------------------------------------- overlay: install, compile, prune
@pytest.fixture
def overlay():
    from patchwarden.rules_v2 import install, uninstall
    h = install()
    yield h
    uninstall()


def test_install_records_a_v2_hash_and_uninstall_restores_v1(overlay):
    from patchwarden.bench.findings import TEMPLATE_FAMILY
    from patchwarden.discovery import run as R
    assert overlay.startswith("f0acc0e40298cddf+v2.") and R.rules_hash() == overlay
    assert TEMPLATE_FAMILY["no_free_credit"] == "accounting" and TEMPLATE_FAMILY["config_integrity"] == "authorization"


def test_v1_state_after_uninstall():
    from patchwarden.bench.findings import TEMPLATE_FAMILY
    from patchwarden.discovery import run as R
    from patchwarden.properties.model import TEMPLATES
    assert R.rules_hash() == "f0acc0e40298cddf"
    assert "no_free_credit" not in TEMPLATES and "no_free_credit" not in TEMPLATE_FAMILY


def _compile(c, cand):
    from patchwarden.properties.harness import generate_harness
    from patchwarden.properties.model import Property
    from patchwarden.properties.templates import compile_property
    from patchwarden.properties.templates import enumerate_sequences
    prop = Property.model_validate(cand.property)
    seq = None if prop.target.sequence else enumerate_sequences(cfg(), c, prop).sequences[-1]
    plan = compile_property(cfg(), c, prop, sequence=seq)
    assert plan.supported, plan.unsupported
    return plan, generate_harness(plan, "0.8.28", "Target.sol")


def test_new_templates_compile_to_harnesses(overlay):
    mint = fn("mint", [("to", "address"), ("amount", "uint256")], selector="0x40c10f19", writes=["balances"])
    mint.write_effects = [_we("balances", ["param:to"]), _we("balances", ["msg.sender"])]
    c = _token([mint])
    nfc = [x for x in _by(_infer(c), "no_free_credit") if x.functions == ["mint(address,uint256)"]]
    assert nfc and nfc[0].status != "proposed"  # two entries of one ledger: not a single credit
    mint.write_effects = [_we("balances", ["param:to"])]
    nfc = next(x for x in _by(_infer(c), "no_free_credit") if x.functions == ["mint(address,uint256)"])
    plan, src = _compile(c, nfc)
    assert "<=" in plan.assertion_sol and "ok0" in plan.assertion_sol
    ci = _by(_infer(_price_token()), "config_integrity")[0]
    plan, _ = _compile(_price_token(), ci)
    assert "==" in plan.assertion_sol
    c2 = _token([_drain()])
    iso = [x for x in _by(_infer(c2), "account_isolation") if x.status != "rejected_not_applicable"][0]
    plan, src = _compile(c2, iso)
    assert "DEPLOYER" in plan.assertion_sol or any("DEPLOYER" in a for a in plan.assumptions_sol)


def test_alias_aware_sum_counts_an_entry_once(overlay):
    f = fn("pay", [("a", "address"), ("b", "address"), ("amount", "uint256")], selector="0x99999999",
           writes=["balances"])
    f.write_effects = [_we("balances", ["param:a"]), _we("balances", ["param:b"], operator="-")]
    f.guard_comparisons = [_guard("balances", ["param:b"], ">=", "param:amount")]
    c = _token([f])
    cand = next(x for x in _by(_infer(c), "no_free_credit") if x.functions == ["pay(address,address,uint256)"])
    assert cand.status == "rejected_not_applicable"  # two entries of one ledger
    # force a two-entry property through the builder to check the alias term
    prop = dict(cand.property or {}) or None
    assert prop is None
    from patchwarden.properties.model import Property
    from patchwarden.properties.templates import compile_property
    spec = {"schema": "patchwarden.property/1", "id": "x", "title": "t", "kind": "accounting",
            "template": "no_free_credit", "target": {"contract": "Tok", "sequence": ["pay(address,address,uint256)"]},
            "params": {"entries": [{"ledger": "balances", "keys": ["s0.arg0"]},
                                   {"ledger": "balances", "keys": ["s0.arg1"]}]},
            "deployment": {"constructor_args": []},
            "evidence": {"source": "user", "justification": "x"}}
    plan = compile_property(cfg(), c, Property.model_validate(spec))
    assert plan.supported and "?" in plan.assertion_sol and "s0arg1 == s0arg0" in plan.assertion_sol.replace(
        "(", "").replace(")", "")


def test_pruning_keeps_only_sequences_whose_last_call_writes_the_observed_state():
    from patchwarden.properties.model import Property
    from patchwarden.properties.templates import enumerate_sequences
    from patchwarden.rules_v2.detect_v2 import _may_change
    setter = fn("setOwner", [("o", "address")], selector="0x13af4035", writes=["owner"])
    other = fn("poke", [], selector="0x18178358", writes=["counter"])
    dc = fn("exec", [("t", "address")], selector="0x1cff79cd", writes=[],
            external_calls=[ExternalCall("delegatecall", "t", "parameter", True, False, "t.delegatecall()")])
    c = contract([setter, other, dc], state_vars=[_owner_var(), sv("counter", slot=1)], name="C")
    prop = Property.model_validate({
        "schema": "patchwarden.property/1", "id": "p", "title": "t", "kind": "access_control",
        "template": "authority_integrity", "target": {"contract": "C"}, "params": {"variable": "owner"},
        "bounds": {"sequence_depth": 2}, "evidence": {"source": "user", "justification": "x"}})
    enum = enumerate_sequences(cfg(), c, prop)
    keep = [s for s in enum.sequences if _may_change(c, prop, s[-1])]
    assert len(enum.sequences) == 12 and len(keep) == 8  # last call setOwner or the delegatecall: 2 + 2*3
    assert all(s[-1].name in ("setOwner", "exec") for s in keep)
