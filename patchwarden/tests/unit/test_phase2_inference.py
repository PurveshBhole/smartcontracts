"""Phase 2, tasks 3-4: deterministic property inference with recorded evidence, assumptions and
applicability conditions; relations are only proposed where their conditions hold."""

from patchwarden.analysis.facts import AuthPredicate, StateVar
from patchwarden.analysis.sdg import build_sdg
from patchwarden.discovery.infer import PROPOSED, REJECTED, UNRESOLVED, infer_candidates
from patchwarden.properties.model import Property
from patchwarden.properties.templates import compile_property

from tests.unit.factories import cfg, contract, fn


def F(name, params=None, *, writes=(), effects=(), guards=(), reads=(), payable=False, sends=False, auth=None,
      receive=False, selector="0x11111111"):
    f = fn(name, params, payable=payable, writes=list(writes), receive=receive, auth=auth, selector=selector)
    f.write_effects = [dict(e) for e in effects]
    f.guard_comparisons = [dict(g) for g in guards]
    f.state_reads = sorted(set(reads) | {g["variable"] for g in guards})
    f.conditions_read_vars = sorted({g["variable"] for g in guards})
    f.sends_eth = sends
    return f


def W(var, op="assign", value=None, keys=(), operator=None, operand=None):
    return {"variable": var, "keys": list(keys), "op": op, "value": value, "operator": operator, "operand": operand}


def G(var, other, op="==", keys=()):
    return {"variable": var, "keys": list(keys), "op": op, "other": other, "expression": f"{var} {op} {other}"}


def SV(name, typ, slot, abi, keys=(), enum=()):
    return StateVar(name, typ, "public", slot, 0, 32, "C", value_abi=abi, key_abis=list(keys), enum_values=list(enum))


def infer(c):
    return infer_candidates(c, build_sdg(c))


def by(cands, template, **kw):
    return [c for c in cands if c.template == template and all(getattr(c, k) == v for k, v in kw.items())]


AIRDROP_VARS = [SV("claimed", "mapping(address => bool)", 0, "bool", ["address"]),
                SV("points", "mapping(address => uint256)", 1, "uint256", ["address"])]


def airdrop(guarded=False):
    return contract([F("claim", writes=["claimed", "points"],
                       effects=[W("claimed", value="constant:true", keys=["msg.sender"]),
                                W("points", "rmw", keys=["msg.sender"], operator="+", operand="constant:100")],
                       guards=[G("claimed", "constant:false", keys=["msg.sender"])] if guarded else [])],
                    state_vars=AIRDROP_VARS, auth_vars=[])


def test_single_use_needs_evidence_of_single_use_intent():
    """Phase 2.1: a marker that no guard ever checks does not show that repetition is forbidden
    (legitimately repeated operations look identical), so the hypothesis is unresolved; a
    'not yet done' guard on the marker makes it applicable."""
    (su,) = by(infer(airdrop()), "single_use")
    assert su.status == UNRESOLVED and su.applicability_status == "unresolved"
    assert "never checked by any guard" in su.applicability_reason
    assert su.property is not None  # still checkable, classified separately
    assert su.property["target"]["sequence"] == ["claim()", "claim()"]
    assert any(e["kind"] == "write_effect" for e in su.evidence)
    guarded = by(infer(airdrop(guarded=True)), "single_use")[0]
    assert guarded.status == PROPOSED and guarded.applicability_status == "applicable"
    assert any(e["kind"] == "guard" for e in guarded.evidence)
    assert "single_use_intent_evidenced" in guarded.applicability_reason


def test_every_proposed_property_is_an_unreviewed_inferred_hypothesis_and_compiles():
    for c in (airdrop(), wallet(), escrow(), owned_vault()):
        for cand in infer(c):
            if cand.status != PROPOSED:
                continue
            prop = Property.model_validate(cand.property)
            assert prop.origin == "inferred_from_code" and prop.requirement_status == "unreviewed"
            assert prop.evidence.justification.startswith("Inferred from code")
            plan = compile_property(cfg(), c, prop, sequence=None if prop.target.sequence else None)
            assert not plan.unsupported, (cand.id, plan.unsupported)


def test_idempotency_keeps_assignments_and_excludes_accumulators():
    (idem,) = by(infer(airdrop()), "idempotent")
    assert idem.status == PROPOSED and idem.property["params"]["observe"] == ["claimed[caller]"]
    assert "points: read-modify-write" in idem.rationale


SETTINGS_VARS = [SV("owner", "address", 0, "address"), SV("paused", "bool", 1, "bool"),
                 SV("fee", "uint256", 2, "uint256"), SV("updates", "uint256", 3, "uint256"),
                 SV("lastPing", "mapping(address => uint256)", 4, "uint256", ["address"])]


def settings():
    owner = [AuthPredicate("equals", "msg.sender", "owner", "function", "msg.sender == owner", [1])]
    return contract([
        F("togglePause", writes=["paused"], effects=[W("paused", "toggle")], auth=owner),
        F("setFee", [("f", "uint256")], writes=["fee", "updates"], auth=owner,
          effects=[W("fee", value="param:f"), W("updates", "rmw", operator="+", operand="constant:1")]),
        F("ping", writes=["lastPing"], effects=[W("lastPing", value="env:block.number", keys=["msg.sender"])]),
    ], state_vars=SETTINGS_VARS)


def test_negative_controls_are_rejected_with_reasons():
    cands = infer(settings())
    (toggle,) = by(cands, "idempotent", functions=["togglePause()"])
    assert toggle.status == REJECTED and "flips the value" in toggle.rejection_reason and toggle.property is None
    (ping_su,) = by(cands, "single_use", functions=["ping()"])
    assert ping_su.status == REJECTED and "boolean_marker" in ping_su.rejection_reason
    (ping_id,) = by(cands, "idempotent", functions=["ping()"])
    assert ping_id.status == REJECTED
    (fee,) = by(cands, "idempotent", functions=["setFee(uint256)"])
    assert fee.status == PROPOSED and fee.property["params"]["observe"] == ["fee"]
    assert fee.property["assumptions"]["caller_may_be_deployer"] is True  # functional relation: owner may call


WALLET_VARS = [SV("balances", "mapping(address => uint256)", 0, "uint256", ["address"])]


def wallet(cross_account=True):
    credit = W("balances", "rmw", keys=["msg.sender"], operator="+", operand="msg.value")
    return contract([
        F("deposit", writes=["balances"], effects=[credit], payable=True, selector="0xd0e30db0"),
        F("", writes=["balances"], effects=[credit], payable=True, receive=True),
        F("withdraw", [("amount", "uint256")], writes=["balances"], sends=True,
          effects=[W("balances", "rmw", keys=["msg.sender"], operator="-", operand="param:amount")],
          guards=[G("balances", "param:amount", ">=", ["msg.sender"])]),
        F("withdrawFor", [("account", "address"), ("amount", "uint256")], writes=["balances"], sends=True,
          effects=[W("balances", "rmw", keys=["param:account" if cross_account else "msg.sender"], operator="-",
                     operand="param:amount")]),
    ], state_vars=WALLET_VARS, auth_vars=[])


def test_asset_consistency_and_relational_candidates():
    cands = infer(wallet())
    (iso,) = by(cands, "account_isolation")
    assert iso.status == PROPOSED and iso.relation == "independent_account_isolation"
    assert iso.property["initial_state"]["setup_calls"] == [{"caller": "@user1", "function": "deposit()",
                                                             "value": "1 ether"}]
    assert "param:account" in iso.rationale  # cross-account decrease key is the key evidence
    (out,) = by(cands, "ether_outflow_bounded")
    assert out.property["params"] == {"ledger": "balances"} and out.property["initial_state"]["setup_calls"]
    assert {tuple(c.functions) for c in by(cands, "ledger_credit")} == {("deposit()",), ("receive",)}
    (eq,) = by(cands, "equivalent_operations")
    assert eq.property["target"]["sequence"] == ["deposit()", "receive"]
    assert eq.property["assumptions"]["callers"] == "per_step"


ESCROW_VARS = [SV("stage", "C.Stage", 0, "uint8", enum=["Open", "Locked", "Settled"])]


def escrow(guard_settle=False):
    return contract([
        F("lock", writes=["stage"], effects=[W("stage", value="constant:1")], guards=[G("stage", "constant:0")]),
        F("settle", writes=["stage"], effects=[W("stage", value="constant:2")],
          guards=[G("stage", "constant:1")] if guard_settle else []),
    ], state_vars=ESCROW_VARS, auth_vars=[])


def test_state_machine_inference_generalises_linear_enums_and_finds_terminal_states():
    vuln = infer(escrow())
    (st,) = by(vuln, "step_transitions")
    assert st.property["params"]["allowed"] == [[0, 1], [1, 2]] and "generalised" in st.rationale
    (term,) = by(vuln, "terminal_absorbing")
    assert term.property["params"]["terminal"] == [1, 2]  # Locked looks terminal when settle() is unguarded
    fixed = infer(escrow(guard_settle=True))
    assert by(fixed, "step_transitions")[0].property["params"]["allowed"] == [[0, 1], [1, 2]]
    assert by(fixed, "terminal_absorbing")[0].property["params"]["terminal"] == [2]


def owned_vault():
    """proposeOwner (unguarded) -> acceptOwnership (guarded by pendingOwner) -> owner."""
    pend_auth = AuthPredicate("equals", "msg.sender", "pendingOwner", "function", "msg.sender == pendingOwner", [2])
    svs = [SV("owner", "address", 0, "address"), SV("pendingOwner", "address", 1, "address")]
    return contract([
        F("proposeOwner", [("next", "address")], writes=["pendingOwner"], effects=[W("pendingOwner", value="param:next")]),
        F("acceptOwnership", writes=["owner", "pendingOwner"], auth=[pend_auth],
          effects=[W("owner", value="storage:pendingOwner"), W("pendingOwner", value="constant:0")],
          guards=[G("pendingOwner", "msg.sender")]),
    ], state_vars=svs, auth_vars=["owner"])


def test_authorization_candidates_get_multi_transaction_depth_from_the_sdg():
    cands = infer(owned_vault())
    (own,) = by(cands, "authority_integrity", variables=["owner"])
    assert own.depth == 2 and own.property["bounds"]["sequence_depth"] == 2
    assert any(e["kind"] == "auth_predicate" for e in own.evidence)
    assert any(e["kind"] == "sdg_edge" and e["edge"]["kind"] == "enables" for e in own.evidence)


def test_inference_is_deterministic():
    a = [c.as_dict() for c in infer(wallet())]
    b = [c.as_dict() for c in infer(wallet())]
    assert a == b and len({c["id"] for c in a}) == len(a)


def test_one_time_marker_is_not_an_authorization_list():
    """require(!claimed[msg.sender]) looks like a mapping authorization predicate to the Phase 1
    heuristic; its polarity shows a one-time marker, so the authority hypothesis is rejected."""
    marker = AuthPredicate("mapping_nonzero", "msg.sender", "claimed", "function", "! claimed[msg.sender]", [1])
    admin = AuthPredicate("mapping_nonzero", "msg.sender", "admins", "function", "admins[msg.sender]", [2])
    svs = AIRDROP_VARS + [SV("admins", "mapping(address => bool)", 2, "bool", ["address"])]
    c = contract([
        F("claim", writes=["claimed"], auth=[marker], effects=[W("claimed", value="constant:true", keys=["msg.sender"])],
          guards=[G("claimed", "constant:false", keys=["msg.sender"])]),
        F("addAdmin", [("a", "address")], writes=["admins"], auth=[admin],
          effects=[W("admins", value="constant:true", keys=["param:a"])],
          guards=[G("admins", "constant:true", keys=["msg.sender"])]),
    ], state_vars=svs, auth_vars=[])
    cands = infer(c)
    (claimed,) = by(cands, "authority_integrity", variables=["claimed"])
    assert claimed.status == REJECTED and "one-time marker" in claimed.rejection_reason
    (admins,) = by(cands, "authority_integrity", variables=["admins"])
    assert admins.status == PROPOSED


ROUND_VARS = [SV("phase", "C.Phase", 0, "uint8", enum=["Betting", "Closed"]), SV("round", "uint256", 1, "uint256")]


def round_game():
    return contract([
        F("close", writes=["phase"], effects=[W("phase", value="constant:1")], guards=[G("phase", "constant:0")]),
        F("restart", writes=["phase", "round"],
          effects=[W("phase", value="constant:0"), W("round", "rmw", operator="+", operand="constant:1")]),
    ], state_vars=ROUND_VARS, auth_vars=[])


def test_valid_workflow_restart_is_not_a_false_state_hypothesis():
    cands = infer(round_game())
    (term,) = by(cands, "terminal_absorbing")
    assert term.status == REJECTED and "valid workflow restart" in term.rejection_reason
    (st,) = by(cands, "step_transitions")
    assert st.status == PROPOSED and [1, 0] in st.property["params"]["allowed"]
    assert "restart edge" in st.rationale
    # an escrow without a restart path is unaffected
    assert by(infer(escrow(guard_settle=True)), "terminal_absorbing")[0].property["params"]["terminal"] == [2]


OPWALLET_VARS = [SV("balances", "mapping(address => uint256)", 0, "uint256", ["address"]),
                 SV("operatorOf", "mapping(address => address)", 1, "address", ["address"])]


def operator_wallet(guard_keys=("param:account",), other="msg.sender"):
    credit = W("balances", "rmw", keys=["msg.sender"], operator="+", operand="msg.value")
    return contract([
        F("deposit", writes=["balances"], effects=[credit], payable=True, selector="0xd0e30db0"),
        F("setOperator", [("op", "address")], writes=["operatorOf"],
          effects=[W("operatorOf", value="param:op", keys=["msg.sender"])]),
        F("withdrawFrom", [("account", "address"), ("amount", "uint256")], writes=["balances"], sends=True,
          effects=[W("balances", "rmw", keys=["param:account"], operator="-", operand="param:amount")],
          guards=[G("operatorOf", other, keys=list(guard_keys))]),
    ], state_vars=OPWALLET_VARS, auth_vars=[])


def test_authorized_cross_account_effects_are_excluded_with_a_delegate():
    (iso,) = by(infer(operator_wallet()), "account_isolation")
    assert iso.status == PROPOSED
    assert iso.property["params"]["exclude"] == ["pre.operatorOf[victim] != caller"]
    setup = iso.property["initial_state"]["setup_calls"]
    assert setup[0]["function"] == "deposit()" and setup[1] == {"caller": "@user1", "function": "setOperator(address)",
                                                               "args": ["@user2"], "value": "0"}
    assert any(e.get("authorization") == "operator" for e in iso.evidence)
    assert "authorized by the debited account" in iso.rationale


def test_grant_by_the_caller_is_not_authorization_by_the_account():
    """require(operatorOf[msg.sender] == account) is a grant by the caller: the decrease stays
    unauthorized and the isolation hypothesis applies without exclusions."""
    (iso,) = by(infer(operator_wallet(guard_keys=("msg.sender",), other="param:account")), "account_isolation")
    assert iso.status == PROPOSED and "exclude" not in iso.property["params"]
    assert "unauthorized cross-account decrease(s) in ['withdrawFrom(address,uint256)']" in iso.rationale


def test_allowance_authorization_and_computed_keys():
    vars_ = WALLET_VARS + [SV("allowance", "mapping(address => mapping(address => uint256))", 1, "uint256",
                              ["address", "address"])]
    credit = W("balances", "rmw", keys=["msg.sender"], operator="+", operand="msg.value")
    c = contract([
        F("deposit", writes=["balances"], effects=[credit], payable=True, selector="0xd0e30db0"),
        F("approve", [("spender", "address"), ("amount", "uint256")], writes=["allowance"],
          effects=[W("allowance", value="param:amount", keys=["msg.sender", "param:spender"])]),
        F("spendFrom", [("from", "address"), ("amt", "uint256")], writes=["balances"],
          effects=[W("balances", "rmw", keys=["param:from"], operator="-", operand="param:amt")],
          guards=[G("allowance", "param:amt", ">=", ["param:from", "msg.sender"])]),
    ], state_vars=vars_, auth_vars=[])
    (iso,) = by(infer(c), "account_isolation")
    assert iso.property["params"]["exclude"] == ["pre.allowance[victim][caller] == 0"]
    assert iso.property["initial_state"]["setup_calls"][1]["args"] == ["@user2", "1 ether"]
    computed = contract([
        F("deposit", writes=["balances"], effects=[credit], payable=True, selector="0xd0e30db0"),
        F("sweep", writes=["balances"], effects=[W("balances", "delete", keys=["expr"])]),
    ], state_vars=WALLET_VARS, auth_vars=[])
    (iso2,) = by(infer(computed), "account_isolation")
    assert iso2.status == UNRESOLVED and "computed" in iso2.applicability_reason
