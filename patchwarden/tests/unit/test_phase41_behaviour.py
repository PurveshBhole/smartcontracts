"""Phase 4.1, Task 4: behaviour-preservation probes (construction and the pure judgement).

Function liveness (the ``functionality`` stage) is kept and is not behavioural preservation; these probes are
conservative, differential and concrete, and never claim functional equivalence."""

from __future__ import annotations

from types import SimpleNamespace as NS

from patchwarden.repair import behaviour as BH
from patchwarden.repair import patch_replay as PR
from tests.unit.phase4_fixtures import owned_vault_facts

DEPLOYER = "0x00000000000000000000000000000000000de910"
ATTACKER = "0x0046850000040001118001000090000000000002"
WITNESS = {"deployment": {"deployer_addr": DEPLOYER}, "leaves": {"caller": ATTACKER, "s0arg0F": ATTACKER, "s0arg0T": False},
           "steps": [{"function": "proposeOwner(address)", "caller": ATTACKER,
                      "args": [{"name": "next", "local": "s0arg0", "abi_type": "address", "value": ATTACKER}]},
                     {"function": "acceptOwnership()", "caller": ATTACKER, "args": []}]}


def _plan():
    f0 = NS(signature="proposeOwner(address)", param_types=["address"])
    f1 = NS(signature="acceptOwnership()", param_types=[])
    return NS(caller_locals=["caller"], uses_probe=False, bytes_lengths=None, dynamic_array_length=0,
              env_assumptions_sol=["caller != target"], assumptions_sol=["caller != DEPLOYER", "!(o0 == caller)"],
              steps=[NS(index=0, function=f0, arg_locals=["s0arg0"], value_local=None),
                     NS(index=1, function=f1, arg_locals=[], value_local=None)])


def test_probes_cover_authorized_calls_ranges_handoffs_and_variants():
    cases, meta, unsupported = BH.build_probes(owned_vault_facts(), _plan(), WITNESS)
    kinds = {}
    for m in meta:
        kinds.setdefault(m.kind, []).append(m)
    auth = [m for m in kinds["authorized_call"] if not m.name.startswith("handoff")]
    assert sorted(m.function for m in auth) == ["acceptOwnership()", "proposeOwner(address)", "setFee(uint256)"]
    rng = kinds["parameter_range"]
    assert [m.description.split("= ")[-1] for m in rng] == ["0", str(2 ** 256 - 1)]  # setFee(bps) boundaries
    hand = [m for m in kinds["authorized_call"] if m.name.startswith("handoff")]
    assert len(hand) == 1 and hand[0].functions == ["proposeOwner(address)", "acceptOwnership()"]
    hc = next(c for c in cases if c.name == hand[0].name)
    assert hc.calls[0].caller == "DEPLOYER" and str(int(BH.GRANTEE, 16)) in hc.calls[1].caller
    var = kinds["witness_variant"]
    assert len(var) == 1 and "caller = deployer" in var[0].description
    vc = next(c for c in cases if c.name == var[0].name)
    assert vc.leaves["caller"] == DEPLOYER and vc.leaves["s0arg0F"] == ATTACKER and vc.calls is None
    assert var[0].assumption_kinds == ["env", "adversary_model", "caller"]
    assert all(c.calls is None or all(rc.calldata.startswith("abi.encodeWithSelector") for rc in c.calls) for c in cases)
    assert unsupported == []


def test_unsupported_parameter_types_are_reported_not_probed():
    facts = owned_vault_facts()
    facts.functions[3].params[0].type = "uint256[2][]"
    _, meta, unsupported = BH.build_probes(facts, _plan(), WITNESS)
    assert not any(m.function == "setFee(uint256)" for m in meta)
    assert any("setFee(uint256)" in u and "not supported" in u for u in unsupported)


def test_snapshot_compares_value_slots_and_principal_mapping_entries():
    facts = owned_vault_facts()
    from patchwarden.analysis.facts import StateVar

    facts.state_vars.append(StateVar("balances", "mapping(address => uint256)", "public", 3, 0, 32, "OwnedVault",
                                     value_abi="uint256", key_abis=["address"]))
    facts.state_vars.append(StateVar("allow", "mapping(address => mapping(address => uint256))", "public", 4, 0, 32,
                                     "OwnedVault", value_abi="uint256", key_abis=["address", "address"]))
    snap, layout, notes = BH.snapshot_spec(facts, BH.principals(WITNESS))
    names = [n for n, _ in snap.slots]
    assert names[:3] == ["slot0", "slot1", "slot2"] and "balances[deployer]" in names and "balances[caller0]" in names
    assert any("allow" in n for n in notes) and layout[3] == ["balances", "mapping(address => uint256)", 3, 0]
    assert ("target", "target") in snap.accounts and len(snap.accounts) == 3


# ----------------------------------------------------------------------------------------------- the judgement
def _raw(oks, rets=None, **snap):
    ev = {"raw_calls": len(oks), **{f"snap.post.{k}": v for k, v in snap.items()}, "eth.post.target": 10}
    for i, ok in enumerate(oks):
        ev[f"r{i}.ok"], ev[f"r{i}.ret"], ev[f"r{i}.calldata"] = ok, (rets or {}).get(i, "0x"), "0x12"
    return ev


def _err(msg):
    data = msg.encode()
    return "0x08c379a0" + f"{32:064x}" + f"{len(data):064x}" + data.hex().ljust(64, "0")


M_AUTH = BH.ProbeMeta("auth1", "authorized_call", "proposeOwner(address)", "deployer calls proposeOwner",
                      ["proposeOwner(address)"])
M_RANGE = BH.ProbeMeta("range1", "parameter_range", "setFee(uint256)", "deployer calls setFee with bps = 0",
                       ["setFee(uint256)"])
INFO = PR.PatchInfo(edited_functions=["proposeOwner(address)", "setFee(uint256)"],
                    messages_added=["disabled", "fee must be positive"], messages_new=["disabled", "fee must be positive"],
                    check_functions=["proposeOwner(address)", "setFee(uint256)"])


def test_authorized_call_blocked_by_the_patch_is_a_fail():
    r = BH.judge_probes([M_AUTH], {"auth1": _raw([True], slot1="0x1")},
                        {"auth1": _raw([False], {0: _err("disabled")}, slot1="0x0")}, INFO, layout_same=True)
    assert r["status"] == "FAIL" and r["obligations"]["authorized_calls"]["status"] == "FAIL"
    assert r["obligations"]["authorized_calls"]["narrowed"][0]["by_patch_check"]


def test_authorized_call_blocked_for_another_reason_is_unknown():
    r = BH.judge_probes([M_AUTH], {"auth1": _raw([True])}, {"auth1": _raw([False], {0: _err("not proposed")})},
                        INFO, layout_same=True)
    assert r["status"] == "UNKNOWN" and r["obligations"]["authorized_calls"]["status"] == "UNKNOWN"


def test_narrowed_parameter_range_is_flagged_not_failed():
    r = BH.judge_probes([M_AUTH, M_RANGE], {"auth1": _raw([True]), "range1": _raw([True])},
                        {"auth1": _raw([True]), "range1": _raw([False], {0: _err("fee must be positive")})},
                        INFO, layout_same=True)
    assert r["obligations"]["parameter_ranges"]["status"] == "UNKNOWN" and r["status"] == "UNKNOWN"
    assert r["obligations"]["authorized_calls"]["status"] == "PASS"


def test_state_and_asset_differences_are_flagged():
    o = {"auth1": {**_raw([True], slot2="0x05"), "eth.post.deployer": 1}}
    p = {"auth1": {**_raw([True], slot2="0x06"), "eth.post.deployer": 2}}
    r = BH.judge_probes([M_AUTH], o, p, INFO, layout_same=True)
    assert r["obligations"]["state_updates"]["status"] == "UNKNOWN"
    assert r["obligations"]["asset_consistency"]["status"] == "UNKNOWN" and r["status"] == "UNKNOWN"
    r = BH.judge_probes([M_AUTH], o, p, INFO, layout_same=False)  # layout changed: storage not compared
    assert r["obligations"]["state_updates"]["unsupported"] is True


def _variant(oks, assumptions, prop, assume=None, rets=None, **obs):
    ev = {"steps": len(oks), "assumptions_hold": assumptions, "property_holds": prop, "eth.post.target": 1, **obs}
    for j, v in enumerate(assume or []):
        ev[f"assume.{j}"] = v
    for i, ok in enumerate(oks):
        ev.update({f"s{i}.ok": ok, f"s{i}.ret": (rets or {}).get(i, "0x"), f"s{i}.caller": DEPLOYER, f"s{i}.value": 0,
                   f"s{i}.calldata": "0x12", f"s{i}.block_number": 1, f"s{i}.block_timestamp": 1})
    return ev


KINDS = ["env", "adversary_model", "caller"]  # caller != target; caller != DEPLOYER; !(owner == caller)
M_VAR = BH.ProbeMeta("variant1", "witness_variant", None, "witness sequence with caller = deployer",
                     ["proposeOwner(address)", "acceptOwnership()"], KINDS)
OWNER = [True, False, False]  # the deployer is also the owner: excluded by the authorization assumption
DEPLOYER_ONLY = [True, False, True]  # excluded only by the adversary model (the deployer is trusted, not authorized)


def test_assumption_kinds_and_variant_scopes():
    plan = NS(caller_locals=["caller"], env_assumptions_sol=["uint160(caller) > 65535"],
              assumptions_sol=["caller != DEPLOYER", "!(o0 == caller)", "(caller != address(uint160(5)))", "s0arg1 > 0"])
    k = BH.assumption_kinds(plan)
    assert k == ["env", "adversary_model", "caller", "caller", "argument"]
    sc = lambda vals: BH.variant_scope(_variant([True], False, True, vals), k)  # noqa: E731
    assert sc([True, False, True, True, True]) == "adversary_model_excluded"
    assert sc([True, False, False, True, True]) == "authorized" and sc([True, True, True, False, True]) == "authorized"
    assert sc([True, True, True, True, False]) == "argument_excluded" and sc([False, True, True, True, True]) == \
        "invalid_environment"
    assert BH.variant_scope(_variant([True], True, False), k) == "violating"
    assert BH.variant_scope(_variant([True], True, True), k) == "in_scope_permitted"
    assert BH.variant_scope(_variant([True], False, True), k) == "unknown"  # per-assumption values missing


def test_authorized_variants_must_behave_identically():
    same = BH.judge_probes([M_VAR], {"variant1": _variant([True, False], False, True, OWNER)},
                           {"variant1": _variant([True, False], False, True, OWNER)}, INFO, layout_same=True)
    assert same["obligations"]["witness_variants"]["status"] == "PASS"
    blocked = BH.judge_probes([M_VAR], {"variant1": _variant([True, False], False, True, OWNER)},
                              {"variant1": _variant([False, False], False, True, OWNER, {0: _err("disabled")})},
                              INFO, layout_same=True)
    assert blocked["obligations"]["witness_variants"]["status"] == "FAIL" and blocked["status"] == "FAIL"
    other = BH.judge_probes([M_VAR], {"variant1": _variant([True, False], False, True, OWNER)},
                            {"variant1": _variant([False, False], False, True, OWNER, {0: _err("not proposed")})},
                            INFO, layout_same=True)
    assert other["obligations"]["witness_variants"]["status"] == "UNKNOWN" and other["status"] == "UNKNOWN"


def test_regression_deployer_excluded_only_by_the_adversary_model_is_not_judged():
    """Phase 4.1 development finding (shared wallet): the account-isolation property excludes the deployer as an
    attacker (`caller != DEPLOYER`), so "the deployer calls withdrawFor(victim, x)" is out of the property's scope,
    but it is exactly what the intended requirement forbids. A first version treated every out-of-scope variant
    as legitimate and flagged the correct guard; such variants are now reported, not judged."""
    r = BH.judge_probes([M_VAR], {"variant1": _variant([True], False, True, DEPLOYER_ONLY)},
                        {"variant1": _variant([False], False, True, DEPLOYER_ONLY, {0: _err("not account owner")})},
                        INFO, layout_same=True)
    wv = r["obligations"]["witness_variants"]
    assert wv["unsupported"] is True and r["probes"][0]["result"] == "not_judged"
    assert wv["scopes"] == {"adversary_model_excluded": 1} and wv["not_judged_changes"][0]["by_patch_check"] is False
    assert r["status"] != "FAIL" and not wv.get("difference")


def test_violating_variants_are_expected_to_change():
    viol = BH.judge_probes([M_VAR], {"variant1": _variant([True, True], True, False, [True, True, True])},
                           {"variant1": _variant([False, False], True, True, [True, True, True])}, INFO,
                           layout_same=True)
    assert viol["probes"][0]["result"] == "expected_to_change"
    assert viol["obligations"]["witness_variants"]["unsupported"] is True and viol["status"] != "FAIL"


def test_unsupported_obligations_do_not_block_and_nothing_checked_is_skipped():
    r = BH.judge_probes([M_AUTH], {"auth1": _raw([True], slot0="0x1")}, {"auth1": _raw([True], slot0="0x1")}, INFO,
                        layout_same=True)
    assert r["status"] == "PASS" and r["obligations"]["parameter_ranges"]["unsupported"]
    assert "UNKNOWN (unsupported)" in r["summary"] and "not functional equivalence" in r["summary"]
    r = BH.judge_probes([M_AUTH], {"auth1": None}, {"auth1": None}, INFO, layout_same=True)
    assert r["status"] == "SKIPPED" and r["not_run"] == ["auth1"]


def test_benign_and_boundary_values():
    assert BH.benign_value("address", DEPLOYER) == DEPLOYER and BH.benign_value("uint8", DEPLOYER) == 1
    assert BH.benign_value("bytes4", DEPLOYER) == "0x00000001" and BH.benign_value("uint256[]", DEPLOYER) is None
    assert BH.boundary_values("uint8") == [0, 255] and BH.boundary_values("int8") == [0, -128, 127]
    assert BH.boundary_values("bool") == [False] and BH.boundary_values("address") == []
