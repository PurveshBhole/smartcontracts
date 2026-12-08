"""Phase 5, Task 3: explicit permitted differences, the relational product harness (symbolic and concrete) and
the concrete differential judgement (pure parts)."""

from __future__ import annotations

from types import SimpleNamespace as NS

from patchwarden.analysis.facts import ContractFacts, StateVar
from patchwarden.verification import permitted as PM
from patchwarden.verification import relational as R
from tests.unit.phase4_fixtures import _fn, _w, owned_vault_facts

OV_PROP = {"template": "authority_integrity", "params": {"variable": "owner"}}


def shared_wallet_facts() -> ContractFacts:
    fns = [_fn("deposit", "deposit()", range(13, 16), [_w("balances", None, 15, "balances[msg.sender] += msg.value",
                                                          op="rmw", keys=["msg.sender"])]),
           _fn("withdraw", "withdraw(uint256)", range(22, 26), [_w("balances", None, 24, "balances[msg.sender] -= amount",
                                                                  op="rmw", keys=["msg.sender"])],
               params=[("amount", "uint256")]),
           _fn("withdrawFor", "withdrawFor(address,uint256)", range(28, 32),
               [_w("balances", None, 30, "balances[account] -= amount", op="rmw", keys=["param:account"])],
               params=[("account", "address"), ("amount", "uint256")])]
    fns[0].state_mutability = "payable"
    svs = [StateVar("balances", "mapping(address => uint256)", "public", 0, 0, 32, "SharedWallet", value_abi="uint256",
                    key_abis=["address"])]
    return ContractFacts(name="SharedWallet", kind="contract", file="Target.sol", lines=list(range(10, 33)),
                         inheritance=[], state_vars=svs, functions=fns, deployable=True, constructor_params=[],
                         constructor_payable=False, solc_version="0.8.28")


def counter_facts() -> ContractFacts:
    fns = [_fn("add", "add(uint256)", range(14, 17), [_w("total", None, 15, "total += x", op="rmw")],
               params=[("x", "uint256")])]
    svs = [StateVar("total", "uint256", "public", 0, 0, 32, "Counter", value_abi="uint256")]
    return ContractFacts(name="Counter", kind="contract", file="Target.sol", lines=list(range(11, 18)), inheritance=[],
                         state_vars=svs, functions=fns, deployable=True, constructor_params=[],
                         constructor_payable=False, solc_version="0.4.25")


# ----------------------------------------------------------------------------------------------- permitted differences
def test_authority_permitted_differences_from_the_original_facts_only():
    pd = PM.build(owned_vault_facts(), OV_PROP)
    assert pd.supported and pd.kind == "D1" and pd.protected == ["owner", "pendingOwner"]
    pro, acc, fee = (pd.policy(s) for s in ("proposeOwner(address)", "acceptOwnership()", "setFee(uint256)"))
    assert pro.relevant and [(a.kind, a.variable) for a in pro.authorized_by] == [("holder", "owner")]
    assert acc.relevant and [(a.kind, a.variable) for a in acc.authorized_by] == [("holder", "pendingOwner")]
    assert not fee.relevant  # every caller's setFee must behave identically
    assert any("not requirement-relevant" in d for d in pd.description)


def test_account_isolation_self_service_authorization():
    pd = PM.build(shared_wallet_facts(), {"template": "account_isolation", "params": {"ledger": "balances"}})
    assert pd.supported and pd.kind == "D1"
    wf = pd.policy("withdrawFor(address,uint256)")
    assert wf.relevant and [(a.kind, a.index) for a in wf.authorized_by] == [("param", 0)]
    assert [a.kind for a in pd.policy("withdraw(uint256)").authorized_by] == ["self"]
    assert [a.kind for a in pd.policy("deposit()").authorized_by] == ["self"]


def test_behavioural_requirements_permit_only_violating_steps():
    pd = PM.build(counter_facts(), {"template": "no_wraparound", "params": {"variable": "total", "direction": "increase"},
                                    "target": {"sequence": ["add(uint256)", "add(uint256)"]}})
    assert pd.supported and pd.kind == "D2" and pd.violation.kind == "monotone" and pd.violation.functions == ["add(uint256)"]
    assert not pd.policy("add(uint256)").relevant
    su = PM.build(counter_facts(), {"template": "single_use", "target": {"sequence": ["add(uint256)", "add(uint256)"]}})
    assert su.supported and su.violation.kind == "second_success"
    assert not PM.build(counter_facts(), {"template": "idempotent"}).supported


# ----------------------------------------------------------------------------------------------- rendering
def _model(facts, pd) -> R.RelationalModel:
    fns = [R.RelFunction(f.signature, f.selector or "0x12345678", [p.type for p in f.params],
                         [p.name for p in f.params], payable=f.state_mutability == "payable")
           for f in facts.functions if f.signature and not f.is_constructor]
    vars_ = [R.VarPair(v.name, "map_addr" if v.is_mapping else "scalar", v.slot, v.slot) for v in facts.state_vars]
    dep = {"deployer": "address(uint160(911632))", "contract": facts.name, "ctor_hex": None, "ctor_args": [],
           "value": 0, "init_balance": 10 ** 19, "chain_id": 31337, "block": [7000000, 1700000000, 12],
           "setup_calls": []}
    return R.RelationalModel(fns, [], [], vars_, True, [], [], dep, pd)


def test_symbolic_product_harness_deploys_both_and_asserts_only_on_legitimate_steps():
    m = _model(owned_vault_facts(), PM.build(owned_vault_facts(), OV_PROP))
    seq = [m.functions[0], m.functions[1]]  # proposeOwner, acceptOwnership
    name, src = R.render(m, seq, 4, "symbolic")
    assert name == "AegisRel_q04" and "function check_q04_rel()" in src and "function check_q04_cover()" in src
    assert 'vm.getCode("Original.sol:OwnedVault")' in src and 'vm.getCode("Target.sol:OwnedVault")' in src
    assert 'svm.createAddress("rc0")' in src and 'svm.createAddress("rc1")' in src
    # identical caller, calldata and value on both contracts
    assert src.count("vm.prank(c0, c0);") == 2 and "orig.call{value: v0}(cd0)" in src and "pat.call{value: v0}(cd0)" in src
    # authorization judged on the ORIGINAL's state: proposeOwner needs the current owner (slot 0)
    assert "adv0 = !((c0 == address(uint160(uint256(vm.load(orig, bytes32(uint256(0))))))));" in src
    assert "adv1 = !((c1 == address(uint160(uint256(vm.load(orig, bytes32(uint256(1))))))));" in src
    assert "if (doChecks && legit && adv0) assert(so0 || !sp0);" in src  # no new permission
    assert "legit = legit && !adv0 && !viol0;" in src and "assert(so1 == sp1);" in src
    assert "assert(_eqState1());" in src and "keccak" not in src.split("function _eqState0")[1].split("}")[0]


def test_concrete_harness_records_evidence_and_events_without_asserting():
    m = _model(shared_wallet_facts(), PM.build(shared_wallet_facts(), {"template": "account_isolation",
                                                                        "params": {"ledger": "balances"}}))
    seq = [m.functions[0], m.functions[2]]  # deposit, withdrawFor
    case = {"name": "q01c000", "steps": [{"function": "deposit()", "caller": R.PRINCIPALS["alice"], "args": [],
                                          "value": 10 ** 18},
                                         {"function": "withdrawFor(address,uint256)", "caller": R.PRINCIPALS["alice"],
                                          "args": [R.PRINCIPALS["alice"], 10 ** 18], "value": 0}]}
    name, src = R.render(m, seq, 1, "concrete", [case], "tok")
    assert name == "AegisDiff_q01" and "function test_q01c000()" in src and "SymTest" not in src
    assert "vm.recordLogs();" in src and "_logsOf(lg, orig)" in src and "_logsOf(lg, pat)" in src
    assert '"./aegis-out/q01c000.json"' in src and '"run_token", "tok"' in src
    assert "assert(" not in src.split("function _seq()")[1].split("function _eqState0")[0]
    assert "adv1 = !((c1 == a1x0));" in src  # withdrawFor: only the account itself
    assert 'keccak256(abi.encode(c1, uint256(0)))' in src  # mapping entries of every principal compared


def test_violation_predicates_are_rendered_on_the_original_execution():
    m = _model(counter_facts(), PM.build(counter_facts(), {"template": "no_wraparound", "params": {
        "variable": "total", "direction": "increase"}, "target": {"sequence": ["add(uint256)", "add(uint256)"]}}))
    _, src = R.render(m, [m.functions[0], m.functions[0]], 1, "symbolic")
    assert "pre1 = vm.load(orig, bytes32(uint256(0)));" in src
    assert "viol1 = so1 && (uint256(vm.load(orig, bytes32(uint256(0)))) < uint256(pre1));" in src


# ----------------------------------------------------------------------------------------------- judging
def _ev(steps, **extra):
    ev = {"completed": True, "setup_diverged": False, **extra}
    for i, st in enumerate(steps):
        base = {"legit_before": True, "adv": False, "viol": False, "legit": True, "so": True, "sp": True, "ro": "0x",
                "rp": "0x", "dco": 0, "dcp": 0, "bal_o": 1, "bal_p": 1, "eq_state": True, "eq_views": True,
                "eq_events": True, "ev_o": 0, "ev_p": 0, "caller": "0x1", "value": 0}
        base.update(st)
        ev.update({f"s{i}.{k}": v for k, v in base.items()})
    return ev


def test_judge_case_outcomes():
    seq = ["f()", "g()"]
    assert R.judge_case(_ev([{}, {}]), seq)[0] == "EQUIVALENT"
    st, _, diffs, _ = R.judge_case(_ev([{}, {"sp": False, "rp": "0x08c379a0"}]), seq)
    assert st == "DIFFERENCE" and diffs[0]["aspect"] == "success" and diffs[0]["step"] == 1
    assert R.judge_case(_ev([{"eq_state": False, "s0.o.owner": "0x1", "s0.p.owner": "0x2"}]), ["f()"])[0] == "DIFFERENCE"
    ev = _ev([{"eq_state": False}])
    ev.update({"s0.o.owner": "0x1", "s0.p.owner": "0x2"})
    assert R.judge_case(ev, ["f()"])[2][0]["variables"] == {"owner": {"original": "0x1", "patched": "0x2"}}
    assert R.judge_case(_ev([{"dcp": 5}]), ["f()"])[2][0]["aspect"] == "balances"
    assert R.judge_case(_ev([{"eq_events": False, "ev_o": 1}]), ["f()"])[2][0]["aspect"] == "events"
    assert R.judge_case(_ev([{"ro": "0x01", "rp": "0x02"}]), ["f()"])[2][0]["aspect"] == "return_data"
    # adversarial: permitted to differ, but never a new permission
    assert R.judge_case(_ev([{"adv": True, "so": True, "sp": False}, {"sp": False}]), seq)[0] == "PERMITTED"
    assert R.judge_case(_ev([{"adv": True, "so": False, "sp": True}]), ["f()"])[0] == "NEW_PERMISSION"
    assert R.judge_case(_ev([{}, {"viol": True, "sp": False}]), seq)[0] == "PERMITTED"
    assert R.judge_case(None, seq)[0] == "NOT_RUN"
    assert R.judge_case({"setup_diverged": True}, seq)[0] == "DIFFERENCE"


def test_vectors_are_deterministic_and_include_hand_offs():
    m = _model(owned_vault_facts(), PM.build(owned_vault_facts(), OV_PROP))
    prs = ["0x00000000000000000000000000000000000de910", R.PRINCIPALS["alice"], R.PRINCIPALS["bob"]]
    a = R.vectors(m, 2, prs, max_cases=200, seed=7)
    assert a == R.vectors(m, 2, prs, max_cases=200, seed=7)
    hand = [c for s, c in a if [x.signature for x in s] == ["proposeOwner(address)", "acceptOwnership()"]
            and c["steps"][0]["caller"] == prs[0] and c["steps"][0]["args"] == [R.PRINCIPALS["alice"]]
            and c["steps"][1]["caller"] == R.PRINCIPALS["alice"]]
    assert hand  # the owner proposes alice, then alice accepts


def test_symbolic_counterexample_decoding():
    fn = R.RelFunction("withdrawFor(address,uint256)", "0xdb518db2", ["address", "uint256"], ["account", "amount"])
    model = {"a": {"variable_name": "rc0", "value": "0x0a11ce", "size_bits": 160},
             "b": {"variable_name": "ra0x0", "value": "0x0a11ce", "size_bits": 160},
             "c": {"variable_name": "ra0x1", "value": "0x0de0b6b3a7640000", "size_bits": 256}}
    d = R._decode_model(model, [fn])
    assert d["steps"][0]["caller"].endswith("a11ce") and d["steps"][0]["args"][1] == 10 ** 18
