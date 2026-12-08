"""Phase 2, tasks 4-5: relational / inference templates compile to the existing fixed-sequence
Halmos plans (no new symbolic executor): pinned call sequences, intermediate observation points
(``at<k>.X``), relation-specific assumptions and non-vacuity covers."""

import pytest

from patchwarden.analysis.facts import StateVar
from patchwarden.properties.harness import generate_harness
from patchwarden.properties.model import Property
from patchwarden.properties.templates import compile_property, enumerate_sequences

from tests.unit.factories import cfg, contract, fn

LEDGER = StateVar("balances", "mapping(address => uint256)", "public", 1, 0, 32, "C", value_abi="uint256",
                  key_abis=["address"])
OWNER = StateVar("owner", "address", "public", 0, 0, 20, "C", value_abi="address")
FEE = StateVar("fee", "uint256", "public", 2, 0, 32, "C", value_abi="uint256")
STATE = StateVar("state", "C.State", "public", 3, 0, 1, "C", value_abi="uint8", enum_values=["Open", "Locked", "Done"])
CLAIMED = StateVar("claimed", "mapping(address => bool)", "public", 4, 0, 32, "C", value_abi="bool",
                   key_abis=["address"])


def _c():
    return contract([
        fn("deposit", selector="0xd0e30db0", payable=True, writes=["balances"]),
        fn("", receive=True, payable=True, writes=["balances"]),
        fn("claim", selector="0x4e71d92d", writes=["claimed", "balances"]),
        fn("setFee", [("f", "uint256")], selector="0x69fe0e2d", writes=["fee"]),
        fn("lock", selector="0xf83d08ba", writes=["state"]),
        fn("burnFrom", [("who", "address"), ("amt", "uint256")], selector="0x79cc6790", writes=["balances"]),
    ], state_vars=[OWNER, LEDGER, FEE, STATE, CLAIMED])


def prop(template, params, sequence=None, kind=None, callers="single", depth=None, non_vacuity=None):
    from patchwarden.properties.model import TEMPLATES
    spec = {"schema": "patchwarden.property/1", "id": f"t-{template}", "title": template,
            "kind": kind or TEMPLATES[template].value, "template": template,
            "target": {"contract": "C", **({"sequence": sequence} if sequence else {})}, "params": params,
            "assumptions": {"callers": callers}, "bounds": {"sequence_depth": depth} if depth else {},
            "evidence": {"source": "static_analysis", "justification": "test"}}
    if non_vacuity:
        spec["non_vacuity"] = non_vacuity
    return Property.model_validate(spec)


def test_pinned_sequence_is_the_only_checked_sequence():
    p = prop("single_use", {}, ["claim()", "claim()"])
    enum = enumerate_sequences(cfg(), _c(), p, depth_override=3)  # a pinned relation ignores --depth
    assert enum.total_possible == 1 and [[f.signature for f in s] for s in enum.sequences] == [["claim()", "claim()"]]
    plan = compile_property(cfg(), _c(), p)
    assert plan.sequence_signature == ["claim()", "claim()"] and plan.sequence_depth == 2


def test_single_use_relation():
    plan = compile_property(cfg(), _c(), prop("single_use", {}, ["claim()", "claim()"]))
    assert plan.assertion_sol == "!(ok0 && ok1)"
    covers = {c.id: c for c in plan.covers}
    assert covers["first_step_success"].condition_sol == "ok0" and covers["first_step_success"].required
    assert "s1." not in " ".join(plan.assumptions_sol)  # per-caller single use: any arguments
    generate_harness(plan, "0.8.28", "Target.sol")


def test_idempotent_relation_uses_intermediate_points_and_equal_inputs():
    plan = compile_property(cfg(), _c(), prop("idempotent", {"observe": ["fee"]}, ["setFee(uint256)"] * 2))
    assert "(s1arg0 == s0arg0)" in plan.assumptions_sol
    fee_points = sorted({o.point for o in plan.observations if o.text.endswith(".fee")})
    assert fee_points == [1, 2]  # at1.fee and at2.fee (point 0 holds the unauthorized-caller clause)
    assert plan.assertion_sol.startswith("!(ok0 && ok1) || ")
    assert {c.id for c in plan.covers} >= {"all_steps_success"}
    src = generate_harness(plan, "0.8.28", "Target.sol")
    assert src.index("// --- step 0") < src.index("// --- step 1")


def test_ledger_credit_relation():
    plan = compile_property(cfg(), _c(), prop("ledger_credit", {"ledger": "balances"}, ["deposit()"]))
    assert plan.assertion_sol.startswith("!ok0 || (") and "+ val0" in plan.assertion_sol
    # a non-payable call cannot credit msg.value: the plan is marked unsupported (never checked)
    assert compile_property(cfg(), _c(), prop("ledger_credit", {"ledger": "balances"}, ["claim()"])).unsupported


def test_account_isolation_relation_pins_a_funded_victim():
    p = prop("account_isolation", {"ledger": "balances", "victim": "@user1"}, depth=1)
    plan = compile_property(cfg(), _c(), p, sequence=None)
    from patchwarden.properties.templates import USER_ADDR_BASE
    victim = f"address(uint160({USER_ADDR_BASE + 1}))"
    assert f"(caller != {victim})" in plan.assumptions_sol
    assert ">=" in plan.assertion_sol
    assert any(c.id == "observer_nondefault" for c in plan.covers)


def test_equivalent_operations_relation_compares_two_accounts():
    p = prop("equivalent_operations", {"ledger": "balances"}, ["deposit()", "receive"], callers="per_step")
    plan = compile_property(cfg(), _c(), p)
    assert "(caller0 != caller1)" in plan.assumptions_sol
    assert "(val1 == val0)" in plan.assumptions_sol
    assert plan.assertion_sol.startswith("!(ok0 && ok1) || ")
    with pytest.raises(Exception):  # two accounts are required
        prop("equivalent_operations", {"ledger": "balances"}, ["deposit()", "receive"], callers="single")


def test_state_machine_relations_are_checked_per_step():
    st = compile_property(cfg(), _c(), prop("step_transitions", {"variable": "state", "allowed": [[0, 1], [1, 2]]},
                                            depth=2))
    assert st.assertion_sol.count("== 0 &&") == 2  # one clause per step
    assert sorted({o.point for o in st.observations}) == [0, 1, 2]
    ta = compile_property(cfg(), _c(), prop("terminal_absorbing", {"variable": "state", "terminal": [2]}, depth=2))
    assert ta.assertion_sol.count("!= 2 ||") == 2


def test_sequence_templates_require_a_pinned_sequence():
    with pytest.raises(Exception):
        prop("single_use", {})
    with pytest.raises(Exception):
        prop("idempotent", {"observe": ["fee"]}, ["setFee(uint256)"])  # needs two calls


def test_last_step_success_cover_is_optional_and_assumption_free():
    p = prop("terminal_absorbing", {"variable": "state", "terminal": [2]}, depth=2,
             non_vacuity=[{"id": "last_step_success", "kind": "last_step_success", "required": False}])
    plan = compile_property(cfg(), _c(), p)
    cov = next(c for c in plan.covers if c.id == "last_step_success")
    assert cov.condition_sol == "ok1" and cov.required is False and cov.assumptions_mode == "none"


def test_at_points_are_rejected_in_assumptions():
    with pytest.raises(Exception):
        compile_property(cfg(), _c(), prop("assertion", {"assert": "true"}, depth=2,
                                           non_vacuity=[{"id": "bad", "kind": "custom",
                                                         "condition": "at5.fee == 0"}]))


def test_storage_mode_harness_keeps_checks_but_moves_values_off_the_stack():
    """Stack-too-deep fallback (used only after such a build failure): identical checks, inputs and
    observations become contract storage."""
    p = prop("account_isolation", {"ledger": "balances", "victim": "@user1"}, depth=1)
    seq = next(s for s in enumerate_sequences(cfg(), _c(), p).sequences if s[0].name == "burnFrom")
    plan = compile_property(cfg(), _c(), p, sequence=seq)
    normal = generate_harness(plan, "0.8.28", "Target.sol")
    stored = generate_harness(plan, "0.8.28", "Target.sol", storage_mode=True)
    assert "address caller = svm.createAddress" in normal and "internal caller;" not in normal
    assert "    address internal caller;" in stored and "address caller = " not in stored
    assert "        caller = svm.createAddress(\"caller\");" in stored
    for o in plan.observations:
        assert f" internal {o.local};" in stored
    fn_names = lambda src: sorted(line.split("(")[0] for line in src.splitlines() if "function check_" in line)
    assert fn_names(normal) == fn_names(stored)
    assert normal.count("assert(") == stored.count("assert(")


def test_natspec_comments_never_contain_tags():
    p = prop("account_isolation", {"ledger": "balances", "victim": "@user1"}, depth=1)
    p = p.model_copy(update={"title": "transactions by other accounts never decrease balances[@user1]"})
    seq = enumerate_sequences(cfg(), _c(), p).sequences[0]
    src = generate_harness(compile_property(cfg(), _c(), p, sequence=seq), "0.8.28", "Target.sol")
    docs = [line for line in src.splitlines() if line.strip().startswith("///")]
    assert docs and all("@" not in line for line in docs)
    assert any("(at)user1" in line for line in docs)
