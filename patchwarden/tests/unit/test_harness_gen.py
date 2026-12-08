"""Harness generation (Phase 1.1 fixed-sequence harnesses)."""

import re

import pytest

from patchwarden.errors import PropertyError
from patchwarden.properties.harness import generate_harness, input_leaves, leaf_type_supported
from patchwarden.properties.templates import compile_property, enumerate_sequences, entry_points

from tests.unit.factories import authority_property, cfg, contract, fn, two_step_contract


def test_leaf_names_have_no_underscores():
    c = two_step_contract()
    p = authority_property(depth=2)
    seq = entry_points(c, p)[0]
    plan = compile_property(cfg(), c, p, sequence=[seq[0], seq[1]])
    names = [leaf.name for leaf in input_leaves(plan)]
    assert names == ["caller", "val0", "s1arg0F", "s1arg0T"]
    assert all("_" not in n for n in names)  # halmos splits model names on '_'


def test_two_step_harness_structure():
    c = two_step_contract()
    p = authority_property(depth=2)
    deposit, claim, _ = entry_points(c, p)[0]
    plan = compile_property(cfg(), c, p, sequence=[deposit, claim])
    src = generate_harness(plan, "0.8.28", "Target.sol")
    assert "function check_prop() public" in src
    # every step in order, each in its own block, with its own calldata and value
    i0, i1 = src.index("// --- step 0: deposit()"), src.index("// --- step 1: claimOwnership(address)")
    assert i0 < i1
    assert "bytes memory cd0 = abi.encodeWithSelector(bytes4(0xd0e30db0));" in src
    assert "(bool ok0, ) = target.call{value: val0}(cd0);" in src
    assert "bytes memory cd1 = abi.encodeWithSelector(bytes4(0xda92d3ae), s1arg0);" in src
    assert "(bool ok1, ) = target.call{value: 0}(cd1);" in src
    blocks = re.findall(r"vm\.roll\((\d+)\);", src.split("function check_prop")[1].split("function check_cover")[0])
    assert blocks == [str(plan.steps[0].block_number), str(plan.steps[1].block_number)]
    assert plan.steps[1].block_number == plan.steps[0].block_number + 1
    # address argument is role-mapped so a witness referring to the target stays portable
    assert "address s1arg0 = s1arg0T ? target : s1arg0F;" in src
    assert "vm.assume(val0 <= " in src
    assert f"vm.deal(caller, {plan.env.caller_balance});" in src


def test_fallback_is_an_entry_point():
    c = contract([fn("f", writes=["owner"]), fn("", fallback=True, payable=True)])
    allowed, excluded, _ = entry_points(c, authority_property())
    assert [a.signature for a in allowed] == ["f()", "<fallback>"]
    assert excluded == []
    plan = compile_property(cfg(), c, authority_property(), sequence=[allowed[1]])
    src = generate_harness(plan, "0.8.28", "Target.sol")
    assert 'bytes memory cd0 = hex"";' in src


def test_unsupported_types_are_recorded_as_excluded():
    # Phase 3: one-dimensional dynamic arrays of elementary types are supported (bounded length);
    # nested arrays, arrays of dynamic types and tuples remain unsupported and are excluded.
    c = contract([fn("f", writes=["owner"]), fn("g", [("xs", "uint256[][]")], writes=["owner"])])
    allowed, excluded, _ = entry_points(c, authority_property())
    assert [a.signature for a in allowed] == ["f()"]
    assert excluded and excluded[0]["signature"] == "g(uint256[][])"
    assert not leaf_type_supported("uint256[][]") and not leaf_type_supported("string[]")
    assert leaf_type_supported("uint256[]") and leaf_type_supported("address[]")
    assert leaf_type_supported("bytes32") and leaf_type_supported("int8")


def test_enumeration_counts_and_truncation():
    c = two_step_contract()
    enum = enumerate_sequences(cfg(), c, authority_property(depth=2))
    assert enum.total_possible == 3 + 9 and len(enum.sequences) == 12 and not enum.truncated
    p = authority_property(depth=2)
    p.bounds.max_sequences = 5
    enum = enumerate_sequences(cfg(), c, p)
    assert enum.truncated and len(enum.sequences) == 5


def test_pre_post_success_assumption_is_after_the_call():
    from patchwarden.properties.model import Property

    c = contract([fn("setOwner", [("o", "address")], writes=["owner"])])
    p = Property.model_validate({
        "schema": "patchwarden.property/1", "id": "pp", "title": "t", "kind": "function_contract",
        "template": "pre_post", "target": {"contract": "C"},
        "params": {"function": "setOwner(address)", "ensure_post": "post.owner == arg.o"},
        "evidence": {"source": "user", "justification": "x"}})
    plan = compile_property(cfg(), c, p)
    src = generate_harness(plan, "0.8.28", "Target.sol")
    body = src.split("function check_prop")[1].split("function check_cover")[0]
    assert body.index("(bool ok0, )") < body.index("vm.assume(ok0);")


def test_constructor_args_required():
    from patchwarden.analysis.facts import Param

    c = contract([fn("f", writes=["owner"])], ctor_params=[Param("o", "address")])
    with pytest.raises(PropertyError):
        compile_property(cfg(), c, authority_property(), sequence=entry_points(c, authority_property())[0])
