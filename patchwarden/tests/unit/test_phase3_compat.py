"""Phase 3, task 5: target-contract selection and synthesized constructor arguments."""

from types import SimpleNamespace

import pytest
from eth_abi import decode as abi_decode

from patchwarden.analysis.facts import Param
from patchwarden.discovery.infer import synthesize_value
from patchwarden.errors import PatchWardenError
from patchwarden.pipeline import select_target
from patchwarden.properties.harness import deploy_setup_lines
from patchwarden.properties.templates import compile_property, entry_points

from tests.unit.factories import authority_property, cfg, contract, fn


def _view(entry="Target.sol"):
    return SimpleNamespace(entry_file=entry, task=SimpleNamespace(detector_source=SimpleNamespace(entry=entry)))


def test_selection_skips_non_deployable_and_ranks_by_code_evidence():
    abi = contract([fn("execute", [("to", "address")], writes=[])], name="WalletAbi")
    abi.kind, abi.deployable = "abstract", False  # unimplemented functions (legacy abstract)
    lib = contract([fn("initWallet", writes=["owner"]), fn("kill", [("to", "address")], writes=[])], name="WalletLibrary")
    small = contract([fn("ping", writes=["owner"])], name="Helper")
    chosen, rec = select_target([abi, small, lib], _view(), None)
    assert chosen.name == "WalletLibrary" and "entry points" in rec["reason"]
    assert {r["name"]: r["deployable"] for r in rec["candidates"]} == {"WalletAbi": False, "Helper": True,
                                                                       "WalletLibrary": True}
    named, rec2 = select_target([lib, small], _view("Helper.sol"), None)
    assert named.name == "Helper" and rec2["reason"] == "named like the target file"
    with pytest.raises(PatchWardenError):
        select_target([abi], _view(), None)


def test_constructor_values_are_synthesized_by_type():
    assert synthesize_value("address") == "@deployer" and synthesize_value("uint8") == 18
    assert synthesize_value("uint256") == 10 ** 18 and synthesize_value("string") == "patchwarden"
    assert synthesize_value("address[]") == ["@deployer"] and synthesize_value("bool") is False
    for unsupported in ("bytes", "string[]", "uint256[2]", "tuple(uint256)"):
        assert synthesize_value(unsupported) is None


def test_synthesized_constructor_arguments_are_deployed_pre_encoded():
    params = [Param("owner_", "address"), Param("supply", "uint256"), Param("name_", "string"),
              Param("admins", "address[]")]
    c = contract([fn("setOwner", [("o", "address")], writes=["owner"])], ctor_params=params)
    p = authority_property(depth=1)
    p.deployment.constructor_args = [synthesize_value(x.type) for x in params]
    (f,), _, _ = entry_points(c, p)
    plan = compile_property(cfg(), c, p, sequence=[f])
    owner, supply, name, admins = abi_decode(["address", "uint256", "string", "address[]"],
                                             bytes.fromhex(plan.constructor_calldata_hex))
    assert int(owner, 16) == plan.deployer_addr and supply == 10 ** 18 and name == "patchwarden"
    assert [int(a, 16) for a in admins] == [plan.deployer_addr]
    assert any(f'hex"{plan.constructor_calldata_hex}"' in line for line in deploy_setup_lines(plan, "Target.sol"))


def test_abstractness_ignores_slither_synthetic_functions():
    """Regression: Slither's injected slitherConstructor* pseudo-functions report is_implemented
    == False; they must not make a concrete contract look abstract."""
    import re
    src = Path("src/patchwarden/analysis/slither_runner.py").read_text()
    m = re.search(r"unimplemented = \[f\.name.*?\]\n", src, re.S)
    assert m and 'f.name.startswith("slitherConstructor")' in m.group(0)


from pathlib import Path  # noqa: E402
