"""Project-level arms on a real Foundry project (synthetic vault with a missing owner check), scripted model replies.
Needs forge and solc 0.8.28 (offline)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from patchwarden.pilot_v2.model import Budget, CallLog, ScriptedModel
from patchwarden.pilot_v2.toolchain import forge_bin
from patchwarden.projects import arms as A
from patchwarden.projects.workspace import Project

ROOT = Path(__file__).resolve().parents[2]
FORGE_STD = ROOT / "vendor" / "forge-std"
SOLC_DIRS = [Path.home() / ".svm" / "0.8.28", Path.home() / ".local" / "share" / "svm" / "0.8.28"]

pytestmark = pytest.mark.skipif(not (Path(forge_bin()).is_file() or shutil.which("forge")) or not any(d.exists() for d in SOLC_DIRS),
                                reason="forge and solc 0.8.28 are needed")

VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    mapping(address => uint256) public balances;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function sweep(address to) external {
        payable(to).transfer(address(this).balance);
    }
}
"""

EXISTING_TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "forge-std/Test.sol";
import "../src/Vault.sol";

contract VaultTest is Test {
    Vault v;

    function setUp() public {
        v = new Vault();
    }

    function test_deposit() public {
        v.deposit{value: 1 ether}();
        assertEq(v.balances(address(this)), 1 ether);
    }

    function test_owner_sweep() public {
        v.deposit{value: 1 ether}();
        v.sweep(address(0xBEEF));
        assertEq(address(v).balance, 0);
    }
}
"""

HEADER = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "forge-std/Test.sol";
import "SRC_IMPORT";

contract AegisProperty is Test {
    Vault vault;
    address alice = makeAddr("alice");
    address attacker = makeAddr("attacker");

    receive() external payable {}

    function setUp() public {
        vault = new Vault();
        vm.deal(alice, 10 ether);
        vm.prank(alice);
        vault.deposit{value: 5 ether}();
    }
"""
DEFAULT_HEADER = HEADER.replace("SRC_IMPORT", "../../src/Vault.sol")  # test/aegis_property/ (no example tests)
HEADER = HEADER.replace("SRC_IMPORT", "../src/Vault.sol")  # next to the project's example test in test/
FIXTURE = HEADER + """
    function test_fixture_ready() public {
        assertEq(address(vault).balance, 5 ether);
    }
}
"""
PROPERTY = HEADER + """
    function test_legit_owner_sweep() public {
        vault.sweep(address(this));
        assertEq(address(vault).balance, 0);
    }

    function test_attack_sweep() public {
        vm.prank(attacker);
        try vault.sweep(attacker) {} catch {}
        assertEq(address(vault).balance, 5 ether, "deposits were taken");
    }
}
"""
REATTACK = HEADER + """
    function test_attack_reattack_other_receiver() public {
        vm.prank(attacker);
        try vault.sweep(alice) {} catch {}
        assertEq(address(vault).balance, 5 ether, "deposits were moved");
    }
}
"""
SWEEP = "    function sweep(address to) external {\n"


def sol(text: str) -> str:
    return f"```solidity\n{text}```\n"


def edit(replace_extra: str) -> str:
    return f"FILE: src/Vault.sol\n<<<<<<< SEARCH\n{SWEEP}=======\n{SWEEP}{replace_extra}>>>>>>> REPLACE\n"


GOOD = edit("        require(msg.sender == owner, \"owner\");\n")
TOO_STRICT = edit("        require(msg.sender == address(0xdead), \"nobody\");\n")
SYNTAX = edit("        require(msg.sender == owner \"owner\");\n")


@pytest.fixture()
def project(tmp_path: Path) -> Project:
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    (root / "test").mkdir()
    (root / "lib").mkdir()
    (root / "lib" / "forge-std").symlink_to(FORGE_STD, target_is_directory=True)
    (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\n'
                                       'solc = "0.8.28"\n')
    (root / "src" / "Vault.sol").write_text(VAULT)
    (root / "test" / "Vault.t.sol").write_text(EXISTING_TEST)
    return Project(root)


def ctx(project: Project, replies: list[str], tmp_path: Path, **kw) -> A.ProjectContext:
    task = A.ProjectTask("vault", "Anyone can call sweep(to) and take every user's deposit.", ["src/Vault.sol"],
                         functions=["sweep"], example_tests=["test/Vault.t.sol"], **kw)
    return A.ProjectContext(task, project, ScriptedModel(replies), Budget(12, 900), CallLog(None),
                            keep=tmp_path / "keep")


def test_project_basics(project: Project):
    assert project.framework == "foundry" and project.property_supported()
    assert project.property_rel() == "test/aegis_property/AegisProperty.t.sol"
    assert project.build().ok
    s = project.suite()
    assert s.ran and s.total == 2 and s.failing == set()
    fr = project.run_property(PROPERTY.replace(HEADER, DEFAULT_HEADER))
    assert fr.built and fr.tests["test_legit_owner_sweep"]["status"] == "pass"
    attack = fr.tests["test_attack_sweep"]
    assert attack["status"] == "fail" and attack["assertion"] is True
    assert A.check_property(fr)["valid"]
    project.cleanup()
    assert not (project.root / "test" / "aegis_property").exists()


def test_v2_repairs_the_vault(project: Project, tmp_path: Path):
    c = ctx(project, [sol(FIXTURE), sol(PROPERTY), GOOD, TOO_STRICT, SYNTAX, sol(REATTACK)], tmp_path)
    rec, files = A.run_task("v2", c)
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r1c1", rec
    stages = [g["stage"] for g in rec["rounds"][0]["candidates"]]
    assert stages == ["passed", "property", "build"]
    assert rec["rounds"][0]["candidates"][0]["suite"] == {"total": 2, "new_failures": []}
    rt = rec["property"]["attempts"][0]["revert_tolerance"]
    assert rt["checked"] is True and rt["intolerant"] == []
    assert rec["rounds"][0]["reattack"]["valid"] is False
    vault = (project.root / "src" / "Vault.sol").read_text()
    assert "require(msg.sender == owner" in vault and files["src/Vault.sol"] == vault
    assert rec["property_path"] == "test/AegisProperty.t.sol"  # next to the example test
    assert sorted(p.name for p in (project.root / "test").iterdir()) == ["Vault.t.sol"]


def test_controls_on_real_forge(project: Project, tmp_path: Path):
    rec, files = A.run_task("compiler", ctx(project, [SYNTAX, GOOD], tmp_path))
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "attempt_2"
    assert rec["attempts"][0]["builds"] is False and "Error" in rec["attempts"][0]["build_errors"]
    (project.root / "src" / "Vault.sol").write_text(VAULT)
    rec, files = A.run_task("direct", ctx(project, [SYNTAX, SYNTAX, SYNTAX], tmp_path))
    assert rec["outcome"] == "NO_BUILDING_PATCH" and (project.root / "src" / "Vault.sol").read_text() == VAULT
