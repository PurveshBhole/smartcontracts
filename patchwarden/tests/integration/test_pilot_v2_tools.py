"""patchwarden v2 pilot arms against the real compiler and Foundry, with a scripted model (no network).

Case: sb-heists reentrancy/etherstore.sol at the pinned revision (a pilot case; the scripted replies below are
hand-written for this test, not model output)."""

from __future__ import annotations

import shutil

import pytest

from patchwarden.pilot_v2 import arms as A
from patchwarden.pilot_v2.cases import load_cases
from patchwarden.pilot_v2.model import ScriptedModel
from patchwarden.pilot_v2.toolchain import ForgeProject, forge_bin, solc_bin

pytestmark = pytest.mark.skipif(not (shutil.which(forge_bin()) or forge_bin() != "forge")
                                or not solc_bin("0.4.25").is_file(), reason="forge or solc 0.4.25 not installed")

PROPERTY = """// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;
import "forge-std/Test.sol";

interface IEtherStore {
    function depositFunds() external payable;
    function withdrawFunds(uint256 amount) external;
    function balances(address who) external view returns (uint256);
}

contract Attacker {
    IEtherStore internal store;
    uint256 public received;
    uint256 internal depth;

    constructor(IEtherStore s) { store = s; }
    function deposit() external payable { store.depositFunds{value: msg.value}(); }
    function attack() external { try store.withdrawFunds(1 ether) {} catch {} }
    receive() external payable {
        received += msg.value;
        if (depth < 3 && address(store).balance >= 1 ether) {
            depth++;
            try store.withdrawFunds(1 ether) {} catch {}
        }
    }
}

contract PropertyTest is Test {
    IEtherStore internal store;

    function setUp() public {
        store = IEtherStore(deployCode("etherstore.sol:EtherStore"));
        address victim = makeAddr("victim");
        vm.deal(victim, 5 ether);
        vm.prank(victim);
        store.depositFunds{value: 5 ether}();
        vm.warp(30 days);
    }

    function test_legit_withdraw_own_deposit() public {
        address user = makeAddr("user");
        vm.deal(user, 1 ether);
        vm.startPrank(user);
        store.depositFunds{value: 1 ether}();
        store.withdrawFunds(1 ether);
        vm.stopPrank();
        assertEq(user.balance, 1 ether);
    }

    function test_attack_reentrant_withdraw_drains_others() public {
        Attacker a = new Attacker(store);
        vm.deal(address(this), 1 ether);
        a.deposit{value: 1 ether}();
        a.attack();
        assertLe(a.received(), 1 ether, "attacker received more than it deposited");
    }

    function test_attack_by_revert_only() public {
        store.withdrawFunds(100 ether);
    }
}
"""

REATTACK = """// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;
import "forge-std/Test.sol";

interface IEtherStore {
    function depositFunds() external payable;
    function withdrawFunds(uint256 amount) external;
}

contract ReattackTest is Test {
    IEtherStore internal store;

    function setUp() public {
        store = IEtherStore(deployCode("etherstore.sol:EtherStore"));
        vm.deal(address(0xBEEF), 5 ether);
        vm.prank(address(0xBEEF));
        store.depositFunds{value: 5 ether}();
        vm.warp(30 days);
    }

    receive() external payable {}

    function test_attack_reattack_withdraw_twice() public {
        vm.deal(address(this), 1 ether);
        store.depositFunds{value: 1 ether}();
        uint256 before = address(this).balance;
        try store.withdrawFunds(1 ether) {} catch {}
        try store.withdrawFunds(1 ether) {} catch {}
        assertLe(address(this).balance - before, 1 ether);
    }
}
"""

CALL = "        require(msg.sender.call.value(_weiToWithdraw)());\n"
EFFECTS = "        balances[msg.sender] -= _weiToWithdraw;\n        lastWithdrawTime[msg.sender] = now;\n"


def fenced(text: str) -> str:
    return f"```solidity\n{text}\n```"


@pytest.fixture(scope="module")
def case():
    return next(c for c in load_cases() if c.key == "reentrancy__etherstore")


def test_v2_end_to_end_with_real_forge_and_solc(case, tmp_path):
    assert CALL in case.source and EFFECTS in case.source
    cei = case.source.replace(CALL + EFFECTS, EFFECTS + CALL)            # checks-effects-interactions
    broken = case.source.replace(EFFECTS, "        balances[msg.sender] -= ;\n")
    cosmetic = case.source.replace("// limit the withdrawal", "// limit the withdrawal (per call)")
    model = ScriptedModel([fenced(PROPERTY), fenced(cei), fenced(broken), fenced(cosmetic), fenced(REATTACK)])
    rec, patch = A.run_case("patchwarden_v2", case, model, results=tmp_path / "res", scratch=tmp_path / "scratch")

    attempt = rec["property"]["attempts"][0]
    assert attempt["check"]["kept"] == {"legit": ["test_legit_withdraw_own_deposit"],
                                        "attack": ["test_attack_reentrant_withdraw_drains_others"]}
    assert attempt["check"]["results"]["test_attack_by_revert_only"]["assertion"] is False
    cands = rec["rounds"][0]["candidates"]
    assert [c["stage"] for c in cands] == ["passed", "compile", "property"], cands
    assert "still fails" in cands[2]["why"]
    assert rec["rounds"][0]["reattack"]["valid"] is False
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r1c1" and patch == cei
    susp = {x["name"]: x["why"] for x in rec["suspicious"]}
    assert rec["model_calls"] == 5
    assert susp == {"depositFunds": ["called by the attack test"],
                    "withdrawFunds": ["contains reported line 27", "called by the attack test"]}


def test_control_compiler_gets_real_solc_errors(case, tmp_path):
    broken = case.source.replace("balances[msg.sender] -= _weiToWithdraw;", "balances[msg.sender] -= ;")
    good = case.source.replace(CALL + EFFECTS, EFFECTS + CALL)
    model = ScriptedModel([fenced(broken), fenced(good)])
    rec, patch = A.run_case("control_compiler", case, model, results=tmp_path / "res", scratch=tmp_path / "scratch")
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "attempt_2" and patch == good
    feedback = model.seen[1]["messages"][-1]["content"]
    assert "solc 0.4.25 reported" in feedback and "Error" in feedback


def test_forge_runs_are_isolated_from_the_network(case, tmp_path):
    fork = PROPERTY.replace("function setUp() public {", "function setUp() public {\n        vm.createSelectFork(\"https://example.invalid\");")
    fp = ForgeProject(tmp_path / "forge", case.file_name)
    fr = fp.run(case.source, fork, solc="0.4.25", timeout_s=120)
    assert fr.built and fr.tests.get("setUp", {}).get("status") == "fail"


def test_a_property_that_does_not_compile_reports_its_real_errors(case, tmp_path):
    bad = PROPERTY.replace("function test_attack_by_revert_only() public {",
                           "function test_attack_by_revert_only() public {\n        vm.store(bytes32(0), bytes32(0));")
    fr = ForgeProject(tmp_path / "forge", case.file_name).run(case.source, bad, solc="0.4.25", timeout_s=300)
    assert not fr.built
    assert "Wrong argument count" in fr.errors and "test/T.t.sol" in fr.errors and "Warning" not in fr.errors


def test_rev3_revert_tolerance_and_traces_with_real_forge(case, tmp_path):
    from patchwarden.pilot_v2.model import Budget, CallLog
    intolerant = PROPERTY.replace("function test_attack_by_revert_only() public {\n        store.withdrawFunds(100 ether);\n    }",
                                  "function test_attack_direct() public {\n        Attacker a = new Attacker(store);\n"
                                  "        vm.deal(address(this), 1 ether);\n        a.deposit{value: 1 ether}();\n"
                                  "        store.withdrawFunds(1 ether);\n        assertLe(a.received(), 0);\n    }")
    assert intolerant != PROPERTY
    fp = ForgeProject(tmp_path / "forge", case.file_name)
    ctx = A.ArmContext(case, ScriptedModel([]), Budget(), CallLog(None), tmp_path / "work")
    rt = A.revert_tolerance(ctx, fp, intolerant, ["test_attack_reentrant_withdraw_drains_others", "test_attack_direct"])
    assert rt["checked"] and rt["intolerant"] == ["test_attack_direct"]
    assert rt["results"]["test_attack_reentrant_withdraw_drains_others"] == "pass"
    assert "EtherStore::withdrawFunds" in rt["notes"][0] and "Revert" in rt["notes"][0]


def test_rev4_setup_failure_trace_with_real_forge(case, tmp_path):
    bad = PROPERTY.replace('        vm.warp(30 days);\n    }', '        vm.warp(30 days);\n        store.withdrawFunds(9 ether);\n    }', 1)
    assert bad != PROPERTY
    fp = ForgeProject(tmp_path / "forge", case.file_name)
    fr = fp.run(case.source, bad, solc="0.4.25", timeout_s=300)
    assert fr.built and fr.tests.get("setUp", {}).get("status") == "fail"
    tr = fp.trace(case.source, bad, solc="0.4.25", test=None, block="setUp", timeout_s=300)
    assert "::setUp()" in tr and "EtherStore::withdrawFunds" in tr
