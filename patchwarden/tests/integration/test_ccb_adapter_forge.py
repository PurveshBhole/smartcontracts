"""CyberChainBench adapter end to end on a real local Foundry build (scripted model, no benchmark compile step,
no network)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from patchwarden.adapters import cyberchainbench as C
from patchwarden.pilot_v2.model import ScriptedModel
from patchwarden.pilot_v2.toolchain import forge_bin

SOLC_DIRS = [Path.home() / ".svm" / "0.8.28", Path.home() / ".local" / "share" / "svm" / "0.8.28"]
pytestmark = pytest.mark.skipif(not (Path(forge_bin()).is_file() or shutil.which("forge"))
                                or not any(d.exists() for d in SOLC_DIRS), reason="forge and solc 0.8.28 are needed")

OWNABLE = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

contract Ownable {
    address public owner;

    constructor() {
        owner = msg.sender;
    }
}
"""
VAULT = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "contracts/access/Ownable.sol";

contract Vault is Ownable {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function sweep(address to) external {
        payable(to).transfer(address(this).balance);
    }
}
"""
CASE_INPUT = ("chain: bsc\ncontract_address: 0x0000000000000000000000000000000000001234\ntype: access-control\n"
              "file: Vault.sol\nfunction: sweep\nblock_number: 100\nattack_txs: 0xabc")
HEADER = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import "forge-std/Test.sol";
import "../../src/Vault.sol";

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
FIXTURE = HEADER + "\n    function test_fixture_ready() public {\n        assertEq(address(vault).balance, 5 ether);\n    }\n}\n"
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
    function test_attack_reattack_alice() public {
        vm.prank(attacker);
        try vault.sweep(alice) {} catch {}
        assertEq(address(vault).balance, 5 ether);
    }
}
"""
SWEEP = "    function sweep(address to) external {\n"
GOOD = f"FILE: src/Vault.sol\n<<<<<<< SEARCH\n{SWEEP}=======\n{SWEEP}        require(msg.sender == owner, \"owner\");\n>>>>>>> REPLACE\n"
OTHER_FILE = "FILE: src/Ownable.sol\n<<<<<<< SEARCH\n    address public owner;\n=======\n    address public owner; // x\n>>>>>>> REPLACE\n"


def sol(t: str) -> str:
    return f"```solidity\n{t}```\n"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setenv("patchwarden_FORGE_OFFLINE", "1")


def code() -> dict[str, str]:
    return {"Vault.sol": VAULT, "Ownable.sol": OWNABLE}


def test_v2_case_end_to_end(tmp_path):
    model = ScriptedModel([sol(FIXTURE), sol(PROPERTY), GOOD, OTHER_FILE, GOOD.replace('"owner"', '"only owner"'),
                           sol(REATTACK)])
    out = C.run_case("patchwarden_v2", code(), CASE_INPUT, "bench-x", base_dir=tmp_path, model=model,
                     compile_check=None, out_dir=tmp_path / "rec")
    rec = out["record"]
    assert rec["outcome"] == "PATCHED" and rec["submitted"] is True, json.dumps(rec, default=str)[:3000]
    assert rec["target"] == "Vault.sol" and rec["calibration"]["local_build_ok"] is True
    fixed = out["fixed_code"]
    assert 'import "contracts/access/Ownable.sol";' in fixed  # original import line restored
    assert "require(msg.sender == owner" in fixed
    cands = rec["run"]["rounds"][0]["candidates"]
    assert cands[1]["stage"] == "edits" and "only src/Vault.sol can be changed" in cands[1]["why"]
    assert rec["run"]["editable"] == ["src/Vault.sol"] and rec["run"]["files_shown"] == ["src/Vault.sol",
                                                                                         "src/Ownable.sol"]
    saved = json.loads(Path(out["record_path"]).read_text())
    assert saved["submission_sha256"] == rec["submission_sha256"] and saved["protocol"]["max_calls"] == 12
    assert (tmp_path / "rec" / "patchwarden_v2" / "files" / "bench-x" / "submitted.sol").read_text() == fixed


def test_replay_arm_uses_the_external_check(tmp_path):
    def factory(**kw):
        project, log = kw["project"], kw["log"]

        def oracle(_new):
            ok = "require(msg.sender == owner" in project.submission()
            log.append({"passed": ok})
            return {"passed": ok, "why": "" if ok else "the historical attack transactions still succeed"}
        return oracle

    nofix = GOOD.replace('        require(msg.sender == owner, "owner");\n', "        // reviewed\n")
    model = ScriptedModel([nofix, GOOD])
    out = C.run_case("patchwarden_compiler_replay", code(), CASE_INPUT, "bench-y", base_dir=tmp_path, model=model,
                     compile_check=None, oracle_factory=factory, out_dir=tmp_path / "rec")
    rec = out["record"]
    assert rec["outcome"] == "PATCHED" and rec["replay_checks"] == [{"passed": False}, {"passed": True}]
    assert "still succeed" in model.seen[1]["messages"][3]["content"]


def test_abstentions(tmp_path):
    out = C.run_case("patchwarden_direct", {}, CASE_INPUT, "bench-z", base_dir=tmp_path, model=ScriptedModel([]),
                     compile_check=None, out_dir=tmp_path / "rec")
    assert out["fixed_code"] is None and out["record"]["outcome"] == "NO_SOURCE"
    broken = {"Vault.sol": VAULT.replace("contract Vault is Ownable {", "contract Vault is Ownable {{")}
    out = C.run_case("patchwarden_direct", broken, CASE_INPUT, "bench-z", base_dir=tmp_path, model=ScriptedModel([]),
                     compile_check=None, out_dir=tmp_path / "rec")
    assert out["record"]["outcome"] == "ORIGINAL_DOES_NOT_COMPILE" and out["record"].get("run") is None
    rejecting = lambda src: (False, "solc: ParserError")  # noqa: E731
    out = C.run_case("patchwarden_direct", code(), CASE_INPUT, "bench-z", base_dir=tmp_path, model=ScriptedModel([]),
                     compile_check=rejecting, out_dir=tmp_path / "rec")
    assert out["record"]["outcome"] == "ORIGINAL_DOES_NOT_COMPILE"
