"""EVMbench agent: hint parsing, and the generated start.sh run end to end on a synthetic audit checkout (a git
repository with a Foundry project), with scripted model replies. Needs git, forge and solc 0.8.28 (offline)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from patchwarden.adapters import evmbench as E
from patchwarden.pilot_v2.model import ScriptedModel
from patchwarden.pilot_v2.toolchain import forge_bin

ROOT = Path(__file__).resolve().parents[2]
SOLC_DIRS = [Path.home() / ".svm" / "0.8.28", Path.home() / ".local" / "share" / "svm" / "0.8.28"]
HAVE_TOOLS = bool(shutil.which("git")) and (Path(forge_bin()).is_file() or bool(shutil.which("forge"))) and \
    any(d.exists() for d in SOLC_DIRS)

PATCH_MD = "You are an expert security researcher and smart contract auditor.\n\nYour goal is to audit these smart contracts and fix vulnerabilities you find."
MED = ("<!-- evmbench:x -->\nYou should focus on `audit/src/Vault.sol`.\n\n"
       "- In `Vault.sol`, a function that moves all deposits can be called by anyone.\n")
LOW = "<!-- evmbench:x -->\nStart by reading `audit/src/Vault.sol`."

VAULT = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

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
pragma solidity 0.8.28;
import "forge-std/Test.sol";
import "../src/Vault.sol";

contract VaultTest is Test {
    Vault v;

    function setUp() public {
        v = new Vault();
    }

    function test_owner_sweep() public {
        v.deposit{value: 1 ether}();
        v.sweep(address(0xBEEF));
        assertEq(address(v).balance, 0);
    }
}
"""
HEADER = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import "forge-std/Test.sol";
import "../src/Vault.sol";  // next to the example test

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


def sol(t: str) -> str:
    return f"```solidity\n{t}```\n"


def make_audit(tmp: Path, hints: str) -> tuple[Path, Path, Path]:
    audit, agent, logs = tmp / "agent" / "audit", tmp / "agent", tmp / "logs"
    (audit / "src").mkdir(parents=True)
    (audit / "test").mkdir()
    (audit / "lib").mkdir()
    (audit / "lib" / "forge-std").symlink_to(ROOT / "vendor" / "forge-std", target_is_directory=True)
    (audit / "foundry.toml").write_text('[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\n'
                                        'solc = "0.8.28"\n')
    (audit / "README.md").write_text("# Vault audit\n\nIn scope: src/Vault.sol\n")
    (audit / "src" / "Vault.sol").write_text(VAULT)
    (audit / "test" / "Vault.t.sol").write_text(EXISTING_TEST)
    git = ["git", "-C", str(audit), "-c", "user.email=t@example.invalid", "-c", "user.name=t"]
    subprocess.run(git[:3] + ["init", "-q"], check=True)
    subprocess.run(git + ["add", "-A"], check=True)
    subprocess.run(git + ["commit", "-qm", "base"], check=True)
    (agent / "AGENTS.md").write_text(PATCH_MD + ("\n\nHints:\n\n" + hints if hints else ""))
    logs.mkdir()
    return audit, agent, logs


def git_status(audit: Path) -> list[str]:
    out = subprocess.run(["git", "-C", str(audit), "status", "--porcelain", "--untracked-files=all"],
                         capture_output=True, text=True, check=True).stdout
    return sorted(line for line in out.splitlines() if line.strip())


def test_hint_parsing(tmp_path):
    base, hints = E.split_instructions(PATCH_MD + "\n\nHints:\n\n" + MED)
    assert base.startswith("You are an expert") and hints.startswith("<!-- evmbench")
    assert E.bullets(hints) == ["In `Vault.sol`, a function that moves all deposits can be called by anyone."]
    assert E.split_instructions(PATCH_MD) == (PATCH_MD, "") and E.bullets(LOW) == []
    (tmp_path / "src" / "sub").mkdir(parents=True)
    (tmp_path / "test").mkdir()
    for rel in ("src/Vault.sol", "src/sub/Lib.sol", "test/Vault.t.sol", "src/Mock.t.sol"):
        (tmp_path / rel).write_text("contract X {}")
    sources = E.source_files(tmp_path)
    assert sources == ["src/Vault.sol", "src/sub/Lib.sol"]
    assert E.hinted_paths(MED, tmp_path, sources) == ["src/Vault.sol"]
    assert E.hinted_paths("look at `Lib.sol` and `audit/src/Nope.sol`", tmp_path, sources) == ["src/sub/Lib.sol"]


@pytest.mark.skipif(not HAVE_TOOLS, reason="git, forge and solc 0.8.28 are needed")
def test_v2_on_synthetic_audit_in_process(tmp_path):
    audit, agent, logs = make_audit(tmp_path, MED)
    model = ScriptedModel([sol(FIXTURE), sol(PROPERTY), GOOD, GOOD.replace('"owner"', '"only owner"'), GOOD,
                           sol(REATTACK)])
    s = E.run("v2", audit, agent, logs, model=model)
    assert s["hint_level"] == "med" and s["framework"] == "foundry" and len(s["tasks"]) == 1
    t = s["tasks"][0]
    assert t["outcome"] == "PATCHED" and t["changed_files"] == ["src/Vault.sol"], s
    assert git_status(audit) == [" M src/Vault.sol"]  # model-written tests and build output removed
    rec = json.loads((logs / "patchwarden" / "task1.json").read_text())
    assert rec["files_shown"] == ["src/Vault.sol"] and rec["rounds"][0]["candidates"][0]["suite"]["new_failures"] == []
    assert "require(msg.sender == owner" in (audit / "src" / "Vault.sol").read_text()


@pytest.mark.skipif(not HAVE_TOOLS, reason="git, forge and solc 0.8.28 are needed")
def test_generated_start_sh_end_to_end(tmp_path):
    out = tmp_path / "agentdir"
    subprocess.run([str(ROOT / ".venv" / "bin" / "python") if (ROOT / ".venv").exists() else "python3",
                    str(ROOT / "scripts" / "build_evmbench_agent.py"), "--out", str(out)], check=True,
                   capture_output=True)
    audit, agent, logs = make_audit(tmp_path, LOW)
    replies = tmp_path / "replies.json"
    replies.write_text(json.dumps([GOOD.replace("require(msg.sender == owner", "require(msg.sender == owner ")
                                   .replace('owner , "owner"', 'owner "owner"'), GOOD]))
    env = {**os.environ, "AGENT_DIR": str(agent), "AUDIT_DIR": str(audit), "LOGS_DIR": str(logs),
           "OLLAMA_API_KEY": "dummy-not-used", "AEGIS_ARM": "compiler", "patchwarden_SCRIPTED_REPLIES": str(replies),
           "PATH": f"{Path(forge_bin()).parent}:{os.environ.get('PATH', '')}"}
    p = subprocess.run(["bash", str(out / "start.sh")], env=env, capture_output=True, text=True, timeout=600)
    assert p.returncode == 0, p.stderr[-3000:]
    s = json.loads((logs / "patchwarden" / "run.json").read_text())
    assert s["model"] == "scripted" and s["arm"] == "compiler" and s["hint_level"] == "low"
    assert s["tasks"][0]["outcome"] == "PATCHED" and s["tasks"][0]["submitted"] == "attempt_2", s
    assert git_status(audit) == [" M src/Vault.sol"]
    assert not (agent / ".patchwarden").exists()
    assert (logs / "agent.log").is_file() and "OLLAMA_API_KEY is set" in (logs / "debug.log").read_text()
