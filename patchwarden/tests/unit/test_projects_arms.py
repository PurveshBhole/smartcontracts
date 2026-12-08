"""Project-level arms (business-logic benchmarks) with a scripted model and a fake project (no tools, no network)."""

from __future__ import annotations

import re

import pytest

from patchwarden.pilot_v2.model import Budget, BudgetExhausted, CallLog, ScriptedModel
from patchwarden.pilot_v2.toolchain import ForgeResult
from patchwarden.projects import arms as A
from patchwarden.projects import prompts as P
from patchwarden.projects.edits import apply_edits, changed_line_count, parse_edits
from patchwarden.projects.workspace import CommandResult, SuiteResult

VAULT = """pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    mapping(address => uint256) public balances;

    constructor() { owner = msg.sender; }

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function sweep(address to) external {
        payable(to).transfer(address(this).balance);
    }
}
"""
SWEEP = "    function sweep(address to) external {\n"
PROPERTY_PATH = "test/aegis_property/AegisProperty.t.sol"


class FakeProject:
    """Semantics: ``src/Vault.sol`` is fixed when it contains ``require(msg.sender == owner``. Markers: BROKEN (does
    not build), SUITE_BREAKS (an existing test fails), LEGIT_FAILS, REATTACK_SAFE, ORACLE_OK."""

    def __init__(self, files=None, framework="foundry", build_hook=None):
        self.files = dict(files or {"src/Vault.sol": VAULT, "test/Vault.t.sol": "contract VaultTest {}"})
        self.framework = framework
        self.created: list[str] = []
        self.builds = 0
        self.suite_seen: list[str] = []
        self._baseline = None
        self.build_hook = build_hook

    def read(self, rel):
        return self.files.get(rel)

    def write(self, rel, text):
        if rel not in self.files:
            self.created.append(rel)
        self.files[rel] = text

    def snapshot(self, rels):
        return {r: self.files.get(r) for r in rels}

    def restore(self, snap):
        for r, t in snap.items():
            if t is None:
                self.files.pop(r, None)
            else:
                self.files[r] = t

    def cleanup(self):
        for r in self.created:
            self.files.pop(r, None)
        self.created = []

    def build(self, timeout=900):
        if self.build_hook:
            self.build_hook()
        self.builds += 1
        bad = any("BROKEN" in t for p, t in self.files.items() if "aegis_property" not in p)
        return CommandResult(not bad, errors="Error (1234): BROKEN marker" if bad else "")

    def suite(self, timeout=1800):
        self.suite_seen.append(self.files["src/Vault.sol"])
        failing = {"test/Vault.t.sol:VaultTest::test_sweep_by_owner"} if "SUITE_BREAKS" in self.files["src/Vault.sol"] \
            else set()
        return SuiteResult(True, 4, failing)

    def suite_baseline(self, timeout=1800):
        if self._baseline is None:
            self._baseline = self.suite(timeout)
        return self._baseline

    def property_supported(self):
        return self.framework == "foundry"

    def property_rel(self):
        return PROPERTY_PATH

    def run_property(self, test_src, timeout=600):
        self.write(PROPERTY_PATH, test_src)
        v = self.files["src/Vault.sol"]
        fixed = "require(msg.sender == owner" in v
        blocked = " revert(); " in v
        tests = {}
        for n in re.findall(r"function (test\w+)\s*\(", test_src):
            if n == "test_fixture_ready":
                st = ("pass", False)
            elif n.startswith("test_legit"):
                st = ("fail", False) if ("LEGIT_FAILS" in v or blocked) else ("pass", False)
            elif n.startswith("test_attack_reattack"):
                broken = not fixed or ("BREAKS_FIX" in test_src and "REATTACK_SAFE" not in v)
                st = ("fail", True) if broken else ("pass", False)
            elif n == "test_attack_intolerant" and blocked:
                st = ("fail", False)
            elif n.startswith("test_attack"):
                st = ("pass", False) if (fixed or blocked or "ATTACK_ALWAYS_PASSES" in test_src) else ("fail", True)
            else:
                st = ("pass", False)
            tests[n] = {"status": st[0], "reason": "" if st[0] == "pass" else "assertion failed", "assertion": st[1],
                        "suite": "AegisProperty"}
        return ForgeResult(True, tests=tests)

    def trace(self, test_src, *, test, block=None, timeout=300, max_lines=30):
        return ""


def edit(search: str, replace: str, path: str = "src/Vault.sol") -> str:
    return f"FILE: {path}\n<<<<<<< SEARCH\n{search}=======\n{replace}>>>>>>> REPLACE\n"


def fix(extra: str = "") -> str:
    return edit(SWEEP, SWEEP + "        require(msg.sender == owner, \"owner\");\n" + extra)


def sol(text: str) -> str:
    return f"```solidity\n{text}\n```\n"


FIXTURE = sol("pragma solidity ^0.8.20;\nimport \"forge-std/Test.sol\";\ncontract AegisProperty is Test {\n"
              "    function setUp() public {}\n    function test_fixture_ready() public {}\n}")
PROPERTY = sol("pragma solidity ^0.8.20;\nimport \"forge-std/Test.sol\";\ncontract AegisProperty is Test {\n"
               "    function setUp() public {}\n    function test_legit_deposit() public {}\n"
               "    function test_attack_sweep() public {}\n}")
REATTACK_HARMLESS = sol("import \"forge-std/Test.sol\";\ncontract R is Test {\n"
                        "    function test_attack_reattack_other() public {}\n}")
REATTACK_BREAKS = sol("import \"forge-std/Test.sol\";\ncontract R is Test { // BREAKS_FIX\n"
                      "    function test_attack_reattack_relay() public {}\n}")


def ctx_for(project, replies, task=None, budget=None, oracle=None, tmp_path=None):
    task = task or A.ProjectTask("t1", "Anyone can call sweep(to) and take every deposit.", ["src/Vault.sol"],
                                 functions=["sweep"])
    return A.ProjectContext(task, project, ScriptedModel(replies), budget or Budget(12, 1200), CallLog(None),
                            keep=tmp_path, oracle=oracle)


# ---------------------------------------------------------------------------------------------- edits
def test_parse_and_apply_edits():
    text = "Sure.\n" + edit("    function deposit() external payable { balances[msg.sender] += msg.value; }\n",
                            "    function deposit() external payable { require(msg.value > 0); balances[msg.sender] += msg.value; }\n")
    edits = parse_edits(text)
    assert len(edits) == 1 and edits[0].path == "src/Vault.sol"
    new, errors = apply_edits(edits, {"src/Vault.sol": VAULT}.get)
    assert not errors and "require(msg.value > 0)" in new["src/Vault.sol"]
    assert changed_line_count({"src/Vault.sol": VAULT}, new) == 2
    # trailing whitespace in the SEARCH part is tolerated; a missing file, an absent or repeated text is an error
    tolerant = parse_edits(edit(SWEEP.replace("{\n", "{   \n"), SWEEP + "        // x\n"))
    assert not apply_edits(tolerant, {"src/Vault.sol": VAULT}.get)[1]
    bad = parse_edits(edit("nope\n", "x\n") + edit("}\n", "x\n") + edit("a\n", "b\n", path="src/None.sol"))
    new, errors = apply_edits(bad, {"src/Vault.sol": VAULT}.get)
    assert new == {} and len(errors) == 3
    assert "not found" in errors[0] and "occur" in errors[1] and "no such file" in errors[2]


def test_report_functions():
    assert A.report_functions("Anyone can call `sweep` and deposit()", {"v": VAULT}) == ["deposit", "sweep"]
    assert A.report_functions("transfer( is not defined here", {"v": VAULT}) == []


def test_test_files_and_non_editable_files_are_rejected():
    p = FakeProject()
    task = A.ProjectTask("t", "r", ["src/Vault.sol"], editable=["src/Vault.sol"])
    ctx = ctx_for(p, [], task=task)
    r = type("R", (), {"content": edit("contract VaultTest {}", "contract VaultTest { }", path="test/Vault.t.sol"),
                       "truncated": False})()
    assert "test files cannot be changed" in A._apply_reply(ctx, r)[2][0]
    p.files["src/Other.sol"] = "contract Other {}\n"
    r.content = edit("contract Other {}\n", "contract Other { }\n", path="src/Other.sol")
    assert "only src/Vault.sol can be changed" in A._apply_reply(ctx, r)[2][0]


# ---------------------------------------------------------------------------------------------- controls
def test_direct_submits_first_building_patch():
    p = FakeProject()
    ctx = ctx_for(p, [edit("nothing like this\n", "x\n"), fix("        // BROKEN\n"), fix()])
    rec, files = A.run_task("direct", ctx)
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "attempt_3" and rec["model_calls"] == 3
    assert rec["attempts"][0]["edit_errors"] and rec["attempts"][1]["builds"] is False
    assert "require(msg.sender == owner" in p.files["src/Vault.sol"] and "BROKEN" not in p.files["src/Vault.sol"]
    assert files == {"src/Vault.sol": p.files["src/Vault.sol"]}
    # every attempt is independent: the same first prompt, seeds 0, 1, 2
    seen = ctx.model.seen
    assert [s["seed"] for s in seen] == [0, 1, 2] and all(len(s["messages"]) == 2 for s in seen)
    assert rec["schema"] == A.SCHEMA and rec["prompts_fingerprint"] == P.fingerprint()


def test_compiler_feeds_back_build_errors():
    p = FakeProject()
    ctx = ctx_for(p, [fix("        // BROKEN\n"), fix()])
    rec, files = A.run_task("compiler", ctx)
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "attempt_2"
    second = ctx.model.seen[1]["messages"]
    assert len(second) == 4 and second[2]["role"] == "assistant" and "does not build" in second[3]["content"]
    assert "BROKEN marker" in second[3]["content"]


def test_compiler_without_building_patch_restores_files():
    p = FakeProject()
    rec, files = A.run_task("compiler", ctx_for(p, [fix("        // BROKEN\n")] * 3))
    assert rec["outcome"] == "NO_BUILDING_PATCH" and files is None and p.files["src/Vault.sol"] == VAULT


def test_compiler_oracle_feeds_back_the_check():
    p = FakeProject()
    checked = []

    def oracle(new):
        checked.append(p.files["src/Vault.sol"])  # the candidate is on disk while it is checked
        ok = "ORACLE_OK" in new["src/Vault.sol"]
        return {"passed": ok, "why": "" if ok else "the attack transaction still succeeds"}

    ctx = ctx_for(p, [fix(), fix("        // ORACLE_OK\n")], oracle=oracle)
    rec, files = A.run_task("compiler_oracle", ctx)
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "attempt_2" and len(checked) == 2
    assert all("require(msg.sender == owner" in c for c in checked)
    assert "attack transaction still succeeds" in ctx.model.seen[1]["messages"][3]["content"]
    with pytest.raises(ValueError):
        A.run_task("compiler_oracle", ctx_for(FakeProject(), []))


# ---------------------------------------------------------------------------------------------- patchwarden v2
def test_v2_property_gate_reattack_and_cleanup(tmp_path):
    p = FakeProject()
    ctx = ctx_for(p, [FIXTURE, PROPERTY, fix(), fix("        // two\n        // three\n"),
                      fix("        // BROKEN\n"), REATTACK_HARMLESS], tmp_path=tmp_path)
    rec, files = A.run_task("v2", ctx)
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r1c1" and rec["model_calls"] == 6
    cands = rec["rounds"][0]["candidates"]
    assert [c["passed"] for c in cands] == [True, True, False] and cands[2]["stage"] == "build"
    ra = rec["rounds"][0]["reattack"]
    assert ra["valid"] is False and ra["target"] == "r1c1" and ra["why"] == "no fresh attack test fails by an assertion"
    assert rec["property"]["kept"] == {"legit": ["test_legit_deposit"], "attack": ["test_attack_sweep"]}
    assert rec["property"]["attempts"][0]["revert_tolerance"]["checked"] is True
    assert PROPERTY_PATH not in p.files  # model-written tests are removed
    assert p.files["src/Vault.sol"] == files["src/Vault.sol"] and "// two" not in files["src/Vault.sol"]
    assert rec["suite_baseline"]["ran"] is True
    assert p.suite_seen[0] == VAULT  # the suite baseline is measured on the original code
    assert (tmp_path / "property" / "property.t.sol").is_file()


def test_v2_fresh_attack_rejects_smallest_and_regates_the_rest():
    p = FakeProject()
    ctx = ctx_for(p, [FIXTURE, PROPERTY, fix(), fix("        // REATTACK_SAFE\n        // more\n"),
                      fix("        // BROKEN\n"), REATTACK_BREAKS])
    rec, files = A.run_task("v2", ctx)
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r1c2"
    c1 = rec["rounds"][0]["candidates"][0]
    assert c1["passed"] is False and c1["stage"] == "reattack"
    assert rec["rounds"][0]["reattack"]["confirmed"] == ["test_attack_reattack_relay"]
    assert "REATTACK_SAFE" in p.files["src/Vault.sol"]


def test_v2_second_round_uses_gate_feedback():
    p = FakeProject()
    no_fix = edit(SWEEP, SWEEP + "        // looked at it\n")
    ctx = ctx_for(p, [FIXTURE, PROPERTY, fix("        // SUITE_BREAKS\n"), no_fix, fix("        // BROKEN\n"),
                      fix(), fix("        // a\n"), fix("        // b\n"), REATTACK_HARMLESS])
    rec, files = A.run_task("v2", ctx)
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r2c1" and rec["model_calls"] == 9
    r1 = rec["rounds"][0]["candidates"]
    assert [c["stage"] for c in r1] == ["suite", "property", "build"]
    assert "test_sweep_by_owner" in r1[0]["why"] and "still fails" in r1[1]["why"]
    prompt = ctx.model.seen[5]["messages"][1]["content"]
    assert "Earlier candidate fixes were rejected" in prompt and "existing tests now fail" in prompt
    assert "Fix approach for this candidate: " + P.GENERIC_HINTS[0] in prompt


def test_v2_type_hints_and_unsupported_cases():
    task = A.ProjectTask("t", "r", ["src/Vault.sol"], hint_type="access-control")
    assert A._hints(ctx_for(FakeProject(), [], task=task)) == P.TYPE_HINTS["access-control"]
    rec, files = A.run_task("v2", ctx_for(FakeProject(framework="hardhat"), []))
    assert rec["outcome"] == "UNSUPPORTED" and files is None and rec["model_calls"] == 0
    always = PROPERTY.replace("contract AegisProperty", "// ATTACK_ALWAYS_PASSES\ncontract AegisProperty")
    p = FakeProject()
    rec, files = A.run_task("v2", ctx_for(p, [FIXTURE, always, always]))
    assert rec["outcome"] == "UNSUPPORTED" and rec["model_calls"] == 3
    assert "passes on the current code" in rec["property"]["attempts"][0]["notes"][0]
    assert p.files["src/Vault.sol"] == VAULT and PROPERTY_PATH not in p.files


def test_v2_revert_tolerance_drops_attack_tests_that_abort():
    prop = PROPERTY.replace("    function test_attack_sweep() public {}\n",
                            "    function test_attack_sweep() public {}\n    function test_attack_intolerant() public {}\n")
    p = FakeProject()
    rec, files = A.run_task("v2", ctx_for(p, [FIXTURE, prop, fix(), fix(), fix(), REATTACK_HARMLESS]))
    rt = rec["property"]["attempts"][0]["revert_tolerance"]
    assert rt["intolerant"] == ["test_attack_intolerant"] and rt["functions"] == ["sweep"]
    assert rec["property"]["kept"]["attack"] == ["test_attack_sweep"]
    assert p.files["src/Vault.sol"] == files["src/Vault.sol"]  # the blocked variant was restored


def test_v2_fixture_failure_falls_back_to_direct_property():
    p = FakeProject()
    no_ready = sol("import \"forge-std/Test.sol\";\ncontract AegisProperty is Test {\n    function setUp() public {}\n}")
    ctx = ctx_for(p, [no_ready, no_ready, PROPERTY, fix(), fix(), fix(), REATTACK_HARMLESS])
    rec, files = A.run_task("v2", ctx)
    assert rec["outcome"] == "PATCHED" and rec["property"]["from_fixture"] is False
    assert "test_legit_*: legitimate use" in ctx.model.seen[2]["messages"][1]["content"]


def test_v2_oracle_submits_smallest_passing_candidate():
    p = FakeProject(files={"src/Vault.sol": VAULT})
    task = A.ProjectTask("t", "r", ["src/Vault.sol"], editable=["src/Vault.sol"], check_suite=False)
    oracle = lambda new: {"passed": "ORACLE_OK" in new["src/Vault.sol"], "why": "attack still works"}  # noqa: E731
    ctx = ctx_for(p, [fix(), fix("        // ORACLE_OK\n        // pad\n"), fix("        // ORACLE_OK\n")], task=task,
                  oracle=oracle)
    rec, files = A.run_task("v2_oracle", ctx)
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r1c3" and rec["model_calls"] == 3
    assert rec["rounds"][0]["candidates"][0]["stage"] == "oracle"
    prompt = ctx.model.seen[0]["messages"][1]["content"]
    assert "incident's attack fail" in prompt and "Only these files can be changed: src/Vault.sol" in prompt
    assert p.suite_seen == []  # no suite check in this task


def test_budget_exhaustion_submits_a_passing_candidate():
    p = FakeProject()
    rec, files = A.run_task("v2", ctx_for(p, [FIXTURE, PROPERTY, fix(), fix("        // x\n"), fix()],
                                          budget=Budget(5, 1200)))
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r1c1" and "budget" in rec["budget_exhausted"]
    assert rec["rounds"][0]["candidates"][0].get("note", "").startswith("submitted without the fresh attack")
    assert PROPERTY_PATH not in p.files


def test_build_exception_restores_the_files():
    def boom():
        raise BudgetExhausted("wall-time budget spent")

    p = FakeProject(build_hook=boom)
    rec, files = A.run_task("direct", ctx_for(p, [fix()]))
    assert rec["outcome"] == "BUDGET_EXHAUSTED" and p.files["src/Vault.sol"] == VAULT


def test_extract_test_accepts_project_base_contracts():
    reply = sol("import { BaseMarketTest } from '../BaseMarketTest.sol';\ncontract AegisProperty is BaseMarketTest {\n"
                "    function setUp() public override { super.setUp(); }\n    function test_fixture_ready() public {}\n}")
    assert A.extract_test(reply).startswith("import { BaseMarketTest }")
    assert A.extract_test(sol("contract Helper {\n    function f() public {}\n}")) is None
    assert A.extract_test("no code") is None
