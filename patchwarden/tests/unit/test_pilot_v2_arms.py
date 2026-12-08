"""patchwarden v2 pilot arms with a scripted model, a fake compiler and a fake Foundry (no network, no tools)."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

import pytest

from patchwarden.pilot_v2 import arms as A
from patchwarden.pilot_v2 import prompts as P
from patchwarden.pilot_v2.cases import Case
from patchwarden.pilot_v2.model import (Budget, BudgetExhausted, CallLog, CloudModel, InfrastructureError, ScriptedModel,
                                    proxy_transport)
from patchwarden.pilot_v2.solidity import changed_lines, extract_contract, extract_test, function_spans
from patchwarden.pilot_v2.toolchain import VM_ADDRESS, ForgeResult, assert_selectors, failed_by_assertion

STORE = """/*
 * @vulnerable_at_lines: 12
 */
pragma solidity ^0.4.24;

contract Store {
    mapping(address => uint256) public balances;
    function deposit() public payable { balances[msg.sender] += msg.value; }
    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        // <yes> <report> REENTRANCY
        require(msg.sender.call.value(amount)());
        balances[msg.sender] -= amount;
    }
}
"""

CASE = Case(key="reentrancy__store", path="reentrancy/store.sol", category="reentrancy", source=STORE,
            vulnerable_lines=(12,), solc="0.4.25", contract_sha256="0" * 64)


def sol(text: str) -> str:
    return f"Here is the fix.\n```solidity\n{text}\n```\n"


def variant(marker: str, extra_lines: int = 0) -> str:
    """The contract with a marker comment (and extra lines) in withdraw: a 'patch' of a known size."""
    add = "".join(f"        // {marker} line {i}\n" for i in range(extra_lines))
    return STORE.replace("        require(balances[msg.sender] >= amount);\n",
                         f"        require(balances[msg.sender] >= amount); // {marker}\n{add}")


def prop(tag: str) -> str:
    return (f"// {tag}\npragma solidity ^0.8.13;\nimport \"forge-std/Test.sol\";\n"
            "interface IStore { function deposit() external payable; function withdraw(uint256) external; }\n"
            "contract PropertyTest is Test {\n    IStore s;\n"
            "    function setUp() public { s = IStore(deployCode(\"store.sol:Store\")); }\n"
            "    function test_legit_deposit_withdraw() public { s.deposit{value: 1}(); s.withdraw(1); }\n"
            "    function test_attack_reentrancy() public { s.withdraw(1); assertTrue(true); }\n}\n")


REATTACK = ("// REATTACK\npragma solidity ^0.8.13;\nimport \"forge-std/Test.sol\";\n"
            "contract ReattackTest is Test {\n    function setUp() public {}\n"
            "    function test_attack_reattack_other_path() public { assertTrue(true); }\n}\n")


def T(status: str, assertion: bool = False, reason: str = "") -> dict:
    return {"status": status, "assertion": assertion, "reason": reason, "suite": "test/T.t.sol:X"}


class FakeForge:
    """Behaviour by markers. PROP_BAD: the attack test passes on the original (invalid property). PROP_REVERT: the
    attack test fails by a revert. PROP_OK: attack fails by an assertion unless the contract has FIX_A or FIX_B.
    REATTACK: fails by an assertion unless the contract has FIX_B. Legit tests fail only with LEGIT_FAILS."""

    runs: list = []

    def __init__(self, root: Path, file_name: str):
        self.root, self.file_name = root, file_name

    def run(self, contract_src: str, test_src: str, *, solc: str, timeout_s: float = 300) -> ForgeResult:
        FakeForge.runs.append((contract_src, test_src, solc))
        fixed = "FIX_A" in contract_src or "FIX_B" in contract_src
        legit = T("fail", reason="revert") if "LEGIT_FAILS" in contract_src else T("pass")
        if "REATTACK" in test_src:
            r = T("pass") if "FIX_B" in contract_src else T("fail", True, "assertion failed")
            return ForgeResult(True, tests={"test_attack_reattack_other_path": r})
        if "PROP_BAD" in test_src:
            atk = T("pass")
        elif "PROP_REVERT" in test_src:
            atk = T("fail", False, "EvmError: Revert")
        else:
            atk = T("pass") if fixed else T("fail", True, "drained: 2 > 1")
        return ForgeResult(True, tests={"test_legit_deposit_withdraw": legit, "test_attack_reentrancy": atk})


def fake_compile(source: str, file_name: str, work: Path) -> dict:
    if "BROKEN" in source:
        return {"compiles": False, "solc": "0.4.25", "errors": "store.sol:9:5: ParserError: Expected ';'"}
    if "pragma solidity ^0.8" in source:
        return {"compiles": False, "solc": None,
                "errors": "no compiler among solc 0.4.24, 0.4.25 and 0.5.0 satisfies the pragma `^0.8.0`"}
    return {"compiles": True, "solc": "0.4.25", "errors": ""}


def ctx_for(model, tmp_path: Path, budget: Budget | None = None) -> A.ArmContext:
    FakeForge.runs = []
    return A.ArmContext(CASE, model, budget or Budget(), CallLog(tmp_path / "calls"), tmp_path / "work",
                        keep=tmp_path / "keep", compile=fake_compile, forge=FakeForge)


# ----------------------------------------------------------------------------- reply parsing and patch size
def test_extract_contract_takes_the_last_complete_block_and_rejects_a_cut_off_one():
    reply = sol("pragma solidity ^0.4.24;\ncontract A { function f() public {} }") + \
        "Better:\n```solidity\npragma solidity ^0.4.24;\ncontract B { function g() public {} }\n```\n" + \
        "```solidity\ncontract C {\n"
    assert "contract B" in extract_contract(reply)
    assert extract_contract("```solidity\npragma solidity ^0.4.24;\ncontract A {\n  function f() public {\n```") is None
    assert extract_contract("no code at all") is None


def test_extract_test_needs_forge_std_or_a_test_contract():
    assert extract_test(sol(STORE)) is None
    assert "PropertyTest" in extract_test(sol(prop("PROP_OK")))


def test_changed_lines_counts_added_and_removed_lines_only():
    assert changed_lines(STORE, STORE + "\n\n") == 0
    assert changed_lines(STORE, variant("FIX_A")) == 2          # one line replaced
    assert changed_lines(STORE, variant("FIX_B", extra_lines=3)) == 5


def test_function_spans_find_bodies_and_declarations():
    spans = {s.name: s for s in function_spans(STORE)}
    assert (spans["withdraw"].start, spans["withdraw"].end) == (9, 14)
    assert spans["deposit"].start == spans["deposit"].end == 8 and spans["deposit"].has_body
    iface = {s.name: s for s in function_spans("interface I { function f() external; }")}
    assert not iface["f"].has_body


# ----------------------------------------------------------------------------- assertion-failure classification
def _trace(*nodes):
    return [["Execution", {"arena": [{"trace": n} for n in nodes]}]]


def test_failure_by_an_assertion_is_told_apart_from_a_revert():
    assert_true_msg = "0xa34edc03"  # assertTrue(bool,string)
    assert assert_true_msg in assert_selectors() and "0xe25242c0" in assert_selectors()  # assertGe(uint,uint,string)
    top = {"depth": 0, "success": False, "address": "0x7fa9"}
    vm_assert = {"depth": 1, "success": False, "address": VM_ADDRESS, "data": assert_true_msg + "00" * 8}
    target_revert = {"depth": 1, "success": False, "address": "0x5615", "data": "0xa169ce09"}
    vm_getcode = {"depth": 1, "success": False, "address": VM_ADDRESS, "data": "0x8d1cc925" + "00" * 8}
    assert failed_by_assertion(_trace(top, vm_assert))
    assert not failed_by_assertion(_trace(top, target_revert))
    assert not failed_by_assertion(_trace(top, vm_getcode))
    assert failed_by_assertion(_trace(top, target_revert, vm_assert))      # a caught revert, then the assertion
    assert not failed_by_assertion(_trace(top, vm_assert, target_revert))  # the last revert decides
    flag = {"depth": 0, "success": True, "address": "0x7fa9"}
    assert failed_by_assertion(_trace(flag, {"depth": 1, "success": True, "address": "0x1"}))  # fail() flag
    assert not failed_by_assertion([])


def test_property_check_keeps_only_tests_that_behave_as_required():
    fr = ForgeResult(True, tests={"test_legit_a": T("pass"), "test_legit_b": T("fail", reason="revert"),
                                  "test_attack_a": T("fail", True, "x"), "test_attack_b": T("fail", False, "revert"),
                                  "test_attack_c": T("pass")})
    chk = A.check_property(fr)
    assert chk["valid"] and chk["kept"] == {"legit": ["test_legit_a"], "attack": ["test_attack_a"]}
    notes = "\n".join(chk["notes"])
    assert "test_legit_b does not pass" in notes and "test_attack_b fails because a call reverts" in notes
    assert "test_attack_c passes on the current contract" in notes
    assert not A.check_property(ForgeResult(False, errors="Error (2314): Expected ';'"))["valid"]
    setup = A.check_property(ForgeResult(True, tests={"setUp": T("fail", reason="vm.getCode: no artifact")}))
    assert not setup["valid"] and "setUp() fails" in setup["notes"][0]


# ----------------------------------------------------------------------------- model access and budget
def test_budget_caps_calls_and_seeds_follow_the_call_index(tmp_path):
    b = Budget(max_calls=2, wall_s=100)
    m = ScriptedModel(["a", "b", "c"])
    assert m.ask([], budget=b, purpose="x").record["seed"] == 0
    assert m.ask([], budget=b, purpose="y").record["seed"] == 1
    with pytest.raises(BudgetExhausted):
        m.ask([], budget=b, purpose="z")
    now = [0.0]
    b2 = Budget(max_calls=12, wall_s=100, clock=lambda: now[0])
    b2.take_call("first")
    now[0] = 101.0
    with pytest.raises(BudgetExhausted):
        b2.take_call("second")
    assert b2.calls == 1


class _Resp:
    def __init__(self, status, body):
        self.status, self._body = status, body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_cloud_model_sends_the_preregistered_options_and_never_a_real_key(monkeypatch):
    monkeypatch.delenv("OLLAMA_API_KEY", raising=False)
    sent = []

    class Opener:
        def open(self, req, timeout):
            sent.append(req)
            body = {"model": "gemma4:31b", "message": {"role": "assistant", "content": "ok", "thinking": "hmm"},
                    "done_reason": "stop", "eval_count": 3, "prompt_eval_count": 9}
            return _Resp(200, json.dumps(body).encode())

    spec = {"name": "gemma4:31b", "base_url": "https://ollama.com",
            "options": {"temperature": 0.2, "num_ctx": 16384, "num_predict": 4096}}
    m = CloudModel(spec, transport=proxy_transport(Opener()), sleep=lambda s: None)
    b = Budget()
    r1 = m.ask([{"role": "user", "content": "hi"}], budget=b, purpose="p1")
    r2 = m.ask([{"role": "user", "content": "hi"}], budget=b, purpose="p2")
    p1, p2 = (json.loads(r.data) for r in sent)
    assert p1["options"] == {"temperature": 0.2, "num_ctx": 16384, "num_predict": 4096, "seed": 0}
    assert p2["options"]["seed"] == 1 and "think" not in p1
    assert sent[0].full_url == "https://ollama.com/api/chat"
    assert sent[0].get_header("Authorization") == "Bearer proxy-injected"
    assert r1.content == "ok" and r1.thinking == "hmm" and r1.record["thinking_chars"] == 3
    assert r2.record["usage"]["output_tokens"] == 3


def test_the_api_key_comes_from_the_environment_and_is_never_recorded(monkeypatch):
    sent = []

    class Opener:
        def open(self, req, timeout):
            sent.append(req)
            return _Resp(200, json.dumps({"message": {"content": "ok"}, "done_reason": "stop"}).encode())

    spec = {"name": "gemma4:31b", "base_url": "https://ollama.com", "options": {}}
    monkeypatch.setenv("OLLAMA_API_KEY", "test-key-not-real")
    r = CloudModel(spec, transport=proxy_transport(Opener())).ask([], budget=Budget(), purpose="p")
    assert sent[-1].get_header("Authorization") == "Bearer test-key-not-real"
    assert "test-key-not-real" not in json.dumps(r.record)
    monkeypatch.delenv("OLLAMA_API_KEY")
    CloudModel(spec, transport=proxy_transport(Opener())).ask([], budget=Budget(), purpose="p")
    assert sent[-1].get_header("Authorization") == "Bearer proxy-injected"


@pytest.mark.parametrize("status,retryable", [(403, False), (401, False), (429, True), (503, True)])
def test_service_refusals_are_infrastructure_errors(status, retryable):
    class Opener:
        def open(self, req, timeout):
            raise urllib.error.HTTPError(req.full_url, status, "x", {}, None)

    import urllib.error  # noqa: F401

    spec = {"name": "gemma4:31b", "base_url": "https://ollama.com", "options": {}}
    m = CloudModel(spec, transport=proxy_transport(Opener()), sleep=lambda s: None)
    with pytest.raises(InfrastructureError) as e:
        m.ask([], budget=Budget(), purpose="p")
    assert e.value.retryable is retryable and e.value.status == status


def test_a_reply_cut_off_at_the_output_limit_is_marked():
    class Opener:
        def open(self, req, timeout):
            body = {"message": {"content": "```solidity\ncontract A {"}, "done_reason": "length"}
            return _Resp(200, json.dumps(body).encode())

    spec = {"name": "m", "base_url": "https://ollama.com", "options": {}}
    r = CloudModel(spec, transport=proxy_transport(Opener())).ask([], budget=Budget(), purpose="p")
    assert r.truncated and r.record["outcome"] == "length"


# ----------------------------------------------------------------------------- controls
def test_control_direct_submits_the_first_attempt_that_compiles(tmp_path):
    m = ScriptedModel(["I cannot see a problem.", sol(variant("BROKEN")), sol(variant("GOOD"))])
    rec, patch = A.run_control_direct(ctx_for(m, tmp_path))
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "attempt_3" and "GOOD" in patch
    assert [s["seed"] for s in m.seen] == [0, 1, 2]
    assert m.seen[0]["messages"] == m.seen[1]["messages"] == m.seen[2]["messages"]   # independent attempts
    assert rec["attempts"][0]["problem"] == "no fixed contract in the reply"


def test_control_compiler_feeds_the_compiler_errors_back(tmp_path):
    m = ScriptedModel([sol(variant("BROKEN")), sol(STORE.replace("^0.4.24", "^0.8.0")), sol(variant("GOOD"))])
    rec, patch = A.run_control_compiler(ctx_for(m, tmp_path))
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "attempt_3"
    second = m.seen[1]["messages"]
    assert second[2]["role"] == "assistant" and "BROKEN" in second[2]["content"]
    assert "solc 0.4.25 reported" in second[3]["content"] and "ParserError" in second[3]["content"]
    third = m.seen[2]["messages"]
    assert "keep the original pragma" in third[-1]["content"]
    assert m.seen[0]["messages"] == second[:2]


def test_controls_stop_after_three_attempts_and_on_budget(tmp_path):
    m = ScriptedModel([sol(variant("BROKEN"))] * 3)
    rec, patch = A.run_control_direct(ctx_for(m, tmp_path))
    assert rec["outcome"] == "NO_COMPILING_PATCH" and patch is None and len(rec["attempts"]) == 3
    m2 = ScriptedModel([sol(variant("BROKEN"))] * 3)
    rec2, _ = A.run_control_compiler(ctx_for(m2, tmp_path, Budget(max_calls=2)))
    assert rec2["outcome"] == "BUDGET_EXHAUSTED" and len(rec2["attempts"]) == 2


# ----------------------------------------------------------------------------- patchwarden v2
def test_v2_unsupported_when_no_valid_property_after_two_attempts(tmp_path):
    m = ScriptedModel([sol(prop("PROP_BAD")), sol(prop("PROP_REVERT"))])
    rec, patch = A.run_patchwarden_v2(ctx_for(m, tmp_path))
    assert rec["outcome"] == "UNSUPPORTED" and patch is None and len(m.seen) == 2
    fb = m.seen[1]["messages"][-1]["content"]
    assert "test_attack_reentrancy passes on the current contract" in fb


def test_v2_fresh_attack_rejects_the_smallest_candidate_and_the_survivor_is_submitted(tmp_path):
    m = ScriptedModel([
        "no test here",                                       # property attempt 1: no code
        sol(prop("PROP_OK")),                                 # property attempt 2: valid
        sol(variant("BROKEN")),                               # r1c1: does not compile
        sol(variant("FIX_A")),                                # r1c2: passes, 2 changed lines
        sol(variant("FIX_B", extra_lines=3)),                 # r1c3: passes, 5 changed lines
        sol(REATTACK),                                        # breaks FIX_A (and the original), not FIX_B
    ])
    ctx = ctx_for(m, tmp_path)
    rec, patch = A.run_patchwarden_v2(ctx)
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r1c3" and "FIX_B" in patch
    r1 = rec["rounds"][0]
    assert [c["passed"] for c in r1["candidates"]] == [False, False, True]
    assert r1["candidates"][0]["stage"] == "compile" and r1["candidates"][1]["stage"] == "reattack"
    assert r1["reattack"]["target"] == "r1c2" and r1["reattack"]["confirmed"] == ["test_attack_reattack_other_path"]
    assert len(m.seen) == 6
    # every candidate prompt carries the property, the suspicious functions and its own hint
    prompts = [s["messages"][1]["content"] for s in m.seen if s["purpose"].startswith("candidate")]
    for hint, text in zip(P.HINTS["reentrancy"], prompts):
        assert hint in text and "PROP_OK" in text and "- withdraw in contract Store (lines 9-14)" in text
    # the fresh attack ran on the candidate and on the original
    assert any("REATTACK" in t and c == STORE for c, t, _ in FakeForge.runs)
    assert (tmp_path / "keep" / "candidates" / "r1c3.sol").is_file()


def test_v2_submits_the_smallest_passing_candidate_when_the_fresh_attack_fails(tmp_path):
    m = ScriptedModel([sol(prop("PROP_OK")), sol(variant("FIX_B", extra_lines=3)), sol(variant("FIX_A")),
                       sol(variant("BROKEN")), "nothing useful"])
    rec, patch = A.run_patchwarden_v2(ctx_for(m, tmp_path))
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r1c2" and rec["submitted_changed_lines"] == 2
    assert rec["rounds"][0]["reattack"]["valid"] is False


def test_v2_second_round_gets_the_gate_feedback(tmp_path):
    m = ScriptedModel([sol(prop("PROP_OK")),
                       sol(variant("BROKEN")), sol(variant("NOFIX")), sol(variant("LEGIT_FAILS FIX_A")),
                       sol(variant("FIX_A")), "x", "y",
                       "no attack"])
    rec, patch = A.run_patchwarden_v2(ctx_for(m, tmp_path))
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r2c1"
    r2_prompt = m.seen[4]["messages"][1]["content"]
    assert "Earlier candidate fixes were rejected" in r2_prompt
    assert "does not compile" in r2_prompt and "test_attack_reentrancy still fails" in r2_prompt
    assert "test_legit_deposit_withdraw now fails" in r2_prompt and "+        require(balances" in r2_prompt


def test_v2_on_budget_exhaustion_submits_a_passing_candidate_without_the_fresh_attack(tmp_path):
    m = ScriptedModel([sol(prop("PROP_OK")), sol(variant("FIX_A")), sol(variant("NOFIX")), sol(variant("BROKEN"))])
    rec, patch = A.run_patchwarden_v2(ctx_for(m, tmp_path, Budget(max_calls=4)))
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r1c1" and "budget_exhausted" in rec
    assert rec["rounds"][0]["candidates"][0]["note"].startswith("submitted without the fresh attack")
    m2 = ScriptedModel([sol(prop("PROP_OK")), sol(variant("NOFIX"))])
    rec2, patch2 = A.run_patchwarden_v2(ctx_for(m2, tmp_path, Budget(max_calls=2)))
    assert rec2["outcome"] == "BUDGET_EXHAUSTED" and patch2 is None


def test_suspicious_functions_use_reported_lines_and_attack_calls():
    attack_prop = prop("PROP_OK").replace("s.withdraw(1); assertTrue(true);",
                                          "address(s).call(abi.encodeWithSignature(\"deposit()\")); assertTrue(true);")
    susp = {s["name"]: s["why"] for s in A.suspicious_functions(CASE, attack_prop)}
    assert susp["withdraw"] == ["contains reported line 12"]
    assert susp["deposit"] == ["called by the attack test"]


def test_run_case_records_calls_totals_and_the_prompt_fingerprint(tmp_path):
    m = ScriptedModel([sol(variant("GOOD"))])
    rec, patch = A.run_case("control_direct", CASE, m, results=tmp_path / "res", scratch=tmp_path / "scratch",
                            compile=fake_compile, forge=FakeForge)
    assert rec["outcome"] == "PATCHED" and rec["model_calls"] == 1 and rec["patch_changed_lines"] == 2
    assert rec["prompts_fingerprint"] == P.fingerprint() and rec["budget"]["calls"] == 1
    logged = json.loads(next((tmp_path / "res" / "calls" / "control_direct" / CASE.key).glob("01-*.json")).read_text())
    assert logged["messages"][0]["content"] == P.SYSTEM and "GOOD" in logged["content"]
    assert (tmp_path / "res" / "candidates" / "control_direct" / CASE.key / "attempt_1.sol").is_file()


# ----------------------------------------------------------------------------- compiler feedback (fixed during the run)
def test_compiler_feedback_keeps_the_errors_that_follow_a_flood_of_warnings():
    from patchwarden.pilot_v2.toolchain import errors_only
    warn = ("Warning (2424): Natspec memory-safe-assembly special comment for inline assembly is deprecated.\n"
            "   --> lib/forge-std/src/StdStorage.sol:297:13:\n    |\n297 |             assembly {\n    |             ^\n\n")
    out = ("Error: Compiler run failed:\n" + warn * 300 +
           "Error (6160): Wrong argument count for function call: 1 arguments given but expected 2.\n"
           "  --> test/T.t.sol:24:24:\n   |\n24 |         return uint256(vm.load(slot));\n   |                        ^^^^\n\n"
           "Error (6160): Wrong argument count for function call: 2 arguments given but expected 3.\n"
           "  --> test/T.t.sol:30:9:\n")
    fb = errors_only(out)
    assert fb.count("Error (6160)") == 2 and "vm.load(slot)" in fb and "test/T.t.sol:30:9" in fb
    assert "Warning" not in fb and "Compiler run failed" not in fb


def test_solc_04_feedback_drops_warnings_and_keeps_error_excerpts():
    from patchwarden.pilot_v2.toolchain import errors_only
    out = ("a.sol:5:5: Warning: No visibility specified. Defaulting to \"public\".\n    function f() {\n    ^\n"
           "a.sol:13:28: Error: Expected primary expression.\n        require(deposit <= type(uint256).max);\n"
           "                           ^--^\n")
    fb = errors_only(out)
    assert fb.startswith("a.sol:13:28: Error: Expected primary expression.") and "^--^" in fb and "Warning" not in fb
    assert errors_only("something odd happened\nno diagnostics here") == "something odd happened\nno diagnostics here"


# ----------------------------------------------------------------------------- revision 3 (exploratory arm)
SAMPLE_TRACE = """Ran 1 test for test/T.t.sol:WalletTest
[FAIL: EvmError: Revert] test_legit_withdraw() (gas: 75439)
Traces:
  [153062] WalletTest::setUp()
    ├─ [0] VM::getCode("w.sol:Wallet") [staticcall]
    │   └─ ← [Return] 0x6080604052""" + "ab" * 400 + """
    └─ ← [Stop]

  [75439] WalletTest::test_legit_withdraw()
    ├─ [0] VM::prank(ECRecover: [0x0000000000000000000000000000000000000001])
    │   └─ ← [Return]
    ├─ [34523] Wallet::withdraw(1000000000000000000 [1e18])
    │   ├─ [0] PRECOMPILES::ecrecover{value: 1000000000000000000}(0x)
    │   │   └─ ← [PrecompileOOG] 0x
    │   └─ ← [Revert] EvmError: Revert
    └─ ← [Revert] EvmError: Revert

Backtrace:
  at PRECOMPILES.ecrecover
  at Wallet.withdraw

Suite result: FAILED. 0 passed; 1 failed; 0 skipped
"""


def test_trace_excerpt_keeps_the_failing_test_and_its_backtrace():
    from patchwarden.pilot_v2.toolchain import trace_excerpt
    ex = trace_excerpt(SAMPLE_TRACE, "test_legit_withdraw")
    assert ex.splitlines()[0].strip().startswith("[75439] WalletTest::test_legit_withdraw()")
    assert "PrecompileOOG" in ex and "Backtrace:" in ex and "at Wallet.withdraw" in ex
    assert "getCode" not in ex and "Suite result" not in ex
    long = trace_excerpt(SAMPLE_TRACE.replace("    ├─ [0] VM::prank", "    ├─ x\n" * 50 + "    ├─ [0] VM::prank"),
                         "test_legit_withdraw", max_lines=10)
    assert "    ..." in long and "PrecompileOOG" in long


def test_blocked_variant_makes_the_reported_function_revert_and_spares_constructors():
    v = A.blocked_variant(CASE)
    assert "function withdraw(uint256 amount) public { revert(); " in v
    assert v.count("revert();") == 1
    old_ctor = Case(key="k", path="access_control/x.sol", category="access_control", vulnerable_lines=(4,),
                    solc="0.4.25", contract_sha256="0",
                    source="pragma solidity ^0.4.24;\ncontract X {\n    address owner;\n    function X() public { owner = msg.sender; }\n}\n")
    assert A.blocked_variant(old_ctor) is None


class FakeForge3(FakeForge):
    """FakeForge plus revision 3: traces, and the blocked variant (the contract contains ' revert(); ').
    PROP_INTOLERANT: the attack test aborts by a revert on the blocked variant; otherwise it passes there."""

    def trace(self, contract_src, test_src, *, solc, test, timeout_s=120, max_lines=30):
        return f"  [1] PropertyTest::{test}()\n    └─ ← [Revert] FAKE"

    def run(self, contract_src, test_src, *, solc, timeout_s=300):
        if " revert(); " in contract_src and "PROP_" in test_src:
            atk = T("fail", False, "EvmError: Revert") if "PROP_INTOLERANT" in test_src else T("pass")
            return ForgeResult(True, tests={"test_legit_deposit_withdraw": T("fail", reason="EvmError: Revert"),
                                            "test_attack_reentrancy": atk})
        if "PROP_INTOLERANT" in test_src:
            test_src = test_src.replace("PROP_INTOLERANT", "PROP_OK")
        return super().run(contract_src, test_src, solc=solc, timeout_s=timeout_s)


def test_rev3_rejects_a_revert_intolerant_attack_test_and_explains_why(tmp_path):
    m = ScriptedModel([sol(prop("PROP_INTOLERANT")), sol(prop("PROP_OK")), sol(variant("FIX_A")),
                       sol(variant("NOFIX")), sol(variant("BROKEN")), "no attack"])
    ctx = ctx_for(m, tmp_path)
    ctx.forge = FakeForge3
    rec, patch = A.run_patchwarden_v2(ctx, rev3=True)
    first = rec["property"]["attempts"][0]
    assert first["revert_tolerance"]["intolerant"] == ["test_attack_reentrancy"] and not first["check"]["valid"]
    fb = m.seen[1]["messages"][-1]["content"]
    assert "aborts with a revert when the reported function is made to revert" in fb and "FAKE" in fb
    assert rec["property"]["attempts"][1]["revert_tolerance"]["intolerant"] == []
    assert rec["outcome"] == "PATCHED" and rec["revision"] == 3
    # the rev3 property prompt carries the category template and its conventions
    p0 = m.seen[0]["messages"][1]["content"]
    assert "contract Attacker {" in p0 and 'makeAddr("attacker")' in p0 and "function attackCall(" in p0
    assert 'deployCode("store.sol:TODO_ContractName")' in p0


def test_rev3_gate_feedback_carries_a_call_trace(tmp_path):
    m = ScriptedModel([sol(prop("PROP_OK")), sol(variant("LEGIT_FAILS FIX_A")), sol(variant("NOFIX")),
                       sol(variant("BROKEN")), sol(variant("FIX_A")), "x", "y", "no attack"])
    ctx = ctx_for(m, tmp_path)
    ctx.forge = FakeForge3
    rec, patch = A.run_patchwarden_v2(ctx, rev3=True)
    assert rec["outcome"] == "PATCHED" and rec["submitted"] == "r2c1"
    r1 = rec["rounds"][0]["candidates"]
    assert "Call trace of test_legit_deposit_withdraw on this candidate" in r1[0]["why"]
    assert "Call trace of" in m.seen[4]["messages"][1]["content"]


def test_rev3_prompts_have_their_own_fingerprint():
    from patchwarden.pilot_v2 import prompts_rev3 as R
    assert R.fingerprint() != P.fingerprint()
    assert A.prompts_fingerprint("patchwarden_v2_rev3") == R.fingerprint()
    assert A.prompts_fingerprint("patchwarden_v2") == P.fingerprint() == "19b17dbdb441022a" + P.fingerprint()[16:]
    for cat in ("reentrancy", "access_control", "arithmetic", "unchecked_low_level_calls"):
        t = R.template(cat, "f.sol")
        assert "@@" not in t and 'deployCode("f.sol:TODO_ContractName")' in t and "address(0x1)" not in t


# ----------------------------------------------------------------------------- revision 4 (hard-case run)
BANK = """pragma solidity ^0.4.19;

contract Bank {
    mapping(address => uint) public balances;
    Log TransferLog;
    function Bank(address _log) public { TransferLog = Log(_log); }
    function Deposit() public payable { balances[msg.sender] += msg.value; TransferLog.AddMessage(msg.sender); }
    function() public payable {}
}

contract Log {
    function AddMessage(address a) public {}
}
"""


def test_deployment_facts_name_constructors_dependencies_and_setters():
    from patchwarden.pilot_v2.arms import deployment_facts
    c = Case(key="k", path="reentrancy/bank.sol", category="reentrancy", source=BANK, vulnerable_lines=(7,),
             solc="0.4.25", contract_sha256="0")
    facts = deployment_facts(c)
    assert "- Bank: constructor Bank(address _log)" in facts
    assert "state variable TransferLog of type Log (a contract of this file) is set in: constructor" in facts
    assert "payable functions: Deposit, fallback" in facts
    assert "- Log: no constructor (deploy without arguments)" in facts
    abstract = Case(key="k", path="x/y.sol", category="other", vulnerable_lines=(1,), solc="0.4.25", contract_sha256="0",
                    source="pragma solidity ^0.4.24;\ncontract I { function f() public; }\n")
    assert "abstract" in deployment_facts(abstract)


class FakeForge4(FakeForge3):
    """FakeForge3 plus fixtures: FIXTURE_BAD makes setUp fail; FIXTURE_OK passes test_fixture_ready."""

    def trace(self, contract_src, test_src, *, solc, test, timeout_s=120, max_lines=30, block=None):
        return f"  [1] PropertyTest::{block or test}()\n    └─ ← [Revert] FAKE"

    def run(self, contract_src, test_src, *, solc, timeout_s=300):
        if "FIXTURE_BAD" in test_src:
            return ForgeResult(True, tests={"setUp": T("fail", reason="call to non-contract address 0x0")})
        if "FIXTURE_OK" in test_src and "PROP_" not in test_src:
            return ForgeResult(True, tests={"test_fixture_ready": T("pass")})
        return super().run(contract_src, test_src, solc=solc, timeout_s=timeout_s)


def fixture(tag: str) -> str:
    return (f"// {tag}\npragma solidity ^0.8.13;\nimport \"forge-std/Test.sol\";\ncontract PropertyTest is Test {{\n"
            "    function setUp() public {}\n    function test_fixture_ready() public {}\n}\n")


def test_rev4_writes_a_verified_fixture_first_and_builds_the_property_on_it(tmp_path):
    m = ScriptedModel([sol(fixture("FIXTURE_BAD")), sol(fixture("FIXTURE_OK")), sol(prop("PROP_OK FIXTURE_OK")),
                       sol(variant("FIX_A")), sol(variant("NOFIX")), sol(variant("BROKEN")), "no attack"])
    ctx = ctx_for(m, tmp_path)
    ctx.forge = FakeForge4
    rec, patch = A.run_patchwarden_v2(ctx, rev=4)
    assert rec["revision"] == 4 and rec["outcome"] == "PATCHED" and len(m.seen) == 7
    assert [a.get("valid") for a in rec["fixture"]["attempts"]] == [False, True]
    first = m.seen[0]["messages"][1]["content"]
    assert "Deployment facts" in first and "Step 1 of 2" in first and "- Store: no constructor" in first
    fb = m.seen[1]["messages"][-1]["content"]
    assert "setUp() fails on the current contract: call to non-contract address" in fb and "PropertyTest::setUp()" in fb
    p = m.seen[2]["messages"][1]["content"]
    assert "Step 2 of 2" in p and "FIXTURE_OK" in p and "the attacker must not receive more than it deposited" in p


def test_rev4_falls_back_to_the_template_when_no_fixture_verifies(tmp_path):
    m = ScriptedModel([sol(fixture("FIXTURE_BAD")), "no code", sol(prop("PROP_OK")), sol(variant("FIX_A")),
                       sol(variant("NOFIX")), sol(variant("BROKEN")), "no attack"])
    ctx = ctx_for(m, tmp_path)
    ctx.forge = FakeForge4
    rec, patch = A.run_patchwarden_v2(ctx, rev=4)
    assert rec["outcome"] == "PATCHED" and "file" not in rec["fixture"]
    p = m.seen[2]["messages"][1]["content"]
    assert "Template (reentrancy)" in p and "compute wrap-around values inside unchecked { }" in p


def test_rev4_explains_overflow_panics_as_the_tests_own_arithmetic():
    notes = A._overflow_notes({"test_attack_x": T("fail", reason="panic: arithmetic underflow or overflow (0x11)"),
                               "test_legit_y": T("fail", reason="EvmError: Revert")})
    assert len(notes) == 1 and "test_attack_x" in notes[0] and "unchecked { }" in notes[0]


def test_hints_cover_the_new_categories_and_fall_back_to_generic_ones():
    for cat in ("bad_randomness", "denial_of_service", "front_running", "time_manipulation", "other"):
        assert len(A.hints_for(cat)) == 3
    assert A.hints_for("access_control") == P.HINTS["access_control"]
    assert A.hints_for("unknown") == A.GENERIC_HINTS
    from patchwarden.pilot_v2 import prompts_rev3 as R
    t = R.template("denial_of_service", "auction.sol", overflow_note=True)
    assert "contract Rejecter {" in t and "legitimate users can still use the contract" in t and "unchecked { }" in t


def test_extended_fingerprints_differ_and_leave_the_pilot_ones_alone():
    assert A.prompts_fingerprint("patchwarden_v2").startswith("19b17dbdb441022a")
    assert A.prompts_fingerprint("patchwarden_v2_rev3").startswith("15946ee3559cd8c2")
    for arm in ("patchwarden_v2", "patchwarden_v2_rev3", "patchwarden_v2_rev4", "control_direct"):
        assert A.prompts_fingerprint(arm, extended=True) != A.prompts_fingerprint(arm)
