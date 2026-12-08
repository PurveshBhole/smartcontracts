"""CyberChainBench adapter: case input, flat imports, target choice, replay verdicts, agent classes (no network)."""

from __future__ import annotations

import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from patchwarden.adapters import cyberchainbench as C
from patchwarden.pilot_v2.model import Budget
from patchwarden.projects import protocol

CCB_SRC = Path("/tmp/claude-0/-home-user/cfcd6818-294b-507c-b7bd-59b0b1326624/scratchpad/p62/repos/"
               "defai-labs_CyberChainBench/src")

CASE_INPUT = """chain: bsc
contract_address: 0xf642f2a626a8b732619606c493abfc2433dd2d35
type: accounting-error
file: MetaSwapUtils.sol
function: SwapUtils._calculateSwap()
proxy_address:
block_number: 12653565
attack_txs: 0xea95"""


def test_parse_case_input_and_function_name():
    h = C.parse_case_input(CASE_INPUT)
    assert h["type"] == "accounting-error" and h["file"] == "MetaSwapUtils.sol" and h["proxy_address"] == ""
    assert C.function_name(h["function"]) == "_calculateSwap"
    assert C.function_name("`withdraw`") == "withdraw" and C.function_name("") == ""


def test_flat_imports_round_trip():
    original = ('pragma solidity ^0.8.0;\nimport "@openzeppelin/contracts/token/ERC20/IERC20.sol";\n'
                'import {\n    Math\n} from "../libs/Math.sol";\nimport "./Missing.sol";\ncontract A {}\n')
    available = ["A.sol", "IERC20.sol", "contracts_libs_Math.sol"]
    flat = C.flatten_imports(original, available)
    assert 'import "./IERC20.sol";' in flat and '} from "./contracts_libs_Math.sol";' in flat
    assert 'import "./Missing.sol";' in flat  # unresolvable imports stay as they are
    mapping = C.import_map(original, flat)
    patched = flat.replace("contract A {}", "contract A { uint256 x; }")
    restored = C.restore_imports(patched, mapping)
    assert restored == original.replace("contract A {}", "contract A { uint256 x; }")


def test_pick_target_and_shown_order():
    code = {"MetaSwapUtils.sol": "function _calculateSwap() {}", "Other.sol": "x", "interfaces.sol": "y"}
    assert C.pick_target(code, {"file": "contracts/MetaSwapUtils.sol"}) == "MetaSwapUtils.sol"
    assert C.pick_target(code, {"function": "_calculateSwap"}) == "MetaSwapUtils.sol"
    assert C.pick_target(code, {}) is None
    assert C.pick_target({"Only.sol": "x", "interfaces.sol": "y"}, {}) == "Only.sol"
    flat = {"A.sol": 'import "./B.sol";\nimport "./C.sol";', "B.sol": 'import "./D.sol";', "C.sol": "", "D.sol": "",
            "E.sol": ""}
    assert C.shown_order(flat, "A.sol") == ["A.sol", "B.sol", "C.sol", "D.sol"]


def test_report_has_hints_and_storage_rule():
    r = C.build_report("bench-01", C.parse_case_input(CASE_INPUT))
    assert "Vulnerability type: accounting-error" in r and "Vulnerable function: SwapUtils._calculateSwap()" in r
    assert "storage" in r and "0xea95" not in r


def test_replay_verdicts():
    out = 'log line\n{\n  "case_id": "bench-01",\n  "score": 1.0,\n  "compiles": true\n}\n'
    assert C.last_json_object(out)["score"] == 1.0
    assert C.replay_verdict({"score": 1.0, "compiles": True, "exploit_blocked": True, "normal_ops_pass": True})["passed"]
    v = C.replay_verdict({"score": 0.0, "compiles": False, "compile_error": "ParserError: x"})
    assert not v["passed"] and "does not compile" in v["why"] and "ParserError" in v["why"]
    v = C.replay_verdict({"score": 0.0, "compiles": True, "exploit_blocked": False, "test_output": "profit 42"})
    assert "attack transactions still succeed" in v["why"] and "profit 42" in v["why"]
    v = C.replay_verdict({"score": 0.0, "compiles": True, "exploit_blocked": True, "normal_ops_pass": False,
                          "regression_output": "tx 0xabc reverted"})
    assert "normal transactions fail" in v["why"]
    assert "no result" in C.replay_verdict(None, "Traceback: boom")["why"]


def test_replay_oracle_runs_validate_patch(tmp_path):
    seen = {}

    class P:
        def submission(self):
            return "contract Fixed {}\n"

    def runner(argv, **kw):
        seen.update(argv=argv, **kw)
        body = {"case_id": "bench-07", "score": 0.0, "compiles": True, "exploit_blocked": False, "test_output": "x"}
        return subprocess.CompletedProcess(argv, 0, stdout="noise\n" + json.dumps(body, indent=2) + "\n", stderr="")

    log: list = []
    oracle = C.make_replay_oracle(case_id="bench-07", base_dir=tmp_path, benchmark_dir=None, project=P(),
                                  work=tmp_path / "w", budget=Budget(12, 600), log=log, runner=runner)
    v = oracle({})
    argv = seen["argv"]
    assert argv[1:3] == ["-m", "infra.cli.validate_patch"] and argv[argv.index("--case-id") + 1] == "bench-07"
    assert Path(argv[argv.index("--fixed-path") + 1]).read_text() == "contract Fixed {}\n"
    assert str(tmp_path / "src") in seen["env"]["PYTHONPATH"] and seen["cwd"] == str(tmp_path)
    assert not v["passed"] and log[0]["exploit_blocked"] is False and len(log[0]["submission_sha256"]) == 64


@pytest.mark.skipif(not (CCB_SRC / "agents" / "task_agent" / "base.py").is_file(), reason="CyberChainBench clone absent")
def test_agent_classes_follow_the_benchmark_interface(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(CCB_SRC))
    base = importlib.import_module("agents.task_agent.base")
    classes = C.make_agent_classes(base)
    assert sorted(classes) == sorted(C.AGENTS)
    cls = classes["patchwarden_v2"]
    assert issubclass(cls, base.BaseAgent)
    agent = cls(benchmark_dir=str(tmp_path))  # how CyberChainBench's runner constructs agents without --model
    assert agent.model == protocol.MODEL_SPEC["name"] and agent.benchmark_dir == tmp_path.resolve()
    with pytest.raises(ValueError):
        cls(model="gpt-5", benchmark_dir=str(tmp_path))
    assert agent.detect({"a.sol": "x"}).raw_response.startswith("patchwarden agents support only")

    def fake_run_case(key, code, description, case_id, **kw):
        assert key == "patchwarden_v2" and case_id == "bench-01" and "type: accounting-error" in description
        rec = {"outcome": "PATCHED", "target": "MetaSwapUtils.sol",
               "run": {"submitted": "r1c2", "submitted_changed_lines": 3, "prompt_tokens": 100, "output_tokens": 20}}
        return {"fixed_code": "contract X {}\n", "record": rec, "record_path": str(tmp_path / "r.json")}

    monkeypatch.setattr(C, "run_case", fake_run_case)
    r = agent.fix({"MetaSwapUtils.sol": "contract X {}"}, vulnerability_description=CASE_INPUT, case_id="bench-01",
                  workspace_dir=str(tmp_path))
    assert r.task_type == base.TaskType.PATCH and r.fixed_code == "contract X {}\n" and r.fix_possible is True
    assert r.file_patches == {"MetaSwapUtils.sol": "contract X {}\n"} and r.fix_target_contracts == []
    assert r.input_tokens_total == 100 and "PATCHED" in r.raw_response

    monkeypatch.setattr(C, "run_case", lambda *a, **k: {"fixed_code": None, "record": {"outcome": "UNSUPPORTED"},
                                                         "record_path": "r"})
    r = agent.fix({"a.sol": "x"}, vulnerability_description="", case_id="c")
    assert r.fixed_code is None and r.fix_possible is None and "no patch submitted" in r.raw_response
    registry: dict = {}
    monkeypatch.setitem(sys.modules, "agents.task_agent.base", base)
    assert C.register(registry) == sorted(C.AGENTS) and set(registry) == set(C.AGENTS)
