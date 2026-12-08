"""Phase 4.1, Task 6: diff-derived fault annotations, the localization scorer, and the real-Ollama driver's refusal
to report anything but NOT EXECUTED without a reachable server and an explicitly selected, installed model."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from patchwarden.repair.loceval import build_annotations, code_lines, diff_annotations, score
from tests.mock_ollama import MockOllama, closed_port_url

REPO = Path(__file__).resolve().parents[2]

VULN = """// SPDX
pragma solidity 0.8.28;
/* header
 * VULNERABLE */
contract C {
    address owner;
    function f(address n) external {
        p = n; // SEEDED: missing check
    }
    function g() external {
        require(msg.sender == p, "x");
    }
}
"""
CORR = """// SPDX
pragma solidity 0.8.28;
/* header
 * CORRECTED, with a longer comment */
contract C {
    address owner;
    function f(address n) external {
        require(msg.sender == owner, "not owner");
        p = n;
    }
    function g() external {
        require(msg.sender == p, "y");
    }
}
"""


def test_code_lines_drop_comments_and_whitespace():
    lines = code_lines(VULN)
    assert lines[0] == (2, "pragma solidity 0.8.28;") and (8, "p = n;") in lines
    assert all("SEEDED" not in c and "header" not in c for _, c in lines)


def test_insertions_and_replacements_are_annotated_on_the_vulnerable_side():
    a = diff_annotations(VULN, CORR)
    ops = [(h["op"], h["vulnerable_lines"]) for h in a["hunks"]]
    assert ops == [("insert", [8]), ("replace", [11])]  # comment-only differences are ignored
    assert a["lines"] == [8, 11] and a["hunks"][0]["corrected_code"] == ['require(msg.sender == owner, "not owner");']


def test_every_fixture_pair_has_an_annotation_inside_a_function():
    ann = build_annotations(REPO)
    assert ann["schema"] == "patchwarden.fault_annotations/1" and "EVALUATION-ONLY" in ann["note"]
    a = ann["annotations"]
    assert len(a) == 10 and all(v["lines"] for v in a.values())
    assert a["owned-vault-vulnerable"]["lines"] == [22] and a["counter-overflow-vulnerable"]["lines"] == [15]
    assert a["operator-wallet-vulnerable"]["hunks"][0]["op"] == "replace"


def test_score_function_and_statement_level():
    cands = [{"function": "g()", "lines": [10, 12], "focus_lines": [11]},
             {"function": "f(address)", "lines": [7, 9], "focus_lines": [8]}]
    s = score(cands, [8], ["f(address)"])
    assert (s["top1_function"], s["top3_function"], s["top1_statement"], s["top3_statement"]) == (False, True, False, True)
    assert s["first_function_hit_rank"] == 2
    assert score([], [8], [])["top3_function"] is False


def _driver(*args, out):
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "phase41_real_ollama.py"), "--output", str(out), *args],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads((out / "status.json").read_text())


def test_real_ollama_driver_is_not_executed_without_a_selected_model(tmp_path):
    st = _driver("--base-url", closed_port_url(), out=tmp_path / "a")
    assert st["status"] == "NOT EXECUTED" and "no model was selected" in st["reason"]
    st = _driver("--base-url", closed_port_url(), "--model", "qwen2.5-coder:7b", out=tmp_path / "b")
    assert st["status"] == "NOT EXECUTED" and "not reachable" in st["reason"] and not st["server_check"]["reachable"]


def test_real_ollama_driver_never_substitutes_or_pulls_a_model(tmp_path):
    with MockOllama() as m:
        st = _driver("--base-url", m.base_url, "--model", "not-installed:7b", out=tmp_path / "c")
        assert st["status"] == "NOT EXECUTED" and "not installed" in st["reason"]
        assert "mock-coder:1.5b" in st["reason"]  # the installed models are listed, none is chosen
        assert not any("pull" in r["path"] or "create" in r["path"] for r in m.requests)
        assert not m.chat_requests()
