"""Our forge test parsing on real ``forge test --json -vvv`` output of every Foundry version EVMbench's Foundry audits pin
(2023 and 2024 nightlies, v0.3.0, v1.3.6): assertion failures are told apart from reverts, panics and custom errors.
The 2023 outputs use forge-std v1.7.1 (ds-test style flag assertions) and print compiler messages before the JSON; the
2024 nightlies omit traces from JSON."""

from __future__ import annotations

from pathlib import Path

import pytest

from patchwarden.projects.workspace import _selectors_from, assertion_from_reason, forge_json_report, parse_forge_tests

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "tests" / "fixtures" / "forge_json"
WANT = {"test_attack_assert": ("fail", True), "test_attack_assert_true": ("fail", True),
        "test_revert_only": ("fail", False), "test_custom": ("fail", False), "test_panic": ("fail", False),
        "test_ok": ("pass", False)}


@pytest.mark.parametrize("name", ["nightly-d369d248", "nightly-5b7e4cb3", "nightly-de33b6af", "nightly-26a75597",
                                  "v0.3.0", "v1.3.6"])
def test_assertions_told_apart_from_reverts(name):
    tests = parse_forge_tests((FIX / f"{name}.txt").read_text(), _selectors_from(str(ROOT / "vendor/forge-std/src/Vm.sol")))
    assert {n: (t["status"], t["assertion"]) for n, t in tests.items() if n in WANT} == WANT


def test_reason_fallback_and_report_extraction():
    assert assertion_from_reason("deposits were taken: 1 != 2") and assertion_from_reason("drained")
    assert not any(assertion_from_reason(r) for r in ("revert: x", "Low(3)", "panic: arithmetic underflow or overflow (0x11)",
                                                       "EvmError: Revert", "custom error 0x1234abcd", "", None))
    noisy = 'Compiling...\n |  function f() public { g(); }\n{"T.t.sol:T":{"test_results":{"test_a()":{"status":"Success"}}}}\n'
    assert list(forge_json_report(noisy)) == ["T.t.sol:T"]
    assert forge_json_report("Compiling 1 files\n{}\n") == {}
    with pytest.raises(ValueError):
        forge_json_report("Error: compilation failed { x }")
