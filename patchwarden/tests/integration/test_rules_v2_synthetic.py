"""Rules v2 end to end on synthetic contracts written for its development (tests/fixtures/rules_v2; not benchmark
code): Slither facts -> v1 + v2 inference -> Halmos -> replay, with the overlay installed for this module only.

Each contract shows one v2 rule confirming a defect v1 cannot report, and ``safe-token`` (the same patterns written
correctly) must produce no confirmed finding."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from tests.conftest import have_tools

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "rules_v2"
CONTRACTS = {"free-mint": ("0.8.28", "FreeMintToken"), "loose-allowance": ("0.4.25", "LooseAllowanceToken"),
             "points": ("0.4.25", "Points"), "safe-token": ("0.8.28", "SafeToken"), "ledger": ("0.8.28", "Ledger")}
CONFIRMED = "confirmed_violation_inferred_hypothesis"

pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")


def _task(root: Path, name: str) -> Path:
    ver, contract = CONTRACTS[name]
    code = (FIX / f"{name}.sol").read_text()
    d = root / f"dev-{name}"
    (d / "src").mkdir(parents=True)
    (d / "src" / "Target.sol").write_text(code)
    files = [{"path": "Target.sol", "sha256": hashlib.sha256(code.encode()).hexdigest()}]
    task = {"compiler": {"evm_version": None, "notes": [], "optimizer": False, "optimizer_runs": 200, "pragmas": [],
                         "selection_rule": "frozen record", "version": ver},
            "dataset": {"name": "blind", "pinned_revision": None, "revision": None, "url": None},
            "deployment_candidates": [contract],
            "detector_source": {"entry_file": "Target.sol", "files": files, "location": "task_dir", "root": "src",
                                "sanitization": {"materialized": True}},
            "execution": {"build_config_available": False, "framework": None, "notes": [], "requirements": {}},
            "has_guidance": False, "language": "solidity", "schema": "patchwarden.task/1", "task_id": f"dev-{name}"}
    (d / "task.json").write_text(json.dumps(task))
    (d / "original.json").write_text(json.dumps({"detector_path_map": {"Target.sol": "Target.sol"},
                                                 "entry_file": "Target.sol", "files": files, "location": "task_dir",
                                                 "root": "src", "schema": "patchwarden.original_sources/1",
                                                 "task_id": f"dev-{name}"}))
    return d


@pytest.fixture(scope="module")
def runs(cfg, tmp_path_factory):
    from patchwarden.discovery import run as R
    from patchwarden.rules_v2 import install, uninstall

    h = install()
    try:
        root = tmp_path_factory.mktemp("v2tasks")
        out = {}
        for name in CONTRACTS:
            out[name] = R.run_discovery(cfg, str(_task(root, name)), "blind", out_dir=tmp_path_factory.mktemp(name),
                                        time_limit_s=240, time_limit_mode="hard")
        yield h, out
    finally:
        uninstall()


def _confirmed(d):
    return [(r["template"], r["functions"]) for r in d["records"] if r["conclusion"] == CONFIRMED]


def test_runs_record_the_v2_rules_hash(runs):
    h, out = runs
    assert h.startswith("f0acc0e40298cddf+v2.") and all(d["rules_hash"] == h for d in out.values())


def test_free_mint_and_unprotected_setter(runs):
    got = _confirmed(runs[1]["free-mint"])
    assert ("no_free_credit", ["mint(address,uint256)"]) in got
    assert ("config_integrity", ["setRate(uint256)"]) in got
    assert not [g for g in got if "transfer(address,uint256)" in g[1]]


def test_cross_account_drain_of_the_deployer(runs):
    got = _confirmed(runs[1]["loose-allowance"])
    assert any(t == "account_isolation" and "transferFrom(address,address,uint256)" in f for t, f in got)


def test_overflow_set_up_by_two_issuances(runs):
    assert ("no_wraparound_deep", ["send(address,uint256)", "grant(address,uint256)"]) in _confirmed(runs[1]["points"])


def test_setup_funded_and_nested_isolation_and_credit_to_a_stored_account(runs):
    got = _confirmed(runs[1]["ledger"])
    assert ("account_isolation", ["move(address,address,uint256)"]) in got
    assert ("account_isolation", ["slash(uint256,address,uint256)"]) in got
    assert ("no_free_credit", ["tip(uint256)"]) in got


def test_correct_token_has_no_confirmed_finding(runs):
    assert _confirmed(runs[1]["safe-token"]) == []
