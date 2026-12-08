"""Rules v3 end to end on synthetic contracts written for its development (tests/fixtures/rules_v3; not benchmark
code): Slither facts -> v1 + v2 + v3 inference -> Halmos (two workers) -> replay, plus the tier-2 (symbolic
storage) and static tiers, with the overlay installed for this module only.

Each contract shows one v3 rule or fix; ``safe-v3`` (the same patterns written correctly) and ``withdraw-owner`` (a
payout that only ever goes to the owner) must produce no confirmed finding."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from tests.conftest import have_tools

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "rules_v3"
CONTRACTS = {"price-overflow": ("0.4.25", "PriceToken"), "initializer": ("0.8.28", "Gate"),
             "records": ("0.8.28", "Records"), "batch": ("0.8.28", "Batcher"), "supply": ("0.8.28", "Supply"),
             "withdraw-owner": ("0.4.25", "Tips"), "env-router": ("0.8.28", "RouterToken"),
             "single-use-path": ("0.8.28", "Claim"), "randomness": ("0.8.28", "Coin"),
             "swapped-allowance": ("0.8.28", "Swapped"), "safe-v3": ("0.8.28", "SafeV3"),
             "getter-iface": ("0.8.28", "Pair")}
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
    from patchwarden.rules_v3 import install, uninstall

    h = install()
    try:
        root = tmp_path_factory.mktemp("v3tasks")
        out = {}
        for name in CONTRACTS:
            d = R.run_discovery(cfg, str(_task(root, name)), "blind", out_dir=tmp_path_factory.mktemp(name),
                                time_limit_s=240, time_limit_mode="hard")
            d["tiers"] = json.loads(Path(d["rules_v3_tiers"]["file"]).read_text())
            out[name] = d
        yield h, out
    finally:
        uninstall()


def _confirmed(d):
    return [(r["template"], r["functions"]) for r in d["records"] if r["conclusion"] == CONFIRMED]


def test_runs_record_the_v3_rules_hash_and_explore_with_two_workers(runs):
    h, out = runs
    assert h.startswith("f0acc0e40298cddf+v2.") and "+v3." in h
    assert all(d["rules_hash"] == h for d in out.values())
    ex = out["supply"]["exploration"]
    assert ex["strategy"] == "semantic" and ex["depth"] == 3
    timeline = json.loads(Path(ex["file"]).read_text())["timeline"]  # the full record; the summary omits it
    assert timeline and {e.get("worker") for e in timeline} <= {0, 1}


def test_overflow_of_an_expression_after_the_owner_configures_it(runs):
    assert ("no_overflow_expr", ["buy()"]) in _confirmed(runs[1]["price-overflow"])


def test_initializer_and_self_gating_configuration(runs):
    got = _confirmed(runs[1]["initializer"])
    assert ("config_integrity", ["init()"]) in got
    assert ("config_integrity", ["submit(uint256)"]) in got


def test_record_overwritten_by_another_account(runs):
    got = _confirmed(runs[1]["records"])
    assert ("record_integrity", ["update(uint256,uint256)"]) in got
    assert not [g for g in got if g[1] in (["safeUpdate(uint256,uint256)"], ["create(uint256,uint256)"])]


def test_value_counted_twice_in_a_delegatecall_batch(runs):
    assert ("value_counted_once", ["batch(bytes[])"]) in _confirmed(runs[1]["batch"])


def test_supply_bookkeeping_and_a_bound_checked_in_one_function_only(runs):
    got = _confirmed(runs[1]["supply"])
    assert ("supply_consistency", ["reward(address,uint256)"]) in got
    assert ("check_everywhere", ["airdrop(uint256)"]) in got
    assert not [g for g in got if g[0] in ("supply_consistency", "check_everywhere")
                and g[1] in (["mint(address,uint256)"], ["transfer(address,uint256)"])]


def test_contract_deployed_against_environment_stubs(runs):
    d = runs[1]["env-router"]
    assert d["tiers"]["environment"]["stubbed_addresses"] == [hex(0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D)]
    assert any(t == "account_isolation" and "burn(address,uint256)" in f for t, f in _confirmed(d))


def test_marker_set_on_one_path_only_is_not_single_use_and_reservoir_is_consistent(runs):
    d = runs[1]["single-use-path"]
    assert not [r for r in d["records"] if r["template"] == "single_use" and r["candidate_status"] != "rejected_not_applicable"]
    assert not [g for g in _confirmed(d) if g[0] == "supply_consistency" and g[1] == ["finish()"]]


def test_block_data_deciding_a_payout_is_reported_in_the_static_tier(runs):
    st = runs[1]["randomness"]["tiers"]["static"]
    assert [s["function"] for s in st] == ["play()"]


def test_swapped_allowance_is_reported_in_the_symbolic_state_tier_only(runs):
    d = runs[1]["swapped-allowance"]
    t2 = d["tiers"]["symbolic_state"]
    assert any(t["status"] == "VIOLATED" and "transferFrom(address,address,uint256)" in json.dumps(t) for t in t2)
    assert not [g for g in _confirmed(d) if "transferFrom(address,address,uint256)" in g[1]]


def test_interface_getter_does_not_make_the_contract_abstract(runs):
    d = runs[1]["getter-iface"]
    assert d["contract"] == "Pair"
    assert ("no_free_credit", ["swap(uint256)"]) in _confirmed(d)


def test_payout_to_the_owner_and_the_correct_contract_have_no_confirmed_finding(runs):
    assert _confirmed(runs[1]["withdraw-owner"]) == []
    assert _confirmed(runs[1]["safe-v3"]) == []
