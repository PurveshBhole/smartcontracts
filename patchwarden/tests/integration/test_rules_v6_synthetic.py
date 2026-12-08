"""Rules v6 end to end on synthetic contracts (tests/fixtures/rules_v6; not benchmark code): the probe sites, the
instrumented copy, phase P (wrap probes on the copy, before v5's checks), the two replays (on the copy, then the same
transactions on the original) and the possible-wrap tier.

Main-run positives (solc 0.4), each a reachable wrap the probe must confirm:
* ret-mul.sol       a returned product wraps (one call; the multiplication test);
* lib-deposit.sol   an unchecked library addition credits the caller (two calls: a set-up prefix);
* modifier-fee.sol  a modifier debits a quota without checking it (a site in a modifier).
* deep-copy.sol     move() debits without a check; heavy() compiles as written but not in the copy ("Stack too deep"),
                    so the copy is rebuilt without heavy()'s sites and heavy()'s probe is recorded as not checked.
Possible-wrap tier positive: counter8.sol (an 8-bit counter packed after an address: unreachable within three calls,
one call wraps it from a stored 255; the seeded store must keep the address).
Negative controls: guarded-v6.sol (a SafeMath-style library, require bounds, additions the tier excludes) and
unchecked-08.sol (solc 0.8; a bounded unchecked loop increment): no probe finding and no possible wrap.

Also: v5's candidates are the same under v6 (v6 only appends), and the copy behaves like the original (forms.sol:
same outcome and return data for each call, same storage; the counter counts wraps)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.conftest import have_tools
from tests.integration.test_rules_v5_synthetic import make_task

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "rules_v6"
FIXTURES = {"ret-mul": ("Quote", "0.4.26"), "lib-deposit": ("Ledger", "0.4.26"),
            "modifier-fee": ("Metered", "0.4.26"), "counter8": ("Rounds", "0.4.26"),
            "guarded-v6": ("SafeShop", "0.4.26"), "unchecked-08": ("Batch", "0.8.28"), "deep-copy": ("Deep", "0.4.26")}
POSITIVE = {"ret-mul": ("quote(uint256,uint256)", 1), "lib-deposit": ("add(uint256)", 2),
            "modifier-fee": ("serve(uint256)", 1), "deep-copy": ("move(address,uint256)", 1)}
POSSIBLE = {"counter8": "next()"}

pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")


@pytest.fixture(scope="module", params=sorted(FIXTURES))
def run(request, cfg, tmp_path_factory):
    """One v6 run per fixture. The overlay is uninstalled before the tests read the run's records, so the other
    tests of this module (which install v5 and v6 themselves) start from the frozen state."""
    from patchwarden import rules_v6
    from patchwarden.discovery import run as R

    d = make_task(tmp_path_factory.mktemp("v6task"), "rules_v6", request.param, *FIXTURES[request.param])
    rules_v6.install()
    try:
        out = R.run_discovery(cfg, str(d), "blind", out_dir=tmp_path_factory.mktemp("v6out"), time_limit_s=240,
                              time_limit_mode="hard")
    finally:
        rules_v6.uninstall()
    return request.param, out


def _tiers(out) -> dict:
    return json.loads((Path(out["_run_dir"]) / "tiers.json").read_text())


def _summary(out) -> list:
    return [(r["candidate_id"], r.get("template"), r.get("functions"), r.get("conclusion")) for r in out["records"]]


def _probe_hits(out) -> list[dict]:
    return [r for r in out["records"] if r.get("template") == "no_wrap_probe"
            and str(r.get("conclusion") or "").startswith("confirmed")
            and (r.get("replay") or {}).get("status") == "CONFIRMED"]


def test_main_positives_are_confirmed_on_the_copy_and_on_the_original(run):
    name, out = run
    if name not in POSITIVE:
        pytest.skip("main-run positives only")
    function, length = POSITIVE[name]
    hits = [r for r in _probe_hits(out) if function in (r.get("functions") or [])]
    assert hits, _summary(out)
    reps = [x for r in hits for x in json.loads(Path(r["replay"]["file"]).read_text())  # the full replay records
            if (x.get("confirmation") or {}).get("status") == "CONFIRMED"]
    assert reps
    for x in reps:
        assert x["foundry_replay"]["status"] == "CONFIRMED" and x["original_replay"]["status"] == "CONFIRMED"
        assert x["wrapped_sites"] and all(x["original_replay_expects_ok"])
    assert min(len(x["sequence"]) for x in reps) == length
    phase = _tiers(out)["rules_v6"]["probe_phase"]
    assert phase["copy"]["built"] and phase.get("ended_at_first_confirmed")


def test_a_copy_the_compiler_rejects_is_rebuilt_without_the_rejected_function(run):
    name, out = run
    if name != "deep-copy":
        pytest.skip("deep-copy only")
    t = _tiers(out)["rules_v6"]
    phase = t["probe_phase"]
    copy = phase["copy"]
    assert copy["built"] and [d["function"] for d in copy["dropped_for_compilation"]] == ["heavy"]
    assert "Stack too deep" in copy["dropped_for_compilation"][0]["error"]
    assert copy["sites"] == 9 and copy["sites_in_copy"] == 2 and len(t["possible_site_ids"]) == 2
    (left,) = phase["candidates_left_out"]
    (rec,) = [r for r in out["records"] if r["candidate_id"] == left]
    assert rec["functions"][0].startswith("heavy(") and rec["conclusion"] == "not_checked"
    pool = json.loads((Path(out["_run_dir"]) / "exploration.json").read_text())["pool"]
    assert "left out of the copy" in pool[left]["rules_v6_not_checked"]


def test_possible_wrap_tier_confirms_a_seeded_wrap_and_never_reports_it_as_a_finding(run):
    name, out = run
    if name not in POSSIBLE:
        pytest.skip("possible-wrap positive only")
    assert not _probe_hits(out), _summary(out)  # unreachable within three calls
    pw = _tiers(out)["rules_v6"]["possible_wrap"]
    assert pw["confirmed"], pw
    (f,) = [x for x in pw["functions"] if x["function"] == POSSIBLE[name]]
    assert f["confirmed"] and f["wrapped_sites"] and [s["var"] for s in f["seeded"]] == ["round"]
    (rep,) = [x for x in f["replays"] if (x.get("confirmation") or {}).get("status") == "CONFIRMED"]
    assert rep["original_replay"]["status"] == "CONFIRMED"
    # the possible-wrap candidate is not a record of the main run
    assert not any("no_wrap_possible" in r["candidate_id"] for r in out["records"])


def test_negative_controls_have_no_probe_finding_and_no_possible_wrap(run):
    name, out = run
    if name in POSITIVE or name in POSSIBLE:
        pytest.skip("negative controls only")
    arith = [r for r in out["records"] if r.get("family") == "arithmetic"
             and str(r.get("conclusion") or "").startswith("confirmed")]
    assert not arith, _summary(out)
    t = _tiers(out)["rules_v6"]
    assert not (t["possible_wrap"] or {}).get("confirmed"), t["possible_wrap"]
    assert t["probe_candidates"]["probe_candidates"]  # proposed and checked, not silently dropped
    if name == "guarded-v6":  # sites 3 and 4 (nonce += 1, paid += msg.value) are excluded from the tier
        assert sorted(t["possible_site_ids"]) == [0, 1, 2]


def test_probe_units_run_first_and_the_v6_record_is_complete(run):
    _name, out = run
    t = _tiers(out)["rules_v6"]
    assert t["schema"] == "patchwarden.rules_v6_tiers/1" and not t["probe_candidates"]["rule_errors"]
    assert t["probe_candidates"]["facts_error"] is None and t["modular_tier"].startswith("not run in v6")
    probe = {c["id"] for c in t["probe_candidates"]["probe_candidates"]}
    tl = json.loads((Path(out["_run_dir"]) / "exploration.json").read_text())["timeline"]
    head = [e for e in tl if e["candidate_id"] in probe]
    tail = [e for e in tl if e["candidate_id"] not in probe]
    assert all(e.get("rules_v6_probe") for e in head) and not any(e.get("rules_v6_probe") for e in tail)
    if head and tail:
        assert max(e["start_s"] for e in head) <= min(e["start_s"] for e in tail) + 0.05
    assert "+v6." in json.loads((Path(out["_run_dir"]) / "discovery.json").read_text())["provenance"]["rules_hash"]


def _candidates(cfg, d: Path) -> list[dict]:
    from patchwarden.analysis.sdg import build_sdg
    from patchwarden.discovery import run as R
    from patchwarden.pipeline import _open_view, select_target, slither_analyze

    view = _open_view(cfg, d, "blind")
    _record, facts = slither_analyze(cfg, view, None)
    contract, _sel = select_target(facts, view, None)
    return [c.as_dict() for c in R.infer_candidates(contract, build_sdg(contract))]


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_v5_candidates_are_unchanged_under_v6(cfg, tmp_path, name):
    from patchwarden import rules_v5, rules_v6

    d = make_task(tmp_path, "rules_v6", name, *FIXTURES[name])
    rules_v5.install()
    try:
        a = _candidates(cfg, d)
    finally:
        rules_v5.uninstall()
    rules_v6.install()
    try:
        b = _candidates(cfg, d)
    finally:
        rules_v6.uninstall()
    assert b[:len(a)] == a
    assert all(c["template"] == "no_wrap_probe" for c in b[len(a):])


SEM_TEST = r'''
// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {Test} from "forge-std/Test.sol";
contract SemTest is Test {
    bytes32 constant ALL = bytes32(uint256(0xc503c84922e73472c0959628c6cf72e30b91291d26a02ec97f703ea9ee3180a7));
    function dep(string memory f) internal returns (address t) {
        bytes memory code = vm.getCode(f);
        assembly { t := create(0, add(code, 0x20), mload(code)) }
        require(t != address(0));
    }
    function both(address a, address b, bytes memory cd) internal {
        (bool oa, bytes memory ra) = a.call(cd);
        (bool ob, bytes memory rb) = b.call(cd);
        assertEq(oa, ob, "ok differs");
        assertEq(keccak256(ra), keccak256(rb), "return differs");
    }
    function test_same() public {
        address a = dep("Orig.sol:Forms");
        address b = dep("Copy.sol:Forms");
        bytes[] memory cds = new bytes[](12);
        cds[0] = abi.encodeWithSignature("calc(uint256,uint256)", type(uint256).max, 2);
        cds[1] = abi.encodeWithSignature("calc(uint256,uint256)", 3, 5);
        cds[2] = abi.encodeWithSignature("tick()");
        cds[3] = abi.encodeWithSignature("give(address,uint256)", address(7), 1);
        cds[4] = abi.encodeWithSignature("grow()");
        cds[5] = abi.encodeWithSignature("post()");
        cds[6] = abi.encodeWithSignature("widths(uint64,uint64,uint128,uint128)", type(uint64).max, 3,
                                         type(uint128).max, 5);
        cds[7] = abi.encodeWithSignature("widths(uint64,uint64,uint128,uint128)", 7, 9, 11, 13);
        cds[8] = abi.encodeWithSignature("nested(uint256,uint256,uint256)", 5, 6, 2);
        cds[9] = abi.encodeWithSignature("nested(uint256,uint256,uint256)", 1, 2, 3);
        cds[10] = abi.encodeWithSignature("deposit()");
        cds[11] = abi.encodeWithSignature("give(address,uint256)", address(8), type(uint256).max);
        for (uint256 i = 0; i < cds.length; i++) both(a, b, cds[i]);
        for (uint256 i = 0; i < 60; i++) both(a, b, cds[2]);  // the 8-bit counter wraps
        for (uint256 s = 0; s < 8; s++) {
            assertEq(vm.load(a, bytes32(s)), vm.load(b, bytes32(s)), "storage differs");
        }
        assertGt(uint256(vm.load(b, ALL)), 0);
        assertEq(uint256(vm.load(a, ALL)), 0);
    }
}
'''


@pytest.mark.skipif(not have_tools("forge"), reason="forge is required")
def test_copy_behaves_like_the_original_and_counts_wraps(cfg, tmp_path):
    from slither import Slither

    from patchwarden.rules_v6 import probe
    from patchwarden.toolchain.foundry import (
        TargetCompileSpec,
        create_workspace,
        forge_test,
    )
    from patchwarden.toolchain.solc import ensure_solc

    sl = Slither(str(FIX / "forms.sol"), solc=str(ensure_solc("0.4.26").path))
    cs = list(sl.contracts)
    (c,) = [x for x in cs if x.name == "Forms"]
    v6 = probe.extract_sites(c, cs, "0.4.26")
    text = (FIX / "forms.sol").read_bytes()
    inst, _rec = probe.instrument(text, v6, set())
    ws = tmp_path / "ws"
    create_workspace(cfg, ws, TargetCompileSpec(solc_version="0.4.26", optimizer=False, optimizer_runs=200),
                     {"src/Orig.sol": text.decode(), "src/Copy.sol": inst}, {"test/SemTest.t.sol": SEM_TEST})
    r = forge_test(cfg, ws, match_test="test_same", verbosity=2, timeout=600)
    assert r.returncode == 0, (r.stdout[-3000:], r.stderr[-2000:])
