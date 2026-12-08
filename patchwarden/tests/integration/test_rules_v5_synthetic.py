"""Rules v5 end to end on synthetic contracts (tests/fixtures/rules_v5; not benchmark code): inference, Halmos (two
workers, v4's two passes, then the v5 tail), concrete replay, and the modular tier.

Positives (solc 0.4, no overflow checks), each found only by a v5 rule:
* withdraw-underflow.sol  ``balances[msg.sender] -= amount; msg.sender.transfer(amount)`` (A2: sends ether);
* counter-underflow.sol   ``remaining -= 1`` (A1: a constant operand);
* fee-subtraction.sol     ``net = msg.value - fee`` stored for the caller (A3: subtraction in an expression).
Negative controls: guarded.sol (the same patterns behind ``require`` and a SafeMath-style library) and checked-08.sol
(the unguarded patterns under solc 0.8): no arithmetic finding.

Also: v4's candidates are the same under v5 (v5 only appends), and the v5 candidates run after every v4 unit."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from tests.conftest import have_tools

FIX = Path(__file__).resolve().parent.parent / "fixtures"
FIXTURES = {"withdraw-underflow": ("Vault", "0.4.26"), "counter-underflow": ("Tickets", "0.4.26"),
            "fee-subtraction": ("FeeShop", "0.4.26"), "guarded": ("GuardedShop", "0.4.26"),
            "checked-08": ("CheckedVault", "0.8.28")}
V4_FIXTURES = {"set-prices": ("PricedToken", "0.4.25"), "stub-init": ("Pool", "0.8.28")}
POSITIVE = {"withdraw-underflow": ("no_wraparound", "withdraw(uint256)", "A2"),
            "counter-underflow": ("no_wraparound", "take()", "A1"),
            "fee-subtraction": ("no_overflow_expr", "buy()", "A3")}

pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")


def make_task(root: Path, folder: str, name: str, contract: str, version: str) -> Path:
    code = (FIX / folder / f"{name}.sol").read_text()
    d = root / f"dev-{name}"
    (d / "src").mkdir(parents=True)
    (d / "src" / "Target.sol").write_text(code)
    files = [{"path": "Target.sol", "sha256": hashlib.sha256(code.encode()).hexdigest()}]
    (d / "task.json").write_text(json.dumps({
        "compiler": {"evm_version": None, "notes": [], "optimizer": False, "optimizer_runs": 200, "pragmas": [],
                     "selection_rule": "frozen record", "version": version},
        "dataset": {"name": "blind", "pinned_revision": None, "revision": None, "url": None},
        "deployment_candidates": [contract],
        "detector_source": {"entry_file": "Target.sol", "files": files, "location": "task_dir", "root": "src",
                            "sanitization": {"materialized": True}},
        "execution": {"build_config_available": False, "framework": None, "notes": [], "requirements": {}},
        "has_guidance": False, "language": "solidity", "schema": "patchwarden.task/1", "task_id": f"dev-{name}"}))
    (d / "original.json").write_text(json.dumps({"detector_path_map": {"Target.sol": "Target.sol"},
                                                 "entry_file": "Target.sol", "files": files, "location": "task_dir",
                                                 "root": "src", "schema": "patchwarden.original_sources/1",
                                                 "task_id": f"dev-{name}"}))
    return d


@pytest.fixture(scope="module", params=sorted(FIXTURES))
def run(request, cfg, tmp_path_factory):
    from patchwarden import rules_v5
    from patchwarden.discovery import run as R

    rules_v5.install()
    try:
        d = make_task(tmp_path_factory.mktemp("v5task"), "rules_v5", request.param, *FIXTURES[request.param])
        out = R.run_discovery(cfg, str(d), "blind", out_dir=tmp_path_factory.mktemp("v5out"), time_limit_s=240,
                              time_limit_mode="hard")
        yield request.param, out
    finally:
        rules_v5.uninstall()


def _confirmed(out) -> list[dict]:
    return [r for r in out["records"] if str(r.get("conclusion") or "").startswith("confirmed")
            and (r.get("replay") or {}).get("status") == "CONFIRMED"]


def _tiers(out) -> dict:
    return json.loads((Path(out["_run_dir"]) / "tiers.json").read_text())


def _summary(out) -> list:
    return [(r["candidate_id"], r.get("template"), r.get("functions"), r.get("conclusion")) for r in out["records"]]


def test_positives_are_found_by_the_v5_rule_and_replayed(run):
    name, out = run
    if name not in POSITIVE:
        pytest.skip("positive fixtures only")
    template, function, rule = POSITIVE[name]
    new = {c["id"]: c for c in _tiers(out)["rules_v5"]["new_candidates"]}
    hits = [r for r in _confirmed(out) if r.get("template") == template and function in (r.get("functions") or [])]
    assert hits, _summary(out)
    assert any(r["candidate_id"] in new and rule in str(new[r["candidate_id"]]["rule"]) for r in hits), (hits, new)


def test_negative_controls_have_no_arithmetic_finding(run):
    name, out = run
    if name in POSITIVE:
        pytest.skip("negative controls only")
    from patchwarden.bench.findings import TEMPLATE_FAMILY

    arith = [r for r in _confirmed(out) if TEMPLATE_FAMILY.get(r.get("template")) == "arithmetic"]
    assert not arith, _summary(out)
    new = _tiers(out)["rules_v5"]["new_candidates"]
    if name == "guarded":  # the guarded updates are proposed, checked and hold
        assert new and any(c["status"] == "proposed" for c in new)
    else:  # solc 0.8: checked arithmetic, every widened check rejected, no subtraction check proposed
        assert all(c["status"] == "rejected_not_applicable" for c in new), new
        assert not any(c["rule"] == "A3" for c in new)


def test_new_candidates_run_after_every_v4_unit_and_stay_out_of_the_modular_tier(run):
    _name, out = run
    tiers = _tiers(out)
    new = {c["id"] for c in tiers["rules_v5"]["new_candidates"]}
    tl = json.loads((Path(out["_run_dir"]) / "exploration.json").read_text())["timeline"]
    head = [e for e in tl if e["candidate_id"] not in new]
    tail = [e for e in tl if e["candidate_id"] in new]
    assert all(e.get("rules_v5_tail") for e in tail) and not any(e.get("rules_v5_tail") for e in head)
    if head and tail:
        assert min(e["start_s"] for e in tail) >= max(e["end_s"] for e in head) - 0.05
    assert not new & {r["candidate_id"] for r in tiers.get("modular") or []}
    assert "modular_error" not in tiers and not tiers["rules_v5"]["rule_errors"]
    assert "+v5." in json.loads((Path(out["_run_dir"]) / "discovery.json").read_text())["provenance"]["rules_hash"]


def _candidates(cfg, d: Path) -> list[dict]:
    from patchwarden.analysis.sdg import build_sdg
    from patchwarden.discovery import run as R
    from patchwarden.pipeline import _open_view, select_target, slither_analyze

    view = _open_view(cfg, d, "blind")
    _record, facts = slither_analyze(cfg, view, None)
    contract, _sel = select_target(facts, view, None)
    return [c.as_dict() for c in R.infer_candidates(contract, build_sdg(contract))]


@pytest.mark.parametrize("folder, name", [("rules_v5", n) for n in sorted(FIXTURES)]
                         + [("rules_v4", n) for n in ("set-prices", "stub-init")])
def test_v4_candidates_are_unchanged_under_v5(cfg, tmp_path, folder, name):
    from patchwarden import rules_v4, rules_v5

    spec = FIXTURES.get(name) or V4_FIXTURES[name]
    d = make_task(tmp_path, folder, name, *spec)
    rules_v4.install()
    try:
        a = _candidates(cfg, d)
    finally:
        rules_v4.uninstall()
    rules_v5.install()
    try:
        b = _candidates(cfg, d)
    finally:
        rules_v5.uninstall()
    assert b[:len(a)] == a
    assert all("rules v5" in c["rationale"] for c in b[len(a):])
