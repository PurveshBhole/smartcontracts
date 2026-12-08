"""Rules v4 end to end on synthetic contracts (tests/fixtures/rules_v4; not benchmark code): inference, Halmos (two
workers), the short first pass, concrete replay, and the modular tier.

* stub-init.sol: a re-initialisation that needs a token argument answering ``decimals()``. v3 placed a created stub
  instance at an address of its own (0xaaaa0002) that a symbolic witness could pass and the replay did not have;
  v4 etches the stub's runtime code, so the violation is found AND replayed, and no witness uses 0xaaaa0002.
* set-prices.sol (solc 0.4): ``setPrices(p)`` (internal) stores the caller's argument just before the unchecked
  ``msg.value * buyPrice``; v4 resolves the stored operand to the argument (v3 dropped it) and adds the probe."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from tests.conftest import have_tools

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "rules_v4"
FIXTURES = {"stub-init": ("Pool", "0.8.28"), "set-prices": ("PricedToken", "0.4.25")}

pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")


def make_task(root: Path, name: str) -> Path:
    contract, version = FIXTURES[name]
    code = (FIX / f"{name}.sol").read_text()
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
    from patchwarden import rules_v4
    from patchwarden.discovery import run as R

    rules_v4.install()
    try:
        d = make_task(tmp_path_factory.mktemp("v4task"), request.param)
        out = R.run_discovery(cfg, str(d), "blind", out_dir=tmp_path_factory.mktemp("v4out"), time_limit_s=240,
                              time_limit_mode="hard")
        yield request.param, out
    finally:
        rules_v4.uninstall()


def _confirmed(out) -> list[dict]:
    return [r for r in out["records"] if str(r.get("conclusion") or "").startswith("confirmed")
            and (r.get("replay") or {}).get("status") == "CONFIRMED"]


def test_the_violation_is_found_and_replayed(run):
    name, out = run
    conf = _confirmed(out)
    if name == "stub-init":
        assert any("init(address,address,uint256)" in (r.get("functions") or []) for r in conf), \
            [(r["candidate_id"], r["conclusion"]) for r in out["records"]]
        assert "aaaa0002" not in json.dumps([r.get("witness") for r in conf]).lower()
    else:
        assert any(r.get("template") == "no_overflow_expr" and "buy(uint256)" in (r.get("functions") or [])
                   for r in conf), [(r["candidate_id"], r["conclusion"]) for r in out["records"]]


def test_the_multiplication_gets_a_probe_candidate(run):
    name, out = run
    if name != "set-prices":
        pytest.skip("multiplication probe: set-prices only")
    ids = [r["candidate_id"] for r in out["records"] if r.get("template") == "no_overflow_expr"]
    assert any(i.endswith(".probe") for i in ids) and any(not i.endswith(".probe") for i in ids)


def test_tiers_include_the_modular_tier_and_rules_hash_names_v4(run):
    _name, out = run
    tiers = json.loads((Path(out["_run_dir"]) / "tiers.json").read_text())
    assert "modular" in tiers and "modular_error" not in tiers and tiers["modular_wall_s"] <= 75
    assert "+v4." in json.loads((Path(out["_run_dir"]) / "discovery.json").read_text()).get("rules_hash", "+v4.")
