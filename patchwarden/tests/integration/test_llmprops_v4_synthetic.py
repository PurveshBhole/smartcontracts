"""The v4 model-proposed-properties arm end to end on a synthetic contract (tests/fixtures/rules_v4/share-token.sol;
not benchmark code), with properties in the model's JSON form produced by a scripted model (no model call): rules v4
installed, the arm's templates and view-call capture, Halmos (two workers), replay, the modular tier.

The contract keeps balances private and answers through view functions. A transition written over a view function
(no call by the attacker lowers the deployer's balance) is violated by ``burnFrom`` and must be replayed; an
invariant over the getter of an immutable and a function contract over view functions hold and must not be
reported."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from tests.conftest import have_tools

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "rules_v4"
CONFIRMED = "confirmed_violation_unreviewed_user_property"
RAW = [
    {"title": "no call by the attacker lowers the deployer's balance", "family": "account_isolation",
     "kind": "transition", "require": "true", "ensure": "post.balanceOf(deployer) >= pre.balanceOf(deployer)"},
    {"title": "the scale never changes", "family": "state_transition", "kind": "invariant",
     "invariant": "post.scale() == 3"},
    {"title": "a transfer never raises the sender's balance", "family": "accounting", "kind": "function",
     "function": "transfer(address,uint256)", "require": "arg.to != caller",
     "ensure": "post.balanceOf(caller) <= pre.balanceOf(caller)"},
]

pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")


def make_task(root: Path, name: str, contract: str) -> Path:
    code = (FIX / f"{name}.sol").read_text()
    d = root / f"dev-{name}"
    (d / "src").mkdir(parents=True)
    (d / "src" / "Target.sol").write_text(code)
    files = [{"path": "Target.sol", "sha256": hashlib.sha256(code.encode()).hexdigest()}]
    (d / "task.json").write_text(json.dumps({
        "compiler": {"evm_version": None, "notes": [], "optimizer": False, "optimizer_runs": 200, "pragmas": [],
                     "selection_rule": "frozen record", "version": "0.8.28"},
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


@pytest.fixture(scope="module")
def run(cfg, tmp_path_factory):
    from patchwarden import llmprops_v4 as L
    from patchwarden import rules_v4
    from patchwarden.discovery import run as R
    from patchwarden.pilot_v2.model import ScriptedModel
    from patchwarden.pipeline import _open_view, select_target, slither_analyze
    from patchwarden.rules_v3 import env_v3

    rules_v4.install()
    L.install_templates()
    orig = R.infer_candidates
    try:
        d = make_task(tmp_path_factory.mktemp("llm4task"), "share-token", "ShareToken")
        view = _open_view(cfg, d, "blind")
        _rec, facts = slither_analyze(cfg, view, None)
        c, _sel = select_target(facts, view, None)
        src = (d / "src" / "Target.sol").read_text()
        rec = L.propose(ScriptedModel([json.dumps({"properties": RAW})]), [("Target.sol", src)], c, cfg,
                        "share-token", index=None)
        assert rec["properties"] == len(RAW), rec["rejected"]
        cands = L.candidates_of("share-token", rec["accepted"])

        def infer(contract, sdg):
            env_v3.register(contract)
            return list(cands) if contract.name == c.name else []

        R.infer_candidates = infer
        out = R.run_discovery(cfg, str(d), "blind", out_dir=tmp_path_factory.mktemp("llm4out"), time_limit_s=240,
                              time_limit_mode="hard")
        yield {cd.title: cd.id for cd in cands}, out
    finally:
        R.infer_candidates = orig
        L.uninstall_templates()
        rules_v4.uninstall()


def _record(out, cid):
    return next(r for r in out["records"] if r["candidate_id"] == cid)


def test_a_transition_over_view_functions_is_violated_and_replayed(run):
    ids, out = run
    r = _record(out, ids[RAW[0]["title"]])
    assert r["conclusion"] == CONFIRMED and (r.get("replay") or {}).get("status") == "CONFIRMED"
    steps = [s.get("function") for s in (r.get("witness") or {}).get("steps") or []]
    assert steps[-1] == "burnFrom(address,uint256)"


@pytest.mark.parametrize("which", [1, 2])
def test_properties_the_contract_keeps_are_not_reported(run, which):
    ids, out = run
    assert _record(out, ids[RAW[which]["title"]])["conclusion"] != CONFIRMED


def test_the_modular_tier_reports_separately(run):
    _ids, out = run
    tiers = json.loads((Path(out["_run_dir"]) / "tiers.json").read_text())
    assert "modular" in tiers and tiers["modular_budget_s"] == 60.0
    assert all(not t.get("replayed") for t in tiers["modular"])
