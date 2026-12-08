"""The model-proposed-properties arm's checking path end to end on synthetic contracts
(tests/fixtures/rules_v3/handover.sol and handover-ctor.sol, whose constructor takes arguments; not benchmark
code), with hand-written properties in the model's JSON form (no model call): rules v3 installed, the arm's
templates, Halmos (two workers), replay.

A violation that needs a setup call (nominate the attacker, then accept) must be found for both property forms and
replayed; a property the contract keeps must not be reported."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from tests.conftest import have_tools

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "rules_v3"
CONTRACTS = {"handover": "Handover", "handover-ctor": "HandoverCtor"}
CONFIRMED = "confirmed_violation_unreviewed_user_property"
RAW = [
    {"title": "the attacker never becomes admin", "family": "authorization", "kind": "invariant",
     "invariant": "post.admin != caller"},
    {"title": "accepting hands the contract only to the admin's choice", "family": "authorization",
     "kind": "function", "function": "accept()", "require": "true", "ensure": "post.admin == deployer"},
    {"title": "the rate stays bounded", "family": "state_transition", "kind": "invariant", "invariant": None},
]
# a bound each contract keeps (in handover-ctor the cap is a constructor argument, synthesized as 10**18, so an
# attacker who took over could set a rate above 500 there: the kept bound is the cap itself)
KEPT = {"handover": "post.rate <= 500", "handover-ctor": "post.rate <= post.cap"}

pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")


def _task(root: Path, name: str) -> Path:
    code = (FIX / f"{name}.sol").read_text()
    d = root / f"dev-{name}"
    (d / "src").mkdir(parents=True)
    (d / "src" / "Target.sol").write_text(code)
    files = [{"path": "Target.sol", "sha256": hashlib.sha256(code.encode()).hexdigest()}]
    (d / "task.json").write_text(json.dumps({
        "compiler": {"evm_version": None, "notes": [], "optimizer": False, "optimizer_runs": 200, "pragmas": [],
                     "selection_rule": "frozen record", "version": "0.8.28"},
        "dataset": {"name": "blind", "pinned_revision": None, "revision": None, "url": None},
        "deployment_candidates": [CONTRACTS[name]],
        "detector_source": {"entry_file": "Target.sol", "files": files, "location": "task_dir", "root": "src",
                            "sanitization": {"materialized": True}},
        "execution": {"build_config_available": False, "framework": None, "notes": [], "requirements": {}},
        "has_guidance": False, "language": "solidity", "schema": "patchwarden.task/1", "task_id": f"dev-{name}"}))
    (d / "original.json").write_text(json.dumps({"detector_path_map": {"Target.sol": "Target.sol"},
                                                 "entry_file": "Target.sol", "files": files, "location": "task_dir",
                                                 "root": "src", "schema": "patchwarden.original_sources/1",
                                                 "task_id": f"dev-{name}"}))
    return d


@pytest.fixture(scope="module", params=sorted(CONTRACTS))
def run(request, cfg, tmp_path_factory):
    from patchwarden import llmprops as L
    from patchwarden.discovery import run as R
    from patchwarden.pipeline import _open_view, select_target, slither_analyze
    from patchwarden.rules_v3 import env_v3, install, uninstall

    install()
    L.install_templates()
    orig = R.infer_candidates
    try:
        d = _task(tmp_path_factory.mktemp("llmtask"), request.param)
        view = _open_view(cfg, d, "blind")
        _rec, facts = slither_analyze(cfg, view, None)
        c, _sel = select_target(facts, view, None)
        raw = [*RAW[:2], {**RAW[2], "invariant": KEPT[request.param]}]
        props = [L.property_of(r, c, i, "hand-written") for i, r in enumerate(raw)]
        for p in props:
            L.compile_check(cfg, c, {k: v for k, v in p.items() if not k.startswith("_")})
        cands = L.candidates_of(request.param, props)

        def infer(contract, sdg):
            env_v3.register(contract)
            return list(cands) if contract.name == c.name else []

        R.infer_candidates = infer
        out = R.run_discovery(cfg, str(d), "blind", out_dir=tmp_path_factory.mktemp("llmout"), time_limit_s=240,
                              time_limit_mode="hard")
        yield {cd.property["params"].get("invariant") or cd.property["params"]["ensure"]: cd.id for cd in cands}, out, \
            request.param
    finally:
        R.infer_candidates = orig
        L.uninstall_templates()
        uninstall()


def _record(out, cid):
    return next(r for r in out["records"] if r["candidate_id"] == cid)


@pytest.mark.parametrize("key", ["post.admin != caller", "post.admin == deployer"])
def test_a_violation_that_needs_a_setup_call_is_found_and_replayed(run, key):
    ids, out, _name = run
    r = _record(out, ids[key])
    assert r["conclusion"] == CONFIRMED and (r.get("replay") or {}).get("status") == "CONFIRMED"
    steps = [s.get("function") for s in (r.get("witness") or {}).get("steps") or []]
    assert steps == ["nominate(address)", "accept()"]


def test_a_property_the_contract_keeps_is_not_reported(run):
    ids, out, name = run
    assert _record(out, ids[KEPT[name]])["conclusion"] != CONFIRMED
