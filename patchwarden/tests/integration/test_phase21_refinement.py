"""Phase 2.1, task 2: refinement audit on real tool output. Per-function reachability must not be
mistaken for complete transaction-sequence reachability."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from patchwarden.config import Config
from patchwarden.discovery.conclude import conclude, refinement
from tests.conftest import have_tools

REPO = Path(__file__).resolve().parent.parent.parent
FIX = REPO / "tests" / "fixtures" / "phase2_1"
pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")


@pytest.fixture(scope="module")
def fcfg(cfg, tmp_path_factory):
    from patchwarden.datasets.registry import get_adapter

    data = copy.deepcopy(cfg.data)
    data["paths"]["tasks_dir"] = str(tmp_path_factory.mktemp("p21_tasks"))
    data["datasets"]["local-examples"]["path"] = str(FIX)
    c2 = Config(root=cfg.root, data=data, source=cfg.source)
    get_adapter("local-examples", c2).ingest(c2.tasks_dir)
    return c2


@pytest.fixture(scope="module")
def discovery(fcfg, tmp_path_factory):
    from patchwarden.discovery.run import run_discovery

    return run_discovery(fcfg, "local-examples:pair-gate", out_dir=tmp_path_factory.mktemp("p21_disc"))


def test_enumerated_property_distinguishes_function_and_sequence_reachability(discovery):
    (r,) = [x for x in discovery["records"] if x["template"] == "step_transitions"]
    v = r["verification"]
    ref = v["refinement"]
    reach = ref["reachability"]
    assert reach["per_function"]["f()"]["reachable"] and reach["per_function"]["g()"]["reachable"]
    assert reach["sequences"]["f() -> g()"]["reachability"] == "none"
    assert reach["sequences"]["g() -> f()"]["reachability"] == "none"
    assert reach["sequences"]["open() -> f()"]["reachability"] == "complete"
    assert v["status"] == "UNKNOWN"  # Phase 1.1 status is kept
    assert ref["applied"] and ref["refined_status"] == "PROVED_BOUNDED" and ref["effective_depth"] == 2
    assert all(c["holds"] for c in ref["conditions"])
    assert r["conclusion"] == "holds_within_bounds" and "effective depth 2" in r["reason"]


def test_pinned_sequence_with_individually_reachable_functions_is_inconclusive(fcfg, tmp_path):
    from patchwarden.pipeline import run_detect

    res = run_detect(fcfg, "local-examples:pair-gate", property_file=str(FIX / "pinned_fg.json"), out_dir=tmp_path)
    (prop,) = res["properties"]
    (sc,) = prop["sequence_checks"]
    covers = {c["id"]: c["status"] for c in sc["classification"]["covers"]}
    assert covers["all_steps_success"] == "UNREACHABLE"  # open, f and g never all succeed together
    assert sc["classification"]["main_exitcode"] == 0  # the assertion itself is never violated ...
    assert prop["status"] == "UNKNOWN"  # ... but the pinned relation was never exercised
    ref = refinement(prop)
    seq = ref["reachability"]["sequences"]["open() -> f() -> g()"]
    # the assertion template carries no per-step covers, so only "never completes" is known
    assert not ref["applied"] and seq["complete"] == "UNREACHABLE" and seq["reachability"] != "complete"
    conclusion, _ = conclude({"status": "proposed"}, prop, ref["refined_status"], None,
                             {"origin": "user_supplied", "validation_status": "unreviewed"})
    assert conclusion == "inconclusive"
