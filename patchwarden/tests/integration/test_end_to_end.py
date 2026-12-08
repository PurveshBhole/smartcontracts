"""End-to-end integration tests. These run the real tools (solc, forge, halmos/z3) against the
cloned datasets, so they are skipped when tools or datasets are unavailable.

They assert the central Phase-1 behaviour:
  * a known-vulnerable access-control contract is VIOLATED and the counterexample CONFIRMED;
  * a benign control is not violated (PROVED_BOUNDED), i.e. no false positive;
  * detection runs blind (no ground truth reaches the detector).
"""

from pathlib import Path

import pytest

from tests.conftest import requires_datasets, requires_full

pytestmark = [requires_full, requires_datasets]

REPO = Path(__file__).resolve().parent.parent.parent


@pytest.fixture(scope="module")
def ingested(cfg):
    from patchwarden.datasets.registry import get_adapter

    for name in ("sb-heists", "controls"):
        if not (cfg.tasks_dir / name / "tasks.json").is_file():
            get_adapter(name, cfg).ingest(cfg.tasks_dir)
    return True


def _detect(cfg, alias, tmp_path, prop_file=None, replay=True):
    from patchwarden.pipeline import run_detect

    return run_detect(cfg, alias, mode="blind", property_file=prop_file, out_dir=tmp_path, run_replay=replay)


def test_vulnerable_unprotected0_violated_and_confirmed(cfg, ingested, tmp_path):
    res = _detect(cfg, "sb-heists:access_control/unprotected0.sol", tmp_path,
                  prop_file=str(REPO / "properties/examples/access_control_owner.json"))
    assert res["summary"]["violated"] >= 1
    confirmed = [rp for rp in res["replays"] if rp["confirmation"]["status"] == "CONFIRMED"]
    assert confirmed, "expected at least one CONFIRMED replay"
    step = confirmed[0]["foundry_replay"]["transaction_sequence"][0]
    assert step["function"] == "changeOwner(address)"
    # Pre/post state proves the owner actually changed (keys are "<obs> [<local>@<point>]").
    fr = confirmed[0]["foundry_replay"]
    assert all(fr["checks"].values())
    (pre_owner,) = [v for k, v in fr["pre_state"].items() if k.startswith("pre.owner")]
    (post_owner,) = [v for k, v in fr["post_state"].items() if k.startswith("post.owner")]
    assert pre_owner != post_owner


def test_benign_control_not_violated(cfg, ingested, tmp_path):
    res = _detect(cfg, "controls:unprotected-fixed", tmp_path,
                  prop_file=str(REPO / "properties/examples/benign_control_owner.json"), replay=False)
    assert res["summary"]["violated"] == 0
    assert res["summary"]["proved_bounded"] >= 1


def test_accounting_violation_wallet04(cfg, ingested, tmp_path):
    res = _detect(cfg, "sb-heists:access_control/wallet_04_confused_sign.sol", tmp_path,
                  prop_file=str(REPO / "properties/examples/ether_outflow.json"))
    assert res["summary"]["violated"] >= 1
    assert any(rp["confirmation"]["status"] == "CONFIRMED" for rp in res["replays"])


def test_multiowned_violation_confirmed(cfg, ingested, tmp_path):
    """Regression (Phase 1.1): this replay test used to fail to compile with solc "Stack too deep"
    (too many stack locals), so the violation stayed UNCONFIRMED."""
    res = _detect(cfg, "sb-heists:access_control/multiowned_vulnerable.sol", tmp_path)
    assert res["summary"]["violated"] >= 1
    assert res["replays"] and all(rp["confirmation"]["status"] == "CONFIRMED" for rp in res["replays"]), [
        (rp["check_id"], rp["foundry_replay"]["reason"][:300]) for rp in res["replays"]]


def test_synthesized_properties_discriminate(cfg, ingested, tmp_path):
    vuln = _detect(cfg, "sb-heists:access_control/multiowned_vulnerable.sol", tmp_path / "v", replay=False)
    assert vuln["summary"]["violated"] >= 1
    ctrl = _detect(cfg, "controls:missing-fixed", tmp_path / "c", replay=False)
    assert ctrl["summary"]["violated"] == 0


def test_detection_is_blind(cfg, ingested, tmp_path):
    # A blind detection run must not attach guidance.
    res = _detect(cfg, "sb-heists:access_control/unprotected0.sol", tmp_path, replay=False)
    assert res["guidance_attached"] is False
