"""Slither analysis integration: requires solc (via solc-select) and the datasets."""

import pytest

from tests.conftest import requires_datasets, requires_forge

pytestmark = [requires_datasets]


@pytest.fixture(scope="module")
def ingested(cfg):
    from patchwarden.datasets.registry import get_adapter

    for name in ("sb-heists", "controls"):
        if not (cfg.tasks_dir / name / "tasks.json").is_file():
            get_adapter(name, cfg).ingest(cfg.tasks_dir)
    return True


def _analyze(cfg, alias):
    from patchwarden.analysis.slither_runner import analyze
    from patchwarden.datasets.manifest import load_detector_view
    from patchwarden.datasets.registry import resolve_task

    td = resolve_task(cfg, alias)
    view = load_detector_view(td, "blind")
    return analyze(cfg, view)


def test_analysis_extracts_authority_variable(cfg, ingested):
    record, facts = _analyze(cfg, "sb-heists:access_control/unprotected0.sol")
    assert record["status"] == "OK"
    c = next(c for c in facts if c.deployable)
    # `owner` is used in the onlyowner modifier definition, so it is an authority candidate
    # even though the guard is (buggily) not applied to changeOwner.
    assert "owner" in c.authority_variables()


def test_analysis_storage_layout(cfg, ingested):
    _, facts = _analyze(cfg, "sb-heists:access_control/multiowned_vulnerable.sol")
    c = next(c for c in facts if c.deployable)
    owners = c.var("owners")
    assert owners is not None and owners.is_mapping and owners.slot is not None


def test_hypotheses_flag_unguarded_write(cfg, ingested):
    from patchwarden.analysis.hypotheses import derive

    _, facts = _analyze(cfg, "sb-heists:access_control/unprotected0.sol")
    c = next(c for c in facts if c.deployable)
    kinds = {h.kind for h in derive(c)}
    assert "unguarded_authority_write" in kinds


def test_detectors_run(cfg, ingested):
    record, _ = _analyze(cfg, "sb-heists:access_control/phishable.sol")
    checks = {r["check"] for r in record["detectors"]["results"]}
    assert "tx-origin" in checks  # Slither detects the tx.origin authorization
