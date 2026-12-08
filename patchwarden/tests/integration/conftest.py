"""Shared integration fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def owned_vault_task(tmp_path_factory, cfg):
    """Blind discovery on the authorized OwnedVault example with the Phase 4 reviews, then the repair task of its
    replay-confirmed ``authority_integrity(owner)`` violation (used by the Phase 4 and Phase 4.1 tests)."""
    from patchwarden.discovery.run import run_discovery
    from patchwarden.repair.task import build_repair_task, save_repair_task

    out = tmp_path_factory.mktemp("p4")
    d = run_discovery(cfg, "phase2-examples:owned-vault-vulnerable", "blind", out_dir=out / "disc",
                      reviews_file=str(REPO / "examples/phase4/reviews.json"), time_limit_s=420)
    rec = next(r for r in d["records"] if r["template"] == "authority_integrity" and r["variables"] == ["owner"])
    assert rec["conclusion"] == "confirmed_security_finding"
    task = build_repair_task(cfg, d["_path"], rec["candidate_id"],
                             regression_tests=[str(REPO / "examples/phase4/tests/OwnedVaultRegression.t.sol")])
    path = out / "repair_task.json"
    save_repair_task(task, path)
    return task, path, out
