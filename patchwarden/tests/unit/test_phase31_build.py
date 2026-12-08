"""Phase 3.1 held-out benchmark build: labels kept apart, groups, no development contract in TEST."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from patchwarden.bench.evaluate_phase31 import TOOL_SCOPE_31, build31
from patchwarden.bench.manifest import DEV_REGISTRY, rel_key
from tests.unit.factories import REPO, cfg


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    c = cfg()
    if not (REPO / "bench" / "heldout31" / "examples.json").is_file() or \
            not (c.tasks_dir / "sb-heists" / "ground_truth_index.json").is_file():
        pytest.skip("held-out sources or sb-heists tasks not available")
    from patchwarden.datasets.registry import get_adapter

    get_adapter("heldout31", c).ingest(c.tasks_dir)
    out = tmp_path_factory.mktemp("b31")
    build31(c, out, REPO)
    return json.loads((out / "manifest.json").read_text()), json.loads((out / "labels.json").read_text())


def test_manifest_carries_no_labels(built):
    manifest, labels = built
    text = json.dumps(manifest)
    for k in ('"label"', '"lines"', '"seeded_defect"', '"justification"'):
        assert k not in text
    assert manifest["tool_scope"] == TOOL_SCOPE_31
    assert {c["case_id"] for c in manifest["cases"]} == {l["case_id"] for l in labels["labels"]}


def test_subsets_groups_and_dev_separation(built):
    manifest, labels = built
    by = {}
    for c in manifest["cases"]:
        by.setdefault(c["subset"], []).append(c)
        assert c["split"] == "test"
        if c["subset"] == "natural_out_of_scope":
            assert rel_key(c["dataset_path"]) not in DEV_REGISTRY
    assert len(by["benign_control"]) == 8 and len(by["seeded_fault"]) == 14 and len(by["natural_out_of_scope"]) == 17
    groups = {}
    for c in by["benign_control"] + by["seeded_fault"]:
        groups.setdefault(c["group_id"], set()).add(c["subset"])
    assert any(v == {"benign_control", "seeded_fault"} for v in groups.values())
    lab = {l["case_id"]: l for l in labels["labels"]}
    for c in by["seeded_fault"]:
        assert lab[c["case_id"]]["label"] == "vulnerable" and lab[c["case_id"]]["lines"]
        assert lab[c["case_id"]]["category"] in TOOL_SCOPE_31
    for c in by["benign_control"]:
        assert lab[c["case_id"]]["label"] == "benign" and lab[c["case_id"]]["families"]


def test_phase3_test_cases_are_not_reused(built):
    manifest, _ = built
    p3 = Path(REPO / "results/phase3/benchmark/manifest.json")
    if not p3.is_file():
        pytest.skip("Phase 3 benchmark not present")
    used = {c["task_id"] for c in json.loads(p3.read_text())["cases"]}
    assert not used & {c["task_id"] for c in manifest["cases"]}


def test_runs_refuse_a_configuration_that_differs_from_the_frozen_one(tmp_path):
    import hashlib

    from patchwarden.bench.evaluate_phase31 import _checked_config

    cfg_file = tmp_path / "patchwarden.toml"
    cfg_file.write_text("[paths]\n")
    fr = {"new": {"config_sha256": hashlib.sha256(cfg_file.read_bytes()).hexdigest()}}
    assert _checked_config(str(cfg_file), fr) == str(cfg_file.resolve())
    cfg_file.write_text("[paths]\nchanged = true\n")
    with pytest.raises(RuntimeError):
        _checked_config(str(cfg_file), fr)


def test_discovery_path_is_recovered_from_run_markers(tmp_path):
    from patchwarden.bench.evaluate_phase31 import _discovery_path

    (tmp_path / "new_runs").mkdir()
    (tmp_path / "new_runs" / "h31-x.abc.path").write_text("/runs/r1/discovery.json\n")
    assert _discovery_path(tmp_path, {"case_id": "h31-x", "framework": "new", "discovery": None}) == \
        "/runs/r1/discovery.json"
    assert _discovery_path(tmp_path, {"case_id": "h31-x", "framework": "new", "discovery": "/given"}) == "/given"
    assert _discovery_path(tmp_path, {"case_id": "h31-y", "framework": "old", "discovery": None}) is None
