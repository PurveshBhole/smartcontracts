"""Task manifest persistence and the blind/guided separation of ground truth from detector
inputs."""

import pytest

from patchwarden.datasets.manifest import (
    CompilerSpec,
    DatasetRef,
    DetectorSource,
    GroundTruth,
    Guidance,
    Mode,
    OriginalSources,
    SourceFile,
    TaskManifest,
    load_detector_view,
    load_original_sources,
    load_task,
    write_task,
)
from patchwarden.errors import LeakageError
from patchwarden.util.hashing import sha256_text


def _bundle(tmp_path):
    src = "pragma solidity ^0.4.24; contract C { address owner; }"
    (tmp_path / "detector").mkdir()
    (tmp_path / "detector" / "Target.sol").write_text(src)
    task = TaskManifest(
        task_id="sbh-test", dataset=DatasetRef(name="sb-heists", revision="rev"),
        detector_source=DetectorSource(location="task_dir", root="detector",
                                       files=[SourceFile(path="Target.sol", sha256=sha256_text(src))],
                                       entry_file="Target.sol"),
        compiler=CompilerSpec(pragmas=["^0.4.24"], version="0.4.25"))
    gt = GroundTruth(task_id="sbh-test", labels=[{"category": "access_control"}], vulnerable_lines=[3])
    orig = OriginalSources(task_id="sbh-test", location="task_dir", root="detector",
                           files=[SourceFile(path="Target.sol", sha256=sha256_text(src))], entry_file="Target.sol")
    guidance = Guidance(task_id="sbh-test", security_requirements=["owner must be protected"])
    return task, gt, orig, guidance


def test_write_and_load_task(tmp_path):
    task, gt, orig, guidance = _bundle(tmp_path)
    write_task(tmp_path, task, gt, orig, guidance)
    loaded = load_task(tmp_path)
    assert loaded.task_id == "sbh-test"
    assert loaded.compiler.version == "0.4.25"
    assert (tmp_path / "ground_truth.json").is_file()
    assert (tmp_path / "guidance.json").is_file()


def test_blind_mode_has_no_guidance(tmp_path):
    task, gt, orig, guidance = _bundle(tmp_path)
    write_task(tmp_path, task, gt, orig, guidance)
    view = load_detector_view(tmp_path, Mode.BLIND)
    assert view.guidance is None
    d = view.as_dict()
    assert d["guidance_attached"] is False


def test_guided_mode_exposes_guidance(tmp_path):
    task, gt, orig, guidance = _bundle(tmp_path)
    write_task(tmp_path, task, gt, orig, guidance)
    view = load_detector_view(tmp_path, Mode.GUIDED)
    assert view.guidance is not None
    assert "owner must be protected" in view.guidance.security_requirements


def test_detector_view_never_loads_ground_truth(tmp_path):
    task, gt, orig, guidance = _bundle(tmp_path)
    write_task(tmp_path, task, gt, orig, guidance)
    view = load_detector_view(tmp_path, Mode.BLIND)
    # The view object exposes no ground-truth field at all.
    assert not hasattr(view, "ground_truth")
    text = view.entry_path().read_text()
    assert "access_control" not in text  # label never in the detector source


def test_original_sources_separate_from_detector(tmp_path):
    task, gt, orig, guidance = _bundle(tmp_path)
    write_task(tmp_path, task, gt, orig, guidance)
    o = load_original_sources(tmp_path)
    assert o.entry_file == "Target.sol"
