"""Standardized task manifest and the strict separation of detector inputs from ground truth.

Each task directory contains:

``task.json``          detector-safe manifest (TaskManifest). Readable in every mode.
``detector/``          detector-visible sources (sanitized copies for datasets whose
                       sources embed labels in comments).
``guidance.json``      audit finding / security requirement (Guidance). Exposed to the
                       detector ONLY in ``guided`` mode.
``ground_truth.json``  labels, descriptions, vulnerable lines, exploit tests, reference fixes
                       (GroundTruth). NEVER read by analysis/property/symbolic modules; only by
                       :mod:`patchwarden.evidence` (known-exploit reproduction, post-hoc evaluation).
``original/``          unmodified original sources (OriginalSources), used only for replay
                       confirmation against the original compiled contract.

Dataset labels are *never* treated as verified executable properties.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from patchwarden.errors import LeakageError, TaskNotFoundError
from patchwarden.util.jsonio import read_json, write_json

TASK_SCHEMA = "patchwarden.task/1"
GROUND_TRUTH_SCHEMA = "patchwarden.ground_truth/1"
GUIDANCE_SCHEMA = "patchwarden.guidance/1"
ORIGINAL_SCHEMA = "patchwarden.original_sources/1"


class Mode(str, Enum):
    BLIND = "blind"
    GUIDED = "guided"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class SourceFile(_Model):
    path: str  # relative to the owning root (task dir for copies; source_root for in-place files)
    sha256: str
    lines: int | None = None


class DatasetRef(_Model):
    name: str
    revision: str | None
    url: str | None = None
    pinned_revision: str | None = None


class CompilerSpec(_Model):
    pragmas: list[str] = Field(default_factory=list)
    version: str | None = None
    selection_rule: str = ""
    optimizer: bool = False
    optimizer_runs: int = 200
    evm_version: str | None = None  # execution hardfork used by the dataset's own tooling
    notes: list[str] = Field(default_factory=list)


class DetectorSource(_Model):
    """Sources the detector may read."""

    location: Literal["task_dir", "dataset"]  # copies inside the task dir, or files in the dataset clone
    root: str  # "detector" (task dir relative) or dataset-relative project root
    files: list[SourceFile]
    entry_file: str | None = None  # main file for single-file tasks (relative to root)
    sanitization: dict[str, Any] = Field(default_factory=dict)


class ExecutionRequirements(_Model):
    framework: str | None = None  # hardhat | foundry | none
    build_config_available: bool = False
    requirements: dict[str, Any] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)


class TaskManifest(_Model):
    schema_: str = Field(TASK_SCHEMA, alias="schema")
    task_id: str
    dataset: DatasetRef
    language: str = "solidity"
    detector_source: DetectorSource
    compiler: CompilerSpec
    deployment_candidates: list[str] = Field(default_factory=list)
    execution: ExecutionRequirements = Field(default_factory=ExecutionRequirements)
    has_guidance: bool = False
    created_utc: str | None = None
    patchwarden_version: str | None = None


class Finding(_Model):
    """An audit finding or label as provided by the dataset (a hypothesis source, never a
    verified property)."""

    id: str | None = None
    title: str | None = None
    description: str | None = None
    category: Any = None
    severity: Any = None
    locations: list[dict[str, Any]] = Field(default_factory=list)


class Guidance(_Model):
    schema_: str = Field(GUIDANCE_SCHEMA, alias="schema")
    task_id: str
    findings: list[Finding] = Field(default_factory=list)
    security_requirements: list[str] = Field(default_factory=list)
    derived_from: str = ""
    redactions: list[str] = Field(default_factory=list)


class ExploitTest(_Model):
    framework: str
    test_file: str  # dataset-relative
    attack_contracts: list[str] = Field(default_factory=list)
    main_contract: str | None = None
    project_root: str  # dataset-relative directory where the command must run
    command: list[str] = Field(default_factory=list)


class GroundTruth(_Model):
    schema_: str = Field(GROUND_TRUTH_SCHEMA, alias="schema")
    task_id: str
    dataset_relative_paths: list[str] = Field(default_factory=list)
    labels: list[dict[str, Any]] = Field(default_factory=list)
    vulnerable_lines: list[int] = Field(default_factory=list)
    annotations: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    exploit_tests: list[ExploitTest] = Field(default_factory=list)
    exploitability: dict[str, Any] = Field(default_factory=dict)
    reference_fixes: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class OriginalSources(_Model):
    schema_: str = Field(ORIGINAL_SCHEMA, alias="schema")
    task_id: str
    location: Literal["task_dir", "dataset"]
    root: str
    files: list[SourceFile]
    entry_file: str | None = None
    # Map original file path -> detector-visible path (e.g. renamed to a neutral name).
    detector_path_map: dict[str, str] = Field(default_factory=dict)


# ---------------------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------------------

def write_task(task_dir: Path, task: TaskManifest, ground_truth: GroundTruth,
               original: OriginalSources, guidance: Guidance | None) -> None:
    task_dir.mkdir(parents=True, exist_ok=True)
    write_json(task_dir / "task.json", task.model_dump(mode="json", by_alias=True))
    write_json(task_dir / "ground_truth.json", ground_truth.model_dump(mode="json", by_alias=True))
    write_json(task_dir / "original.json", original.model_dump(mode="json", by_alias=True))
    gpath = task_dir / "guidance.json"
    if guidance is not None:
        write_json(gpath, guidance.model_dump(mode="json", by_alias=True))
    elif gpath.exists():
        gpath.unlink()


def find_task_dir(tasks_root: Path, task_id: str) -> Path:
    """Locate ``<tasks_root>/<dataset>/<task_id>``."""
    if (tasks_root / task_id / "task.json").is_file():
        return tasks_root / task_id
    for ds in sorted(p for p in tasks_root.iterdir() if p.is_dir()) if tasks_root.is_dir() else []:
        cand = ds / task_id
        if (cand / "task.json").is_file():
            return cand
    raise TaskNotFoundError(f"task {task_id!r} not found under {tasks_root} (run `patchwarden ingest` first)")


def load_task(task_dir: Path) -> TaskManifest:
    return TaskManifest.model_validate(read_json(task_dir / "task.json"))


class DetectorView:
    """Everything a detector is allowed to see for a task in a given mode.

    In blind mode no guidance is loaded; ground truth is never loaded by this class.
    """

    def __init__(self, task_dir: Path, task: TaskManifest, mode: Mode, guidance: Guidance | None,
                 dataset_root: Path | None):
        self.task_dir = task_dir
        self.task = task
        self.mode = mode
        self.guidance = guidance
        self._dataset_root = dataset_root
        if mode == Mode.BLIND and guidance is not None:
            raise LeakageError("guidance must not be attached to a blind-mode detector view")

    @property
    def task_id(self) -> str:
        return self.task.task_id

    @property
    def source_root(self) -> Path:
        ds = self.task.detector_source
        if ds.location == "task_dir":
            return self.task_dir / ds.root
        if self._dataset_root is None:
            raise TaskNotFoundError("dataset root required for in-place detector sources")
        return self._dataset_root / ds.root

    def source_files(self) -> list[Path]:
        return [self.source_root / f.path for f in self.task.detector_source.files]

    def entry_path(self) -> Path | None:
        e = self.task.detector_source.entry_file
        return self.source_root / e if e else None

    def as_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "mode": self.mode.value,
            "dataset": self.task.dataset.model_dump(mode="json"),
            "source_root": str(self.source_root),
            "files": [f.model_dump(mode="json") for f in self.task.detector_source.files],
            "guidance_attached": self.guidance is not None,
        }


def load_detector_view(task_dir: Path, mode: Mode | str, dataset_root: Path | None = None) -> DetectorView:
    mode = Mode(mode)
    task = load_task(task_dir)
    guidance = None
    if mode == Mode.GUIDED:
        gpath = task_dir / "guidance.json"
        if gpath.is_file():
            guidance = Guidance.model_validate(read_json(gpath))
    return DetectorView(task_dir, task, mode, guidance, dataset_root)


def load_original_sources(task_dir: Path) -> OriginalSources:
    """Original (unsanitized) sources — for replay confirmation only, never for detection."""
    return OriginalSources.model_validate(read_json(task_dir / "original.json"))
