"""Dataset adapter interface and shared helpers."""

from __future__ import annotations

import re
import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from patchwarden import __version__
from patchwarden.config import Config
from patchwarden.datasets.manifest import (
    GroundTruth,
    Guidance,
    OriginalSources,
    TaskManifest,
    write_task,
)
from patchwarden.datasets.sanitize import leakage_scan
from patchwarden.errors import LeakageError
from patchwarden.logging_utils import get_logger
from patchwarden.provenance import git_revision, provenance, utc_now
from patchwarden.util.jsonio import write_json

log = get_logger("datasets")

CONTRACT_DECL_RE = re.compile(
    r"\b(abstract\s+contract|contract|library|interface)\s+([A-Za-z_]\w*)\s*(?:is\s+([^{]+))?\{"
)


@dataclass
class ContractDecl:
    kind: str
    name: str
    bases: list[str]


def contract_declarations(source: str) -> list[ContractDecl]:
    """Lightweight declaration scan (comments should already be stripped)."""
    out = []
    for m in CONTRACT_DECL_RE.finditer(source):
        bases = []
        if m.group(3):
            for b in m.group(3).split(","):
                b = b.strip()
                b = re.split(r"[\s(]", b, maxsplit=1)[0]
                if b:
                    bases.append(b)
        kind = "abstract" if m.group(1).startswith("abstract") else m.group(1)
        out.append(ContractDecl(kind, m.group(2), bases))
    return out


def deployment_candidates(source: str) -> list[str]:
    """Contracts not inherited by any other contract in the file (code-derived heuristic)."""
    decls = contract_declarations(source)
    inherited = {b for d in decls for b in d.bases}
    return [d.name for d in decls if d.kind == "contract" and d.name not in inherited]


@dataclass
class TaskBundle:
    task: TaskManifest
    ground_truth: GroundTruth
    original: OriginalSources
    guidance: Guidance | None
    # Files to materialise inside the task dir: relative path -> content
    detector_files: dict[str, str] = field(default_factory=dict)
    original_files: dict[str, Path] = field(default_factory=dict)  # task-dir-relative dest -> source path
    # Strings that must not appear in detector files (checked before writing).
    leakage_terms: list[str] = field(default_factory=list)
    index_entry: dict = field(default_factory=dict)  # human index (contains labels!)


@dataclass
class IngestReport:
    dataset: str
    revision: str | None
    output_dir: str
    tasks_written: int = 0
    tasks_skipped: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    statistics: dict = field(default_factory=dict)


class DatasetAdapter(ABC):
    name: str = "abstract"

    def __init__(self, cfg: Config, root: Path | None = None):
        self.cfg = cfg
        self.root = Path(root) if root else cfg.dataset_dir(self.name)

    # -- to implement ------------------------------------------------------------------
    @abstractmethod
    def iter_tasks(self, report: IngestReport) -> Iterator[TaskBundle]:
        ...

    # -- shared -------------------------------------------------------------------------
    def revision(self) -> dict:
        rec = git_revision(self.root)
        rec["pinned_revision"] = self.cfg.get(f"datasets.{self.name}.revision")
        rec["url"] = self.cfg.get(f"datasets.{self.name}.url")
        return rec

    def ingest(self, out_dir: Path, limit: int | None = None) -> IngestReport:
        rev = self.revision()
        report = IngestReport(dataset=self.name, revision=rev.get("revision"), output_dir=str(out_dir))
        if rev.get("pinned_revision") and rev.get("revision") and rev["revision"] != rev["pinned_revision"]:
            report.warnings.append(
                f"dataset revision {rev['revision']} differs from pinned revision {rev['pinned_revision']}")
        ds_out = out_dir / self.name
        ds_out.mkdir(parents=True, exist_ok=True)
        index: dict[str, dict] = {}
        ids: list[str] = []
        for bundle in self.iter_tasks(report):
            if limit is not None and report.tasks_written >= limit:
                break
            self._write_bundle(ds_out, bundle)
            ids.append(bundle.task.task_id)
            index[bundle.task.task_id] = bundle.index_entry
            report.tasks_written += 1
        write_json(ds_out / "tasks.json", {"schema": "patchwarden.task_list/1", "dataset": self.name,
                                            "revision": report.revision, "task_ids": ids})
        # The index maps opaque task ids to dataset paths and labels: evaluation-side only.
        write_json(ds_out / "ground_truth_index.json", {
            "schema": "patchwarden.ground_truth_index/1",
            "warning": "Contains dataset labels. Must not be provided to detectors in blind mode.",
            "dataset": self.name, "revision": report.revision, "tasks": index})
        write_json(ds_out / "ingest_report.json", {
            "schema": "patchwarden.ingest_report/1",
            **report.__dict__,
            "provenance": provenance(self.cfg, {"dataset_revision": rev}),
        })
        return report

    def _write_bundle(self, ds_out: Path, bundle: TaskBundle) -> None:
        task_dir = ds_out / bundle.task.task_id
        if task_dir.exists():
            shutil.rmtree(task_dir)
        for rel, content in bundle.detector_files.items():
            hits = leakage_scan(content, extra_terms=bundle.leakage_terms)
            if hits:
                raise LeakageError(f"{bundle.task.task_id}: detector file {rel} still contains {hits}")
            p = task_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        for rel, src in bundle.original_files.items():
            p = task_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, p)
        bundle.task.created_utc = utc_now()
        bundle.task.patchwarden_version = __version__
        bundle.task.has_guidance = bundle.guidance is not None
        write_task(task_dir, bundle.task, bundle.ground_truth, bundle.original, bundle.guidance)
