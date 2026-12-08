"""Adapter for benign control contracts authored for patchwarden (``controls/controls.json``).

Controls are *not* dataset contracts. Each entry states what it was derived from and which
property families it is intended to satisfy; that statement is kept in ground truth and is
never shown to detectors.
"""

from __future__ import annotations

from typing import Iterator

from patchwarden.datasets.base import DatasetAdapter, IngestReport, TaskBundle, deployment_candidates
from patchwarden.datasets.manifest import (
    CompilerSpec,
    DatasetRef,
    DetectorSource,
    ExecutionRequirements,
    GroundTruth,
    OriginalSources,
    SourceFile,
    TaskManifest,
)
from patchwarden.datasets.sanitize import sanitize_for_blind
from patchwarden.errors import DatasetError
from patchwarden.toolchain.pragma import extract_pragmas
from patchwarden.util.hashing import opaque_id, sha256_text
from patchwarden.util.jsonio import read_json

DETECTOR_FILE = "Target.sol"


class ControlsAdapter(DatasetAdapter):
    name = "controls"
    MANIFEST = "controls.json"
    LIST_KEY = "controls"
    ID_PREFIX = "ctl"
    LABEL_SCHEME = "patchwarden-control"

    def revision(self) -> dict:
        return {"path": str(self.root), "revision": None, "pinned_revision": None, "url": None}

    def _labels(self, entry: dict) -> list[dict]:
        return [{"scheme": self.LABEL_SCHEME, "category": "benign-control",
                 "benign_for": entry.get("benign_for", [])}]

    def _metadata(self, entry: dict) -> dict:
        return {"control_id": entry["id"], "description": entry.get("description"),
                "derived_from": entry.get("derived_from"), "main_contract": entry.get("main_contract")}

    def iter_tasks(self, report: IngestReport) -> Iterator[TaskBundle]:
        manifest = self.root / self.MANIFEST
        if not manifest.is_file():
            raise DatasetError(f"{self.name} manifest not found: {manifest}")
        spec = read_json(manifest)
        ds_ref = DatasetRef(name=self.name, revision=None, url=None)
        for entry in spec.get(self.LIST_KEY, []):
            path = self.root / entry["file"]
            text = path.read_text(encoding="utf-8")
            sanitized = sanitize_for_blind(text)
            task_id = opaque_id(self.ID_PREFIX, entry["id"])
            lines = text.count("\n") + 1
            task = TaskManifest(
                task_id=task_id,
                dataset=ds_ref,
                detector_source=DetectorSource(
                    location="task_dir", root="detector",
                    files=[SourceFile(path=DETECTOR_FILE, sha256=sha256_text(sanitized.text), lines=lines)],
                    entry_file=DETECTOR_FILE,
                    sanitization={"comments_removed": sanitized.comments_removed, "line_numbers_preserved": True,
                                  "renamed_to_neutral_file_name": True, "identifiers_preserved": True}),
                compiler=CompilerSpec(pragmas=extract_pragmas(sanitized.text), version=entry["solc"],
                                      selection_rule=f"exact version declared in {self.MANIFEST}",
                                      optimizer=bool(entry.get("optimizer", False)),
                                      optimizer_runs=int(entry.get("optimizer_runs", 200)),
                                      evm_version=entry.get("evm_version", "shanghai")),
                deployment_candidates=deployment_candidates(sanitized.text),
                execution=ExecutionRequirements(framework="foundry", build_config_available=True),
            )
            ground_truth = GroundTruth(
                task_id=task_id,
                dataset_relative_paths=[entry["file"]],
                labels=self._labels(entry),
                metadata=self._metadata(entry),
            )
            original = OriginalSources(task_id=task_id, location="task_dir", root="original",
                                       files=[SourceFile(path=entry["file"], sha256=sha256_text(text), lines=lines)],
                                       entry_file=entry["file"], detector_path_map={entry["file"]: DETECTOR_FILE})
            yield TaskBundle(task=task, ground_truth=ground_truth, original=original, guidance=None,
                             detector_files={f"detector/{DETECTOR_FILE}": sanitized.text},
                             original_files={f"original/{entry['file']}": path},
                             index_entry={"control_id": entry["id"], "file": entry["file"],
                                          "derived_from": entry.get("derived_from"),
                                          "benign_for": entry.get("benign_for", [])})


class LocalExamplesAdapter(ControlsAdapter):
    """Locally controlled *vulnerable* example contracts (``examples/local/examples.json``).

    Each example's seeded defect and intended requirement are ground truth: they are kept in
    ``ground_truth.json`` and never shown to detectors.
    """

    name = "local-examples"
    MANIFEST = "examples.json"
    LIST_KEY = "examples"
    ID_PREFIX = "lex"
    LABEL_SCHEME = "patchwarden-local-example"

    def _labels(self, entry: dict) -> list[dict]:
        return [{"scheme": self.LABEL_SCHEME, "category": c} for c in entry.get("labels", [])]

    def _metadata(self, entry: dict) -> dict:
        return {"example_id": entry["id"], "control_id": entry["id"], "description": entry.get("description"),
                "intended_requirement": entry.get("intended_requirement"),
                "seeded_defect": entry.get("seeded_defect"),
                "minimum_transactions": entry.get("minimum_transactions"),
                "main_contract": entry.get("main_contract")}


class BenchExternalAdapter(LocalExamplesAdapter):
    """Phase 3 external-benchmark benign controls (``bench/external/examples.json``): independent,
    third-party (OpenZeppelin-based) contracts with no defect in the tested families. Intent and
    labels are evaluation-only ground truth; detectors in blind mode see only the source."""

    name = "bench-external"
    MANIFEST = "examples.json"
    ID_PREFIX = "bx"
    LABEL_SCHEME = "patchwarden-bench-external"

    def _metadata(self, entry: dict) -> dict:
        return {**super()._metadata(entry), "family": entry.get("family"), "variant": entry.get("variant"),
                "annotations": entry.get("annotations", []), "provenance": entry.get("provenance"),
                "benign_for": entry.get("benign_for", []), "phase": "3"}


class HeldOut31Adapter(BenchExternalAdapter):
    """Phase 3.1 held-out set (``bench/heldout31/examples.json``): independent OpenZeppelin-based benign
    controls and seeded faults. Labels, seeded-defect descriptions and provenance are evaluation-only
    ground truth; detectors in blind mode see only the comment-stripped source."""

    name = "heldout31"
    ID_PREFIX = "h31"
    LABEL_SCHEME = "patchwarden-heldout31"

    def _metadata(self, entry: dict) -> dict:
        return {**super()._metadata(entry), "group": entry.get("group"), "seeded_defect": entry.get("seeded_defect"),
                "shares_dev_code": entry.get("shares_dev_code", []), "phase": "3.1"}


class Phase2ExamplesAdapter(LocalExamplesAdapter):
    """Phase 2 controlled examples (``examples/phase2/examples.json``): vulnerable/corrected pairs
    and negative controls. Intent, seeded defects and per-property expectations are ground truth
    (evaluation-only); detectors in blind mode see only the comment-stripped source."""

    name = "phase2-examples"
    ID_PREFIX = "p2x"
    LABEL_SCHEME = "patchwarden-phase2-example"

    def _metadata(self, entry: dict) -> dict:
        return {**super()._metadata(entry), "family": entry.get("family"), "variant": entry.get("variant"),
                "pair": entry.get("pair"), "annotations": entry.get("annotations", []),
                "phase": entry.get("phase", "2")}
