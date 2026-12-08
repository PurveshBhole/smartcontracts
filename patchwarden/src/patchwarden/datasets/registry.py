"""Dataset adapter registry and task resolution helpers."""

from __future__ import annotations

from pathlib import Path

from patchwarden.config import Config
from patchwarden.datasets.base import DatasetAdapter
from patchwarden.datasets.controls import (BenchExternalAdapter, ControlsAdapter, HeldOut31Adapter,
                                      LocalExamplesAdapter, Phase2ExamplesAdapter)
from patchwarden.datasets.forge_curated import ForgeCuratedAdapter
from patchwarden.datasets.manifest import find_task_dir
from patchwarden.datasets.sbheists import SbHeistsAdapter
from patchwarden.errors import DatasetError, TaskNotFoundError
from patchwarden.util.jsonio import read_json

ADAPTERS: dict[str, type[DatasetAdapter]] = {
    "sb-heists": SbHeistsAdapter,
    "forge-curated": ForgeCuratedAdapter,
    "controls": ControlsAdapter,
    "local-examples": LocalExamplesAdapter,
    "phase2-examples": Phase2ExamplesAdapter,
    "bench-external": BenchExternalAdapter,
    "heldout31": HeldOut31Adapter,
}
ALIASES = {"sbheists": "sb-heists", "sb_heists": "sb-heists", "forge": "forge-curated",
           "FORGE-Curated": "forge-curated", "forge_curated": "forge-curated"}


def get_adapter(name: str, cfg: Config, root: Path | None = None) -> DatasetAdapter:
    key = ALIASES.get(name, name)
    if key not in ADAPTERS:
        raise DatasetError(f"unknown dataset {name!r}; available: {sorted(ADAPTERS)}")
    return ADAPTERS[key](cfg, root)


def resolve_task(cfg: Config, ref: str, tasks_root: Path | None = None) -> Path:
    """Resolve a task reference to its directory.

    Accepted forms: an opaque task id (``sbh-1a2b3c4d5e``) or a human alias
    ``<dataset>:<dataset-relative path or control id>`` resolved through the dataset's
    ground-truth index. The alias lookup happens in the CLI layer only; detectors always
    receive the opaque id and the detector-safe manifest.
    """
    root = tasks_root or cfg.tasks_dir
    if ":" not in ref:
        return find_task_dir(root, ref)
    ds, needle = ref.split(":", 1)
    ds = ALIASES.get(ds, ds)
    index_path = root / ds / "ground_truth_index.json"
    if not index_path.is_file():
        raise TaskNotFoundError(f"no index for dataset {ds!r} under {root} (run `patchwarden ingest --dataset {ds}`)")
    index = read_json(index_path)["tasks"]
    matches = [tid for tid, e in index.items()
               if needle in (e.get("dataset_path"), e.get("control_id"), e.get("file"))
               or (e.get("dataset_path") or "").endswith("/" + needle)]
    if not matches:
        raise TaskNotFoundError(f"alias {ref!r} matched no task")
    if len(matches) > 1:
        raise TaskNotFoundError(f"alias {ref!r} is ambiguous: {matches}")
    return find_task_dir(root, matches[0])
