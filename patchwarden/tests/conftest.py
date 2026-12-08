import os
import shutil
from pathlib import Path

import pytest

from patchwarden.config import load_config
from patchwarden.toolchain import tools

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def cfg():
    return load_config(REPO / "patchwarden.toml")


def _have(name: str) -> bool:
    return tools.which(name) is not None


def have_tools(*names: str) -> bool:
    return all(_have(n) for n in names)


requires_forge = pytest.mark.skipif(not have_tools("forge"), reason="forge not available")
requires_halmos = pytest.mark.skipif(not have_tools("halmos", "z3"), reason="halmos/z3 not available")
requires_full = pytest.mark.skipif(not have_tools("forge", "halmos", "z3"),
                                   reason="forge+halmos+z3 required")


@pytest.fixture(scope="session")
def datasets_present(cfg):
    sb = cfg.dataset_dir("sb-heists")
    return (sb / "smartbugs-curated" / "0.4.x").is_dir()


requires_datasets = pytest.mark.skipif(
    not (REPO / "data" / "datasets" / "sb-heists" / "smartbugs-curated" / "0.4.x").is_dir(),
    reason="datasets not cloned under data/datasets")
