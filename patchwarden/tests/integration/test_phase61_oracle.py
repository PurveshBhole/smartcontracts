"""Phase 6.1, Task 1 with real tools (forge, solc, Slither): an independent oracle demonstrates the vulnerability on the
original, accepts a correct fix, rejects the unchanged original, and locates a private observed variable by name in
each build, so a patch that moves storage is judged on the right slot."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from patchwarden.bench.phase61 import oracle as O
from patchwarden.config import load_config

ROOT = Path(__file__).resolve().parents[2]
OR = ROOT / "bench" / "phase6_1" / "oracles"
MAT = ROOT / "data" / "materialized" / "phase6_1"

pytestmark = pytest.mark.skipif(not shutil.which("forge") or not (OR / "FREEZE.json").is_file() or not MAT.is_dir(),
                                reason="forge, the frozen oracles or the materialized inputs are not available")


def _case(cid):
    mat = json.loads((ROOT / "bench" / "phase6_1" / "materialization.v1.json").read_text())["cases"][cid]
    src = (MAT / mat["blind_id"] / "src" / "Target.sol").read_text()
    return O.load_oracle(OR / cid), src, mat["compiler"]


@pytest.fixture(scope="module")
def cfg():
    return load_config(ROOT / "patchwarden.toml")


def test_counter_oracle_discriminates_fix_and_original(cfg, tmp_path):
    o, src, comp = _case("p2x-9fe31be514")
    v = O.validate_oracle(cfg, o, src, comp, tmp_path / "val")
    assert v["valid"] and v["security"]["demonstrating"] and v["preservation"]["baseline"]
    fixed = (OR / "p2x-9fe31be514" / "controls" / "positive_fix.sol").read_text()
    good = O.verify_patch(cfg, o, v, fixed, comp, tmp_path / "good")
    assert good["classification"]["label"] == "oracle_passed_unreviewed"  # technical PASS, requirement unreviewed
    assert good["classification"]["security_fixed"] is True and not good["classification"]["verified_correct_repair"]
    bad = O.verify_patch(cfg, o, v, src, comp, tmp_path / "bad")
    assert bad["obligations"]["oracle.security"]["status"] == O.FAIL
    assert bad["classification"]["label"] == "oracle_incorrect_repair"
    broken = O.verify_patch(cfg, o, v, src.replace("contract Counter", "contract Renamed"), comp, tmp_path / "ren")
    assert broken["obligations"]["oracle.interface"]["status"] in (O.FAIL, O.UNKNOWN)


def test_observed_private_variable_is_located_in_each_build(cfg, tmp_path):
    o, src, comp = _case("sbh-18c0257da0")
    assert O.resolve_slots(src, comp["version"], o["observations"]) == {"Overflow_sellerBalance": 0}
    # a patch that adds a variable before sellerBalance moves it to slot 1: the oracle reads slot 1
    moved = src.replace("uint private sellerBalance=0;", "uint private pad;\n     uint private sellerBalance=0;")
    moved = moved.replace("sellerBalance += value;", "require(sellerBalance + value >= sellerBalance);\n"
                                                     "         sellerBalance += value;")
    assert O.resolve_slots(moved, comp["version"], o["observations"]) == {"Overflow_sellerBalance": 1}
    v = O.validate_oracle(cfg, o, src, comp, tmp_path / "val")
    r = O.verify_patch(cfg, o, v, moved, comp, tmp_path / "moved")
    assert r["slots_patched"] == {"Overflow_sellerBalance": 1}
    assert r["classification"]["label"] == "oracle_passed_unreviewed", r["obligations"]
