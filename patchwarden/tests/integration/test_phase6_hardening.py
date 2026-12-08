"""Phase 6 preparation, Part A, with real tools (Slither, Halmos/Z3, Foundry) on the authorized Counter example
(solc 0.4.25, a pinned ``no_wraparound`` requirement on ``add(uint256)``)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import requires_full

REPO = Path(__file__).resolve().parents[2]
FIX = ("        total += x;", "        uint256 t = total + x;\n        require(t >= total);\n        total = t;")
NEW_FN = ("    function add(uint256 x) public {",
          "    function addMore(uint256 x) public {\n        total += x;\n    }\n\n    function add(uint256 x) public {")


@pytest.fixture(scope="module")
def counter(cfg, tmp_path_factory):
    from patchwarden.discovery.run import run_discovery
    from patchwarden.repair.task import build_repair_task
    from patchwarden.verification import manifest as MF
    from patchwarden.verification.verifier import IndependentVerifier, load_discovery

    out = tmp_path_factory.mktemp("p6a")
    d = run_discovery(cfg, "phase2-examples:counter-overflow-vulnerable", "blind", out_dir=out / "disc",
                      reviews_file=str(REPO / "examples/phase5/reviews.json"), time_limit_s=420)
    rec = next(r for r in d["records"] if r["template"] == "no_wraparound" and r["variables"] == ["total"])
    task = build_repair_task(cfg, d["_path"], rec["candidate_id"], require_eligible=False,
                             regression_tests=[str(REPO / "examples/phase4/tests/CounterRegression.t.sol")])
    manifest = MF.derive(task, load_discovery(task))
    src = task.source_text
    fixed = src.replace(*FIX, 1)
    res = {}
    for name, text in (("fix", fixed), ("fix_plus_new_entry_point", fixed.replace(*NEW_FN, 1))):
        res[name] = IndependentVerifier(cfg, task, out / "v", obligation_manifest=manifest).verify(text, provenance=name)
    res["fix_again"] = IndependentVerifier(cfg, task, out / "v", obligation_manifest=manifest).verify(fixed,
                                                                                                    provenance="fix")
    return res, task


def _ob(rec, oid):
    return next(o for o in rec["obligations"] if o["id"] == oid)


@requires_full
def test_a_correct_fix_without_new_entry_points_is_bounded_verified_with_a_complete_manifest(counter):
    rec = counter[0]["fix"]
    assert rec["classification"]["label"] == "bounded_verified", rec["classification"]
    assert _ob(rec, "security.new_entry_points")["outcome"] == "NO_NEW_STATE_CHANGING_ENTRY_POINTS"
    assert rec["manifest_check"]["complete"] and rec["classification"]["manifest_check"]["complete"]
    assert rec["obligation_manifest"]["source"] == "explicit" or rec["obligation_manifest"]["source"] == "derived"


@requires_full
def test_regression_a_new_unchecked_entry_point_no_longer_escapes_the_pinned_security_check(counter):
    rec = counter[0]["fix_plus_new_entry_point"]
    main = _ob(rec, "security.main")
    assert main["status"] == "PASS"  # the pinned requirement only explores add(uint256) ...
    assert "addMore(uint256)" not in (main["evidence"]["coverage"]["entry_points"] or [])
    nep = _ob(rec, "security.new_entry_points")
    assert (nep["status"], nep["outcome"]) == ("UNKNOWN", "NEW_ENTRY_POINT_NOT_COVERED")
    assert nep["evidence"]["state_changing"] == ["addMore(uint256)"]
    assert rec["classification"]["label"] == "inconclusive_repair" and not rec["classification"]["accepted"]
    # without the new obligation, the Phase 5 verifier would have accepted this patch
    from patchwarden.verification.classify import classify

    legacy = [o for o in rec["obligations"] if o["id"] != "security.new_entry_points"]
    assert classify(legacy)["label"] == "bounded_verified"
    assert any(f["obligation"] == "security.new_entry_points" for f in rec["feedback"])


@requires_full
def test_repeating_an_identical_verification_keeps_both_records(counter):
    a, b = counter[0]["fix"], counter[0]["fix_again"]
    assert a["config_hash"] == b["config_hash"] and a["run_id"] != b["run_id"]
    assert Path(a["_path"]).is_file() and Path(b["_path"]).is_file() and a["_path"] != b["_path"]
    assert a["classification"]["label"] == b["classification"]["label"] == "bounded_verified"
