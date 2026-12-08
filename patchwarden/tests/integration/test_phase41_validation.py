"""Phase 4.1 with real tools (Slither, Foundry) on the authorized OwnedVault example: the patch-validation replay
outcomes (Task 1), the regression-test judge on real forge output (Task 2) and the behaviour probes (Task 4).

Patches are applied directly (no generator): each one exercises one outcome."""

from __future__ import annotations

import pytest

from tests.conftest import requires_forge

GUARD = '        require(msg.sender == owner, "not owner");\n        pendingOwner = next;'
VARIANTS = {
    "unpatched": [],
    "guard": [("        pendingOwner = next;", GUARD, 22)],
    "silent_guard": [("        pendingOwner = next;", "        require(msg.sender == owner);\n        pendingOwner = next;", 22)],
    "zero_pending": [("        pendingOwner = next;", "        pendingOwner = address(0);", 22)],
    "disabling": [("        pendingOwner = next;", '        revert("ownership proposals are disabled");', 22)],
    "wrong_location": [('        require(msg.sender == pendingOwner, "not proposed");',
                        '        require(msg.sender == owner, "not owner");\n'
                        '        require(msg.sender == pendingOwner, "not proposed");', 26)],
    "ctor_revert": [("        owner = msg.sender;", '        owner = msg.sender;\n        revert("no deploy");', 18)],
}


def _apply(task, name):
    from patchwarden.repair.apply import AppliedEdit, ApplyResult

    text, eds = task.source_text, []
    for o, r, ln in VARIANTS[name]:
        assert o in text, (name, o)
        text = text.replace(o, r, 1)
        eds.append(AppliedEdit(index=len(eds), location_id="L1", function="", matched_by="exact", start_line=ln,
                               end_line=ln, byte_start=0, byte_end=0, original=o, replacement=r, explanation=""))
    return text, ApplyResult(ok=True, patched_text=text, edits=eds)


@pytest.fixture(scope="module")
def staged(owned_vault_task, cfg, tmp_path_factory):
    """{variant: (replay stage, behaviour stage or None, validator, patched text)} computed once."""
    from patchwarden.repair.validate import Validator

    task, _, _ = owned_vault_task
    base = tmp_path_factory.mktemp("p41")
    out = {}
    for name in VARIANTS:
        text, ar = _apply(task, name)
        v = Validator(cfg, task, base / name, symbolic=False)
        st, contract, view = v._interface(text)
        assert st.status == "PASS", (name, st.summary)
        rp = v._replay(text, contract, view, ar)
        bh = v._behaviour(text, contract) if name not in ("unpatched", "ctor_revert") else None
        out[name] = (rp, bh, v, text)
    return out


@requires_forge
def test_patch_validation_replay_outcomes(staged):
    expect = {"unpatched": ("FAIL", "VIOLATION_PERSISTS"), "guard": ("PASS", "PREVENTED_BY_CHECK"),
              "silent_guard": ("PASS", "PREVENTED_BY_CHECK"), "zero_pending": ("UNKNOWN", "UNEXPECTED_REVERT"),
              "disabling": ("PASS", "PREVENTED_BY_CHECK"), "wrong_location": ("PASS", "PREVENTED_BY_CHECK"),
              "ctor_revert": ("UNKNOWN", "HARNESS_FAILURE")}
    for name, (status, outcome) in expect.items():
        rp = staged[name][0]
        assert (rp.status, rp.details["outcome"]) == (status, outcome), (name, rp.summary)
    g = staged["guard"][0].details
    assert g["first_revert"]["message"] == "not owner" and g["checks"]["harness_passed"] and g["checks"]["assumptions_hold"]
    z = staged["zero_pending"][0].details
    assert z["first_revert"]["index"] == 1 and z["first_revert"]["message"] == "not proposed"
    assert "deployment failed" in staged["ctor_revert"][0].details["reason"]


@requires_forge
def test_behaviour_probes_separate_legitimate_from_narrowing_patches(staged):
    st = {n: staged[n][1] for n in ("guard", "silent_guard", "disabling", "wrong_location", "zero_pending")}
    assert st["guard"].status == "PASS" and st["silent_guard"].status == "PASS"
    ob = st["guard"].details["obligations"]
    assert all(ob[k]["status"] == "PASS" for k in ("authorized_calls", "parameter_ranges", "state_updates",
                                                   "asset_consistency", "witness_variants"))
    assert "not functional equivalence" in st["guard"].summary
    # the disabling patch keeps the attack blocked but blocks the owner: its own new revert
    d = st["disabling"].details["obligations"]["authorized_calls"]
    assert st["disabling"].status == "FAIL" and d["status"] == "FAIL" and d["narrowed"][0]["by_patch_check"]
    # a guard in the wrong function breaks the authorized two-party hand-off (owner proposes X, X accepts)
    w = st["wrong_location"].details["obligations"]["authorized_calls"]
    assert st["wrong_location"].status == "FAIL" and "then that account calls acceptOwnership()" in w["summary"]
    # writing address(0) changes legitimate behaviour without a check of its own: flagged, not judged
    assert st["zero_pending"].status == "UNKNOWN"
    assert st["zero_pending"].details["obligations"]["state_updates"]["status"] == "UNKNOWN"


@requires_forge
def test_regression_test_judge_on_real_forge_output(staged):
    g = staged["guard"][2]._tests(staged["guard"][3])
    assert g.status == "PASS" and not g.details["missing"] and not g.details["unexplained"]
    assert g.details["returncode"] == 0 and len(g.details["results"]) == sum(len(v) for v in g.details["expected"].values())
    d = staged["disabling"][2]._tests(staged["disabling"][3])
    assert d.status == "FAIL" and "disabled" in d.summary
