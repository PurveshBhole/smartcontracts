"""Phase 5, Task 5: the repair loop with the independent verifier (fakes for analysis, validation and the verifier).

The verifier is a callable that receives ONLY the patched source text (and a label); its classification decides
acceptance, and its structured feedback reaches the SAME generator's next prompt."""

from __future__ import annotations

import pytest

import patchwarden.repair.validate as V
import patchwarden.repair.workspace as W
from patchwarden.repair.loop import RepairBudget, RepairLoop
from patchwarden.repair.patch import ScriptedPatchGenerator
from patchwarden.util.jsonio import read_json
from tests.unit.phase4_fixtures import owned_vault_facts, owned_vault_sdg, owned_vault_task
from tests.unit.test_phase4_loop import GUARD, FakeValidator, _edit

UNRELATED = '        require(msg.sender == owner, "not owner");\n        feeBps = 0;\n        pendingOwner = next;'


@pytest.fixture
def fakes(monkeypatch):
    FakeValidator.calls = []
    monkeypatch.setattr(W, "analyze_text", lambda *a, **k: (owned_vault_facts(), owned_vault_sdg(), None, None))
    monkeypatch.setattr(V, "Validator", FakeValidator)


class FakeVerifier:
    def __init__(self):
        self.seen = []

    def __call__(self, patched_text: str, label: str) -> dict:
        self.seen.append((patched_text, label))
        bad = "feeBps = 0;" in patched_text
        fb = [{"obligation": "preservation.relational_symbolic", "category": "preservation", "status": "FAIL",
               "text": "legitimate behaviour changed in proposeOwner(address) (lines 21-23): step 1 leaves different "
                       "storage: feeBps original=500 patched=0"}] if bad else []
        return {"classification": {"label": "incorrect_repair" if bad else "bounded_verified", "accepted": not bad,
                                   "reason": "x"},
                "obligations": [{"id": "preservation.relational_symbolic", "status": "FAIL" if bad else "PASS"}],
                "feedback": fb, "_path": f"/records/{len(self.seen)}.json"}


def test_the_verifier_decides_acceptance_and_its_feedback_reaches_the_next_prompt(tmp_path, fakes):
    ver = FakeVerifier()
    gen = ScriptedPatchGenerator([_edit(UNRELATED), _edit(GUARD)])
    res = RepairLoop(None, owned_vault_task(), gen, tmp_path, budget=RepairBudget(max_attempts=3), verifier=ver).run()
    a1, a2 = res["attempts"]
    # the Phase 4.1 (fake) validator accepts attempt 1; the independent verifier rejects it
    assert a1["status"] == "provisionally_validated" and a1["classification"] == "incorrect_repair"
    assert a1["verification"]["accepted"] is False and a1["verification"]["failed"] == ["preservation.relational_symbolic"]
    assert a2["classification"] == "bounded_verified" and a2["verification"]["accepted"] is True
    assert res["final_classification"] == "bounded_verified" and "independent verifier accepted" in res["stop_reason"]
    # the verifier saw only patched source text, never a proposal object
    assert all(isinstance(t, str) and "contract OwnedVault" in t for t, _ in ver.seen) and len(ver.seen) == 2
    prompt2 = read_json(tmp_path / res["run_id"] / "attempts" / "02" / "prompt.json")
    user = next(m["content"] for m in prompt2["messages"] if m["role"] == "user")
    assert "legitimate behaviour changed in proposeOwner(address)" in user and "feeBps original=500" in user
    fb1 = read_json(tmp_path / res["run_id"] / "attempts" / "01" / "feedback.json")
    assert fb1["verification_feedback"][0]["obligation"] == "preservation.relational_symbolic"


def test_without_a_verifier_the_phase41_behaviour_is_kept_but_labelled(tmp_path, fakes):
    res = RepairLoop(None, owned_vault_task(), ScriptedPatchGenerator([_edit(GUARD)]), tmp_path).run()
    assert res["final_status"] == "provisionally_repaired"  # Phase 4.1 status preserved
    assert res["final_classification"] in ("security_passed_preservation_unassessed",
                                           "security_passed_partial_preservation", "bounded_verified",
                                           "inconclusive_repair")
    assert res["attempts"][0]["classification"] == res["final_classification"]
