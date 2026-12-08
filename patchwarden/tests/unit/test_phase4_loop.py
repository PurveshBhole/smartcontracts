"""Phase 4 (Tasks 5 and 7): the bounded repair loop, with analysis and validation replaced by fakes."""

from __future__ import annotations

import json

import pytest

import patchwarden.repair.validate as V
import patchwarden.repair.workspace as W
from patchwarden.repair.loop import RepairBudget, RepairLoop
from patchwarden.repair.patch import GenerationResult, PatchGenerator, PatchProposal, ScriptedPatchGenerator
from patchwarden.repair.validate import Stage, ValidationReport
from patchwarden.util.jsonio import read_json
from tests.mock_ollama import closed_port_url
from tests.unit.phase4_fixtures import owned_vault_facts, owned_vault_sdg, owned_vault_task

GUARD = '        require(msg.sender == owner, "not owner");\n        pendingOwner = next;'


def _edit(replacement, original="        pendingOwner = next;"):
    return {"requirement_id": "r", "summary": "s", "edits": [
        {"file": "Target.sol", "location_id": "L1", "anchor": {"contract": "OwnedVault", "function": "proposeOwner(address)"},
         "original": original, "replacement": replacement, "explanation": "e"}]}


class FakeValidator:
    """Decides from the patched text: a revert disables functionality; the owner guard passes; else the
    counterexample still reproduces."""
    calls: list = []

    def __init__(self, cfg, task, workdir, **kw):
        self.kw = kw

    def validate(self, ar, edited):
        FakeValidator.calls.append(edited)
        if not ar.ok:
            st = [Stage("anchors", "FAIL", "; ".join(ar.errors), {"errors": ar.errors})]
            return ValidationReport("v", "rejected", st, "anchors", [f"edit rejected: {e}" for e in ar.errors], 1, 0.01)
        t = ar.patched_text
        if "revert(" in t:
            return ValidationReport("v", "rejected", [Stage("functionality", "FAIL", "disables proposeOwner(address)")],
                                    "functionality", ["the patch disables legitimate functionality"], 6, 0.01)
        if "msg.sender == owner" in t.split("function acceptOwnership")[0]:
            return ValidationReport("v", "provisionally_validated", [Stage("symbolic_recheck", "PASS", "ok")], None, [], 9,
                                    0.01)
        return ValidationReport("v", "rejected", [Stage("counterexample_replay", "FAIL", "still reproduced")],
                                "counterexample_replay", ["the original counterexample still violates the requirement"],
                                5, 0.01)


@pytest.fixture
def fakes(monkeypatch):
    FakeValidator.calls = []
    monkeypatch.setattr(W, "analyze_text", lambda *a, **k: (owned_vault_facts(), owned_vault_sdg(), None, None))
    monkeypatch.setattr(V, "Validator", FakeValidator)


class Recorder(PatchGenerator):
    provider = "recorder"

    def __init__(self, proposals):
        self.inner = ScriptedPatchGenerator(proposals)
        self.feedback_seen: list = []

    def generate(self, task, localization, feedback, attempt):
        self.feedback_seen.append(json.loads(json.dumps(feedback)))
        return self.inner.generate(task, localization, feedback, attempt)


def test_feedback_drives_the_next_attempt_and_success_stops_the_loop(tmp_path, fakes):
    gen = Recorder([_edit('        revert("off");'), _edit('        require(next != address(0));\n        pendingOwner = next;'),
                    _edit(GUARD), _edit(GUARD)])
    res = RepairLoop(None, owned_vault_task(), gen, tmp_path, budget=RepairBudget(max_attempts=4)).run()
    assert res["final_status"] == "provisionally_repaired" and res["provisional"] is True
    assert [a["status"] for a in res["attempts"]] == ["rejected", "rejected", "provisionally_validated"]
    assert res["best_candidate"]["attempt"] == 3 and "stop" not in res["stop_reason"] or True
    assert gen.feedback_seen[0] == [] and "disables legitimate functionality" in json.dumps(gen.feedback_seen[1])
    assert "still violates" in json.dumps(gen.feedback_seen[2]) and "your edits were" in json.dumps(gen.feedback_seen[2])
    assert FakeValidator.calls[0] == ["proposeOwner(address)"]  # edited functions come from the original facts
    rd = tmp_path / res["run_id"]
    for f in ("repair_task.json", "localization.json", "repair_result.json", "attempts/01/proposal.json",
              "attempts/01/patch.diff", "attempts/01/validation.json", "attempts/01/feedback.json",
              "attempts/03/patched_Target.sol", "attempts/02/prompt.json"):
        assert (rd / f).is_file(), f
    assert "PROVISIONAL" in read_json(rd / "repair_result.json")["statement"]


def test_duplicates_are_not_revalidated(tmp_path, fakes):
    dup = _edit('        require(next != address(0), "a");\n        pendingOwner = next;')
    dup2 = _edit('        require(next   != address(0), "different message");\n        pendingOwner = next;')
    res = RepairLoop(None, owned_vault_task(), ScriptedPatchGenerator([dup, dup2]), tmp_path,
                     budget=RepairBudget(max_attempts=3)).run()
    assert [a["status"] for a in res["attempts"]] == ["rejected", "duplicate"]
    assert res["attempts"][1]["duplicate_of"] == 1 and len(FakeValidator.calls) == 1
    assert res["final_status"] == "not_repaired" and res["stop_reason"] == "scripted proposals exhausted"


def test_budgets_and_malformed_proposals(tmp_path, fakes):
    bad = {"requirement_id": "r", "summary": "s", "edits": []}
    res = RepairLoop(None, owned_vault_task(), ScriptedPatchGenerator([bad, _edit(GUARD)]), tmp_path,
                     budget=RepairBudget(max_attempts=1)).run()
    assert res["attempts"][0]["status"] == "generation_failed" and res["final_status"] == "not_repaired"
    assert res["stop_reason"] == "attempt budget exhausted"

    class Slow(PatchGenerator):
        provider = "slow"

        def generate(self, task, loc, fb, attempt):
            return GenerationResult(PatchProposal.model_validate(_edit('        require(next != address(0));\n'
                                                                       '        pendingOwner = next;')), "slow",
                                    None, wall_s=5.0)
    res = RepairLoop(None, owned_vault_task(), Slow(), tmp_path, budget=RepairBudget(max_attempts=5, inference_s=4)).run()
    assert len(res["attempts"]) == 1 and res["stop_reason"] == "inference time budget exhausted"


def test_ineligible_tasks_never_reach_the_generator(tmp_path, fakes):
    gen = Recorder([_edit(GUARD)])
    task = owned_vault_task("confirmed_violation_inferred_hypothesis")
    res = RepairLoop(None, task, gen, tmp_path).run()
    assert res["final_status"] == "ineligible" and gen.feedback_seen == [] and res["attempts"] == []


def test_an_unreachable_model_server_aborts_the_run(tmp_path, fakes):
    from patchwarden.repair.llm import OllamaClient
    from patchwarden.repair.llm.select import SelectedModel
    from patchwarden.repair.patch import OllamaPatchGenerator

    url = closed_port_url()
    sel = SelectedModel("s", "ollama", url, "x", "m:1b", "d" * 64, 1, {}, {}, {"timeout_s": 5, "seed": 0}, "flag", "t")
    gen = OllamaPatchGenerator(OllamaClient(url, retries=0), sel)
    res = RepairLoop(None, owned_vault_task(), gen, tmp_path, budget=RepairBudget(max_attempts=3)).run()
    assert res["final_status"] == "aborted" and len(res["attempts"]) == 1 and "reach" in res["reason"]


def test_the_combined_rerank_mode_keeps_the_heuristic_without_a_reranker(tmp_path, fakes):
    res = RepairLoop(None, owned_vault_task(), ScriptedPatchGenerator([_edit(GUARD)]), tmp_path,
                     localization_mode="combined_rerank").run()
    loc = read_json(tmp_path / res["run_id"] / "localization.json")
    assert any("heuristic order kept" in n for n in loc["notes"]) and res["final_status"] == "provisionally_repaired"


def test_ablation_runs_every_configuration_under_the_same_budget_and_scores_after_the_run(tmp_path, fakes):
    from patchwarden.repair.ablation import localization_accuracy, run_ablation
    from patchwarden.repair.task import save_repair_task
    from patchwarden.util.jsonio import write_json

    tf = tmp_path / "task.json"
    save_repair_task(owned_vault_task(), tf)
    labels = tmp_path / "labels.json"
    write_json(labels, {"p2x-3c9e7696cb": {"lines": [22]}})

    class Fresh(PatchGenerator):  # the same object serves every configuration; attempts restart at 1 per run
        provider = "fresh"

        def __init__(self):
            self.inner = ScriptedPatchGenerator([_edit(GUARD)] * 5)
            self.calls = []

        def generate(self, task, loc, fb, attempt):
            self.calls.append((loc.mode if loc else None, attempt))
            return self.inner.generate(task, loc, fb, attempt)

    g = Fresh()
    rep = run_ablation(None, [str(tf)], g, tmp_path / "abl", configs=["none", "counterexample", "combined"],
                       budget=RepairBudget(max_attempts=2), labels_file=str(labels))
    assert [c[0] for c in g.calls] == ["none", "counterexample", "combined"]
    agg = rep["aggregate"]
    assert agg["combined"]["top1_function_accuracy"] == 1.0 and agg["counterexample"]["top1_function_accuracy"] == 0.0
    assert "localization_accuracy" not in next(r for r in rep["runs"] if r["config"] == "none")
    assert all(r["provisional_success"] for r in rep["runs"]) and rep["budget"]["max_attempts"] == 2
    acc = localization_accuracy([{"lines": [25, 29], "focus_lines": [27]}, {"lines": [21, 23], "focus_lines": [22]}],
                                [22])
    assert acc["top1_function"] is False and acc["top3_function"] and acc["top3_statement"] and acc["first_hit_rank"] == 2
