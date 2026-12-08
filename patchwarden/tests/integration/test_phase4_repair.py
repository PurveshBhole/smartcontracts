"""Phase 4 end to end (real Slither, Halmos/Z3, Foundry, Anvil): discovery -> repair task -> localization -> patch
generation -> staged validation, on the authorized local OwnedVault example.

* scripted proposals: a candidate that disables functionality is rejected, the minimal guard is provisionally
  validated;
* the Ollama path against a MOCK server (the full client, structured output and CLI, with a fixed reply);
* a REAL Ollama server, only when ``patchwarden_OLLAMA_TEST_MODEL`` names an installed model (and
  ``patchwarden_OLLAMA_URL`` the server, default http://127.0.0.1:11434). Otherwise the test is skipped and the real
  integration is reported as untested -- never as passed.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.conftest import requires_full
from tests.mock_ollama import MockOllama

REPO = Path(__file__).resolve().parents[2]
CANDIDATE_MATCH = {"template": "authority_integrity", "variables": ["owner"]}
GUARD = {"requirement_id": "authority_integrity:owner", "summary": "owner-only proposals", "edits": [
    {"file": "Target.sol", "location_id": "L1", "anchor": {"contract": "OwnedVault", "function": "proposeOwner(address)"},
     "original": "        pendingOwner = next;",
     "replacement": '        require(msg.sender == owner, "not owner");\n        pendingOwner = next;',
     "explanation": "only the owner may propose a new owner"}]}


# the `owned_vault_task` fixture (discovery + repair task) is shared via tests/integration/conftest.py


@requires_full
def test_disabling_candidate_is_rejected_and_the_guard_is_provisionally_validated(owned_vault_task, cfg):
    from patchwarden.repair.loop import RepairBudget, RepairLoop
    from patchwarden.repair.patch import ScriptedPatchGenerator

    task, _, out = owned_vault_task
    assert task.eligibility.mode == "established" and "OwnedVault" in task.source_text
    gen = ScriptedPatchGenerator.from_file(REPO / "examples/phase4/scripts/owned-vault-disabling-then-correct.json")
    res = RepairLoop(cfg, task, gen, out / "runs", budget=RepairBudget(max_attempts=3)).run()
    a1, a2 = res["attempts"]
    assert a1["status"] == "rejected" and a1["stages"]["counterexample_replay"] == "PASS"  # it does block the attack
    assert a1["failed_stage"] == "regression_tests" and any("disabled" in f for f in a1["feedback"])
    assert a2["status"] == "provisionally_validated" and res["final_status"] == "provisionally_repaired"
    assert a2["stages"]["symbolic_recheck"] == "PASS" and a2["stages"]["functionality"] == "PASS"
    loc = res["localization"]["candidates"][0]
    assert (loc["function"], loc["class"]) == ("proposeOwner(address)", "missing_authorization_guard")
    assert res["provisional"] and "PROVISIONAL" in res["statement"]


@requires_full
def test_ollama_path_against_a_mock_server_through_the_cli(owned_vault_task, cfg, capsys):
    from patchwarden.cli import main
    from patchwarden.util.jsonio import read_json

    _, task_path, out = owned_vault_task
    bad_then_good = [{"content": "not json at all"}, {"content": json.dumps(GUARD)}]
    with MockOllama(chat_script=bad_then_good) as m:
        rc = main(["repair", "run", "--task", str(task_path), "--provider", "ollama", "--model", "mock-coder:1.5b",
                   "--base-url", m.base_url, "--non-interactive", "--max-attempts", "2", "--seed", "11",
                   "--output", str(out / "mock_runs")])
        assert rc == 0
        sent = m.chat_requests()
    assert sent[0]["options"]["seed"] == 11 and sent[0]["format"]["type"] == "object"
    assert "proposeOwner" in sent[0]["messages"][1]["content"]
    run_dir = next((out / "mock_runs").iterdir())
    res = read_json(run_dir / "repair_result.json")
    assert res["generator"]["model"] == "mock-coder:1.5b" and res["generator"]["digest"] == "a" * 64
    assert res["final_status"] == "provisionally_repaired" and res["attempts"][0]["usage"]["chat_calls"] == 2
    gen = read_json(run_dir / "attempts" / "01" / "generation.json")
    assert gen["records"][0]["error"] and gen["records"][1]["usage"]["prompt_tokens"] == 321


REAL_MODEL = os.environ.get("patchwarden_OLLAMA_TEST_MODEL")
REAL_URL = os.environ.get("patchwarden_OLLAMA_URL", "http://127.0.0.1:11434")


def _real_server_ready() -> bool:
    if not REAL_MODEL:
        return False
    from patchwarden.repair.llm import OllamaClient

    c = OllamaClient(REAL_URL, retries=0)
    return c.check()["reachable"] and c.find_model(REAL_MODEL) is not None


@requires_full
@pytest.mark.skipif(not _real_server_ready(), reason="no real Ollama server/model configured "
                    "(set patchwarden_OLLAMA_TEST_MODEL to an installed model, and patchwarden_OLLAMA_URL if not local): "
                    "the real-model integration is UNTESTED in this run")
def test_real_ollama_model_produces_validated_candidates(owned_vault_task, cfg):
    from patchwarden.repair.llm import OllamaSettings, establish_model
    from patchwarden.repair.loop import RepairBudget, RepairLoop
    from patchwarden.repair.patch import OllamaPatchGenerator

    task, _, out = owned_vault_task
    s = OllamaSettings(base_url=REAL_URL)
    sel = establish_model(s, REAL_MODEL, interactive=False)
    res = RepairLoop(cfg, task, OllamaPatchGenerator(s.client(), sel), out / "real_runs",
                     budget=RepairBudget(max_attempts=3, inference_s=1800)).run()
    # the outcome depends on the model; the pipeline must run, record the real model and validate what it produced
    assert res["generator"]["digest"] == sel.digest and res["final_status"] in (
        "provisionally_repaired", "inconclusive", "not_repaired")
    assert all(a["status"] in ("provisionally_validated", "inconclusive", "rejected", "duplicate", "generation_failed")
               for a in res["attempts"])
    assert sum(a["usage"]["chat_calls"] for a in res["attempts"]) >= 1
