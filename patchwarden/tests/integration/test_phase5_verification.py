"""Phase 5 with real tools (Slither, Halmos/Z3, Foundry) on the authorized OwnedVault example: the independent
verifier on a correct repair, an over-restrictive repair, an ineffective repair and with preservation not run, and
the ``repair verify`` CLI."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import requires_full

REPO = Path(__file__).resolve().parents[2]
GUARD = ("        pendingOwner = next;", '        require(msg.sender == owner, "not owner");\n        pendingOwner = next;')


@pytest.fixture(scope="module")
def verified(owned_vault_task, cfg, tmp_path_factory):
    from patchwarden.verification.verifier import IndependentVerifier, VerifierOptions

    task, task_path, _ = owned_vault_task
    out = tmp_path_factory.mktemp("p5")
    src = task.source_text
    cands = {"reference": (REPO / "examples/phase2/OwnedVaultCorrected.sol").read_text(),
             "disabling": src.replace(GUARD[0], '        revert("ownership proposals are disabled");', 1),
             "noop": src.replace(GUARD[0], "        // TODO: check the caller\n" + GUARD[0], 1)}
    res = {}
    for name, text in cands.items():
        res[name] = IndependentVerifier(cfg, task, out / "v", VerifierOptions()).verify(text, provenance=name)
    res["guard_no_preservation"] = IndependentVerifier(cfg, task, out / "v2", VerifierOptions(preservation=False)) \
        .verify(src.replace(*GUARD, 1), provenance="minimal")
    # Phase 5 finalization, Task 1: the relational enumeration capped below the 12 required sequences
    res["guard_truncated"] = IndependentVerifier(cfg, task, out / "v3", VerifierOptions(relational_max_sequences=5)) \
        .verify(src.replace(*GUARD, 1), provenance="minimal")
    return res, task_path, out


def _ob(rec, oid):
    return next(o for o in rec["obligations"] if o["id"] == oid)


@requires_full
def test_a_correct_repair_satisfies_every_configured_bounded_obligation(verified):
    rec = verified[0]["reference"]
    assert rec["classification"]["label"] == "bounded_verified", rec["classification"]
    assert _ob(rec, "security.main")["outcome"] in ("VERIFIED_BOUNDED", "VERIFIED_COMPLETE_WITHIN_DEPTH")
    assert _ob(rec, "preservation.relational_symbolic")["status"] == "PASS"
    assert _ob(rec, "preservation.relational_coverage")["evidence"]["not_exercised"] == []
    assert _ob(rec, "preservation.regression_tests")["status"] == "PASS"
    assert rec["toolchain"]["rules_hash"] == "f0acc0e40298cddf" and rec["original"]["sha256"]
    assert rec["requirement_evidence"]["status"] == "independently_established"
    assert not (Path(rec["_path"]).parent / "workspaces").exists()  # derived workspaces are removed
    # Phase 5 finalization: complete enumeration, full model coverage, strict test acceptance, separate fields
    enum = _ob(rec, "preservation.relational_symbolic")["evidence"]["enumeration"]
    assert enum["complete"] and enum["required"] == enum["explored"] == 12 and enum["omitted"] == 0
    assert _ob(rec, "preservation.model_coverage")["status"] == "PASS"
    tests = _ob(rec, "preservation.regression_tests")
    assert tests["tool"]["original_returncode"] == 0 and tests["tool"]["patched_returncode"] == 0
    assert tests["tool"]["patched_timed_out"] is False
    c = rec["classification"]
    assert c["acceptance"] == "verified" and c["correct_repair_evaluation"]["verified_correct_repair"]
    assert c["requirement_validation"]["status"] == "independently_established" and not c["research_only"]
    assert _ob(rec, "preservation.differential")["evidence"]["forge"]["valid"] is True


@requires_full
def test_an_over_restrictive_repair_is_incorrect_even_though_the_attack_now_reverts(verified):
    rec = verified[0]["disabling"]
    c = rec["classification"]
    assert c["label"] == "incorrect_repair"
    rel = _ob(rec, "preservation.relational_symbolic")
    assert rel["status"] == "FAIL" and rel["counterexample"]["kind"].startswith("symbolic, confirmed concretely")
    assert any(d["aspect"] == "success" and d["original"] is True and d["patched"] is False for d in rel["differences"])
    # the security obligation is NOT a proof: the function can no longer succeed for anyone (vacuity)
    assert _ob(rec, "security.main")["status"] != "PASS"
    fb = [f for f in rec["feedback"] if f["obligation"] == "preservation.relational_symbolic"][0]
    assert fb["function"] == "proposeOwner(address)" and fb["location_patched"]["lines"] and fb["counterexample"]


@requires_full
def test_an_ineffective_repair_gets_a_fresh_confirmed_counterexample(verified):
    rec = verified[0]["noop"]
    main = _ob(rec, "security.main")
    assert rec["classification"]["label"] == "incorrect_repair" and main["outcome"] == "VIOLATED"
    cex = main["counterexample"]
    assert cex["kind"].startswith("symbolic counterexample (fresh")
    assert cex["confirmed_on_patched"]["status"] == "CONFIRMED"
    assert any(f["obligation"] == "security.main" and "still violated" in f["text"] for f in rec["feedback"])


@requires_full
def test_regression_phase41_label_limitation_on_real_tools(verified):
    rec = verified[0]["guard_no_preservation"]
    assert rec["classification"]["label"] == "security_passed_preservation_unassessed"
    assert _ob(rec, "security.main")["status"] == "PASS"
    assert all(o["status"] == "NOT_RUN" for o in rec["obligations"] if o["category"] == "preservation")
    assert any(o["category"] == "regression" and o["status"] == "PASS" for o in rec["obligations"])  # not evidence


@requires_full
def test_repair_verify_cli(verified, cfg, capsys):
    from patchwarden.cli import main

    _, task_path, out = verified
    patched = out / "Target_reference.sol"
    patched.write_text((REPO / "examples/phase2/OwnedVaultCorrected.sol").read_text())
    rc = main(["repair", "verify", "--task", str(task_path), "--patched", str(patched), "--provenance", "reference",
               "--output", str(out / "cli"), "--no-symbolic-relational", "--concrete-cases", "40"])
    text = capsys.readouterr().out
    assert rc == 0 and "verification cand-" in text and "preservation.relational_symbolic" in text
    # symbolic relational checking disabled: never reported as successful preservation of that obligation
    assert "NOT_RUN     preservation.relational_symbolic" in text


@requires_full
def test_regression_truncated_relational_enumeration_on_real_tools(verified):
    """Phase 5 finalization, Task 1, with real tools: the correct guard, but only 5 of the 12 required relational
    sequences are checked. Every checked sequence is equivalent, yet the candidate is not bounded_verified."""
    rec = verified[0]["guard_truncated"]
    rel = _ob(rec, "preservation.relational_symbolic")
    enum = rel["evidence"]["enumeration"]
    assert (enum["required"], enum["explored"], enum["omitted"]) == (12, 5, 7)
    assert rel["status"] == "UNKNOWN" and rel["outcome"] == "INCOMPLETE"
    assert "enumeration_truncated" in rel["evidence"]["verdict_reason_codes"]
    assert all(s["status"] == "EQUIVALENT" for s in rel["evidence"]["sequences"])
    assert rec["classification"]["label"] == "security_passed_partial_preservation"
    assert not rec["classification"]["accepted"]
