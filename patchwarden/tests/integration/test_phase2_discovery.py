"""Phase 2 end-to-end tests on the real toolchain (slither, halmos+z3, forge, anvil) and the
controlled examples in examples/phase2 (blind mode; expectations are evaluation-side only)."""

from __future__ import annotations

from pathlib import Path

import pytest

from patchwarden.discovery.evaluate import evaluate_discovery
from patchwarden.discovery.prioritize import STRATEGIES
from patchwarden.discovery.run import apply_reviews, load_reviews, run_discovery
from patchwarden.util.jsonio import read_json
from tests.conftest import have_tools

REPO = Path(__file__).resolve().parent.parent.parent
REVIEWS = REPO / "examples" / "phase2" / "reviews.json"

pytestmark = pytest.mark.skipif(not have_tools("forge", "anvil", "halmos", "z3"),
                                reason="forge, anvil, halmos and z3 are required")


@pytest.fixture(scope="module")
def ingested(cfg):
    from patchwarden.datasets.registry import get_adapter

    get_adapter("phase2-examples", cfg).ingest(cfg.tasks_dir)  # pick up current annotations
    return True


@pytest.fixture(scope="module")
def runs(cfg, ingested, tmp_path_factory):
    out = {}
    for ex in ("airdrop-vulnerable", "airdrop-corrected", "check-in-registry", "settings",
               "staged-escrow-vulnerable", "staged-escrow-corrected", "round-game"):
        out[ex] = run_discovery(cfg, f"phase2-examples:{ex}", out_dir=tmp_path_factory.mktemp(ex))
    return out


def rec(d, template, **kw):
    hits = [r for r in d["records"] if r["template"] == template and all(r.get(k) == v for k, v in kw.items())]
    assert len(hits) == 1, (template, kw, [(r["template"], r["functions"]) for r in d["records"]])
    return hits[0]


def test_real_effects_and_sdg_resolve_enum_guards(runs):
    sdg = read_json(runs["staged-escrow-corrected"]["artifacts"]["sdg"])
    guards = [e for e in sdg["edges"] if e["kind"] == "guard_compares" and e["dst"] == "var:stage"]
    assert {(e["src"], e["other"]) for e in guards} == {("fn:lock()", "constant:0"), ("fn:settle()", "constant:1")}
    writes = {e["src"]: e["effects"][0]["value"] for e in sdg["edges"] if e["kind"] == "writes" and e["dst"] == "var:stage"}
    assert writes == {"fn:lock()": "constant:1", "fn:settle()": "constant:2"}
    assert any(e["kind"] == "enables" and e["src"] == "fn:lock()" and e["dst"] == "fn:settle()" for e in sdg["edges"])


def test_unchecked_marker_is_an_unresolved_hypothesis_not_a_vulnerability(runs):
    """Phase 2.1: claim() sets a marker no guard checks, so single use is unresolved: still verified,
    but its replay-confirmed violation is classified separately and never as a vulnerability."""
    r = rec(runs["airdrop-vulnerable"], "single_use", functions=["claim()"])
    assert r["candidate_status"] == "unresolved" and "never checked" in r["applicability_reason"]
    assert r["verification"]["status"] == "VIOLATED" and r["replay"]["status"] == "CONFIRMED"
    assert r["conclusion"] == "confirmed_violation_unresolved_hypothesis" and not r["accepted_as_security_finding"]
    w = r["witness"]
    assert w["sequence"] == ["claim()", "claim()"] and w["steps"][0]["caller"] == w["steps"][1]["caller"]
    assert runs["airdrop-vulnerable"]["summary"]["security_findings"] == []
    fixed = rec(runs["airdrop-corrected"], "single_use", functions=["claim()"])
    assert fixed["candidate_status"] == "proposed" and fixed["conclusion"] == "holds_within_bounds"


def test_negative_control_violation_is_never_a_security_finding(runs):
    d = runs["check-in-registry"]
    r = rec(d, "single_use", functions=["checkIn()"])
    assert r["conclusion"] == "confirmed_violation_unresolved_hypothesis"
    reviewed = apply_reviews(d, load_reviews(REVIEWS))
    r2 = rec(reviewed, "single_use", functions=["checkIn()"])
    assert r2["conclusion"] == "confirmed_violation_rejected_property" and not r2["accepted_as_security_finding"]


def test_validation_evidence_turns_the_same_violation_into_a_security_finding(runs):
    reviewed = apply_reviews(runs["airdrop-vulnerable"], load_reviews(REVIEWS))
    r = rec(reviewed, "single_use", functions=["claim()"])
    assert r["conclusion"] == "confirmed_security_finding" and r["accepted_as_security_finding"]
    assert r["provenance"]["validation_evidence"][0]["kind"] == "design_document"


def test_valid_workflow_restart_is_not_flagged(runs):
    d = runs["round-game"]
    term = rec(d, "terminal_absorbing", variables=["phase"])
    assert term["conclusion"] == "not_applicable" and "valid workflow restart" in term["rejection_reason"]
    st = rec(d, "step_transitions", variables=["phase"])
    assert [1, 0] in st["property"]["params"]["allowed"] and st["conclusion"] == "holds_within_bounds"
    # the stale Phase 2 review (no-restart property) must not attach to the restart-aware property
    assert rec(apply_reviews(d, load_reviews(REVIEWS)), "step_transitions", variables=["phase"]).get("review") is None


def test_applicability_rejections_are_recorded_with_reasons(runs):
    d = runs["settings"]
    toggle = rec(d, "idempotent", functions=["togglePause()"])
    assert toggle["conclusion"] == "not_applicable" and "flips" in toggle["rejection_reason"]
    assert toggle["verification"] is None and toggle["property"] is None
    assert rec(d, "single_use", functions=["ping()"])["conclusion"] == "not_applicable"
    assert rec(d, "idempotent", functions=["setFee(uint256)"])["conclusion"] == "holds_within_bounds"


def test_state_transition_defect_and_refined_proof_of_the_corrected_escrow(runs):
    v = rec(runs["staged-escrow-vulnerable"], "step_transitions", variables=["stage"])
    assert v["conclusion"] == "confirmed_violation_inferred_hypothesis"
    assert v["witness"]["sequence"] == ["settle()"]  # Open -> Settled in one transaction
    c = rec(runs["staged-escrow-corrected"], "step_transitions", variables=["stage"])
    assert c["conclusion"] == "holds_within_bounds"
    # settle() alone cannot run from the deployed state: Phase 1.1 says UNKNOWN, the Phase 2
    # per-function refinement (settle() succeeds after lock()) yields a non-vacuous bounded proof
    assert c["verification"]["status"] == "UNKNOWN" and c["verification"]["refined_status"] == "PROVED_BOUNDED"
    ref = c["verification"]["refinement"]
    assert ref["rule"] == "R1_vacuous_sequence_discharge" and ref["effective_depth"] == 2
    assert ref["reachability"]["sequences"]["settle()"]["reachability"] == "none"
    assert ref["reachability"]["per_function"]["settle()"]["via_sequence"] == "lock() -> settle()"


def test_evaluation_cells_never_count_inconclusive_as_negative(cfg, runs):
    cells = {}
    for ex, d in runs.items():
        ev = evaluate_discovery(cfg, d)
        assert all(ev["global_checks"].values()), ex
        for c in ev["cases"]:
            cells[c["annotation"]] = c
            if c["conclusion"] in ("inconclusive", "unconfirmed_counterexample", "not_checked"):
                assert c["cell"] == "unknown", c
    assert cells["staged-escrow-vulnerable:stages"]["cell"] == "TP"
    assert cells["staged-escrow-vulnerable:locked-terminal"]["cell"] == "FP"  # invalid hypothesis, missing guard
    assert cells["staged-escrow-corrected:stages"]["cell"] == "TN"
    assert cells["airdrop-vulnerable:once"]["cell"] == "unresolved"
    assert cells["check-in-registry:once"]["cell"] == "unresolved"
    assert cells["settings:toggle-idem"]["cell"] == "TN" and cells["settings:toggle-idem"]["outcome"] == "rejected"
    assert cells["round-game:closed-terminal"]["cell"] == "TN" and cells["round-game:transitions"]["cell"] == "TN"
    assert cells["airdrop-corrected:claim-idem"]["cell"] == "unknown"  # inconclusive, not a proved negative


def test_research_output_is_complete_and_blind(runs):
    d = runs["airdrop-vulnerable"]
    assert d["mode"] == "blind" and d["guidance_attached"] is False
    for key in ("sdg", "candidates", "ranking"):
        assert Path(d["artifacts"][key]).is_file()
    for r in d["records"]:
        for key in ("candidate_id", "family", "template", "applicability", "evidence", "assumptions", "property",
                    "verification", "replay", "provenance", "conclusion", "reason", "runtime", "rank"):
            assert key in r, key
        # all orders recorded, whatever ran (Phase 3 added cost_aware to the Phase 2 orders)
        assert set(r["rank"]) == {"semantic", "cost_aware", "baseline", "random"} == set(STRATEGIES)
    for key in ("seed", "time_limit_s", "rules_hash"):
        assert key in d, key
    text = Path(d["_path"]).read_text()
    assert "seeded" not in text and "expectations" not in text and "annotations" not in text  # no ground truth
