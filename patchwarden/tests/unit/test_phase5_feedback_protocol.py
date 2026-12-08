"""Phase 5, Tasks 5 and 6: structured verification feedback, the blinded adjudication protocol and scoring, and
the independence of the verifier from the patch generator."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from patchwarden.verification import feedback as FB
from patchwarden.verification import protocol as P
from tests.unit.phase4_fixtures import owned_vault_facts

OWNER = "0x00000000000000000000000000000000000de910"
ALICE = "0x00000000000000000000000000000000000a11ce"


def test_feedback_has_location_counterexample_differences_bounds_and_tool_status():
    obs = [{"id": "preservation.relational_symbolic", "category": "preservation", "status": "FAIL",
            "outcome": "DIFFERENCE_ON_LEGITIMATE_EXECUTION", "description": "relational equivalence",
            "bounds": {"relational_depth": 2}, "tool": {"name": "halmos+z3 (product program)"},
            "evidence": {"reason": "difference"},
            "counterexample": {"kind": "symbolic, confirmed concretely", "steps": [
                {"function": "proposeOwner(address)", "caller": OWNER, "args": [ALICE], "value": 0},
                {"function": "acceptOwnership()", "caller": ALICE, "args": [], "value": 0}]},
            "differences": [{"step": 1, "function": "acceptOwnership()", "aspect": "success", "original": True,
                             "patched": False}]},
           {"id": "security.main", "category": "security", "status": "PASS", "outcome": "VERIFIED_BOUNDED"},
           {"id": "hypothesis.alt.x", "category": "hypothesis", "status": "FAIL", "outcome": "VIOLATED"}]
    fb = FB.build(obs, owned_vault_facts(), owned_vault_facts(), "Target.sol", {"deployer": OWNER, "alice": ALICE})
    assert [f["obligation"] for f in fb] == ["preservation.relational_symbolic"]  # hypotheses and passes: no feedback
    f = fb[0]
    assert f["function"] == "acceptOwnership()" and f["location_patched"]["lines"] == [25, 29]
    assert f["counterexample"]["steps"][1]["caller"] == ALICE and f["bounds"] == {"relational_depth": 2}
    assert f["tool"]["name"].startswith("halmos")
    assert "deployer" in f["text"] and "alice" in f["text"] and "succeeds on the original but reverts" in f["text"]
    assert FB.as_prompt_items(fb) == [f["text"]]


def test_security_feedback_for_failed_and_unresolved_obligations():
    obs = [{"id": "security.main", "category": "security", "status": "FAIL", "outcome": "VIOLATED",
            "counterexample": {"steps": [{"function": "proposeOwner(address)", "caller": ALICE,
                                          "args": [{"name": "next", "value": ALICE}], "value": 0}]}},
           {"id": "security.alt.y", "category": "security", "status": "UNKNOWN", "outcome": "INCOMPLETE",
            "evidence": {"reason": "solver timeout"}}]
    fb = FB.build(obs, owned_vault_facts(), None, "Target.sol", {"alice": ALICE})
    assert "still violated" in fb[0]["text"] and "fresh counterexample" in fb[0]["text"]
    assert "inconclusive" in fb[1]["text"] and "solver timeout" in fb[1]["text"]


def _record(tmp: Path, name: str, provenance: str, label: str) -> Path:
    from patchwarden.verification.classify import assessment

    d = tmp / "records" / name
    d.mkdir(parents=True)
    (d / "patched_Target.sol").write_text(f"contract C {{ uint256 v = {len(name) + ord(name[-1])}; }}")
    (d / "original_Target.sol").write_text("contract C { }")
    rec = {"schema": "patchwarden.repair_verification/1",
           "candidate": {"id": name, "provenance": provenance, "patched_file": str(d / "patched_Target.sol")},
           "original": {"contract": "C", "source_file": str(d / "original_Target.sol")},
           "requirement_evidence": {"requirement": {"title": "t"}, "statements": ["only the owner"],
                                    "status": "independently_established"},
           "diff": {"unified_diff": "--- original\n+++ patched\n"},
           "classification": {"label": label, "accepted": label == "bounded_verified",
                              **assessment(label, "independently_established", False)},
           "obligations": [{"id": "security.main", "status": "PASS"}], "reviews": []}
    (d / "verification.json").write_text(json.dumps(rec))
    return d / "verification.json"


def test_blinded_export_hides_provenance_and_verdicts_and_reviews_merge_back(tmp_path):
    _record(tmp_path, "cand-a", "patchwarden:ollama:some-model", "bounded_verified")
    _record(tmp_path, "cand-b", "external:baseline-tool", "incorrect_repair")
    recs = P.load_records([tmp_path / "records"])
    with pytest.raises(ValueError):  # the key must never be inside the reviewers' package
        P.export_blinded(recs, tmp_path / "pkg", tmp_path / "pkg" / "key.json")
    out = P.export_blinded(recs, tmp_path / "pkg", tmp_path / "key.json", seed=3)
    assert out["items"] == 2 and len(out["review_forms"]) == 2
    pkg_text = "".join(p.read_text() for p in (tmp_path / "pkg").rglob("*") if p.is_file())
    for leak in ("patchwarden:ollama", "external:baseline", "some-model", "bounded_verified", "incorrect_repair", "cand-a"):
        assert leak not in pkg_text
    key = json.loads((tmp_path / "key.json").read_text())["key"]
    for slot, who in ((1, "reviewer-1"), (2, "reviewer-2")):
        form = json.loads(Path(out["review_forms"][slot - 1]).read_text())
        for d in form["decisions"]:
            d["decision"] = "correct" if key[d["blinded_id"]]["candidate_id"] == "cand-a" else "over_restrictive"
        form["reviewer"] = who
        (tmp_path / f"form{slot}.json").write_text(json.dumps(form))
        assert P.import_reviews(tmp_path / f"form{slot}.json", tmp_path / "key.json")["merged"] == 2
    recs = P.load_records([tmp_path / "records"])
    assert all(len(r["reviews"]) == 2 and r["reviews"][0]["blinded"] for r in recs)
    assert all(r["adjudication"]["status"] == "agreed" for r in recs)
    s = P.score(recs)
    assert s["automated_verification"]["external:baseline-tool"]["labels"] == {"incorrect_repair": 1}
    assert s["agreement_on_eligible_resolved"] == {"verified_correct": 1, "verified_not_correct": 0,
                                                   "not_verified_correct": 0, "not_verified_not_correct": 1, "n": 2,
                                                   "accuracy": 1.0}


FORBIDDEN = ("patchwarden.repair.patch", "patchwarden.repair.llm", "patchwarden.repair.localize", "patchwarden.repair.loop",
             "patchwarden.repair.apply", "patchwarden.repair.demo", "patchwarden.repair.ablation")


def test_the_verifier_never_imports_the_generator_the_localizer_or_the_loop():
    root = Path(__file__).resolve().parents[2] / "src" / "patchwarden" / "verification"
    for f in sorted(root.glob("*.py")):
        tree = ast.parse(f.read_text())
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            for m in mods:
                assert not any(m == x or m.startswith(x + ".") for x in FORBIDDEN), f"{f.name} imports {m}"
