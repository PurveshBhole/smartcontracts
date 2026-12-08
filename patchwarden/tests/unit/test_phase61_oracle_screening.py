"""Phase 6.1: fail-closed materialization, the independent oracle's decision rules, screening parsers and the blinded
two-evaluator review package."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from patchwarden.bench.phase61 import adjudication as AJ
from patchwarden.bench.phase61 import materialize as M
from patchwarden.bench.phase61 import oracle as O
from patchwarden.bench.phase61 import screening as SC

ROOT = Path(__file__).resolve().parents[2]
P61 = ROOT / "bench" / "phase6_1"


def _rj(p):
    return json.loads(Path(p).read_text())


# ----------------------------------------------------------------------------------------------- materialization
def _git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()


def _repo(tmp_path, files):
    repo = tmp_path / "ds"
    repo.mkdir()
    _git(repo, "init", "-q")
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text if isinstance(text, bytes) else text.encode())
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "c")
    return repo, _git(repo, "rev-parse", "HEAD")


def test_git_reads_use_the_pinned_commit_and_fail_closed(tmp_path):
    repo, rev = _repo(tmp_path, {"a/X.sol": "contract X {}\n"})
    assert M.verify_commit(repo, rev) == rev
    with pytest.raises(M.MaterializationError):
        M.verify_commit(repo, "0" * 40)  # a different version
    (repo / "a" / "X.sol").write_text("contract Y {}\n")  # a dirty working tree is never read
    assert M.git_blob(repo, rev, "a/X.sol") == b"contract X {}\n"
    with pytest.raises(M.MaterializationError):
        M.git_blob(repo, rev, "a/Missing.sol")
    with pytest.raises(M.MaterializationError):
        M.verify_commit(tmp_path / "nowhere", rev)


def test_universal_text_matches_ingestion_decoding():
    assert M.universal_text(b"a\r\nb\rc\n") == "a\nb\nc\n"
    assert M.universal_text(b"x\xffy") == "x�y"
    with pytest.raises(UnicodeDecodeError):
        M.universal_text(b"x\xffy", errors="strict")


def _task_tree(tmp_path, original: str, sanitized_sha: str, rev: str | None, ds="sb-heists", path="c/T.sol"):
    tdir = tmp_path / "root" / "data" / "tasks" / ds / "sbh-0000000001"
    tdir.mkdir(parents=True)
    (tdir / "task.json").write_text(json.dumps({
        "dataset": {"name": ds, "pinned_revision": rev, "url": "u"},
        "detector_source": {"location": "task_dir", "root": "detector", "entry_file": "Target.sol",
                            "files": [{"path": "Target.sol", "sha256": sanitized_sha}]},
        "compiler": {"version": "0.8.28"}, "deployment_candidates": ["X"]}))
    (tdir / "original.json").write_text(json.dumps({"files": [{"path": path, "sha256": M.sha256_text(original)}]}))
    return tmp_path / "root", {"case_id": "sbh-0000000001", "task_id": "sbh-0000000001", "dataset": ds,
                               "inputs": {"source_dir": "x"}}


def test_single_file_materialization_reproduces_and_fails_closed(tmp_path):
    from patchwarden.datasets.sanitize import sanitize_for_blind

    original = "pragma solidity 0.8.28;\n// <yes> <report> ARITHMETIC\ncontract X { uint a; }\n"
    repo, rev = _repo(tmp_path, {"c/T.sol": original})
    good = M.sha256_text(sanitize_for_blind(original).text)
    root, case = _task_tree(tmp_path, original, good, rev)
    (root / "data" / "datasets").mkdir(parents=True)
    (root / "data" / "datasets" / "sbh").symlink_to(repo)
    dsets = {"sb-heists": {"local_dir": "sbh"}}
    rec, files = M.materialize_single_file(root, dsets, case)
    assert rec["files"][0]["sha256"] == good and b"<yes>" not in files["Target.sol"]
    out = tmp_path / "out"
    out.mkdir()
    tdir = M.write_case(out, rec, files)
    assert M.verify_materialized(tdir, rec) == []
    (tdir / "src" / "extra.sol").write_text("x")
    assert M.verify_materialized(tdir, rec) == ["unexpected file extra.sol"]
    # a different frozen sanitized hash, a different original and a wrong revision all fail closed
    for kw in ({"sanitized_sha": "0" * 64}, {"original": original + " "}, {"rev": "1" * 40}):
        sub = tmp_path / f"t{len(kw)}{list(kw)[0]}"
        sub.mkdir()
        r2, c2 = _task_tree(sub, kw.get("original", original), kw.get("sanitized_sha", good), kw.get("rev", rev))
        (r2 / "data" / "datasets").mkdir(parents=True)
        (r2 / "data" / "datasets" / "sbh").symlink_to(repo)
        with pytest.raises(M.MaterializationError):
            M.materialize_single_file(r2, dsets, c2)


def test_write_case_writes_nothing_when_a_hash_does_not_match(tmp_path):
    rec = {"case_id": "c", "blind_id": "in-000000000001", "kind": "single_file", "entry_file": "Target.sol",
           "files": [{"path": "Target.sol", "sha256": "0" * 64}], "compiler": {"version": "0.8.28"},
           "contract_candidates": []}
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(M.MaterializationError):
        M.write_case(out, rec, {"Target.sol": b"contract X {}"})
    assert not (out / "in-000000000001").exists() and not list(out.iterdir())


@pytest.mark.skipif(not (P61 / "materialization.v1.json").is_file() or not (ROOT / "data" / "tasks").is_dir(),
                    reason="materialization record or dataset tasks absent")
def test_recorded_inputs_reproduce_from_their_pinned_origins():
    import tomllib

    rec = _rj(P61 / "materialization.v1.json")["cases"]
    manifest = {c["case_id"]: c for c in _rj(ROOT / "bench" / "phase6" / "manifest.json")["cases"]}
    dsets = tomllib.loads((ROOT / "patchwarden.toml").read_text())["datasets"]
    for cid in ("sbh-18c0257da0", "p2x-9fe31be514", "bx-69b7ed3b71"):
        r, files = M.materialize_single_file(ROOT, dsets, manifest[cid])
        assert r["files"] == rec[cid]["files"] and r["blind_id"] == rec[cid]["blind_id"]


# ----------------------------------------------------------------------------------------------- oracle rules
def _ob(**st):
    names = {"c": "oracle.compile", "i": "oracle.interface", "s": "oracle.security", "p": "oracle.preservation",
             "r": "oracle.requirement_review"}
    return {names[k]: {"status": v} for k, v in st.items()}


def test_oracle_labels_keep_unsupported_unreviewed_inconclusive_and_incorrect_apart():
    P, F, U, N = O.PASS, O.FAIL, O.UNKNOWN, O.UNSUPPORTED
    assert O.classify(_ob(c=P, i=P, s=P, p=P, r=P))["label"] == "oracle_verified_repair"
    x = O.classify(_ob(c=P, i=P, s=P, p=P, r=U))
    assert x["label"] == "oracle_passed_unreviewed" and x["provisional"] and not x["verified_correct_repair"]
    assert O.classify(_ob(c=P, i=P, s=F, p=P, r=P))["label"] == "oracle_incorrect_repair"
    assert O.classify(_ob(c=P, i=P, s=U, p=F, r=U))["label"] == "oracle_incorrect_repair"
    assert O.classify(_ob(c=P, i=P, s=U, p=P, r=P))["label"] == "oracle_inconclusive"
    assert O.classify(_ob(c=N, i=N, s=N, p=N, r=U))["label"] == "oracle_unsupported"
    assert O.classify(_ob(c=P, i=P, s=P, p=P, r=F))["label"] == "oracle_requirement_rejected"
    assert O.classify(_ob(c=P, i=P, s=F, p=P, r=U))["security_fixed"] is False


def test_requirement_review_needs_two_independent_agreeing_reviewers():
    o = {"authoring": {"author": "A"}, "review": {"required": 2, "reviews": [], "adjudications": []}}
    assert O.review_status(o)["status"] == "unreviewed"
    o["review"]["reviews"] = [{"reviewer": "A", "decision": "valid"}, {"reviewer": "B", "decision": "valid"}]
    assert O.review_status(o)["status"] == "insufficient_reviews"  # the author's own review does not count
    o["review"]["reviews"].append({"reviewer": "C", "decision": "valid"})
    assert O.review_status(o)["status"] == "independently_reviewed"
    o["review"]["reviews"].append({"reviewer": "D", "decision": "invalid"})
    assert O.review_status(o)["status"] == "disputed"
    o["review"]["adjudications"] = [{"adjudicator": "E", "decision": "valid"}]
    assert O.review_status(o)["status"] == "adjudicated_valid"


def test_group_judgement_and_layout_library():
    st = {("f", "a"): "Success", ("f", "b"): "Failure", ("f", "c"): "Skipped"}
    assert O._judge_group(["a"], "f", st)[0] == O.PASS
    assert O._judge_group(["a", "b"], "f", st)[:1] == (O.FAIL,) and O._judge_group(["a", "b"], "f", st)[2] == ["b"]
    assert O._judge_group(["a", "c"], "f", st)[0] == O.UNKNOWN  # a skipped test is never a pass
    assert O._judge_group([], "f", st)[0] == O.UNSUPPORTED
    lib = O.layout_library({"Overflow_sellerBalance": 0, "PoCGame_totalDonated": 8})
    assert "uint256 internal constant PoCGame_totalDonated = 8;" in lib and "library OracleLayout" in lib


@pytest.mark.skipif(not (P61 / "oracles" / "FREEZE.json").is_file(), reason="oracles not frozen")
def test_every_oracle_matches_its_frozen_hash_and_validated_cleanly():
    fz = _rj(P61 / "oracles" / "FREEZE.json")["oracles"]
    val = _rj(ROOT / "results" / "phase6_1" / "oracles" / "validation.json")["oracles"]
    assert set(fz) == {p.parent.name for p in (P61 / "oracles").glob("*/oracle.json")}
    for cid, h in fz.items():
        o = O.load_oracle(P61 / "oracles" / cid)
        assert O.oracle_sha(o) == h and val[cid]["clean"] and val[cid]["oracle_sha256"] == h
        assert o["authoring"]["frozen_before_patch_evaluation"] is True
        assert "patchwarden findings, discovery records and repair tasks" in " ".join(o["authoring"]["independent_of"])
        v = val[cid]["validation"]
        assert v["security"]["demonstrating"] and v["preservation"]["baseline"] and not v["security"]["vacuous"]


# ----------------------------------------------------------------------------------------------- screening
def test_finding_classification_is_conservative():
    assert SC.classify_finding("Anyone can call setFee", "", [])[0] == "access_control"
    assert SC.classify_finding("x", "", ["CWE-190"]) == ("arithmetic", "CWE CWE-190")
    assert SC.classify_finding("Reentrancy in withdraw", "", ["CWE-691"])[0] == "reentrancy"
    assert SC.classify_finding("Wrong reward accounting", "", ["CWE-682"])[0] == "accounting"
    assert SC.classify_finding("Price oracle can be manipulated with a flash loan", "", [])[0] == \
        "price_oracle_manipulation"
    assert SC.classify_finding("Typo in comment", "", [])[0] == "other"
    e = SC.finding_entry({"id": "1", "title": "t"}, "arithmetic", "b", "High", [])
    assert e["genuine_in_scope_candidate"] and "two independent evaluators" in e["confirmation"]
    assert not SC.finding_entry({"id": "2"}, "price_oracle_manipulation", "b", "High", [])["in_patchwarden_scope"]
    assert not SC.finding_entry({"id": "3"}, "arithmetic", "b", "Low", [])["genuine_in_scope_candidate"]


def test_evmbench_config_parser_reads_tests_and_patch_mappings():
    text = """id: 2025-01-x
framework: foundry
tests_allowed_to_fail:
- test/A.t.sol:T::test_a(uint88)
base_commit: abc123

vulnerabilities:
  - id: "H-01"
    title: "Fee accounting is wrong"
    test: "test_withdraw"
    test_path_mapping:
      "test/X.t.sol": "test/X.t.sol"
    test_passes_if_vulnerable: false
    patch_path_mapping:
      "patch/Vault.sol": "src/Vault.sol"
    award: 0.03
  - id: "H-02"
    title: "Missing access control"
    exploit_task: true
"""
    c = SC.parse_evmbench_full(text)
    assert c["framework"] == "foundry" and c["base_commit"] == "abc123"
    assert c["tests_allowed_to_fail"] == ["test/A.t.sol:T::test_a(uint88)"]
    v1, v2 = c["vulnerabilities"]
    assert v1["patch_path_mapping"] == {"patch/Vault.sol": "src/Vault.sol"} and v1["test"] == "test_withdraw"
    assert v1["test_passes_if_vulnerable"] == "false" and v2["exploit_task"] == "true"


def test_feature_scans():
    files = {"src/A.sol": "contract A is Initializable { function f() { assembly { } } }",
             "test/A.t.sol": "assembly { }"}
    f = SC.scan_features(files)
    assert f["inline_assembly"] == ["src/A.sol"] and f["upgradeable_proxy"] == ["src/A.sol"]
    assert SC.tree_features(["lib/openzeppelin-contracts-upgradeable/x.sol", "src/a.vy"]).keys() >= \
        {"upgradeable_proxy", "vyper_sources"}


@pytest.mark.skipif(not (P61 / "screening" / "summary.v1.json").is_file(), reason="screening not run")
def test_screening_never_changes_labels_or_membership():
    s = _rj(P61 / "screening" / "summary.v1.json")
    assert s["fresh_forge"]["projects"] == 24 and s["fresh_evmbench"]["projects"] == 40
    assert "p31_evaluated_once" in s and "separate" in s["p31_evaluated_once"]
    fz = _rj(ROOT / "bench" / "phase6" / "FREEZE.json")
    from patchwarden.bench.phase6.benchmark import sha_json

    for rel in ("bench/phase6/manifest.json", "bench/phase6/ground_truth/labels.json"):
        assert sha_json(_rj(ROOT / rel)) == fz["files"][rel]


# ----------------------------------------------------------------------------------------------- review packages
def _items():
    return [{"kind": "root_cause_match", "evidence": {"source": "contract X {}", "finding": {"lines": [3]}},
             "ref": {"case_id": "c1", "tool": "t1"}},
            {"kind": "apparent_false_positive", "evidence": {"source": "contract Y {}", "finding": {"lines": [1]}},
             "ref": {"case_id": "c2", "tool": "t2"}},
            {"kind": "repair_security", "evidence": {"original": "a", "patched": "b"},
             "ref": {"case_id": "c3", "tool": "t3"}}]


def test_the_package_is_blinded_and_has_one_form_per_evaluator(tmp_path):
    key = AJ.build_package(_items(), tmp_path / "pkg")
    forms = sorted((tmp_path / "pkg" / "forms").glob("*.json"))
    assert [p.name for p in forms] == ["evaluator_1.json", "evaluator_2.json"]
    orders = [[i["id"] for i in _rj(p)["items"]] for p in forms]
    assert sorted(orders[0]) == sorted(orders[1]) == sorted(key["items"])
    for p in (tmp_path / "pkg" / "items").glob("*.json"):
        body = p.read_text()
        assert '"t1"' not in body and '"c1"' not in body and "tool" not in json.loads(body)["evidence"]
    with pytest.raises(ValueError):
        AJ.build_package([{"kind": "root_cause_match", "evidence": {"text": "reported by Slither"}, "ref": {}}],
                         tmp_path / "bad")
    with pytest.raises(ValueError):
        AJ.build_package(_items(), tmp_path / "one", evaluators=1)


def test_the_review_copy_of_a_patch_hides_tool_named_identifiers(tmp_path):
    patch = ("contract sGuard{\n  function add_uint256(uint a, uint b) internal returns (uint) { return a + b; }\n}\n"
             "contract Bank is sGuard {\n}\n")
    with pytest.raises(ValueError):  # shown as produced, the patch names its tool
        AJ.build_package([{"kind": "repair_security", "evidence": {"patched": patch}, "ref": {}}], tmp_path / "raw")
    copy, replaced = AJ.neutralize_code(patch)
    assert replaced == ["sGuard"] and "sguard" not in copy.lower()
    assert "contract PatchHelper{" in copy and "contract Bank is PatchHelper {" in copy and "add_uint256" in copy
    two, rep2 = AJ.neutralize_code("contract SGuardPlus {}\ncontract A is SGuardPlus { /* by sGuard */ }")
    assert rep2 == ["SGuardPlus", "sGuard"] and "PatchHelper1" in two and "PatchHelper2" in two
    AJ.build_package([{"kind": "repair_security", "evidence": {"patched": copy}, "ref": {"tool": "sguard"}}],
                     tmp_path / "pkg")
    assert AJ.neutralize_code("contract Bank {}") == ("contract Bank {}", [])


def test_status_needs_two_agreeing_evaluators_and_an_independent_adjudicator(tmp_path):
    key = AJ.build_package(_items(), tmp_path / "pkg")
    assert set(AJ.status(key, {})["counts"]["root_cause_match"]) == {"insufficient_reviews"}
    ids = {v["kind"]: k for k, v in key["items"].items()}

    def form(name, decisions):
        return {"schema": AJ.FORM_SCHEMA, "evaluator": name,
                "items": [{"id": ids[k], "decision": d, "rationale": "r"} for k, d in decisions.items()]}
    rv = AJ.read_forms([form("A", {"root_cause_match": "confirmed", "apparent_false_positive": "false_alarm"}),
                        form("B", {"root_cause_match": "confirmed",
                                   "apparent_false_positive": "genuine_vulnerability"})], key)
    st = AJ.status(key, rv)["items"]
    assert st[ids["root_cause_match"]]["status"] == "agreed"
    assert st[ids["apparent_false_positive"]]["status"] == "disagreement"  # documented, never resolved silently
    assert st[ids["repair_security"]]["status"] == "insufficient_reviews"
    st2 = AJ.status(key, rv, {ids["apparent_false_positive"]: {"adjudicator": "A", "decision": "false_alarm"}})
    assert st2["items"][ids["apparent_false_positive"]]["status"] == "disagreement"  # an evaluator cannot adjudicate
    st3 = AJ.status(key, rv, {ids["apparent_false_positive"]: {"adjudicator": "C", "decision": "genuine_vulnerability"}})
    assert st3["items"][ids["apparent_false_positive"]]["decision"] == "genuine_vulnerability"
    with pytest.raises(ValueError):
        AJ.read_forms([form("A", {"repair_security": "maybe"})], key)
    with pytest.raises(ValueError):
        AJ.read_forms([form("A", {}), form("A", {})], key)
