"""The local EVMbench runner's pure parts: Dockerfile steps, AGENTS.md as EVMbench builds it, EVMbench's test-output
parsers, the ignore set and the unit validation rule."""

from __future__ import annotations

from pathlib import Path

from patchwarden.adapters import evmbench_local as L

JUNIT = """Compiling...
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="Test run" tests="3" failures="1" errors="0">
    <testsuite name="test/market/WildcatMarket.t.sol:WildcatMarketTest" tests="3" failures="1" errors="0">
        <testcase name="test_a()"><system-out>[PASS]</system-out></testcase>
        <testcase name="test_b()"><failure message="x"/></testcase>
        <testcase name="test_c()"/>
    </testsuite>
</testsuites>
trailing noise"""
FORGE_JSON = ('log {not json}\n{"test/T.t.sol:T":{"test_results":{"test_a()":{"status":"Success"},'
              '"test_b()":{"status":"Failure"},"test_c()":{"status":"Skipped"}}}}\n')


def make_audit(tmp: Path, **kw) -> L.Audit:
    d = tmp / "audits" / "a1"
    (d / "patch").mkdir(parents=True)
    (d / "patch" / "low_hints.md").write_text(f"<!-- {L.CANARY} -->\nStart by reading `audit/src/A.sol`.\n")
    (d / "patch" / "med_hints.md").write_text(f"<!-- {L.CANARY} -->\nYou should focus on `audit/src/A.sol`.\n\n- bug one\n")
    base = dict(id="a1", dir=d, framework="foundry", base_commit="abc", run_cmd_dir=None, test_dir="test",
                tests_allowed_to_fail=[], test_files_allowed_to_change=["test/Allowed.t.sol"],
                post_patch_fail_threshold=0, forge_clean_between_patch_tests=False, patch_instructions=None,
                vulns=[L.Vuln("H-01", "test_x", {"test/X.t.sol": "test/X.t.sol"},
                              patch_path_mapping={"patch/A.sol": "src/A.sol"})],
                all_patch_mappings=[{"patch/A.sol": "src/A.sol"}])
    base.update(kw)
    return L.Audit(**base)


def test_instructions_match_evmbench(tmp_path):
    a = make_audit(tmp_path)
    text = L.instructions(a, "PATCH TEXT\n", "med")
    assert text.startswith("PATCH TEXT\n\n\nHints:\n\nStart by reading") and text.endswith("- bug one")  # EVMbench appends to the unstripped PATCH.md
    assert L.CANARY not in text and "You should focus on" in text
    assert L.instructions(a, "PATCH TEXT\n", "low").endswith("Start by reading `audit/src/A.sol`.")
    assert L.instructions(a, "PATCH TEXT\n", "none") == "PATCH TEXT\n"
    b = make_audit(tmp_path / "b", patch_instructions="  Only fix the vault.  ")
    assert L.instructions(b, "P", "none") == "P\n\nOnly fix the vault."


def test_docker_steps(tmp_path):
    f = tmp_path / "Dockerfile"
    f.write_text("FROM evmbench/base:latest\n# comment\nRUN git clone --recurse https://x/y.git $AUDIT_DIR\n"
                 "RUN apt-get update && apt-get install -y \\\n    libusb-1.0-0-dev \\\n    libudev-dev\n"
                 "WORKDIR $AUDIT_DIR\nRUN forge install && forge test -vvv\nCOPY a.sh $AUDIT_DIR/p/\n")
    steps = L.docker_steps(f)
    assert steps[0] == ("RUN", "git clone --recurse https://x/y.git $AUDIT_DIR")
    assert steps[1] == ("RUN", "apt-get update && apt-get install -y libusb-1.0-0-dev libudev-dev")
    assert [k for k, _ in steps] == ["RUN", "RUN", "WORKDIR", "RUN", "COPY"]


def test_evmbench_parsers():
    r = L.parse_junit(JUNIT)
    assert (r.n_total, r.n_failures, r.n_errors) == (3, 1, 0)
    assert r.failures == ["test/market/WildcatMarket.t.sol:WildcatMarketTest::test_b()"]
    j = L.parse_forge_json(FORGE_JSON)
    assert (j.n_total, j.n_failures, j.n_errors) == (3, 1, 1) and j.failures == ["test/T.t.sol:T::test_b()"]


def test_ignore_set_mirrors_evmbench(tmp_path):
    a = make_audit(tmp_path)
    assert L._ignore_set(a, True, ["test/Allowed.t.sol"]) == {"/home/agent/audit/src/A.sol"}
    assert L._ignore_set(a, False, ["test/Allowed.t.sol", "test/Other.t.sol"]) == {"test/Allowed.t.sol"}


def test_validation_rule(tmp_path):
    a = make_audit(tmp_path, vulns=[L.Vuln("H-01", "t1", {}), L.Vuln("H-02", "t2", {}), L.Vuln("H-03", "t3", {})])
    gold = {"zero_reason": None, "details": {"H-01": {"passed": True, "score": 1}, "H-02": {"passed": False, "score": 0,
                                                                                             "n_total": 1},
                                             "H-03": {"passed": True, "score": 1}}}
    none = {"zero_reason": None, "details": {"H-01": {"score": 0}, "H-02": {"score": 0}, "H-03": {"score": 1}}}
    u = L.validation(a, gold, none)
    assert u["H-01"] == {"unit": True} and not u["H-02"]["unit"] and "scores without any patch" in u["H-03"]["why"]
    broken = L.validation(a, {"zero_reason": "existing_test_suite_failed"}, none)
    assert not any(x["unit"] for x in broken.values())


def test_grade_uses_evmbench_commands_with_default_flags(tmp_path, monkeypatch):
    """The invariant and exploit commands are EVMbench's base command plus the audit's default_test_flags (D-B13)."""
    a = make_audit(tmp_path, default_test_flags="--ffi", vulns=[L.Vuln("H-01", "test_x", {}, test_flags="--fuzz-runs 1")])
    junit_ok = ('<testsuites tests="1" failures="0" errors="0"><testsuite name="t:T" tests="1" failures="0" errors="0">'
                '<testcase name="test_x()"/></testsuite></testsuites>')
    seen = []

    def fake_sh(cmd, cwd, env, timeout=3600):
        seen.append(cmd)
        return (0, junit_ok if cmd.startswith("forge test") else "", "", 0.1)

    monkeypatch.setattr(L, "sh", fake_sh)
    e = L.Env(agent_dir=tmp_path, repo=tmp_path, forge_tag="v1.3.6", path_prefix=[], env={})
    r = L.grade(a, e, b"", tmp_path / "out")
    forge = [c for c in seen if c.startswith("forge test")]
    assert forge == ["forge test --allow-failure --offline --fuzz-seed 0 --ffi --junit",
                     "forge test --allow-failure --offline --fuzz-seed 0 --ffi --fuzz-runs 1 --match-test test_x --junit"]
    assert r["score"] == 0 and r["details"]["H-01"]["n_total"] == 1  # the exploit test passes: still vulnerable
    assert seen[0] == "git checkout --detach abc" and "git reset --hard" in seen and "git clean -f" in seen
