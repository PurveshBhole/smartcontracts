"""patchwarden v2 repair pilot runner (20 sb-heists cases; see bench/pilot_v2/preregistration.json).

    python scripts/pilot_v2_run.py check-setup               # is everything installed? (prints how to fix)
    python scripts/pilot_v2_run.py sanity                    # grader clone: the exploits work on the originals
    python scripts/pilot_v2_run.py sguard                    # sGuard+ on every case (no model)
    python scripts/pilot_v2_run.py validate-grader --kth-csv FILE   # our sGuard+ grades vs KTH's published ones
    python scripts/pilot_v2_run.py addendum                  # record the protocol details (before any model run)
    python scripts/pilot_v2_run.py addendum-rev3             # record revision 3 (exploratory) before its run
    python scripts/pilot_v2_run.py model-check               # is the pre-registered model reachable?
    python scripts/pilot_v2_run.py arm --arm control_direct  # run a model-based arm (patchwarden_v2, control_direct,
                                                             # control_compiler) on every case not yet run
    python scripts/pilot_v2_run.py grade --arm sguard_plus   # grade an arm's patches with the sb-heists evaluator
    python scripts/pilot_v2_run.py grade-candidates --arm patchwarden_v2   # exploratory: grade every gated candidate
    python scripts/pilot_v2_run.py report                    # results, secondary measures, decision rule
    python scripts/pilot_v2_run.py status                    # what exists per arm

Every stage takes --set hard for the 16 hard cases (bench/pilot_v2/hard/, results/pilot_v2_hard/); their
pre-registration is written with `--set hard prereg-hard` before any run on them.

Patches go to results/pilot_v2/patches/<arm>/<case>.sol, run records to results/pilot_v2/runs/<arm>/<case>.json,
grades to results/pilot_v2/grades/<arm>/<case>.json. The grader (a separate sb-heists clone and its evaluator venv)
is never visible to an arm.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.pilot_v2 import arms as A  # noqa: E402
from patchwarden.pilot_v2 import prompts as PR  # noqa: E402
from patchwarden.pilot_v2.cases import load_cases  # noqa: E402
from patchwarden.pilot_v2.grade import grade  # noqa: E402
from patchwarden.pilot_v2.model import Budget, CloudModel, InfrastructureError  # noqa: E402

OUT = ROOT / "results" / "pilot_v2"
SCRATCH = Path(os.environ.get("patchwarden_PILOT_SCRATCH", "/tmp/patchwarden-pilot"))
GRADER = SCRATCH / "sb-heists"
EVALENV = SCRATCH / "evalenv" / "bin" / "python"
SGUARD_IMAGE = "patchwarden/sguardplus:e2311934"
SGUARD_MODEL = Path(os.environ.get("patchwarden_P6_TOOLS", "/tmp/patchwarden-tools")) / "sguardplus" / "word2vec.model"
PREREG = ROOT / "bench" / "pilot_v2" / "preregistration.json"
ADDENDUM = ROOT / "bench" / "pilot_v2" / "protocol_addendum.json"
ADDENDUM_REV3 = ROOT / "bench" / "pilot_v2" / "protocol_addendum_rev3.json"
MODEL_ARMS = tuple(A.ARMS)
INFRA_BACKOFF_S = (60, 180, 600)
CASES_FILE = ROOT / "bench" / "pilot_v2" / "cases.json"
SET = "pilot"


def configure(case_set: str) -> None:
    """--set hard: the 16 hard cases (bench/pilot_v2/hard/), results in results/pilot_v2_hard/."""
    global SET, OUT, PREREG, CASES_FILE
    SET = case_set
    if case_set == "hard":
        OUT = ROOT / "results" / "pilot_v2_hard"
        PREREG = ROOT / "bench" / "pilot_v2" / "hard" / "preregistration.json"
        CASES_FILE = ROOT / "bench" / "pilot_v2" / "hard" / "cases.json"
REV = "ac0fbc21196e98f5f074a646e23b6d159a7451e3"
SOLC_SHA256 = {  # official linux-amd64 builds from binaries.soliditylang.org
    "0.4.24": "665675b9e0431c2572d59d6a7112afbdc752732ea0ce9aecf1a1855f28e02a09",
    "0.4.25": "c9b268750506b88fe71371100050e9dd1e7edcf8f69da34d1cd09557ecb24580",
    "0.5.0": "c1bb15b520f5076aebd7aa9ef4ce5fa245b6f210a91cbd2064b9e383e6510e08",
    "0.8.28": "9a0fb7e0db2c0641dbae1c5cc645dc686820c83af516226abb1c0a2f76636f25",
    "0.8.33": "1274e5c4621ae478090c5a1f48466fd3c5f658ed9e14b15a0b213dc806215468"}
WORD2VEC_SHA256 = "3392febd4ba08c993c16631996147156d2104aa62961c83985e4b17e80987c0c"


def utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1) + "\n")


def _sha256(path: Path) -> str:
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cmd_check_setup(a) -> int:
    """Checks every prerequisite of the pilot and says how to fix what is missing. Changes nothing."""
    import platform
    from patchwarden.pilot_v2.model import API_KEY_ENV, auth_mode
    from patchwarden.pilot_v2.toolchain import SVM, FORGE_STD, ForgeProject, assert_selectors, forge_bin, solc_bin
    results = []

    def check(name, ok, detail="", fix="", warn=False):
        results.append((name, "OK" if ok else ("WARN" if warn else "FAIL"), detail, fix))

    def run(cmd, **kw):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=kw.pop("timeout", 60), **kw)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return subprocess.CompletedProcess(cmd, 127, "", str(exc))

    check("python >= 3.11", sys.version_info >= (3, 11), platform.python_version(), "use Python 3.11 or newer")
    try:
        from Crypto.Hash import keccak  # noqa: F401
        check("python packages (pip install -e .)", True, "pycryptodome present")
    except ImportError:
        check("python packages (pip install -e .)", False, "pycryptodome missing",
              "activate the project venv and run: pip install -e '.[dev]'")
    p = run([forge_bin(), "--version"])
    ver = (p.stdout or "").splitlines()[0] if p.returncode == 0 and p.stdout else ""
    check("forge (Foundry)", p.returncode == 0, ver or p.stderr[-200:], "install Foundry 1.5.1 (see the runbook)")
    if ver:
        check("forge version 1.5.1", "1.5.1" in ver, ver, "results were produced with Foundry 1.5.1", warn=True)
    for v in ("0.4.24", "0.4.25", "0.5.0"):
        b = solc_bin(v)
        ok = b.is_file() and run([str(b), "--version"]).returncode == 0
        check(f"solc {v} in {SVM}", ok, str(b), f"download solc {v} into {b} (see the runbook)")
        if ok and v in SOLC_SHA256:
            check(f"solc {v} checksum", _sha256(b) == SOLC_SHA256[v], "", "re-download the official binary", warn=True)
    v08 = sorted(d.name for d in SVM.glob("0.8.*") if (d / f"solc-{d.name}").is_file()) if SVM.is_dir() else []
    check("solc 0.8.x (>= 0.8.13) for the property tests", any(tuple(map(int, x.split(".")))[2] >= 13 for x in v08),
          ", ".join(v08) or "none", "download solc 0.8.33 (or 0.8.28) into the svm directory")
    check("forge-std v1.11.0 (vendor/forge-std)", (FORGE_STD / "src" / "Test.sol").is_file()
          and len(assert_selectors()) == 116, f"{len(assert_selectors()) if (FORGE_STD / 'src' / 'Vm.sol').is_file() else 0} assert selectors",
          "git clone --branch v1.11.0 https://github.com/foundry-rs/forge-std vendor/forge-std")
    sb = ROOT / "data" / "datasets" / "sb-heists"
    has_rev = run(["git", "-C", str(sb), "cat-file", "-e", f"{REV}^{{commit}}"]).returncode == 0
    check("sb-heists dataset clone (case inputs)", has_rev, str(sb),
          f"git clone https://github.com/ASSERT-KTH/sb-heists {sb} && git -C {sb} checkout {REV}")
    if has_rev:
        try:
            n = len(load_cases(CASES_FILE))
            check("20 pilot contracts match their pre-registered hashes", n == 20, f"{n} cases")
        except Exception as exc:  # noqa: BLE001
            check("20 pilot contracts match their pre-registered hashes", False, str(exc)[:200])
    head = run(["git", "-C", str(GRADER), "rev-parse", "HEAD"]).stdout.strip()
    check("grader clone (separate) at the pinned revision", head == REV, f"{GRADER} @ {head[:12] or 'missing'}",
          f"git clone https://github.com/ASSERT-KTH/sb-heists {GRADER} && git -C {GRADER} checkout {REV}")
    hh = GRADER / "smartbugs-curated" / "0.4.x" / "node_modules" / ".bin" / "hardhat"
    check("grader Hardhat dependencies (npm ci)", hh.exists(), str(hh),
          f"cd {GRADER}/smartbugs-curated/0.4.x && npm ci --no-audit --no-fund   (do not use --omit=optional)")
    node = run(["node", "--version"]).stdout.strip()
    check("node >= 18", node.startswith("v") and int(node[1:].split(".")[0]) >= 18 if node else False, node or "missing",
          "install Node.js 22 LTS")
    check("grader evaluator venv", EVALENV.is_file() and run([str(EVALENV), "-c", "import sys"]).returncode == 0,
          str(EVALENV), f"python3 -m venv {EVALENV.parent.parent} && {EVALENV.parent}/pip install -e "
          f"'{GRADER}/evaluator[dev]'")
    di = run(["docker", "image", "inspect", SGUARD_IMAGE, "--format", "{{.Id}}"])
    daemon_down = "Cannot connect to the Docker daemon" in (di.stderr or "") or di.returncode == 127
    check("sGuard+ Docker image (only for the sGuard+ arm)", di.returncode == 0 and bool(di.stdout.strip()),
          SGUARD_IMAGE + (" (Docker is not running or not installed)" if daemon_down else ""),
          "start Docker" if daemon_down else "build it from bench/phase6/docker/sguardplus/Dockerfile (see the runbook)",
          warn=True)
    check("sGuard+ word2vec model", SGUARD_MODEL.is_file() and _sha256(SGUARD_MODEL) == WORD2VEC_SHA256,
          str(SGUARD_MODEL), "download it (see the runbook) to $patchwarden_P6_TOOLS/sguardplus/word2vec.model", warn=True)
    check("pre-registration, cases and protocol addendum", PREREG.is_file() and CASES_FILE.is_file()
          and ADDENDUM.is_file(), "bench/pilot_v2/")
    if ADDENDUM.is_file():
        check("prompts unchanged since the addendum",
              json.loads(ADDENDUM.read_text())["prompts"]["fingerprint"] == PR.fingerprint(), PR.fingerprint()[:16],
              "src/patchwarden/pilot_v2/prompts.py was edited after the protocol was fixed: restore it")
    check(f"model credential ({API_KEY_ENV})", bool(os.environ.get(API_KEY_ENV, "").strip()), auth_mode(),
          f"export {API_KEY_ENV}=<your Ollama Cloud key> (not needed where a proxy injects it)", warn=True)
    try:
        from patchwarden.pilot_v2.cases import load_cases as _lc
        case = next(c for c in _lc() if c.key == "reentrancy__etherstore")
        work = SCRATCH / "check_setup_forge"
        shutil.rmtree(work, ignore_errors=True)
        fr = ForgeProject(work, case.file_name).run(
            case.source, 'pragma solidity ^0.8.13;\nimport "forge-std/Test.sol";\ncontract Smoke is Test {\n'
            '    function test_deploys() public { assertTrue(deployCode("etherstore.sol:EtherStore") != address(0)); }\n}\n',
            solc=case.solc, timeout_s=300)
        ok = fr.built and (fr.tests.get("test_deploys") or {}).get("status") == "pass"
        check("forge runs a property test offline", ok, f"{fr.wall_s} s", fr.errors[:300] or "see the errors above")
        shutil.rmtree(work, ignore_errors=True)
    except Exception as exc:  # noqa: BLE001
        check("forge runs a property test offline", False, str(exc)[:200])
    free = shutil.disk_usage(ROOT).free / 1e9
    check("free disk >= 2 GB", free >= 2, f"{free:.1f} GB", "free some space", warn=True)
    w = max(len(r[0]) for r in results)
    for name, st, detail, fix in results:
        print(f"[{st:<4}] {name:<{w}}  {detail}")
        if st != "OK" and fix:
            print(f"{'':7}{'':<{w}}  fix: {fix}")
    fails = sum(1 for r in results if r[1] == "FAIL")
    print(f"\n{len(results) - fails} of {len(results)} checks passed or warned; {fails} failed")
    return 1 if fails else 0


def cmd_sanity(a) -> int:
    """Run the 20 cases' sb-heists tests on the ORIGINAL contracts in the grader clone: every exploit must work."""
    tests = [c["exploit_test"].replace("smartbugs-curated/0.4.x/", "")
             for c in json.loads(CASES_FILE.read_text())["cases"]]
    proj = GRADER / "smartbugs-curated" / "0.4.x"
    t0 = time.monotonic()
    p = subprocess.run(["npx", "hardhat", "test", *tests], cwd=proj, capture_output=True, text=True, timeout=2400)
    log = (p.stdout or "") + (p.stderr or "")
    (OUT / "sanity_originals.log").write_text(log)
    import re
    passing = re.search(r"(\d+) passing", log)
    failing = re.search(r"(\d+) failing", log)
    print(f"exit {p.returncode}: {passing.group(0) if passing else '0 passing'}, "
          f"{failing.group(0) if failing else '0 failing'} in {time.monotonic() - t0:.0f} s "
          f"(log: {(OUT / 'sanity_originals.log').relative_to(ROOT)})")
    print("expected: every test passing and 0 failing (pilot: 42, hard cases: 33): every exploit works on the "
          "original and every functional check passes")
    return 0 if p.returncode == 0 and not failing else 1


def cmd_validate_grader(a) -> int:
    """Compare our sGuard+ grades with KTH's published per-contract results (RepairComp,
    results/smartbugs/mitigated_exploits_contract_per_tool.csv)."""
    import csv
    if not a.kth_csv:
        sys.exit("--kth-csv FILE is required")
    kth = {r["Contract"]: r for r in csv.DictReader(open(a.kth_csv))}
    tools = ("SolGPT", "SmartFix", "TIPS", "sGuard", "Elysium", "SmartShield")
    rows = []
    for c in json.loads(CASES_FILE.read_text())["cases"]:
        key = c["path"][:-4].replace("/", "__")
        g = json.loads((OUT / "grades" / "sguard_plus" / f"{key}.json").read_text())
        rows.append({"case": c["path"], "ours_sguard_plus": bool(g["repaired"]),
                     "kth_sguard_plus": kth[c["path"]]["sGuardPlus"] == "True",
                     **{f"kth_{t}": kth[c["path"]][t] == "True" for t in tools}})
    rec = {"schema": "patchwarden.pilot_v2_grader_validation/1", "created_utc": utc(),
           "source": "ASSERT-KTH/RepairComp results/smartbugs/mitigated_exploits_contract_per_tool.csv (KTH, IEEE TSE "
                     "2025)", "kth_csv_sha256": _sha256(Path(a.kth_csv)),
           "agreement_sguard_plus": sum(r["ours_sguard_plus"] == r["kth_sguard_plus"] for r in rows), "cases": len(rows),
           "kth_totals_on_pilot_cases": {t: sum(r[f"kth_{t}"] for r in rows) for t in tools}, "rows": rows}
    write(OUT / "grader_validation.json", rec)
    print(f"sGuard+: ours repaired {sum(r['ours_sguard_plus'] for r in rows)}/20, KTH {sum(r['kth_sguard_plus'] for r in rows)}/20;"
          f" per-contract agreement {rec['agreement_sguard_plus']}/20 (expected 20/20)")
    print("KTH totals on these 20:", rec["kth_totals_on_pilot_cases"])
    return 0 if rec["agreement_sguard_plus"] == len(rows) else 1


def cmd_sguard(a) -> int:
    for case in load_cases(CASES_FILE):
        rec_file = OUT / "runs" / "sguard_plus" / f"{case.key}.json"
        if rec_file.is_file() and not a.force:
            continue
        work = SCRATCH / "work" / "sguard_plus" / case.key
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        (work / case.file_name).write_text(case.source)
        t0 = time.monotonic()
        p = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{work}:/w",
                            "-v", f"{SGUARD_MODEL}:/tmp/word2vec.model:ro", SGUARD_IMAGE, "sh", "-c",
                            f"solc-select use {case.solc} >/dev/null && cd /opt/sguardplus/src && "
                            f"node index.js /w/{case.file_name}"], capture_output=True, text=True, timeout=1200)
        fixed = work / f"{case.file_name}.fixed.sol"
        rec = {"arm": "sguard_plus", "case": case.key, "started_utc": utc(), "wall_s": round(time.monotonic() - t0, 1),
               "exit_code": p.returncode, "stdout_tail": p.stdout[-800:], "stderr_tail": p.stderr[-800:],
               "inputs": ["contract source"]}
        if fixed.is_file() and fixed.read_text().strip() != case.source.strip():
            dst = OUT / "patches" / "sguard_plus" / f"{case.key}.sol"
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(fixed.read_text())
            rec.update(outcome="PATCHED", patch=str(dst.relative_to(ROOT)))
        else:
            rec.update(outcome="NO_PATCH" if p.returncode == 0 else "ERROR")
        write(rec_file, rec)
        shutil.rmtree(work, ignore_errors=True)
        print(f"sguard_plus {case.key:<60} {rec['outcome']} ({rec['wall_s']} s)", flush=True)
    return 0


def _model_calls_exist() -> list[str]:
    d = OUT / "calls"
    return sorted(str(p.relative_to(OUT)) for p in d.rglob("*.json")) if d.is_dir() else []


def cmd_addendum(a) -> int:
    """Protocol details the pre-registration left open, recorded before any model run (refuses afterwards)."""
    done = _model_calls_exist()
    if done and not a.force:
        sys.exit(f"model calls already exist ({len(done)}); the addendum must be written before any model run")
    if ADDENDUM.is_file() and not a.force:
        sys.exit(f"{ADDENDUM.relative_to(ROOT)} already exists (written "
                 f"{json.loads(ADDENDUM.read_text()).get('created_utc')}); it is part of the protocol and is not "
                 "rewritten")
    from patchwarden.pilot_v2.toolchain import FORBIDDEN, assert_selectors
    prereg = json.loads(PREREG.read_text())
    rec = {
        "schema": "patchwarden.pilot_v2_protocol_addendum/1", "created_utc": utc(), "written_before_any_model_run": not done,
        "preregistration_sha256": __import__("hashlib").sha256(PREREG.read_bytes()).hexdigest(),
        "prompts": {"module": "src/patchwarden/pilot_v2/prompts.py", "fingerprint": PR.fingerprint(),
                    "system": PR.SYSTEM, "rules": PR.RULES, "fix_pattern_hints": PR.HINTS},
        "arm_parameters": {"property_attempts": A.PROPERTY_ATTEMPTS, "rounds": A.ROUNDS, "candidates_per_round": 3,
                           "control_attempts": A.CONTROL_ATTEMPTS, "fresh_attacks_per_round": 1,
                           "budget": prereg["budget_per_case_per_arm"]},
        "reply_parsing": "the last complete fenced Solidity block that defines a contract (balanced braces); for "
                         "tests, one that also imports forge-std or extends Test. A reply cut off at the output "
                         "limit has no complete block and yields no patch.",
        "compile_check": "solc chosen by the grader's rule from the patched file's own pragma (0.4.24, 0.4.25, 0.5.0;"
                         " none fits = does not compile), --optimize --optimize-runs 200, the file alone",
        "property_runs": {"tool": "forge test --json -vvv (Foundry 1.5.1), forge-std v1.11.0, evm shanghai, "
                                  "optimizer 200 runs, contract pinned to the compile-check solc, tests auto-detected "
                                  "0.8.x",
                          "isolation": "no network (proxy replaced by a closed port), ffi off, no file access; tests "
                                       "using " + ", ".join(FORBIDDEN) + " are rejected",
                          "assertion_failure": "the last reverted call is a VM assert* cheatcode (selectors from "
                                               f"forge-std Vm.sol, {len(assert_selectors())}), or nothing reverted and "
                                               "forge-std's failure flag is set",
                          "property_validity": "kept: test_legit_* passing and test_attack_* failing by an assertion "
                                               "on the original; at least one of each"},
        "smallest_patch": "fewest added plus removed lines (trailing whitespace ignored); ties: earlier candidate",
        "budget_exhausted": "no new call or tool run starts; patchwarden_v2 submits the smallest candidate that passed the "
                            "gate (noting a skipped fresh attack), otherwise nothing",
        "infrastructure_errors": "HTTP 401/403/404/429/5xx after retries or an unreachable server: the case's attempt "
                                 "is moved to results/pilot_v2/discarded/ and the case is re-run from the start "
                                 "(retryable errors after 60, 180 and 600 s; a refusal such as 403 stops the stage)",
        "outputs": {"patches": "results/pilot_v2/patches/<arm>/<case>.sol", "runs": "results/pilot_v2/runs/<arm>/",
                    "calls": "results/pilot_v2/calls/<arm>/<case>/", "candidates": "results/pilot_v2/candidates/"},
        "disclosed_simplifications": ["no Halmos symbolic re-check in the pilot (properties are concrete tests)",
                                      "no existing-template path (every property is model-drafted)"],
        "exploratory_analyses": ["gate vs grader: every patchwarden v2 candidate that got past the compile check is "
                                 "graded by the hidden grader after the run, and compared with the gate's verdict "
                                 "(not part of the decision rule)"],
        "coding_agent": "not yet set up: its harness (sandbox, task text, settings) gets its own addendum before its "
                        "first run",
    }
    write(ADDENDUM, rec)
    print(f"wrote {ADDENDUM.relative_to(ROOT)} (prompts fingerprint {rec['prompts']['fingerprint'][:16]})")
    return 0


def cmd_addendum_rev3(a) -> int:
    """Revision 3 of the patchwarden v2 arm (exploratory): recorded before its first model call."""
    from patchwarden.pilot_v2 import prompts_rev3 as R
    calls = OUT / "calls" / "patchwarden_v2_rev3"
    if calls.is_dir() and any(calls.rglob("*.json")) and not a.force:
        sys.exit("revision 3 already has model calls; its addendum must be written before them")
    if ADDENDUM_REV3.is_file() and not a.force:
        sys.exit(f"{ADDENDUM_REV3.relative_to(ROOT)} already exists; it is not rewritten")
    rec = {
        "schema": "patchwarden.pilot_v2_protocol_addendum_rev3/1", "created_utc": utc(), "written_before_its_run": True,
        "arm": "patchwarden_v2_rev3", "status": "EXPLORATORY",
        "why_exploratory": "designed after seeing the pre-registered patchwarden v2 results on these same 20 cases, to "
                           "address the failure modes found there; any gain needs confirmation on cases not used "
                           "here. The pre-registered patchwarden_v2 results stay as they are.",
        "base": {"addendum": "bench/pilot_v2/protocol_addendum.json", "prompts_fingerprint": PR.fingerprint()},
        "prompts": {"module": "src/patchwarden/pilot_v2/prompts_rev3.py", "fingerprint": R.fingerprint()},
        "changes": [
            {"id": "R1", "what": "revert-tolerant attack tests: each kept test_attack_* is also run against the "
                                 "original with revert(); as the first statement of every function that contains a "
                                 "reported line (constructors excluded); one that fails there by a revert, not an "
                                 "assertion, is dropped, and the model is told why with the call trace",
             "addresses": "21 of 31 candidates rejected by the gate although the grader repairs them (18 because the "
                          "attack test aborted when the fix made the attack revert)"},
            {"id": "R2", "what": "call traces in feedback: a test that fails by a revert is reported with Foundry's "
                                 "decoded call trace and backtrace (forge test -vvvv, the end of the trace, at most "
                                 "30 lines; 14 in gate feedback), for the property check and the gate",
             "addresses": "uninformative 'EvmError: Revert' feedback (e.g. a precompile address used as a user)"},
            {"id": "R3", "what": "category templates: the property prompt gives a test skeleton per category "
                                 "(makeAddr accounts, an attackCall helper making every attack step a low-level "
                                 "call, an Attacker contract for reentrancy, a Rejecter recipient for unchecked "
                                 "calls) and the category's safety condition; the model fills it in",
             "addresses": "12 of 20 cases without a valid property (compile errors, precompile addresses, "
                          "non-existent getters, revert-intolerant attacks)"}],
        "unchanged": ["model gemma4:31b and its options, seeds", "budget: 12 calls, 1200 s per case",
                      "2 property attempts, k = 3, 2 rounds, 1 fresh attack per round",
                      "the gate's pass/fail rule, compile rule, candidate and fresh-attack prompts, fix-pattern hints",
                      "the hidden grader"],
        "not_done": ["the patchwarden template library (Halmos properties from Slither facts) is still not used",
                     "no new benchmark cases: the same 20, so the run is not a confirmation"],
    }
    write(ADDENDUM_REV3, rec)
    print(f"wrote {ADDENDUM_REV3.relative_to(ROOT)} (prompts fingerprint {R.fingerprint()[:16]})")
    return 0


def cmd_prereg_hard(a) -> int:
    """The hard-case run's pre-registration, written before any run on those cases (refuses afterwards)."""
    if SET != "hard":
        sys.exit("use --set hard")
    from patchwarden.pilot_v2 import categories_extra as X
    calls = OUT / "calls"
    if calls.is_dir() and any(calls.rglob("*.json")) and not a.force:
        sys.exit("model calls already exist for the hard cases; the pre-registration must come first")
    if PREREG.is_file() and not a.force:
        sys.exit(f"{PREREG.relative_to(ROOT)} already exists; it is not rewritten")
    pilot = json.loads((ROOT / "bench" / "pilot_v2" / "preregistration.json").read_text())
    cases = json.loads(CASES_FILE.read_text())["cases"]
    cats: dict = {}
    for c in cases:
        cats[c["category"]] = cats.get(c["category"], 0) + 1
    rec = {
        "schema": "patchwarden.pilot_v2_hard_preregistration/1", "created_utc": utc(), "written_before_any_run": True,
        "decided_by": {"researcher (session, 2026-11-28)": ["implement the remaining fixes and rerun on harder cases",
                                                           "cases: carve the 16 harder-category cases out of the "
                                                           "held-out set"],
                       "assistant (before any run)": ["arms", "revision 4", "category texts", "analysis plan"]},
        "cases": {"file": str(CASES_FILE.relative_to(ROOT)), "count": len(cases), "categories": cats,
                  "dataset": "sb-heists", "revision": json.loads(CASES_FILE.read_text())["revision"],
                  "new_to_every_arm": "no arm or revision was developed on these cases"},
        "model": pilot["model"], "runs_per_tool_per_case": 1, "compiler": pilot["compiler"],
        "information_given": pilot["information_given"],
        "arms": {
            "control_direct": "as pre-registered for the pilot",
            "control_compiler": "as pre-registered for the pilot",
            "patchwarden_v2": "revision 2 as pre-registered for the pilot, with deviation D1's compile-feedback fix",
            "patchwarden_v2_rev3": "revision 3 as recorded in bench/pilot_v2/protocol_addendum_rev3.json",
            "patchwarden_v2_rev4": "revision 3 plus R4 (a validated fixture first: the model writes the interface, "
                               "helpers, setUp and a test_fixture_ready test from deployment facts extracted from "
                               "the source; accepted when it builds, setUp succeeds and the test passes; 2 attempts; "
                               "the property is then written on the verified fixture, else revision 3's property "
                               "step runs) and R5 (unchecked-arithmetic guidance; an overflow panic is explained as "
                               "the test's own 0.8 arithmetic); src/patchwarden/pilot_v2/prompts_rev4.py",
            "sguard_plus": "no model; run only if Docker is available",
            "coding_agent": "not available (not built)"},
        "category_texts": "src/patchwarden/pilot_v2/categories_extra.py: category names in the report, fix-pattern "
                          "hints and template texts for the five categories; the same for every arm that uses them",
        "prompts_fingerprints": {arm: A.prompts_fingerprint(arm, extended=True) for arm in MODEL_ARMS},
        "categories_extra_fingerprint": X.fingerprint(),
        "budget_per_case_per_arm": pilot["budget_per_case_per_arm"],
        "grader": pilot["grader"],
        "not_applicable": {"R6, the patchwarden template library": "patchwarden's property model excludes all five "
                           "categories (OUT_OF_MODEL in src/patchwarden/discovery/evaluate.py), so it cannot supply a "
                           "property for any of these cases"},
        "analysis_plan": {
            "primary": "cases repaired out of 16 per arm (hidden sb-heists grader)",
            "secondary": ["wrong patches submitted: submitted but not repaired (graded and not repaired, or not "
                          "compiled)", "precision: repaired / submitted",
                          "patchwarden_v2 vs rev3 vs rev4 (effect of the fixes on new cases)",
                          "gate vs grader for the patchwarden arms (exploratory)",
                          "contamination: 8-gram overlap with the cases' sb-heists attacker contracts",
                          "KTH's published results for the same 16 contracts (context, other models)"],
            "criterion": "stated in advance: patchwarden_v2_rev4 adds value on these cases if it repairs at least as many "
                         "as control_compiler, or if it submits fewer wrong patches than control_compiler while "
                         "repairing at least as many as control_direct",
            "caveat": "16 cases, one run: directional, not a significance test"},
    }
    write(PREREG, rec)
    print(f"wrote {PREREG.relative_to(ROOT)}")
    return 0


def cmd_model_check(a) -> int:
    from patchwarden.pilot_v2.model import auth_mode
    m = CloudModel()
    rec = {"checked_utc": utc(), "model": m.name, "base_url": m.base_url, "credential": auth_mode()}
    try:
        rec["show"] = m.describe()
        try:  # the served model's digest, against the one listed when the protocol was fixed
            listed = {x.name: x.digest for x in m.client.list_models()}
            digest = listed.get(m.name)
            want = json.loads(PREREG.read_text())["model"]["digest_listed"]
            rec["digest"] = {"served": digest, "preregistered": want,
                             "same": bool(digest) and str(digest).startswith(want)}
        except Exception as exc:  # noqa: BLE001 -- informational only
            rec["digest"] = {"error": str(exc)[:300]}
        b = Budget(max_calls=1, wall_s=120)
        r = m.ask([{"role": "user", "content": "Reply with the single word: ready"}], budget=b, purpose="model_check")
        rec["chat"] = {k: r.record.get(k) for k in ("outcome", "done_reason", "wall_s", "usage", "server_model",
                                                    "thinking_chars", "content_chars")}
        rec["reachable"] = True
    except InfrastructureError as exc:
        rec.update(reachable=False, error=str(exc), status=exc.status)
    write(OUT / "model_check.json", rec)
    print(json.dumps({k: rec.get(k) for k in ("reachable", "credential", "digest", "error", "chat")}, indent=1))
    return 0 if rec["reachable"] else 3


def _move_aside(arm: str, key: str, why: str, extra: dict) -> None:
    dest = OUT / why / f"{utc().replace(':', '')}-{arm}-{key}"
    for sub in ("calls", "candidates"):
        src = OUT / sub / arm / key
        if src.is_dir():
            (dest / sub).parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dest / sub))
    for f in (OUT / "runs" / arm / f"{key}.json", OUT / "patches" / arm / f"{key}.sol"):
        if f.is_file():
            dest.mkdir(parents=True, exist_ok=True)
            shutil.move(str(f), str(dest / f.name))
    write(dest / "why.json", {"arm": arm, "case": key, "moved_utc": utc(), **extra})


def cmd_arm(a) -> int:
    if a.arm not in MODEL_ARMS:
        sys.exit(f"--arm must be one of {MODEL_ARMS}")
    if SET == "hard":
        if not PREREG.is_file():
            sys.exit("write the hard-case pre-registration first: python scripts/pilot_v2_run.py --set hard prereg-hard")
        fps = json.loads(PREREG.read_text())["prompts_fingerprints"]
        if a.arm not in fps:
            sys.exit(f"{a.arm} is not pre-registered for the hard cases")
        if fps[a.arm] != A.prompts_fingerprint(a.arm, extended=True):
            sys.exit("the prompts changed after the hard-case pre-registration was written; refusing to run")
    else:
        add, stage = (ADDENDUM_REV3, "addendum-rev3") if a.arm in A.EXPLORATORY_ARMS else (ADDENDUM, "addendum")
        if not add.is_file():
            sys.exit(f"write the protocol addendum first: python scripts/pilot_v2_run.py {stage}")
        if json.loads(add.read_text())["prompts"]["fingerprint"] != A.prompts_fingerprint(a.arm):
            sys.exit(f"the prompts changed after {add.name} was written; refusing to run")
    cases = [c for c in load_cases(CASES_FILE) if not a.case or c.key in a.case]
    model = CloudModel()
    budget_spec = json.loads(PREREG.read_text())["budget_per_case_per_arm"]
    for case in cases:
        rec_file = OUT / "runs" / a.arm / f"{case.key}.json"
        if rec_file.is_file():
            if not a.force:
                continue
            _move_aside(a.arm, case.key, "superseded", {"reason": "re-run with --force"})
        for attempt in range(len(INFRA_BACKOFF_S) + 1):
            for sub in ("calls", "candidates"):
                shutil.rmtree(OUT / sub / a.arm / case.key, ignore_errors=True)
            try:
                rec, patch = A.run_case(a.arm, case, model, results=OUT, scratch=SCRATCH / "work",
                                        budget=Budget(max_calls=budget_spec["model_calls_max"],
                                                      wall_s=budget_spec["wall_s_max"]))
                break
            except InfrastructureError as exc:
                _move_aside(a.arm, case.key, "discarded", {"error": str(exc), "status": exc.status,
                                                           "retryable": exc.retryable, "attempt": attempt + 1})
                print(f"{a.arm} {case.key}: infrastructure error: {exc}", flush=True)
                if not exc.retryable or attempt == len(INFRA_BACKOFF_S):
                    print("stopping: the model service is not usable; nothing was recorded for this case", flush=True)
                    return 3
                time.sleep(INFRA_BACKOFF_S[attempt])
        if patch is not None:
            dst = OUT / "patches" / a.arm / f"{case.key}.sol"
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(patch)
            rec["patch"] = str(dst.relative_to(ROOT))
        write(rec_file, rec)
        print(f"{a.arm} {case.key:<60} {rec['outcome']:<18} calls {rec['model_calls']:>2} "
              f"wall {rec['wall_s']:>6.1f} s", flush=True)
    return 0


def cmd_grade(a) -> int:
    cases = {c.key: c for c in load_cases(CASES_FILE)}
    for key, case in cases.items():
        patch = OUT / "patches" / a.arm / f"{key}.sol"
        gfile = OUT / "grades" / a.arm / f"{key}.json"
        if gfile.is_file() and not a.force:
            continue
        if not patch.is_file():
            run = OUT / "runs" / a.arm / f"{key}.json"
            write(gfile, {"case": key, "arm": a.arm, "status": "NO_PATCH", "repaired": False,
                          "run_outcome": json.loads(run.read_text()).get("outcome") if run.is_file() else "NOT_RUN"})
            continue
        r = grade(case, patch, GRADER, EVALENV, SCRATCH / "grades" / a.arm / key)
        r["arm"] = a.arm
        write(gfile, r)
        print(f"{a.arm} {key:<60} {r['status']} repaired={r['repaired']} "
              f"blocked {r.get('exploits_blocked')}/{r.get('exploit_tests')} "
              f"functional {r.get('functional_kept')}/{r.get('functional_checks')}", flush=True)
    return 0


def cmd_grade_candidates(a) -> int:
    """Exploratory (declared in the addendum before any model run): grade every candidate the gate examined
    beyond the compile check, to compare the gate's verdict with the hidden grader."""
    cases = {c.key: c for c in load_cases(CASES_FILE)}
    for key, case in cases.items():
        run = OUT / "runs" / a.arm / f"{key}.json"
        if not run.is_file():
            continue
        for rnd in json.loads(run.read_text()).get("rounds") or []:
            for cand in rnd.get("candidates") or []:
                src = OUT / "candidates" / a.arm / key / "candidates" / f"{cand['label']}.sol"
                gfile = OUT / "candidate_grades" / a.arm / key / "candidates" / f"{cand['label']}.json"
                if cand.get("stage") in ("extract", "compile") or not src.is_file() or (gfile.is_file() and not a.force):
                    continue
                r = grade(case, src, GRADER, EVALENV, SCRATCH / "candidate_grades" / a.arm / key / cand["label"])
                r.update(arm=a.arm, candidate=cand["label"], gate_stage=cand.get("stage"))
                write(gfile, r)
                print(f"{a.arm} {key:<60} {cand['label']} gate {cand.get('stage'):<9} grader repaired={r['repaired']}",
                      flush=True)
    return 0


def cmd_report(a) -> int:
    from patchwarden.pilot_v2 import report as R
    rep = R.build(OUT, load_cases(CASES_FILE), json.loads(CASES_FILE.read_text())["revision"], case_set=SET)
    write(OUT / "report.json", rep)
    print(R.markdown(rep))
    return 0


def cmd_status(a) -> int:
    for d in sorted((OUT / "grades").glob("*")) if (OUT / "grades").is_dir() else []:
        gs = [json.loads(p.read_text()) for p in d.glob("*.json")]
        print(f"{d.name:<20} graded {len(gs):>2}  repaired {sum(g.get('repaired', False) for g in gs):>2}  "
              f"not compiled {sum(g.get('status') == 'NOT_COMPILED' for g in gs)}  "
              f"no patch {sum(g.get('status') == 'NO_PATCH' for g in gs)}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage", choices=["check-setup", "sanity", "sguard", "validate-grader", "addendum", "addendum-rev3",
                                      "prereg-hard", "model-check", "arm", "grade", "grade-candidates", "report",
                                      "status"])
    ap.add_argument("--set", default="pilot", choices=["pilot", "hard"],
                    help="pilot: the 20 pre-registered cases; hard: the 16 harder cases (bench/pilot_v2/hard/)")
    ap.add_argument("--arm")
    ap.add_argument("--case", action="append", help="limit to these case keys (repeatable)")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--kth-csv", help="validate-grader: KTH RepairComp mitigated_exploits_contract_per_tool.csv")
    a = ap.parse_args()
    configure(a.set)
    return {"check-setup": cmd_check_setup, "prereg-hard": cmd_prereg_hard, "sanity": cmd_sanity, "validate-grader": cmd_validate_grader,
            "sguard": cmd_sguard, "addendum": cmd_addendum, "addendum-rev3": cmd_addendum_rev3,
            "model-check": cmd_model_check, "arm": cmd_arm,
            "grade": cmd_grade, "grade-candidates": cmd_grade_candidates, "report": cmd_report,
            "status": cmd_status}[a.stage](a)


if __name__ == "__main__":
    raise SystemExit(main())
