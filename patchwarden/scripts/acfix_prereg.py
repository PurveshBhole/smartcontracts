#!/usr/bin/env python3
"""Write the pre-registration of the ACFix track: bench/acfix/protocol.json.

It must be written before the first model run and before any patch is graded; it refuses to overwrite an existing
protocol unless --force is given (a change afterwards is a deviation and belongs in bench/acfix/deviations.json).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.adapters import acfix_harness as H  # noqa: E402
from patchwarden.projects import protocol  # noqa: E402

ACFIX = {"repository": "https://github.com/zly123987/Repair-Access-Control-C", "commit": "869bc83",
         "paper": "ACFix: Guiding LLMs with Mined Common RBAC Practices for Context-Aware Repair of Access Control "
                  "Vulnerabilities in Smart Contracts (IEEE TSE 2025; arXiv 2403.06838)"}
CODE = ["src/patchwarden/adapters/acfix.py", "src/patchwarden/adapters/acfix_harness.py", "src/patchwarden/adapters/rpc_relay.py",
        "scripts/acfix_select_legit.py", "scripts/acfix_run.py", "scripts/acfix_prereg.py"]
DATA = ["bench/acfix/cases.json", "bench/acfix/reference_fixes.json", "bench/acfix/rpc.json"]


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "missing"


def build() -> dict:
    cases = json.loads((ROOT / "bench/acfix/cases.json").read_text())
    fixes = json.loads((ROOT / "bench/acfix/reference_fixes.json").read_text())["fixes"]
    rows = [c["row"] for c in cases["cases"]]
    no_ref = [r for r in rows if str(r) not in fixes]
    return {
        "schema": "patchwarden.acfix_protocol/1",
        "written_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "benchmark": ACFIX,
        "question": "On ACFix's access-control cases that ship an executable exploit, how often does each repair "
                    "approach produce a patch that blocks the exploit and keeps legitimate behaviour (precision over "
                    "submitted patches, fix rate over valid units)?",
        "candidate_cases": rows,
        "excluded_before_runs": cases["excluded"] + [
            {"row": r, "reason": "no reference fix inside the editable file: the exploited check belongs to the "
                                 "router, which accepts any factory; SwapMining.swap cannot tell a fake-factory "
                                 "swap from a real one" if r == 99 else "no reference fix"} for r in no_ref],
        "unit_validity": [
            "the exploit test, with the RPC alias and the fork hook only (plus the recorded poc_edits for rows 13 "
            "and 107), meets the case's exploit predicate on the deployed code",
            "the original source, recompiled with the deployed contract's compiler and settings and swapped in at "
            "the implementation address, meets the predicate as well and its code hash is verified",
            "at least one legitimate check passes on the recompiled original (checks that fail there are dropped)",
            "the reference fix (bench/acfix/reference_fixes.json, written before any run, never shown to a model) "
            "compiles, blocks the exploit and passes every remaining legitimate check with identical logs and "
            "return data",
        ],
        "legitimate_checks": {
            "selection": "patchwarden.adapters.acfix_harness.select_legit, run once before grading (frozen in "
                         "bench/acfix/legit/<row>.json): among the 80 most recent transactions emitting a log from "
                         "the victim (the proxy when there is one) at or before the fork block, successful ones not "
                         "sent from or to a known attacker account; one per distinct (to, selector) first, then "
                         "repeats, most recent first, up to 10",
            "replay": "each on a fork at the end of the block before it, block number and timestamp set to its own, "
                      "same sender (msg.sender and tx.origin), target, value, gas limit and input",
            "pass": "strict: succeeds and emits the same logs and returns the same data as with the recompiled "
                    "original; lenient (secondary): succeeds",
        },
        "model_inputs": {
            "report": "patchwarden.adapters.acfix.build_report: case and chain, 'Vulnerability type: access-control', "
                      "the vulnerable file, contract (ACFix CSV, else the deployed contract) and function (ACFix "
                      "CSV), ACFix's description when non-empty, the in-place code replacement note, and the "
                      "compiler/test note",
            "files": "the vulnerable function's file (editable, the only editable file) and the files it imports, "
                     "breadth first, up to the arms' 150,000-character limit; verified sources, LF line endings",
            "not_given": "the exploit test, the predicate, the legitimate transactions, the reference fix, any "
                         "chain access",
            "acfix_parity": "ACFix's GPT-4 prompt holds the vulnerable function, the same description and mined "
                            "role-permission pairs; its pipeline analyses the whole contract",
        },
        "arms": {"patchwarden_direct": "direct", "patchwarden_compiler": "compiler", "patchwarden_v2": "v2",
                 "setting": "none (no external oracle)", "hint_type": "access-control"},
        "model": protocol.MODEL_SPEC, "max_calls": protocol.MAX_CALLS, "wall_s": protocol.WALL_S["none"],
        "seeds": "call n of a case and arm uses seed n-1",
        "infrastructure_failures": "a case whose model service fails (no access, rate limit, server error) is "
                                   "re-run from the start, up to 3 times; the model's own failures are kept",
        "grading": {
            "build": "the submitted target file compiled with the deployed contract's exact compiler and settings "
                     "(BUILD_FAIL otherwise); immutables and library addresses copied from the deployed code",
            "exploit": "the case's exploit test with the patched runtime swapped in at the implementation address; "
                       "NOT_FIXED when the test body completes and any of the case's predicates holds",
            "legitimate": "HARMFUL when the exploit is blocked but a valid legitimate check fails (strict: or emits "
                          "different logs or return data)",
            "verdicts": ["BUILD_FAIL", "NOT_FIXED", "HARMFUL", "FIXED"],
            "harness_errors": "a run in which the code swap cannot be verified is re-run; never counted as a "
                              "verdict",
        },
        "metrics": {
            "precision": "FIXED / submitted patches (strict, primary; lenient secondary)",
            "fix_rate": "FIXED / valid units",
            "harm_rate": "HARMFUL / submitted",
            "not_fixed_rate": "NOT_FIXED / submitted",
            "intervals": "Wilson 95%",
            "paired": "exact McNemar on FIXED per unit, each pair of approaches over the units both were run on",
            "unknown": "nothing that is not FIXED counts as correct",
        },
        "baselines": {
            "primary": "ACFix (GPT-4) patches published in results/ of the ACFix repository",
            "secondary": "vanilla GPT-4 patches published in results_baseline/",
            "exploratory": "ACFix with GPT-3.5 / Llama 3 / Mistral (results_3.5/, results_llama3/, results_mistral/) "
                           "if time allows",
            "integration": [
                "ACFix publishes code fragments, not files; each is integrated into the case's target file by a "
                "fixed mechanical rule before grading, the same for every fragment:",
                "1. strip the code fence; parse the fragment as contract members (wrapped in a contract);",
                "2. members: a function replaces the same-named function of the contract holding the vulnerable "
                "function (same parameter count when overloaded), else is added to it; a modifier replaces the "
                "same-named modifier of that contract, else is added before the vulnerable function; state "
                "variables, constants, events, structs and errors are added at the end of that contract;",
                "3. if it does not parse as members, parse it as statements; if they reuse at least half of the "
                "vulnerable function's body lines (normalised), they replace the body, otherwise they are "
                "inserted at the start of the body;",
                "4. a fragment that parses neither way, or whose result does not compile with the deployed "
                "compiler, is BUILD_FAIL.",
            ],
        },
        "code_sha256": {p: sha(ROOT / p) for p in CODE + DATA},
        "projects_code_fingerprint": protocol.code_fingerprint(),
        "prompts_fingerprint": protocol.describe()["prompts_fingerprint"],
        "harness_templates_sha256": hashlib.sha256((H.HOOK_SOL + H.CHECK_SOL).encode()).hexdigest(),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    out = ROOT / "bench" / "acfix" / "protocol.json"
    if out.exists() and not a.force:
        print(f"{out} exists; a later change is a deviation (bench/acfix/deviations.json)", file=sys.stderr)
        return 1
    out.write_text(json.dumps(build(), indent=1) + "\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
