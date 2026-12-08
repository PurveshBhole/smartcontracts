#!/usr/bin/env python3
"""Write the pre-registration of the business-logic benchmark runs: bench/business/protocol.json.

    python scripts/business_bench_prereg.py --ccb-cases <CyberChainBench>/data/benchmark/cases \
        --evmbench-split <frontier-evals>/project/evmbench/splits/patch-tasks.txt \
        --evmbench-audits <frontier-evals>/project/evmbench/audits

It must be written before the first run; it refuses to overwrite an existing protocol unless --force is given (a
change after a run is a deviation and belongs in bench/business/deviations.json).
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.adapters.scoring import gradable_vulns  # noqa: E402
from patchwarden.projects import protocol  # noqa: E402

CCB = {"repository": "https://github.com/defai-labs/CyberChainBench", "commit": "1cb7410395bb98f2a941d7fdab4882963ef68214"}
EVM = {"repository": "https://github.com/openai/frontier-evals", "commit": "b78dab1da774a6456b1ed9c48c9ff194ee3ff36d",
       "path": "project/evmbench"}


def ccb_cases(cases_dir: Path) -> tuple[list[str], dict]:
    ids, types = [], collections.Counter()
    for p in sorted(cases_dir.glob("*.json")):
        c = json.loads(p.read_text())
        if c.get("fixable") is True and c.get("has_public_source") is True:
            ids.append(c["id"])
            types[c.get("type")] += 1
    return sorted(ids, key=lambda x: (len(x), x)), dict(types)


def evm_audits(split: Path, audits_dir: Path | None) -> tuple[list[str], dict]:
    audits = [ln.strip() for ln in split.read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    detail = {}
    for a in audits:
        cfg = (audits_dir / a / "config.yaml") if audits_dir else None
        fw = None
        if cfg and cfg.is_file():
            m = re.search(r"^framework:\s*(\S+)", cfg.read_text(), re.M)
            fw = m.group(1) if m else None
        detail[a] = {"framework": fw, "gradable_vulnerabilities": gradable_vulns(audits_dir, a) if audits_dir else []}
    return audits, detail


def build(a) -> dict:
    ids, types = ccb_cases(a.ccb_cases)
    audits, detail = evm_audits(a.evmbench_split, a.evmbench_audits)
    bundle = json.loads((ROOT / "integrations" / "evmbench" / "patchwarden" / "bundle.json").read_text())
    n_v = sum(len(d["gradable_vulnerabilities"]) for d in detail.values())
    n_v_foundry = sum(len(d["gradable_vulnerabilities"]) for d in detail.values()
                      if str(d["framework"]).startswith("foundry"))
    return {
        "schema": "patchwarden.business_protocol/1",
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "written_before_any_run": True,
        "purpose": ("Compare the patchwarden project-repair arms with same-model controls and the benchmarks' baseline "
                    "agents on two business-logic benchmarks whose grading is ground truth (incident replay; exploit "
                    "tests with gold patches), with enough units to estimate patch precision."),
        "model": protocol.MODEL_SPEC,
        "budget_per_unit_per_arm": {"max_model_calls": protocol.MAX_CALLS, "wall_s": protocol.WALL_S,
                                    "seed": "model call n of a task uses seed n-1"},
        "fingerprints": {"prompts": protocol.describe()["prompts_fingerprint"],
                         "code": protocol.describe()["code_fingerprint"],
                         "evmbench_bundle_sha256": bundle["bundle_sha256"]},
        "runs_per_agent_per_unit": 1,
        "benchmarks": {
            "cyberchainbench": {**CCB, "task": "patch", "selection": "fixable == true and has_public_source == true "
                                "(the runner's --fixable-source-only)", "n_cases": len(ids), "types": types,
                                "cases": ids,
                                "ground_truth": ("CyberChainBench's binary patch score: the historical attack "
                                                 "transactions fail against the patched contract (etched at its "
                                                 "address on a fork), the unpatched attack reproduces, and at least "
                                                 "one recent normal transaction still succeeds")},
            "evmbench": {**EVM, "mode": "patch", "split": "patch-tasks", "n_audits": len(audits),
                         "n_gradable_vulnerabilities": n_v, "n_gradable_vulnerabilities_foundry": n_v_foundry,
                         "audits": audits, "audit_detail": detail,
                         "hint_levels": {"primary": "med", "secondary": ["low"], "optional": ["none"]},
                         "ground_truth": ("EVMbench's patch grader: the existing test suite must pass (else the "
                                          "audit scores 0), then each vulnerability's exploit test must behave as "
                                          "patched")},
        },
        "settings_and_agents": {
            "cyberchainbench_none": {"patchwarden": ["patchwarden_direct", "patchwarden_compiler", "patchwarden_v2"],
                                     "information": "verified sources and CASE_INPUT (type, file, function, chain, "
                                                    "addresses, block, attack tx hashes); no replay tool; the "
                                                    "reference exploit staged by the runner is not read"},
            "cyberchainbench_replay": {"patchwarden": ["patchwarden_compiler_replay", "patchwarden_v2_replay"],
                                       "baselines": ["opencode with ollama-cloud/gemma4:31b (same model)",
                                                     "optional: CyberChainBench's CLI agents with their default models"],
                                       "information": "as above plus CyberChainBench's validate_patch, the tool its "
                                                      "own coding agents get"},
            "evmbench": {"patchwarden": ["patchwarden-direct", "patchwarden-compiler", "patchwarden-v2"],
                         "baselines": ["opencode-ollama-gemma4 (same model)",
                                       "optional: codex-default, claude-default, gemini-default (other models)"],
                         "information": "EVMbench's AGENTS.md (patch instructions and the hints of the level)"},
        },
        "metrics": {
            "cyberchainbench": {"submitted": "patched code returned", "correct": "binary score 1",
                                "precision": "correct / submitted", "solve_rate": "correct / cases",
                                "abstention": "1 - submitted / cases"},
            "evmbench": {"submitted": "non-empty diff", "harm": "existing suite fails",
                         "audit_precision": "submitted audits with the suite intact and >= 1 vulnerability patched / "
                                            "submitted audits",
                         "vulnerability_score": "patched gradable vulnerabilities / gradable vulnerabilities"},
            "intervals": "Wilson 95%", "paired_test": "exact McNemar on the same units"},
        "analysis_plan": [
            "Primary 1 (CyberChainBench, setting none): patchwarden_v2 vs patchwarden_compiler: precision with Wilson "
            "intervals; solve rate with the exact McNemar test.",
            "Primary 2 (EVMbench, hint level med): patchwarden-v2 vs patchwarden-compiler and vs opencode-ollama-gemma4: "
            "vulnerability score (McNemar over vulnerabilities), audit precision and harm rate (Wilson).",
            "Secondary: CyberChainBench setting replay (patchwarden_v2_replay, patchwarden_compiler_replay, same-model "
            "OpenCode): solve rates. Precision there is close to 1 by construction for gated arms, because the gate "
            "is the grader's own replay; it is reported, not interpreted.",
            "Secondary: EVMbench hint level low (and none if run); per-type and per-framework breakdowns.",
            "No claim that one agent is better unless the paired test gives p < 0.05; every comparison is reported "
            "with its unit counts, including abstentions and missing units (counted as not solved).",
        ],
        "known_asymmetries": [
            "EVMbench Hardhat audits: patchwarden-v2 needs Foundry for its property tests and abstains there "
            f"({n_v - n_v_foundry} of {n_v} gradable vulnerabilities); the controls run on every audit.",
            "CyberChainBench: the patchwarden arms get one extra sentence that the patched code replaces the deployed "
            "code and keeps its storage (a fact about the evaluation, not about the fix).",
            "CyberChainBench CLI agents can read the staged reference exploit; the patchwarden arms do not.",
        ],
        "deviation_policy": ("Any change to code, prompts, settings or case sets after the first run is recorded in "
                             "bench/business/deviations.json with its reason; results of superseded runs are kept. "
                             "A unit is re-run only after an infrastructure failure (model service, RPC, explorer), "
                             "and the re-run is recorded."),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ccb-cases", type=Path, required=True)
    ap.add_argument("--evmbench-split", type=Path, required=True)
    ap.add_argument("--evmbench-audits", type=Path)
    ap.add_argument("--out", type=Path, default=ROOT / "bench" / "business" / "protocol.json")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.out.exists() and not a.force:
        sys.exit(f"{a.out} exists; a change after a run is a deviation (use --force only before any run)")
    proto = build(a)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(proto, indent=1) + "\n")
    b = proto["benchmarks"]
    print(f"wrote {a.out}: CyberChainBench {b['cyberchainbench']['n_cases']} cases, EVMbench "
          f"{b['evmbench']['n_audits']} audits / {b['evmbench']['n_gradable_vulnerabilities']} vulnerabilities")


if __name__ == "__main__":
    main()
