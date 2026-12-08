#!/usr/bin/env python3
"""Precision, solve rate and paired comparisons for the business-logic benchmarks, from the benchmarks' own grading.

CyberChainBench (one results directory per agent, as written by its runner's --output):
    python scripts/business_bench_score.py ccb --protocol bench/business/protocol.json \
        --agent patchwarden_v2=../CyberChainBench/results/patchwarden_v2 \
        --agent opencode_gemma4=../CyberChainBench/results/opencode_gemma4 --out results/business/ccb_none.json

EVMbench (one runs directory per agent and hint level, as written under project/evmbench/runs/):
    python scripts/business_bench_score.py evmbench --protocol bench/business/protocol.json \
        --audits ../frontier-evals/project/evmbench/audits \
        --agent patchwarden-v2=../frontier-evals/project/evmbench/runs/<run group> --out results/business/evm_med.json

The case set is the pre-registered one (missing cases count as not solved). Prints a Markdown table and writes JSON.
"""

from __future__ import annotations

import argparse
import itertools
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.adapters import scoring as S  # noqa: E402


def pairs(agents: list[str]) -> list[tuple[str, str]]:
    return list(itertools.combinations(agents, 2))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("benchmark", choices=["ccb", "evmbench", "evmbench-local"])
    ap.add_argument("--protocol", type=Path, default=ROOT / "bench" / "business" / "protocol.json")
    ap.add_argument("--agent", action="append", default=[], help="NAME=DIRECTORY (repeatable)")
    ap.add_argument("--local-results", type=Path, help="evmbench-local: the local runner's output directory")
    ap.add_argument("--arms", nargs="*", default=["v2", "compiler", "direct"], help="evmbench-local: arms to compare")
    ap.add_argument("--audits", type=Path, help="EVMbench audits directory (for the gradable vulnerabilities)")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    proto = json.loads(a.protocol.read_text())
    report: dict = {"benchmark": a.benchmark, "protocol": str(a.protocol), "agents": {}, "paired": []}
    if a.benchmark == "evmbench-local":
        rep = S.summarize_evmbench_local(S.read_evmbench_local(a.local_results), a.arms)
        rows = ["| arm | units | submitted audits | audit precision | harm rate | vulnerability score |",
                "|---|---|---|---|---|---|"]
        for arm, r in rep["arms"].items():
            rows.append(f"| {arm} | {rep['units']} | {r['submitted_audits']} | {S._pct(r['audit_precision'])} | "
                        f"{S._pct(r['harm_rate'])} | {S._pct(r['vulnerability_score'])} |")
        print("\n".join(rows))
        for p in rep["paired"]:
            print(f"- {p['first']} vs {p['second']}: {p['units']} units, only {p['first']} {p['only_first']}, "
                  f"only {p['second']} {p['only_second']}, exact McNemar p = {p['p_exact']:.3g}")
        if a.out:
            a.out.parent.mkdir(parents=True, exist_ok=True)
            a.out.write_text(json.dumps(rep, indent=1) + "\n")
        return
    agents = dict(x.split("=", 1) for x in a.agent)
    if a.benchmark == "ccb":
        cases = proto["benchmarks"]["cyberchainbench"]["cases"]
        solved = {}
        for name, d in agents.items():
            res = S.read_ccb_results(Path(d))
            report["agents"][name] = S.summarize_ccb(res, cases)
            solved[name] = {c: bool(res.get(c) and res[c].correct) for c in cases}
        for x, y in pairs(list(agents)):
            report["paired"].append({"first": x, "second": y, **S.mcnemar(solved[x], solved[y])})
        table = S.ccb_table(report["agents"])
    else:
        audits = proto["benchmarks"]["evmbench"]["audits"]
        for name, d in agents.items():
            report["agents"][name] = S.summarize_evmbench(S.read_evmbench_runs(Path(d)), audits, a.audits)
        for x, y in pairs(list(agents)):
            report["paired"].append({"first": x, "second": y, **S.mcnemar(report["agents"][x]["per_vulnerability"],
                                                                         report["agents"][y]["per_vulnerability"])})
        table = S.evmbench_table(report["agents"])
    print(table)
    for p in report["paired"]:
        print(f"- {p['first']} vs {p['second']}: {p['units']} paired units, only {p['first']} solved {p['only_first']}, "
              f"only {p['second']} solved {p['only_second']}, exact McNemar p = {p['p_exact']:.3g}")
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(report, indent=1) + "\n")


if __name__ == "__main__":
    main()
