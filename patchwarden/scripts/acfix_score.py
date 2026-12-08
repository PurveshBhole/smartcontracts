#!/usr/bin/env python3
"""Score the ACFix track: results/acfix/score.json and a Markdown table on stdout (pre-registered metrics,
bench/acfix/protocol.json)."""

from __future__ import annotations

import argparse
import itertools
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.adapters.scoring import mcnemar, wilson  # noqa: E402

RES = ROOT / "results" / "acfix"
ORDER = ["patchwarden_v2", "patchwarden_compiler", "patchwarden_direct", "acfix_gpt4", "vanilla_gpt4", "acfix_gpt35",
         "acfix_llama3", "acfix_mistral"]
LABEL = {"patchwarden_v2": "patchwarden v2", "patchwarden_compiler": "compiler control", "patchwarden_direct": "direct control",
         "acfix_gpt4": "ACFix (GPT-4, published)", "vanilla_gpt4": "vanilla GPT-4 (published)",
         "acfix_gpt35": "ACFix with GPT-3.5 (exploratory)", "acfix_llama3": "ACFix with Llama 3 (exploratory)",
         "acfix_mistral": "ACFix with Mistral (exploratory)"}
PRIMARY = ["patchwarden_v2", "patchwarden_compiler", "patchwarden_direct", "acfix_gpt4", "vanilla_gpt4"]


def load() -> tuple[list[int], dict]:
    valid = sorted(json.loads(p.read_text())["row"] for p in (RES / "validation").glob("*.json")
                   if json.loads(p.read_text()).get("valid"))
    grades: dict = {}
    for d in (RES / "grades").glob("*"):
        for p in d.glob("*.json"):
            g = json.loads(p.read_text())
            if g["row"] in valid:
                grades.setdefault(d.name, {})[g["row"]] = g
    return valid, grades


def pct(k: int, n: int) -> str:
    if not n:
        return "—"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.1f}% [{100 * lo:.1f}–{100 * hi:.1f}]"


def summarize(valid: list[int], grades: dict) -> dict:
    out = {"valid_units": valid, "approaches": {}, "paired": []}
    fixed_sets = {}
    for ap in ORDER:
        g = grades.get(ap, {})
        sub = [r for r in valid if g.get(r, {}).get("status") == "SUBMITTED"]
        verdicts = {r: g[r].get("verdict") for r in sub}
        n_sub = len(sub)
        count = {v: sum(1 for x in verdicts.values() if x == v) for v in ("FIXED", "HARMFUL", "NOT_FIXED",
                                                                         "BUILD_FAIL", "HARNESS_ERROR")}
        lenient = sum(1 for r in sub if g[r].get("verdict_lenient") == "FIXED")
        fixed = {r for r in sub if verdicts[r] == "FIXED"}
        fixed_sets[ap] = fixed
        out["approaches"][ap] = {
            "graded_units": sorted(g), "submitted": n_sub, "verdicts": count, "fixed_rows": sorted(fixed),
            "precision": [len(fixed), n_sub], "precision_lenient": [lenient, n_sub],
            "fix_rate": [len(fixed), len(valid)], "harm_rate": [count["HARMFUL"], n_sub],
            "not_fixed_rate": [count["NOT_FIXED"], n_sub], "build_fail_rate": [count["BUILD_FAIL"], n_sub],
            "per_unit": {r: (g.get(r, {}).get("verdict") or g.get(r, {}).get("status")) for r in valid},
        }
    for a, b in itertools.combinations(PRIMARY, 2):
        units = [r for r in valid if r in grades.get(a, {}) and r in grades.get(b, {})]
        m = mcnemar({r: r in fixed_sets[a] for r in units}, {r: r in fixed_sets[b] for r in units})
        out["paired"].append({"a": a, "b": b, "units": len(units), "only_a": m["only_first"], "only_b": m["only_second"],
                              "p_exact_mcnemar": m["p_exact"]})
    return out


def table(s: dict) -> str:
    lines = ["| approach | submitted | FIXED | HARMFUL | NOT_FIXED | BUILD_FAIL | precision (strict) | "
             "precision (lenient) | fix rate |", "|---|---|---|---|---|---|---|---|---|"]
    for ap in ORDER:
        a = s["approaches"][ap]
        v = a["verdicts"]
        lines.append(f"| {LABEL[ap]} | {a['submitted']}/{len(s['valid_units'])} | {v['FIXED']} | {v['HARMFUL']} | "
                     f"{v['NOT_FIXED']} | {v['BUILD_FAIL']} | {pct(*a['precision'])} | "
                     f"{pct(*a['precision_lenient'])} | {pct(*a['fix_rate'])} |")
    lines += ["", "| pair | units | only first fixed | only second fixed | exact McNemar p |", "|---|---|---|---|---|"]
    for p in s["paired"]:
        lines.append(f"| {LABEL[p['a']]} vs {LABEL[p['b']]} | {p['units']} | {p['only_a']} | {p['only_b']} | "
                     f"{p['p_exact_mcnemar']:.3g} |")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.parse_args(argv)
    valid, grades = load()
    s = summarize(valid, grades)
    (RES / "score.json").write_text(json.dumps(s, indent=1) + "\n")
    print(table(s))
    return 0


if __name__ == "__main__":
    sys.exit(main())
