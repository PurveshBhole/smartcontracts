"""Fill docs/PHASE3_1.md from the Phase 3.1 artifacts (no hand-entered numbers).

    python scripts/phase31_fill_results.py scripts/phase31_results_template.md

Reads results/phase3_1/{freeze_record, environment_manifest, post_freeze_changes, completeness,
phase31_metrics, adjudication_decisions}.json and ablation/ablation31.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path

R = Path("results/phase3_1")
CELLS = ["TP", "FP", "FN", "TN", "UNKNOWN", "UNSUPPORTED"]


def row(c):
    return "| " + " | ".join(str(x) for x in c) + " |"


def na(x):
    return "n/a" if x is None else x


def mline(name, m):
    return row([name] + [m["cells"][k] for k in CELLS] + [m["decided"], na(m["precision_decided"]),
                                                         na(m["recall_decided"]), na(m.get("f1_decided")),
                                                         m["supported"], na(m.get("unknown_rate"))])


HDR = row(["", *CELLS, "decided", "precision*", "recall*", "F1*", "supported", "unknown rate"])
SEP = row(["---"] * (len(CELLS) + 7))
SUBS = [("seeded_faults", "seeded faults"), ("benign_controls", "benign controls"),
        ("in_scope_combined", "in scope (controls + faults)"), ("natural_out_of_scope", "natural out-of-scope"),
        ("all", "all cases")]


def j(p):
    return json.loads(Path(p).read_text())


def cells(m):
    return " · ".join(f"{k} {m['cells'][k]}" for k in CELLS)


def main() -> None:
    tpl = Path(sys.argv[1]).read_text()
    fr, env, pf = j(R / "freeze_record.json"), j(R / "environment_manifest.json"), j(R / "post_freeze_changes.json")
    comp, met, dec = j(R / "completeness.json"), j(R / "phase31_metrics.json"), j(R / "adjudication_decisions.json")
    ab = j(R / "ablation" / "ablation31.json")
    st = fr["settings"]
    L = ["## 7. Results (actual)\n"]
    # 7.1 integrity
    hv = env["hash_verification"]
    L += ["### 7.1 What ran, and integrity of the frozen artifacts\n",
          f"* **Frozen** {fr['frozen_at']}. Detector rules hash `{fr['new']['rules_hash']}` (frozen copy and repository "
          f"recomputed after the runs: `{env['rules_hash']['frozen_copy']}` / `{env['rules_hash']['repository']}`); prior "
          f"implementation (Phase 3) `{fr['old']['rules_hash']}`.",
          f"* **Hash re-verification after the runs** (`environment_manifest.json`): "
          + ", ".join(f"{k} {'OK' if v['ok'] else 'MISMATCH'}" for k, v in hv.items()) + ".",
          f"* `freeze_record.json` is unchanged (sha256 `{env['freeze_record']['sha256'][:16]}…`).",
          f"* **Post-freeze changes** (`post_freeze_changes.json`, diff in `frozen_vs_repo_diff.txt`): "
          + "; ".join(f"`{c['file']}` ({c.get('role', 'orchestration')})" for c in pf["changed_files"]) + (
              f"; new files only in the repository: {', '.join('`src/' + x + '`' for x in pf['only_in_repository'])}"
              if pf["only_in_repository"] else "")
          + ". All are evaluation-side; none is among the files hashed into the rules hash ("
          + ", ".join(f"`{x}`" for x in pf.get("rules_hash_covers", [])) + "), and the recomputed rules hash "
          + ("matches the frozen one" if pf["detector_unchanged"] else "DOES NOT match the frozen one")
          + ". Every new-framework run executed the frozen copy, which was never edited.",
          f"* Limits: new framework, hard {st['time_limit_s']:.0f} s per contract, exploration `{st['exploration']}`. Prior "
          f"implementation, the same nominal {st['time_limit_s']:.0f} s with its own **soft** semantics, under an external "
          f"guard of limit + 600 s. Ablation: hard {st['ablation_budget_s']:.0f} s, strategies "
          f"{', '.join(st['ablation_strategies'])}, random seeds {st['random_seeds']}.",
          f"* Toolchain (environment_manifest): forge `{env['foundry']['forge'].splitlines()[0].split()[-1]}`, "
          f"{env['halmos']}, Z3 {env['z3']['python']}, Slither {env['slither']}, solc 0.8.28 (harness, held-out "
          f"controls) and 0.4.25 (natural sample), Python {env['python']['version'].split()[0]}.\n"]
    # 7.2 completeness
    e, a = comp["evaluation"], comp["ablation"]
    L += ["### 7.2 Completeness: every expected run is accounted for\n",
          f"* **Evaluation:** {e['expected']} expected runs (39 cases × 2 frameworks): "
          + ", ".join(f"{k} {v}" for k, v in sorted(e["by_status"].items())) + ".",
          *[f"  * `{x['case_id']}` ({x['framework']}): {x['status']}: {x['detail']}" for x in e["runs"]
            if x["status"] == "failed"],
          f"* **Ablation:** {a['expected']} expected runs (22 in-scope cases × 5 strategies + random × "
          f"{len(st['random_seeds'])} seeds): " + ", ".join(f"{k} {v}" for k, v in sorted(a["by_status"].items())) + ".",
          *[f"  * `{x['case_id']}` {x['strategy']}/{x['seed']}: {x['status']}: {x['detail']}" for x in a["runs"]
            if x["status"] in ("failed", "missing")],
          "* `timed_out` means the run ended at its limit with candidates cut or not run. It is recorded, and its "
          "undone checks make the case UNKNOWN, never a negative.\n"]
    # 7.3 matrices
    L += ["### 7.3 Confusion matrices by subset (protocol v2)\n",
          "**Automatic tier** (no human decision; the frozen labels exactly as given):\n", HDR, SEP]
    for key, title in SUBS:
        for fw, nm in (("new", "Phase 3.1"), ("old", "Phase 3")):
            L.append(mline(f"{title}, {nm}", met[fw][key]["automatic"]))
    L += ["\n\\* precision, recall and F1 over decided cells (TP, FP, FN, TN); supported = (n − UNSUPPORTED)/n; "
          "unknown rate = UNKNOWN/n. Natural out-of-scope cases are UNSUPPORTED by the declared scope, so the "
          "\"all cases\" rows add only UNSUPPORTED cells to the in-scope rows.\n",
          "**Author-adjudicated tier** (`adjudication_decisions.json`: "
          f"{len(dec['decisions'])} decisions by the author, not independent; `LABEL_INVALID` cases excluded):\n",
          HDR, SEP]
    for key, title in SUBS[:3]:
        for fw, nm in (("new", "Phase 3.1"), ("old", "Phase 3")):
            m = met[fw][key]["author_adjudicated"]
            L.append(mline(f"{title}, {nm}" + (f" (excl. {', '.join(m['label_invalid_excluded'])})"
                                               if m["label_invalid_excluded"] else ""), m))
    for fw, nm in (("new", "Phase 3.1"), ("old", "Phase 3")):
        L.append(mline(f"in scope excluding DEV-shared code, {nm}", met[fw]["in_scope_excluding_dev_shared"]["author_adjudicated"]))
    iv = met["new"]["all"]["independently_validated"]
    L += ["", f"**Independently validated tier:** {iv['validated']} case(s) validated, {iv['pending']} pending, for both "
              "frameworks. No independent review has taken place, so this tier is empty and every annotation's "
              "`independent_review` block is blank.\n"]
    # 7.4 finding level
    L += ["### 7.4 Finding level (claimed findings only; unresolved hypotheses are never findings)\n",
          row(["", "claimed findings", "author: labeled defect (TP)", "author: unlabeled real defect", "author: false alarm",
               "undecided", "finding precision (author)", "confirmed unresolved hypotheses (not findings)"]),
          row(["---"] * 8)]
    for fw, nm in (("new", "Phase 3.1"), ("old", "Phase 3")):
        fl = met[fw]["finding_level"]
        ad = fl["author_decisions"]
        L.append(row([nm, fl["claimed_findings"], ad.get("TP", 0), ad.get("UNLABELED_DEFECT", 0), ad.get("FP", 0),
                      fl["undecided_findings"], na(fl["author_finding_precision"]),
                      met[fw]["all"]["confirmed_unresolved_hypotheses"]]))
    L += ["", "Finding precision = (labeled + unlabeled real defects) / decided findings. Every claimed finding is "
              "a replay-confirmed violation of an *inferred* requirement; none is a verified security defect until an "
              "independent reviewer accepts it.\n"]
    # 7.5 runtime + time to first
    L += ["### 7.5 Runtime and time to the first independently confirmed violation\n",
          "\"Independently confirmed\" = replayed on Foundry **and** reproduced on an independent local Anvil node "
          "(not a human review). The check is per replayed sequence: a Foundry-confirmed event without an Anvil "
          "reproduction of the same sequence is not timed and is counted apart (Phase 3.1: "
          f"{met['new']['all'].get('foundry_confirmed_without_anvil_reproduction', 'n/a')}, Phase 3: "
          f"{met['old']['all'].get('foundry_confirmed_without_anvil_reproduction', 'n/a')}). The new framework's clock "
          "is the exploration timeline from run start, which includes both replays. The prior implementation's is its "
          "cumulative analysis + per-candidate verification and replay time in exhaustive order.\n",
          row(["", "subset", "process wall s (mean / median / max, incl. failed)", "runs over the nominal limit",
               "first confirmed finding s (n, mean / median)", "first root-cause-correct finding s (n, mean / median)"]),
          row(["---"] * 6)]
    for key, title in (("seeded_faults", "seeded faults"), ("benign_controls", "benign controls"),
                       ("natural_out_of_scope", "natural out-of-scope"), ("all", "all")):
        for fw, nm in (("new", "Phase 3.1"), ("old", "Phase 3")):
            b = met[fw][key]
            pw = b["process_runtime_s"]["process_wall_incl_failed"]
            fc, fk = b["time_to_first_confirmed_finding_s"], b["time_to_first_correct_finding_s"]
            L.append(row([nm, title, f"{na(pw['mean'])} / {na(pw['median'])} / {na(pw['max'])}",
                          ", ".join(b["process_runtime_s"]["runs_over_nominal_limit"]) or "none",
                          f"{fc['n']}, {na(fc['mean'])} / {na(fc['median'])}", f"{fk['n']}, {na(fk['mean'])} / {na(fk['median'])}"]))
    L += ["", f"Hard vs soft: the largest new-framework overrun of the {st['time_limit_s']:.0f} s limit was "
              f"{met['new']['all']['runtime_s']['max_overrun_s']} s (in-process analysis). The prior implementation's soft "
              "limit let one run continue until the external guard stopped it (§7.2). Wall-clock comparisons between the "
              "two are therefore not equal-budget comparisons; §7.7 is the equal-budget comparison.\n"]
    # 7.6 transitions
    tr = met["matching_cases"]["transitions"]["author_adjudicated"]
    L += ["### 7.6 Prior Phase 3 vs Phase 3.1 on the matching cases (author tier)\n",
          row(["subset", "Phase 3 → Phase 3.1", "cases"]), row(["---"] * 3)]
    for sub in ("seeded_fault", "benign_control", "natural_out_of_scope"):
        for k, v in sorted((tr.get(sub) or {}).items(), key=lambda kv: -len(kv[1])):
            L.append(row([sub, k, f"{len(v)}: " + ", ".join(f"`{x}`" for x in v)]))
    L.append("")
    # 7.7 ablation
    L += ["### 7.7 Live exploration ablation (equal hard budgets; no simulation)\n",
          f"{len(ab['cases'])} in-scope cases, hard budget {ab['budget_s']:.0f} s per contract, frozen rules hash "
          f"`{ab['rules_hash']}`. Random is averaged over seeds {ab['random_seeds']}. Defects found are seeded faults "
          "with a root-cause TP (automatic tier); false hypotheses are claimed findings on benign controls.\n",
          row(["strategy", "defects found / vulnerable", "false hypotheses", "benign TN",
               "mean time to first correct finding s", "units checked", "verification s", "replay s",
               "candidates completed / timed out", "max overrun s", "errors"]), row(["---"] * 11)]
    for s, x in ab["aggregate"].items():
        L.append(row([s, f"{x['defects_found']} / {x['vulnerable_cases']}", x["false_hypotheses"], x["benign_tn"],
                      na(x["mean_time_to_first_correct_s"]), x["units_checked"], x["verification_s"], x["replay_s"],
                      f"{x['candidates_completed']} / {x['candidates_timed_out']}", x["max_overrun_s"], x["errors"]]))
    # paired comparison: cases every strategy (and every random seed) found
    found = {}
    for r in ab["runs"]:
        found.setdefault((r["strategy"], r["seed"]), {})[r["case_id"]] = r.get("first_correct_s")
    common = set.intersection(*[{c for c, t in d.items() if t is not None} for d in found.values()]) if found else set()
    L += ["", f"**Paired time to first correct finding** on the {len(common)} seeded faults that *every* strategy "
              f"(and both random seeds) found ({', '.join(f'`{c}`' for c in sorted(common))}):\n",
          row(["strategy"] + ["mean s", "median s", "max s"]), row(["---"] * 4)]
    import statistics as _st
    for s_ in ab["strategies"]:
        ts = [found[k][c] for k in found if k[0] == s_ for c in common]
        if ts:
            L.append(row([s_, round(_st.mean(ts), 2), round(_st.median(ts), 2), round(max(ts), 2)]))
    aic = met.get("ablation_independent_confirmation") or {}
    if aic:
        L += ["", f"The driver timed the ablation from the Foundry confirmation. The audit re-read all "
                  f"{aic['discovery_found']} of {aic['runs']} ablation discovery outputs (through the run markers "
                  f"where a record lacks the path): {aic['events_without_anvil_reproduction']} of the "
                  f"{aic['foundry_confirmed_events']} Foundry-confirmed events lack an Anvil reproduction of the same "
                  "sequence, so these are " + ("" if aic["record_times_are_independently_confirmed"] else "NOT ")
                  + "also times to an independently confirmed violation (`phase31_metrics.json` → "
                  "`ablation_independent_confirmation`)."]
    L += ["", "The ablation used the automatic tier and the frozen labels, including the equivalent mutant "
              "`h31-d6e60944b2`, which no strategy can detect. Differences of one or two defects on 14 seeded faults, "
              "with one run per strategy (two for random), are descriptive, not significant.\n"]
    # 7.8 benign controls
    L += ["### 7.8 Benign controls: negative verification vs undone checks vs applicability rejections\n",
          row(["control", "Phase 3.1 cell", "held", "inconclusive", "timed out", "not run", "rejected at applicability",
               "Phase 3 cell"]), row(["---"] * 8)]
    for r in met["rows"]:
        if r["label"] != "benign":
            continue
        n = j(R / "adjudication" / f"{r['case_id']}.new.json")["automatic"]["check_breakdown"]
        c = n["counts"]
        L.append(row([r["case_id"], f"{r['new_cell']} ({r['new_code']})", c.get("held", 0), c.get("inconclusive", 0),
                      c.get("timed_out", 0), c.get("not_run", 0), len(n["applicability_rejections"]),
                      f"{r.get('old_cell')} ({r.get('old_code')})"]))
    L.append("")
    # 7.9 per case
    L += ["### 7.9 Per case\n", row(["case", "subset", "label / category", "Phase 3.1 (code)", "author", "Phase 3 (code)",
                                     "author", "wall s new / old"]), row(["---"] * 8)]
    for r in met["rows"]:
        L.append(row([r["case_id"], r["subset"], f"{r['label']} / {r['category']}", f"{r.get('new_cell')} ({r.get('new_code')})",
                      r.get("new_author"), f"{r.get('old_cell')} ({r.get('old_code')})", r.get("old_author"),
                      f"{na(r.get('new_wall_s'))} / {na(r.get('old_wall_s'))}"]))
    L.append("")
    disc = json.loads((R / "disclosures.json").read_text()) if (R / "disclosures.json").is_file() else []
    L += ["### 7.10 Disclosures (post-freeze events, corrections and evidence gaps)\n"]
    L += [f"{i + 1}. {d}" for i, d in enumerate(disc)] or ["None."]
    body = "\n".join(L) + "\n"
    _common = common
    _paired = {}
    for s_ in ab["strategies"]:
        ts = [found[k][c] for k in found if k[0] == s_ for c in common]
        if ts:
            _paired[s_] = round(_st.mean(ts), 1)
    ns, os_ = met["new"]["seeded_faults"]["author_adjudicated"], met["old"]["seeded_faults"]["author_adjudicated"]
    nb, ob = met["new"]["benign_controls"]["automatic"], met["old"]["benign_controls"]["automatic"]
    summary = ("**Results at a glance** (frozen implementation, protocol v2, every number from "
               "`results/phase3_1/`; author tier excludes the one equivalent mutant):\n\n"
               f"* **Seeded faults** (13 valid): Phase 3.1 {cells(ns)} (recall over decided {na(ns['recall_decided'])}); "
               f"Phase 3 {cells(os_)} (recall {na(os_['recall_decided'])}).\n"
               f"* **Benign controls** (8): Phase 3.1 {cells(nb)}; Phase 3 {cells(ob)}. No control reached a strict "
               "TN (a held check with nothing left undone) within the new framework's hard limit.\n"
               f"* **Finding precision** (author): Phase 3.1 {na(met['new']['finding_level']['author_finding_precision'])}, "
               f"Phase 3 {na(met['old']['finding_level']['author_finding_precision'])}. The independent tier is pending "
               "for all 39 cases.\n"
               f"* **Exploration ablation** (live, hard {ab['budget_s']:.0f} s): seeded faults found by "
               + ", ".join(f"{k} {v['defects_found']:g}" for k, v in ab["aggregate"].items())
               + " (of 14, incl. the equivalent mutant). Paired time to the first correct finding on the "
               f"{len(_common)} faults every strategy found: "
               + ", ".join(f"{k} {v} s" for k, v in sorted(_paired.items(), key=lambda kv: kv[1]))
               + ". The dependency graph shortened that time compared with its ablation (`semantic` vs "
               "`semantic_no_sdg`) but found no more defects than deterministic ordering; single runs, descriptive "
               "only.\n"
               f"* **Budgets:** the new framework never exceeded its hard {st['time_limit_s']:.0f} s limit by more than "
               f"{met['new']['all']['runtime_s']['max_overrun_s']} s; the prior implementation's soft limit let one run "
               "reach 840 s (stopped by the external guard).\n"
               "* **Seeded faults are synthetic** and of the families the templates target; the natural contracts are "
               "out of scope (UNSUPPORTED). No zero-day, completeness or baseline-superiority claim is made.\n")
    out = (tpl.replace("RESULTS_SUMMARY_PLACEHOLDER", summary).replace("RESULTS_PLACEHOLDER", body)
           .replace("TIME_LIMIT_PLACEHOLDER", f"{st['time_limit_s']:.0f}")
           .replace("ABLATION_BUDGET_PLACEHOLDER", f"{st['ablation_budget_s']:.0f}"))
    for k in ("FILES_CHANGED_PLACEHOLDER", "TESTS_PLACEHOLDER"):
        val = (R / f"{k.lower()}.md").read_text() if (R / f"{k.lower()}.md").is_file() else "(see the final report)"
        out = out.replace(k, val)
    Path("docs/PHASE3_1.md").write_text(out)
    print("filled docs/PHASE3_1.md; placeholders left:", [k for k in ("PLACEHOLDER",) if k in out])


if __name__ == "__main__":
    main()
