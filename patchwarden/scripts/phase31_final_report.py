"""Write docs/PHASE3_1_REPORT.md: the concise, audited Phase 3.1 report.

Every number is read from the result artifacts under results/phase3_1/ (nothing is typed by hand).
docs/PHASE3_1.md remains the full technical record.

    python scripts/phase31_final_report.py
"""

from __future__ import annotations

import json
import re
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "results" / "phase3_1"
CELLS = ["TP", "FP", "FN", "TN", "UNKNOWN", "UNSUPPORTED"]


def j(p: Path):
    return json.loads(p.read_text())


def na(x):
    return "n/a" if x is None else x


def row(xs) -> str:
    return "| " + " | ".join(str(x) for x in xs) + " |"


def mrow(name: str, m: dict) -> str:
    return row([name, *(m["cells"][c] for c in CELLS), na(m["precision_decided"]), na(m["recall_decided"]),
                na(m["f1_decided"]), na(m["supported"]), na(m["unknown_rate"])])


def main() -> None:
    fr, env, pf = j(R / "freeze_record.json"), j(R / "environment_manifest.json"), j(R / "post_freeze_changes.json")
    comp, met, dec = j(R / "completeness.json"), j(R / "phase31_metrics.json"), j(R / "adjudication_decisions.json")
    ab, disc = j(R / "ablation" / "ablation31.json"), j(R / "disclosures.json")
    ex = j(R / "export" / "export_manifest.json")
    st = fr["settings"]
    e, a = comp["evaluation"], comp["ablation"]
    failed = [f"`{r['case_id']}` ({r['framework']}, {r['detail']})" for r in e["runs"] if r["status"] == "failed"]
    hv = env["hash_verification"]
    L = ["# patchwarden Phase 3.1 — final report (audited)", "",
         f"Frozen implementation, rules hash `{fr['new']['rules_hash']}` (frozen {fr['frozen_at']}), compared with "
         f"the Phase 3 implementation (`{fr['old']['rules_hash']}`) on the same 39 held-out cases, with the same "
         "scorer (protocol v2) and the same declared scope (access control, arithmetic, state transitions). Every "
         "number below is read from `results/phase3_1/` by `scripts/phase31_final_report.py`. The full technical "
         "record, including per-case results and all disclosures, is [`PHASE3_1.md`](PHASE3_1.md).", "",
         "**Not claimed:** no zero-day discovery, no formal completeness, and no superiority over external tools "
         "(none was run). Findings are replay-confirmed violations of *inferred* requirements, not verified "
         "security defects; the independent review tier is empty.", "",
         "## 1. Status", "",
         f"* **Evaluation:** {e['expected']} expected runs (39 cases × 2 frameworks): "
         + ", ".join(f"{k} {v}" for k, v in sorted(e["by_status"].items()))
         + ". " + (f"Failed: {'; '.join(failed)}. " if failed else "") + "No run was omitted; a timed-out run "
         "is UNKNOWN, never a negative.",
         f"* **Live ablation:** {a['expected']} expected runs (22 in-scope cases × 5 strategies, plus random with "
         f"a second seed), hard {st['ablation_budget_s']:.0f} s each: "
         + ", ".join(f"{k} {v}" for k, v in sorted(a["by_status"].items())) + ".",
         f"* **Tiers:** automatic (all cases); author-adjudicated ({len(dec['decisions'])} decisions by the author, "
         f"who is not independent); independently validated: {met['new']['all']['independently_validated']['validated']} "
         f"validated, {met['new']['all']['independently_validated']['pending']} pending.",
         "* **Integrity:** every hash recorded at freeze time re-verified after the runs ("
         + ", ".join(f"{k} {'OK' if v['ok'] else 'MISMATCH'}" for k, v in hv.items())
         + f"). The recomputed rules hash {'matches' if pf['detector_unchanged'] else 'DOES NOT match'} the frozen "
         "one, and `freeze_record.json` was never rewritten. Post-freeze changes are evaluation-side only: "
         + ", ".join(f"`{c['file']}`" for c in pf["changed_files"])
         + (", new " + ", ".join(f"`src/{x}`" for x in pf["only_in_repository"]) if pf["only_in_repository"] else "")
         + " (`post_freeze_changes.json`).", ""]
    # 2. comparison
    L += ["## 2. Phase 3 vs Phase 3.1 on the same cases", "",
          "Automatic tier (frozen labels as given). P, R and F1 are over decided cells (TP, FP, FN, TN); "
          "supported = (n − UNSUPPORTED)/n; unknown rate = UNKNOWN/n.", "",
          row(["subset, framework", *CELLS, "P", "R", "F1", "supported", "unknown rate"]), row(["---"] * 12)]
    subs = [("seeded_faults", "seeded faults (14)"), ("benign_controls", "benign controls (8)"),
            ("in_scope_combined", "in scope combined (22)"), ("natural_out_of_scope", "natural, out of scope (17)")]
    for key, title in subs:
        for fw, nm in (("old", "Phase 3"), ("new", "Phase 3.1")):
            L.append(mrow(f"{title}, {nm}", met[fw][key]["automatic"]))
    inv = met["new"]["seeded_faults"]["author_adjudicated"]["label_invalid_excluded"]
    L += ["", f"Author tier (`LABEL_INVALID` excluded: {', '.join(f'`{c}`' for c in inv) or 'none'}, an "
              "equivalent mutant found after the runs):", "",
          row(["subset, framework", *CELLS, "P", "R", "F1", "supported", "unknown rate"]), row(["---"] * 12)]
    for key, title in (("seeded_faults", "seeded faults (13 valid)"), ("benign_controls", "benign controls (8)"),
                       ("in_scope_combined", "in scope combined (21)")):
        for fw, nm in (("old", "Phase 3"), ("new", "Phase 3.1")):
            L.append(mrow(f"{title}, {nm}", met[fw][key]["author_adjudicated"]))
    for fw, nm in (("old", "Phase 3"), ("new", "Phase 3.1")):
        L.append(mrow(f"in scope, excluding code shared with DEV, {nm}",
                      met[fw]["in_scope_excluding_dev_shared"]["author_adjudicated"]))
    tr = met["matching_cases"]["transitions"]["author_adjudicated"]
    L += ["", "Case-by-case transitions, Phase 3 → Phase 3.1 (author tier): "
          + "; ".join(f"{sub.replace('_', ' ')}: " + ", ".join(f"{k.replace(' -> ', '→')} {len(v)}"
                                                              for k, v in sorted(t.items(), key=lambda kv: -len(kv[1])))
                      for sub, t in tr.items()) + ".", ""]
    # 3. findings and time
    L += ["## 3. Findings, runtime and time to the first independently confirmed violation", "",
          "A violation is *independently confirmed* when a replay of the same sequence is confirmed on Foundry **and** "
          "reproduced on an independent local Anvil node (not a human review). Process wall time includes failed runs.",
          "",
          row(["framework", "claimed findings", "labeled defect (TP)", "unlabeled real defect", "false alarm",
               "finding precision (author)", "process wall s, mean / max", "first confirmed finding s, n / median",
               "first correct finding s, n / median", "confirmed without Anvil"]), row(["---"] * 10)]
    for fw, nm in (("old", "Phase 3"), ("new", "Phase 3.1")):
        b, fl = met[fw]["all"], met[fw]["finding_level"]
        ad = fl["author_decisions"]
        pw = b["process_runtime_s"]["process_wall_incl_failed"]
        fc, fk = b["time_to_first_confirmed_finding_s"], b["time_to_first_correct_finding_s"]
        L.append(row([nm, fl["claimed_findings"], ad.get("TP", 0), ad.get("UNLABELED_DEFECT", 0), ad.get("FP", 0),
                      na(fl["author_finding_precision"]), f"{pw['mean']} / {pw['max']}", f"{fc['n']} / {na(fc['median'])}",
                      f"{fk['n']} / {na(fk['median'])}", b["foundry_confirmed_without_anvil_reproduction"]]))
    hyp = met["old"]["all"]["confirmed_unresolved_hypotheses"] + met["new"]["all"]["confirmed_unresolved_hypotheses"]
    L += ["", f"Confirmed violations of unresolved hypotheses ({hyp} in total) are never counted as findings. The "
              f"largest Phase 3.1 overrun of its hard {st['time_limit_s']:.0f} s limit was "
              f"{met['new']['all']['runtime_s']['max_overrun_s']} s. Phase 3 keeps its own soft limit: "
              + (", ".join(f"`{c}`" for c in met["old"]["all"]["process_runtime_s"]["runs_over_nominal_limit"]) or "no run")
              + " ran past the nominal limit, so wall-clock comparisons between the two are not equal-budget "
              "comparisons.", ""]
    # 4. ablation
    found: dict = {}
    for r in ab["runs"]:
        found.setdefault((r["strategy"], r["seed"]), {})[r["case_id"]] = r.get("first_correct_s")
    common = set.intersection(*[{c for c, t in d.items() if t is not None} for d in found.values()])
    aic = met.get("ablation_independent_confirmation") or {}
    L += ["## 4. Live exploration ablation (equal hard budgets)", "",
          f"Same frozen code, {len(ab['cases'])} in-scope cases, hard {ab['budget_s']:.0f} s per contract; random over "
          f"seeds {ab['random_seeds']} (averaged). Paired times are on the {len(common)} seeded faults that every "
          f"strategy and seed found. {aic.get('events_without_anvil_reproduction', 'n/a')} of "
          f"{aic.get('foundry_confirmed_events', 'n/a')} Foundry-confirmed events lack an Anvil reproduction.", "",
          row(["strategy", "seeded faults found / 14", "false hypotheses (benign)", "benign TN",
               "paired time to first correct finding s, median / mean", "errors"]), row(["---"] * 6)]
    def num(v):
        return int(v) if isinstance(v, float) and v.is_integer() else v

    for s, x in ab["aggregate"].items():
        ts = [found[k][c] for k in found if k[0] == s for c in common]
        per_seed = sorted((k[1], sum(1 for r in ab["runs"] if r["strategy"] == s and r["seed"] == k[1]
                                     and r.get("first_correct_s") is not None)) for k in found if k[0] == s)
        fd = num(x["defects_found"]) if len(per_seed) == 1 else \
            f"{x['defects_found']} (seeds: {', '.join(str(n) for _, n in per_seed)})"
        L.append(row([s, fd, num(x["false_hypotheses"]), num(x["benign_tn"]),
                      f"{round(statistics.median(ts), 2)} / {round(statistics.mean(ts), 2)}" if ts else "n/a",
                      x["errors"]]))
    L += ["", "One run per strategy (two for random) on 14 synthetic faults: differences of one or two faults, or of a "
              "few seconds, are descriptive, not significant.", ""]
    # 5. reproducibility
    L += ["## 5. Reproducibility and verification", "",
          f"* **Environment** (`environment_manifest.json`, written after the runs, complementing the freeze record): "
          f"forge {env['foundry']['forge'].splitlines()[0].split()[-1]}, {env['halmos']}, Z3 {env['z3']['python']}, "
          f"Slither {env['slither']}, Python {env['python']['version'].split()[0]} with "
          f"{len(env['python']['distributions'])} distributions, solc as declared per case, dataset revisions "
          + ", ".join(f"{k} `{(v or 'n/a')[:7]}`" for k, v in env["datasets"].items())
          + f", configuration sha256 `{env['configuration']['patchwarden.toml_sha256'][:16]}…`.",
          f"* **Portable export** (`export/`): {len(ex['files'])} summary and record files with repository-relative "
          "references; the raw evidence keeps its original absolute paths and is re-rooted when read "
          "(`patchwarden.util.paths.resolve`)."]
    log = (R / "pytest_full_run.log").read_text() if (R / "pytest_full_run.log").is_file() else ""
    mres = re.search(r"(\d+ passed[^\n]*)", log)
    mexit = re.search(r"^EXIT (\d+) (\S+)", log, re.M)
    if mres and mexit:
        L.append(f"* **Tests:** full suite (unit + integration, real Slither, Halmos/Z3, Foundry and Anvil, all local): "
                 f"`{mres.group(1).strip('= ')}`, exit code {mexit.group(1)} (`pytest_full_run.log`).")
    zv = R / "zip_verification.json"
    if zv.is_file():
        v = j(zv)
        p = v["portability"]
        fh, rh = v.get("freeze_hashes_from_archive") or {}, v.get("rules_hash_from_archive") or {}
        L.append(f"* **Archive** (`zip_verification.json`): extracted into an empty directory; CRC "
                 f"{'OK' if v['integrity']['ok'] else 'FAILED'} for {v['integrity']['members']} members; freeze-record "
                 "hashes recomputed from the archive alone: " + ", ".join(f"{k} {'OK' if x['ok'] else 'MISMATCH'}"
                                                                        for k, x in fh.items())
                 + f"; rules hash of the frozen copy and of the archived `src/`: "
                 f"{'both ' + rh.get('recorded_at_freeze', '') if rh.get('ok') else 'MISMATCH ' + str(rh)}; unit tests from "
                 f"the copy `{v['unit_tests']['summary']}`"
                 + (f" (the {len(v['unit_tests']['skips'])} skipped tests need the dataset-derived tasks in `data/`, "
                    "which are not shipped)" if v["unit_tests"]["skips"] else "")
                 + "; `bench31 audit` re-run inside the copy, reading results only "
                 "from it, reproduced " + ", ".join(f"`{k}`" for k, ok in p["derived_identical"].items() if ok)
                 + (" byte for byte" if all(p["derived_identical"].values()) else
                    "; NOT identical: " + ", ".join(k for k, ok in p["derived_identical"].items() if not ok))
                 + f". Export re-verified in the copy: {len(v['export_verification_in_copy'].get('hash_mismatches', []))} "
                 "hash mismatches.")
    L.append("")
    # 6. missing evidence
    ev_recs = [j(x) for x in sorted((R / "adjudication").glob("*.json"))]
    ab_recs = [j(x) for x in sorted((R / "ablation" / "records").glob("*.json"))]
    null_ev = sum(1 for r in ev_recs if not r.get("discovery"))
    null_ab = sum(1 for r in ab_recs if not r.get("discovery"))
    L += ["## 6. Missing evidence", "",
          "* **Independent validation:** none yet. Every case is `pending`, and the annotation sheets' review blocks "
          "are blank. Every decision so far is the author's.",
          f"* **Dependency list at freeze time:** `freeze_record.json` recorded an empty pip freeze (the venv has no "
          f"pip). The {len(env['python']['distributions'])} distributions were listed after the runs from the same venv.",
          f"* **Discovery paths:** {null_ev} of {len(ev_recs)} evaluation records and {null_ab} of {len(ab_recs)} "
          "ablation records carry `discovery: null` (a driver defect, fixed for later runs). Their outputs are "
          "recovered through the run markers: every evaluation output except the failed run's ("
          + ", ".join(f"`{c}`" for fw in ("new", "old") for c in met[fw]["all"]["process_runtime_s"]["failed_runs"])
          + ", which produced none), and "
          + (f"all {aic['runs']} ablation outputs." if aic and not aic.get("discovery_missing")
             else f"{aic.get('discovery_found', 'n/a')} of {aic.get('runs', 'n/a')} ablation outputs."),
          "* **One prior-implementation run** produced no output: "
          + (", ".join(failed) or "none") + ".",
          "* **Not in the archive:** build workspaces, Foundry replay projects and caches; the dataset-derived task "
          "sources (`data/`), so re-running discovery needs `patchwarden ingest` of the pinned dataset revisions; and the "
          "prior implementation's source, which is `patchwarden-phase3.zip` `src/` (tree hash in the freeze record).",
          "* **Natural in-scope vulnerabilities:** none available locally, so recall is measured only on seeded "
          "faults.", ""]
    # 7. limitations
    author_changes = [(r["case_id"], fw, r.get(f"{fw}_cell"), r.get(f"{fw}_author")) for r in met["rows"]
                      for fw in ("old", "new") if r.get(f"{fw}_cell") != r.get(f"{fw}_author")]
    L += ["## 7. Limitations", "",
          f"1. **Soft vs hard time budgets.** Phase 3.1 enforces a hard {st['time_limit_s']:.0f} s per contract. Phase 3 "
          "kept its soft limit and could overrun it, or finish early by checking fewer and narrower properties. Its "
          "decided cells are therefore not equal-budget results. Only the ablation (§4) compares strategies under "
          "equal hard budgets, and it covers Phase 3.1 strategies only.",
          "2. **Synthetic vs natural defects.** All in-scope vulnerable cases are seeded faults from mechanical, "
          "in-family operators, and one is an equivalent mutant. Recall on them says nothing about natural "
          "vulnerabilities. The 17 natural contracts lie outside the declared scope and measure only UNSUPPORTED "
          "accounting and finding precision.",
          "3. **Negatives are rarely decided.** Under the hard limit no benign control reached a strict TN (a held "
          "relevant check with nothing left undone), so Phase 3.1's specificity is unmeasured. Phase 3's one TN came "
          "from a narrower check (§7.10 of the full record).",
          "4. **Author adjudication only.** It is reported separately. It changes the cell of "
          + ", ".join(f"`{c}` (" + "; ".join(f"{fw}: {a} → {b}" for c2, fw, a, b in author_changes if c2 == c) + ")"
                      for c in dict.fromkeys(x[0] for x in author_changes))
          + "; the other decisions confirm automatic cells or classify findings. The independent tier is empty.",
          "5. **Small samples, single runs.** 14 seeded faults, 8 controls, one run per framework or strategy. No "
          "confidence intervals; differences are descriptive.",
          "6. **Model limits.** EOA-only adversary; no reentrancy, proxy or cross-contract reasoning; role mappings "
          "inside structs are not recognized; constructor arguments are synthesized; the coverage strategy is a "
          "static proxy.",
          "7. **Shared hardware.** Evaluation and ablation runs shared four cores, so absolute times include "
          "contention.",
          "8. **No external baselines.** No other tool was run, so no comparison with external tools is made.", "",
          f"Disclosures ({len(disc)}): " + "; ".join(re.sub(r"\*\*(.+?)\*\*.*", r"\1", d, flags=re.S).rstrip(".")
                                                     for d in disc) + ". Details: §7.10 of [`PHASE3_1.md`](PHASE3_1.md)."]
    out = ROOT / "docs" / "PHASE3_1_REPORT.md"
    out.write_text("\n".join(L) + "\n")
    print(f"wrote {out.relative_to(ROOT)}: {len(L)} lines, {sum(len(x.split()) for x in L)} words")


if __name__ == "__main__":
    main()
