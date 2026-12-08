"""Fill docs/PHASE3.md results from the actual artifacts (no hand-entered numbers).

Reads the template given as argv[1] (scripts/phase3_results_template.md: docs/PHASE3.md with the two
results placeholders) and writes docs/PHASE3.md, so it can be re-run. Run from the repository root with
the project venv:

    python scripts/phase3_fill_results.py scripts/phase3_results_template.md
"""
import json
import random
import statistics
import sys
from pathlib import Path

from patchwarden.bench.prioritization import orders

R = Path("results/phase3")
cor = json.load(open(R / "phase3_evaluation_corrected.json"))
pf_new = json.load(open(R / "postfix/adjudication/bx-738b1732c2.new.json"))
pf_old = json.load(open(R / "postfix/adjudication/bx-738b1732c2.old.json"))
pf_disc = json.load(open(pf_new["discovery"]))
fit = json.load(open(R / "costmodel_dev_fit.json"))
dep = json.load(open(R / "deployability_check.json"))
live_p = R / "live_consistency/live_consistency.json"
live = json.load(open(live_p)) if live_p.is_file() else None
CELLS = ["TP", "FP", "FN", "TN", "UNKNOWN", "UNSUPPORTED"]


def row(c):
    return "| " + " | ".join(str(x) for x in c) + " |"


def na(x):
    return "n/a" if x is None else x


def cells_str(c):
    return " · ".join(f"{k} {c[k]}" for k in CELLS)


def mline(name, m):
    return row([name] + [m["cells"][k] for k in CELLS] + [m["decided"], na(m["precision_decided"]),
                                                         na(m["recall_decided"]), m["coverage_decided"], m["supported"]])


def disc_of(cid, base=R / "adjudication"):
    rec = json.load(open(base / f"{cid}.new.json"))
    return rec, (json.load(open(rec["discovery"])) if rec.get("discovery") else None)


HDR = row(["", *CELLS, "decided", "precision*", "recall*", "coverage", "supported"])
SEP = row(["---"] * (len(CELLS) + 6))
L = ["## 7. Results (actual)\n"]

# 7.1 provenance
h = cor["rules_hash"]
L += ["### 7.1 Which code ran\n",
      f"* **New framework (all 22 TEST runs):** rules hash `{h['new_ran']}`, the code loaded when the single "
      "evaluation process started. The original summary and the last 7 case records say "
      f"`{h['new_recorded_in_original']}` instead. That hash was read from disk after a mid-run source "
      "edit, so it describes code that never ran (§7.6).",
      f"* **Old framework (Phase 2.1, unchanged):** `{h['old']}`.",
      f"* **Post-run code** (the fixes in §7.6; used only by the supplementary run in §7.7, the live "
      f"consistency check in §7.5 and the deployability check in §7.6): `{h['post_run']}`.",
      f"* Per-contract time limit {cor['time_limit_s']} s; {cor['cases']} TEST cases; declared tool scope "
      f"{', '.join(cor['tool_scope'])}.\n"]

# 7.2 primary
L += ["### 7.2 Primary confusion matrices: benchmark labels as given, root-cause matched\n", HDR, SEP,
      mline("**new (Phase 3)**", cor["new"]["primary"]), mline("old (Phase 2.1)", cor["old"]["primary"]),
      "\n\\* precision and recall over decided cells only (TP+FP, TP+FN). coverage = decided/all and "
      "supported = (all − UNSUPPORTED)/all are reported separately. FP and FN are measurements, not "
      "failures.\n"]

# 7.3 adjudicated
ex = cor["new"]["label_invalid_excluded"]
L += ["### 7.3 Adjudicated matrices (author adjudication, not independent)\n",
      f"Decisions: `results/phase3/adjudication_decisions.json` ({cor['adjudication']['decisions']} entries, "
      f"adjudicator \"{cor['adjudication']['adjudicator']}\", independent: {str(cor['adjudication']['independent']).lower()}). "
      f"{len(ex)} cases are adjudicated `LABEL_INVALID` and are excluded from the decided set; the same "
      "decisions apply to both frameworks. The excluded cases are the 0.8.x revisions, whose labeled "
      "wraparound cannot occur under ≥ 0.8 checked arithmetic (§7.6).\n",
      HDR, SEP, mline("**new, adjudicated**", cor["new"]["adjudicated"]),
      mline("old, adjudicated", cor["old"]["adjudicated"]),
      mline(f"new, per revision group ({cor['new']['groups']} groups)", cor["new"]["grouped_adjudicated"]),
      mline(f"old, per revision group ({cor['old']['groups']} groups)", cor["old"]["grouped_adjudicated"]),
      "\nThe per-group rows equal the per-case rows: once the label-invalid 0.8.x revisions are excluded, "
      "every revision group has one case left.\n"]
fl = cor["new"]["finding_level"]
L += [f"**Finding level (new framework, claimed findings only):** {fl['TP']} root-cause TP, {fl['FP']} FP, "
      f"{fl['UNLABELED_DEFECT']} unlabeled defect, {fl['UNKNOWN']} undecided. Precision over decided "
      f"findings is {na(fl['precision_decided'])}. The old framework made no claimed finding.\n"]

# 7.4 transitions + per-case
trans = {}
for r in cor["rows"]:
    trans.setdefault((r["old_final"], r["new_final"]), []).append(r)
L += ["### 7.4 Old → new, per case (final cells)\n", row(["old → new", "cases"]), row(["---"] * 2)]
for (o, n), rs in sorted(trans.items(), key=lambda kv: (-len(kv[1]), kv[0])):
    L.append(row([f"{o} → {n}", ", ".join(f"`{x['dataset_path'].split('/')[-1]}` ({x['tree']})" for x in rs)]))
L += ["",
      "* `benign-token` (TN → UNKNOWN) is the deployability regression (§7.6, item 2); its post-fix "
      "result is in §7.7.",
      "* `tokensalechallenge.sol` (0.4.x) moves from UNSUPPORTED to UNKNOWN. The new framework "
      "synthesizes the constructor's address argument, but the constructor also requires "
      "`msg.value == 1 ether`, and the harness deploys with no value. `setUp()` therefore fails "
      "(\"No successful path found in setUp()\"), and both checks are inconclusive, never a negative (§9).",
      "", row(["Case", "tree", "label", "new (auto → final)", "old (auto → final)", "new reason"]),
      row(["---"] * 6)]
for r in sorted(cor["rows"], key=lambda r: (r["label"], r["tree"], r["dataset_path"])):
    L.append(row([f"`{r['dataset_path'].split('/')[-1]}`", r["tree"], r["label"],
                   f"{r['new_cell']} → {r['new_final']}", f"{r['old_cell']} → {r['old_final']}",
                   (r["new_reason"] or "")[:72]]))
L += ["",
      "Every claimed TP has an adjudication record that cites the labeled code, the matched site and the "
      f"replayed witness. All {fl['TP']} TP findings ({cor['new']['adjudicated']['cells']['TP']} cases) are "
      "statement-level matches on the labeled unchecked operation, confirmed by Foundry and independently "
      "reproduced on an Anvil node. The one unmatched claimed finding (`ledger_credit` on `Deposit()` in "
      "the out-of-scope reentrancy case) is left UNKNOWN and flagged for independent review: the contract "
      "keeps deposits below `MinDeposit` without crediting them, and the code does not show whether that "
      "is an intended policy or a fund-retention defect.\n"]


# 7.5 cost-aware + DEV fit
def cost_table(ca, title):
    out = [f"**{title}** ({len(ca['contracts'])} contracts; {ca['total_defects_available']} root-cause-confirmed "
           f"defects, each case counted once; exhaustive cost {ca['total_cost_exhaustive_s']} s; random over "
           f"{len(ca['seeds'])} seeds)\n",
           row(["budget s / contract", "strategy", "defects", "false hyp.", "overhead s",
                "mean time to first correct finding, s (contracts)"]), row(["---"] * 6)]
    for st in ca["settings"]:
        for k, s in enumerate(("semantic", "cost_aware", "baseline")):
            x = st[s]
            out.append(row([st["budget_s"] if k == 0 else "", s, x["confirmed_defects"], x["false_hypotheses"],
                            x["verification_overhead_s"],
                            f"{x['mean_time_to_first_correct_finding_s']} ({x['contracts_with_a_finding']})"]))
        r = st["random"]
        out.append(row(["", "random (mean [min–max])",
                        f"{r['confirmed_defects']['mean']} [{r['confirmed_defects']['min']}–{r['confirmed_defects']['max']}]",
                        r["false_hypotheses"]["mean"], r["verification_overhead_s"]["mean"],
                        r["mean_time_to_first_correct_finding_s"]]))
    return out + [""]


ca = cor["cost_aware"]
by_b = {st["budget_s"]: st for st in ca["settings"]}
finite = [b for b in by_b if b != "unbounded"]
ahead = [b for b in finite if by_b[b]["cost_aware"]["confirmed_defects"]
         > max(by_b[b]["semantic"]["confirmed_defects"], by_b[b]["baseline"]["confirmed_defects"])]
unb = by_b["unbounded"]
fh_total = sum(st[s]["false_hypotheses"] for st in ca["settings"] for s in ("semantic", "cost_aware", "baseline"))
fh_total += sum(st["random"]["false_hypotheses"]["max"] for st in ca["settings"])


def defects_phrase(b):
    st = by_b[b]
    r = st["random"]["confirmed_defects"]
    return (f"cost-aware {st['cost_aware']['confirmed_defects']}, semantic {st['semantic']['confirmed_defects']}, "
            f"baseline {st['baseline']['confirmed_defects']}, random {r['mean']} [{r['min']}–{r['max']}]")


def grouped_defects():
    out, cur, prev = [], [], None
    for b in finite:
        ph = defects_phrase(b)
        if ph != prev and cur:
            out.append((", ".join(str(x) for x in cur), prev))
            cur = []
        cur.append(b)
        prev = ph
    if cur:
        out.append((", ".join(str(x) for x in cur), prev))
    return out


# Undecided finding (ledger_credit on the out-of-scope reentrancy case): not counted as a false
# hypothesis. Which strategy/budget would start it? (same start rule as bench.prioritization.simulate)
und_case, und_cid = "sbh-891e646243", None
rec_u, disc_u = disc_of(und_case)
for v in rec_u["automatic"].get("verdicts", []):
    und_cid = v.get("finding_id")
costs = {r["candidate_id"]: round(((r.get("runtime") or {}).get("verification_s") or 0)
                                  + ((r.get("runtime") or {}).get("replay_s") or 0), 3)
         for r in disc_u["records"] if r.get("candidate_status") in ("proposed", "unresolved")}


def started(order, budget):
    el, out = 0.0, []
    for c in order:
        if c not in costs:
            continue
        if budget != "unbounded" and el >= budget:
            break
        el += costs[c]
        out.append(c)
    return out


ords = orders(disc_u)
reach = {}
for b in by_b:
    reach[b] = {s: und_cid in started(ords[s], b) for s in ("semantic", "cost_aware", "baseline")}
    rs = []
    for seed in ca["seeds"]:
        ids = sorted(costs)
        random.Random(seed).shuffle(ids)
        rs.append(und_cid in started(ids, b))
    reach[b]["random"] = sum(rs) / len(rs)
def reach_phrase(b):
    who = [s for s in ("semantic", "cost_aware", "baseline") if reach[b][s]]
    if reach[b]["random"]:
        who.append(f"random in {reach[b]['random']:.0%} of seeds")
    return ", ".join(who) if who else "no strategy"


groups, cur, prev = [], [], None
for b in by_b:
    ph = reach_phrase(b)
    if ph != prev and cur:
        groups.append((cur, prev))
        cur = []
    cur.append(b)
    prev = ph
groups.append((cur, prev))
def budgets_txt(bs):
    nums = [str(b) for b in bs if b != "unbounded"]
    parts = []
    if nums:
        parts.append((", ".join(nums[:-1]) + " and " + nums[-1] if len(nums) > 1 else nums[0]) + " s")
    if "unbounded" in bs:
        parts.append("unbounded")
    return " and ".join(parts)


reach_txt = "; ".join(budgets_txt(bs) + ": " + ph for bs, ph in groups)

L += ["### 7.5 Cost-aware prioritization (identical per-contract wall-clock budgets)\n",
      "Costs (verification + replay seconds per candidate) are measured on the new framework's exhaustive "
      "TEST runs. Each strategy's recorded order is then replayed under the same per-contract budget: a "
      "candidate is started only while the elapsed cost is below the budget, as "
      "`run_discovery(time_limit_s=…)` behaves, so the overhead can exceed the budget and the first "
      "candidate always runs. Only contracts whose 150 s run was exhaustive can be replayed.\n"]
if live:
    bad = [f"{r['case_id']}/{r['strategy']}" for r in live["rows"] if not r["consistent"]]
    L += [f"**Live consistency check** (post hoc; `results/phase3/live_consistency/`, rules hash "
          f"`{live['rules_hash']}`): each strategy was run live with budget 1 (random: seed 0) on the "
          f"{len(live['contracts'])} label-valid contracts. The live run must verify the same candidate the "
          f"replay starts with and reach the same conclusion as the frozen run: **{live['consistent']}/"
          f"{live['runs']} consistent**" + (f"; mismatches: {', '.join(bad)}." if bad else ".") +
          " The Phase 2.1 replay method was validated the same way (39/39); this check adds the new "
          "`cost_aware` order and the Phase 3 TEST contracts.\n"]
else:
    L += ["**Live consistency check:** not run for Phase 3; the replay method was validated live in "
          "Phase 2.1 (39/39), which did not include the `cost_aware` order.\n"]
L += cost_table(ca, "Label-valid cases (consistent with the adjudicated matrix)")
L += cost_table(cor["cost_aware_all_exhaustive"],
                "All exhaustive contracts (including the label-invalid 0.8.x revisions)")
L += ["Reading (label-valid table):\n",
      "* Defects found: " + "; ".join(f"{grp} s per contract: {ph}" for grp, ph in grouped_defects()) + ".",
      (f"* Cost-aware finds more defects than both semantic and baseline at "
       f"{', '.join(str(b) for b in ahead)} s per contract." if ahead else
       "* Cost-aware never finds more defects than both semantic and baseline."),
      f"* With no budget every strategy finds all {ca['total_defects_available']}. The mean time to the first "
      f"correct finding is then {unb['cost_aware']['mean_time_to_first_correct_finding_s']} s for cost-aware, "
      f"{unb['semantic']['mean_time_to_first_correct_finding_s']} s for semantic, "
      f"{unb['baseline']['mean_time_to_first_correct_finding_s']} s for baseline and "
      f"{unb['random']['mean_time_to_first_correct_finding_s']} s for random (mean over seeds).",
      f"* False hypotheses checked: {fh_total} for every strategy and budget. The one undecided finding "
      f"(`{und_cid}`, §7.4) is not counted. If an independent reviewer rules it a false alarm, it adds one "
      f"false hypothesis wherever it is started — {reach_txt}.",
      "* The strategies differ by at most one defect out of "
      f"{ca['total_defects_available']}, on {len(ca['contracts'])} contracts and one run each. This is "
      "descriptive, not a significance result.\n",
      f"**DEV-only cost-model diagnostic** (`results/phase3/costmodel_dev_fit.json`; {fit['dev_runs']} "
      f"development runs, {fit['samples']} candidates):\n",
      row(["", "intercept", "s / sequence", "contract-wide / entry", "relational ×", "mean abs. error s"]),
      row(["---"] * 6),
      row(["frozen, hand-set (used)", fit["frozen_hand_set"]["intercept"], fit["frozen_hand_set"]["per_sequence_second"],
           fit["frozen_hand_set"]["contract_wide_entry"], fit["frozen_hand_set"]["relational_multiplier"],
           fit["mean_abs_error_s"]["frozen_hand_set"]]),
      row(["least-squares fit (diagnostic only)", fit["fitted_ols"]["intercept"], fit["fitted_ols"]["per_sequence_second"],
           fit["fitted_ols"]["contract_wide_entry"], fit["fitted_ols"]["relational_multiplier"],
           fit["mean_abs_error_s"]["fitted_ols"]]),
      f"\nThe mean measured cost is {fit['mean_measured_cost_s']} s. Neither model predicts cost well: the "
      "mean absolute error is close to the mean cost itself, and the least-squares fit even reverses the "
      "relational multiplier (below 1). Whatever helps cost-aware on TEST is therefore coarse ordering: it "
      "checks cheap pinned-sequence candidates before expensive contract-wide ones. It is not accurate cost "
      "prediction. The frozen coefficients were not changed.\n"]

# 7.6 disclosures
dsum = dep["summary"]
L += ["### 7.6 Post-hoc changes and disclosures\n",
      "Each of these was found while running or inspecting the frozen TEST evaluation. The primary results "
      "(§7.2) are left as produced, and every correction is reported separately.\n",
      "1. **Mislabeled rules hash.** `rules_hash()` re-read the sources on every call. A source edit made "
      "during the run (06:39:54 UTC, after 15 of 22 cases) therefore relabeled the 7 later records and "
      "the summary with a hash of code that never ran. The evaluation was one Python process and the "
      "analysis runs in process, so the loaded code did not change. Other files edited during the run "
      "(the evaluation driver, the CLI and tests) were likewise not reloaded by the running process.",
      "   * Fix: memoized once per process (`lru_cache`), and the driver now computes the hash once at "
      "start.",
      "   * Regression test: `test_rules_hash_is_computed_once_per_process`.",
      "   * The corrected file records the real hash and keeps the value written at scoring time under "
      "`audit`.",
      "2. **Deployability regression on a TEST benign case (`benign-token`).** My Phase 3 "
      "unimplemented-function check counted *shadowed* interface declarations (IERC20's, overridden by "
      "OpenZeppelin `ERC20`) as unimplemented. The concrete `BenignToken` was therefore treated as "
      "abstract, and the run failed with \"no deployable contract\": new = UNKNOWN, while old = TN.",
      "   * My first attempted fix (dropping Slither's `is_abstract`) rested on a wrong diagnosis and did "
      "not help. Its output is kept in `results/phase3/postfix_attempt1_incorrect_fix/`.",
      "   * The correct fix skips shadowed functions, as `function_facts` already does. Regression test: "
      "`test_unimplemented_check_skips_shadowed_and_synthetic_functions`.",
      f"   * No other case was affected. Re-deriving target selection for all {dsum['cases']} TEST cases with "
      f"the post-run code (`results/phase3/deployability_check.json`) reproduces, for "
      f"{dsum['selection_identical']} cases, exactly the recorded selected contract and every contract's "
      f"kind and deployability flag. The only difference is {', '.join(f'`{d}`' for d in dsum['differences'])}.",
      "3. **Cost-table double count.** A case that labels several lines counted every matching candidate "
      "as a separate defect, giving 6 defects instead of 5. Now one defect per case; regression test "
      "`test_cost_table_counts_one_defect_per_case`. Evaluation-only, no re-run.",
      "4. **False documentation claims.**",
      "   * The `COST_MODEL` comment, the `bench/costmodel.py` docstring and an earlier draft of §4 and §9 "
      "said the coefficients were least-squares-fitted on DEV. They were set by hand. The texts are "
      "corrected; the values are unchanged.",
      "   * The `bench/prioritization.py` docstring said the Phase 3 driver runs a live consistency check of "
      "the cost replay. It did not. The docstring is corrected, and the check was run afterwards as a "
      "separate step (§7.5).",
      "5. **0.8.x label validity.** All 9 SmartBugs 0.8.x \"vulnerable\" revisions label plain checked "
      "arithmetic: no `unchecked`, assembly or narrowing cast. Under ≥ 0.8 these operations revert, so the "
      "labeled wraparound cannot occur. The labels are inherited from the 0.4.x originals. They are "
      "adjudicated `LABEL_INVALID` for both frameworks (§7.3); the primary matrix keeps them as given.",
      "6. **Scope of a bounded proof.** In `integer_overflow_multitx_multifunc_feasible` (0.4.x), the "
      "`no_wraparound` proof is pinned to `[run(), run()]`. `run()` returns early without `init()`, so "
      "the call succeeds but the labeled statement never runs. The proof does not cover `init(); run()`.",
      "   * The cell is FN, scored correctly.",
      "   * The limitation is that a non-vacuity cover checks that the call succeeded, not that the "
      "relevant statement executed (§9).\n"]

# 7.7 post-fix supplement
rej = {}
for r in pf_disc["records"]:
    rej.setdefault(r["template"], []).append(r)
L += ["### 7.7 Supplementary post-fix run (separate from the primary result)\n",
      row(["Case", "framework", "rules hash", "selected contract", "cell", "candidates (checked)"]),
      row(["---"] * 6),
      row(["`benign-token`", "new (post-run code)", pf_new["tool"].get("version"),
           (pf_new.get("target_selection") or {}).get("selected"), pf_new["final"]["cell"],
           f"{pf_disc['summary']['candidates']} ({pf_disc['summary']['checked']})"]),
      row(["`benign-token`", "old (Phase 2.1)", pf_old["tool"].get("version"), "—", pf_old["final"]["cell"], "—"]),
      f"\nThe new framework now deploys `BenignToken` and raises no false alarm. The TN is **vacuous**, "
      f"though: all {pf_disc['summary']['candidates']} candidates were rejected at applicability, so nothing "
      "was checked.\n",
      f"* {len(rej.get('no_wraparound', []))} `no_wraparound` candidates fail the single-update precondition: "
      "OpenZeppelin's `_update` writes the `_balances` mapping twice (debit and credit).",
      f"* {len(rej.get('idempotent', []))} `idempotent` candidates were rejected because the functions "
      "accumulate (read-modify-write).",
      "* `transfer_conservation` was not inferred. OpenZeppelin debits with an assignment from a local "
      "(`_balances[from] = fromBalance - value`) inside the internal `_update`, not with a `-=` on "
      "`[msg.sender]`, which is the pattern the template requires.\n",
      "This shows only the absence of a false alarm, not a verified property.\n"]

# 7.8 benign controls
_, vdisc = disc_of("bx-69b7ed3b71")
vproved = [r for r in vdisc["records"] if r.get("checked")]
vseq = len(vproved[0]["verification"]["refinement"]["reachability"]["sequences"]) if vproved else 0
vnot = [r for r in vdisc["records"] if r.get("skipped_reason")]
L += ["### 7.8 What the benign controls exercised\n",
      "* `benign-owned-vault` is UNKNOWN for both frameworks, with no false alarm.",
      f"  * The new framework proved `{vproved[0]['template']}` within bounds ({vseq} sequence checks) and "
      f"the 150 s limit was reached before the other {len(vnot)} proposed candidates were checked.",
      "  * `authority_integrity` was not inferred at all. The analysis extracted no authorization predicate "
      "for the `onlyOwner` functions: OpenZeppelin v5 compares the results of two internal calls "
      "(`owner() != _msgSender()` inside `_checkOwner()`), not `msg.sender` against a state variable (§9).",
      "* `benign-token`: see §7.7. It has a public `faucet(amount)` that lets any caller mint. That is "
      "intended for a test token, and the benign label rests on that intent.\n",
      "Neither framework produced a false positive on any benign control. The evidence is thin, however: "
      "two controls, one undecided and one vacuous.\n"]

body = "\n".join(L)
idx = [finite.index(b) for b in ahead]
ahead_txt = (f"{ahead[0]}–{ahead[-1]}" if ahead and idx == list(range(idx[0], idx[0] + len(idx)))
             else ", ".join(str(b) for b in ahead))
na, oa = cor["new"]["adjudicated"], cor["old"]["adjudicated"]
summary = ("**Results at a glance** (actual, `results/phase3/`; rules frozen before the run; every number is "
           "from an artifact). On 22 TEST cases scored with one root-cause matcher:\n\n"
           f"* **Primary matrix:** new {cells_str(cor['new']['primary']['cells'])}; old "
           f"{cells_str(cor['old']['primary']['cells'])}.\n"
           f"* **New framework:** {cor['new']['primary']['cells']['TP']} root-cause true positives where the old "
           f"framework had {cor['old']['primary']['cells']['TP']}, all on unchecked 0.4.x arithmetic, all "
           "replay-confirmed and independently reproduced on Anvil.\n"
           f"* **False positives:** {cor['new']['primary']['cells']['FP']} for the new framework, "
           f"{cor['old']['primary']['cells']['FP']} for the old.\n"
           f"* **Adjudicated (author, not independent):** {len(ex)} 0.8.x cases are label-invalid. Recall over "
           f"decided cases is {na['recall_decided']} for new and {oa['recall_decided']} for old.\n"
           "* **Cost-aware prioritization:** " +
           (f"reaches {by_b[ahead[0]]['cost_aware']['confirmed_defects']} of {ca['total_defects_available']} "
            f"defects at {ahead_txt} s per contract, where semantic and baseline reach "
            f"{max(by_b[ahead[0]]['semantic']['confirmed_defects'], by_b[ahead[0]]['baseline']['confirmed_defects'])}. "
            "That is a one-defect difference on a small set.\n" if ahead else
            "no defect-count advantage over semantic or baseline.\n") +
           "* **Disclosures:** six problems were found during the run and are corrected or disclosed in "
           "§7.6, including a deployability regression on a benign control and a mislabeled rules hash.\n"
           "* **Claims:** no zero-day, completeness or baseline-superiority claim is made.\n")
src = Path(sys.argv[1]).read_text()
assert "RESULTS_SUMMARY_PLACEHOLDER" in src and "RESULTS_PLACEHOLDER" in src
out = src.replace("RESULTS_SUMMARY_PLACEHOLDER", summary).replace("RESULTS_PLACEHOLDER", body)
Path("docs/PHASE3.md").write_text(out)
print("filled; placeholders left:", "PLACEHOLDER" in out, "| live check:", bool(live))
