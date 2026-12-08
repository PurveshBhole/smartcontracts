# patchwarden Phase 3.1 — final report (audited)

Frozen implementation, rules hash `f0acc0e40298cddf` (frozen 2026-11-03T18:52:41Z), compared with the Phase 3 implementation (`199ab4563110b450`) on the same 39 held-out cases, with the same scorer (protocol v2) and the same declared scope (access control, arithmetic, state transitions). Every number below is read from `results/phase3_1/` by `scripts/phase31_final_report.py`. The full technical record, including per-case results and all disclosures, is [`PHASE3_1.md`](PHASE3_1.md).

**Not claimed:** no zero-day discovery, no formal completeness, and no superiority over external tools (none was run). Findings are replay-confirmed violations of *inferred* requirements, not verified security defects; the independent review tier is empty.

## 1. Status

* **Evaluation:** 78 expected runs (39 cases × 2 frameworks): completed 68, failed 1, timed_out 9. Failed: `sbh-25cf813b19` (old, run failed: timed out (external guard)). No run was omitted; a timed-out run is UNKNOWN, never a negative.
* **Live ablation:** 154 expected runs (22 in-scope cases × 5 strategies, plus random with a second seed), hard 90 s each: completed 91, timed_out 63.
* **Tiers:** automatic (all cases); author-adjudicated (14 decisions by the author, who is not independent); independently validated: 0 validated, 39 pending.
* **Integrity:** every hash recorded at freeze time re-verified after the runs (frozen_src_tree OK, frozen_config_copy OK, repository_config_used_by_runs OK, old_src_tree OK, benchmark_manifest OK, benchmark_labels OK, heldout_sources OK). The recomputed rules hash matches the frozen one, and `freeze_record.json` was never rewritten. Post-freeze changes are evaluation-side only: `src/patchwarden/bench/annotations.py`, `src/patchwarden/bench/evaluate_phase31.py`, `src/patchwarden/cli.py`, new `src/patchwarden/bench/audit31.py`, `src/patchwarden/util/paths.py` (`post_freeze_changes.json`).

## 2. Phase 3 vs Phase 3.1 on the same cases

Automatic tier (frozen labels as given). P, R and F1 are over decided cells (TP, FP, FN, TN); supported = (n − UNSUPPORTED)/n; unknown rate = UNKNOWN/n.

| subset, framework | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | P | R | F1 | supported | unknown rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| seeded faults (14), Phase 3 | 1 | 0 | 10 | 0 | 3 | 0 | 1.0 | 0.0909 | 0.1667 | 1.0 | 0.2143 |
| seeded faults (14), Phase 3.1 | 8 | 0 | 1 | 0 | 5 | 0 | 1.0 | 0.8889 | 0.9412 | 1.0 | 0.3571 |
| benign controls (8), Phase 3 | 0 | 1 | 0 | 1 | 6 | 0 | 0.0 | n/a | 0.0 | 1.0 | 0.75 |
| benign controls (8), Phase 3.1 | 0 | 1 | 0 | 0 | 7 | 0 | 0.0 | n/a | 0.0 | 1.0 | 0.875 |
| in scope combined (22), Phase 3 | 1 | 1 | 10 | 1 | 9 | 0 | 0.5 | 0.0909 | 0.1538 | 1.0 | 0.4091 |
| in scope combined (22), Phase 3.1 | 8 | 1 | 1 | 0 | 12 | 0 | 0.8889 | 0.8889 | 0.8889 | 1.0 | 0.5455 |
| natural, out of scope (17), Phase 3 | 0 | 0 | 0 | 0 | 0 | 17 | n/a | n/a | n/a | 0.0 | 0.0 |
| natural, out of scope (17), Phase 3.1 | 0 | 0 | 0 | 0 | 0 | 17 | n/a | n/a | n/a | 0.0 | 0.0 |

Author tier (`LABEL_INVALID` excluded: `h31-d6e60944b2`, an equivalent mutant found after the runs):

| subset, framework | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | P | R | F1 | supported | unknown rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| seeded faults (13 valid), Phase 3 | 1 | 0 | 9 | 0 | 3 | 0 | 1.0 | 0.1 | 0.1818 | 1.0 | 0.2308 |
| seeded faults (13 valid), Phase 3.1 | 8 | 0 | 1 | 0 | 4 | 0 | 1.0 | 0.8889 | 0.9412 | 1.0 | 0.3077 |
| benign controls (8), Phase 3 | 0 | 1 | 0 | 1 | 6 | 0 | 0.0 | n/a | 0.0 | 1.0 | 0.75 |
| benign controls (8), Phase 3.1 | 0 | 1 | 0 | 0 | 7 | 0 | 0.0 | n/a | 0.0 | 1.0 | 0.875 |
| in scope combined (21), Phase 3 | 1 | 1 | 9 | 1 | 9 | 0 | 0.5 | 0.1 | 0.1667 | 1.0 | 0.4286 |
| in scope combined (21), Phase 3.1 | 8 | 1 | 1 | 0 | 11 | 0 | 0.8889 | 0.8889 | 0.8889 | 1.0 | 0.5238 |
| in scope, excluding code shared with DEV, Phase 3 | 1 | 1 | 1 | 0 | 6 | 0 | 0.5 | 0.5 | 0.5 | 1.0 | 0.6667 |
| in scope, excluding code shared with DEV, Phase 3.1 | 3 | 1 | 1 | 0 | 4 | 0 | 0.75 | 0.75 | 0.75 | 1.0 | 0.4444 |

Case-by-case transitions, Phase 3 → Phase 3.1 (author tier): benign control: UNKNOWN→UNKNOWN 6, FP→FP 1, TN→UNKNOWN 1; seeded fault: FN→TP 5, FN→UNKNOWN 3, UNKNOWN→TP 2, TP→TP 1, UNKNOWN→UNKNOWN 1, LABEL_INVALID→LABEL_INVALID 1, FN→FN 1; natural out of scope: UNSUPPORTED→UNSUPPORTED 17.

## 3. Findings, runtime and time to the first independently confirmed violation

A violation is *independently confirmed* when a replay of the same sequence is confirmed on Foundry **and** reproduced on an independent local Anvil node (not a human review). Process wall time includes failed runs.

| framework | claimed findings | labeled defect (TP) | unlabeled real defect | false alarm | finding precision (author) | process wall s, mean / max | first confirmed finding s, n / median | first correct finding s, n / median | confirmed without Anvil |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Phase 3 | 4 | 1 | 1 | 2 | 0.5 | 46.53 / 840.11 | 3 / 45.27 | 1 / 45.27 | 0 |
| Phase 3.1 | 11 | 8 | 2 | 1 | 0.9091 | 78.2 / 240.76 | 10 / 17.7 | 8 / 19.18 | 0 |

Confirmed violations of unresolved hypotheses (1 in total) are never counted as findings. The largest Phase 3.1 overrun of its hard 240 s limit was 0.24 s. Phase 3 keeps its own soft limit: `sbh-25cf813b19` ran past the nominal limit, so wall-clock comparisons between the two are not equal-budget comparisons.

## 4. Live exploration ablation (equal hard budgets)

Same frozen code, 22 in-scope cases, hard 90 s per contract; random over seeds [0, 1] (averaged). Paired times are on the 5 seeded faults that every strategy and seed found. 0 of 72 Foundry-confirmed events lack an Anvil reproduction.

| strategy | seeded faults found / 14 | false hypotheses (benign) | benign TN | paired time to first correct finding s, median / mean | errors |
| --- | --- | --- | --- | --- | --- |
| semantic | 8 | 1 | 0 | 16.66 / 15.9 | 0 |
| semantic_cost | 9 | 1 | 0 | 12.63 / 13.35 | 0 |
| semantic_no_sdg | 8 | 1 | 0 | 20.24 / 22.62 | 0 |
| deterministic | 8 | 1 | 0 | 17.54 / 16.52 | 0 |
| random | 6.0 (seeds: 7, 5) | 1 | 0 | 26.33 / 24.33 | 0 |
| coverage | 8 | 1 | 0 | 27.64 / 28.57 | 0 |

One run per strategy (two for random) on 14 synthetic faults: differences of one or two faults, or of a few seconds, are descriptive, not significant.

## 5. Reproducibility and verification

* **Environment** (`environment_manifest.json`, written after the runs, complementing the freeze record): forge 1.5.1-stable, halmos 0.3.3, Z3 4.12.6, Slither 0.11.6, Python 3.12.3 with 65 distributions, solc as declared per case, dataset revisions sb-heists `ac0fbc2`, FORGE-Curated `c2829d4`, configuration sha256 `8ba69b61dfc67dbe…`.
* **Portable export** (`export/`): 241 summary and record files with repository-relative references; the raw evidence keeps its original absolute paths and is re-rooted when read (`patchwarden.util.paths.resolve`).
* **Tests:** full suite (unit + integration, real Slither, Halmos/Z3, Foundry and Anvil, all local): `300 passed in 518.96s (0:08:38)`, exit code 0 (`pytest_full_run.log`).
* **Archive** (`zip_verification.json`): extracted into an empty directory; CRC OK for 3770 members; freeze-record hashes recomputed from the archive alone: frozen_src_tree OK, frozen_config_copy OK, repository_config OK, benchmark_manifest OK, benchmark_labels OK, heldout_sources OK; rules hash of the frozen copy and of the archived `src/`: both f0acc0e40298cddf; unit tests from the copy `253 passed, 3 skipped in 3.31s` (the 3 skipped tests need the dataset-derived tasks in `data/`, which are not shipped); `bench31 audit` re-run inside the copy, reading results only from it, reproduced `completeness.json`, `phase31_evaluation.json`, `phase31_evaluation_adjudicated.json`, `phase31_metrics.json`, `export/export_manifest.json` byte for byte. Export re-verified in the copy: 0 hash mismatches.

## 6. Missing evidence

* **Independent validation:** none yet. Every case is `pending`, and the annotation sheets' review blocks are blank. Every decision so far is the author's.
* **Dependency list at freeze time:** `freeze_record.json` recorded an empty pip freeze (the venv has no pip). The 65 distributions were listed after the runs from the same venv.
* **Discovery paths:** 78 of 78 evaluation records and 126 of 154 ablation records carry `discovery: null` (a driver defect, fixed for later runs). Their outputs are recovered through the run markers: every evaluation output except the failed run's (`sbh-25cf813b19`, which produced none), and all 154 ablation outputs.
* **One prior-implementation run** produced no output: `sbh-25cf813b19` (old, run failed: timed out (external guard)).
* **Not in the archive:** build workspaces, Foundry replay projects and caches; the dataset-derived task sources (`data/`), so re-running discovery needs `patchwarden ingest` of the pinned dataset revisions; and the prior implementation's source, which is `patchwarden-phase3.zip` `src/` (tree hash in the freeze record).
* **Natural in-scope vulnerabilities:** none available locally, so recall is measured only on seeded faults.

## 7. Limitations

1. **Soft vs hard time budgets.** Phase 3.1 enforces a hard 240 s per contract. Phase 3 kept its soft limit and could overrun it, or finish early by checking fewer and narrower properties. Its decided cells are therefore not equal-budget results. Only the ablation (§4) compares strategies under equal hard budgets, and it covers Phase 3.1 strategies only.
2. **Synthetic vs natural defects.** All in-scope vulnerable cases are seeded faults from mechanical, in-family operators, and one is an equivalent mutant. Recall on them says nothing about natural vulnerabilities. The 17 natural contracts lie outside the declared scope and measure only UNSUPPORTED accounting and finding precision.
3. **Negatives are rarely decided.** Under the hard limit no benign control reached a strict TN (a held relevant check with nothing left undone), so Phase 3.1's specificity is unmeasured. Phase 3's one TN came from a narrower check (§7.10 of the full record).
4. **Author adjudication only.** It is reported separately. It changes the cell of `h31-d6e60944b2` (old: FN → LABEL_INVALID; new: UNKNOWN → LABEL_INVALID); the other decisions confirm automatic cells or classify findings. The independent tier is empty.
5. **Small samples, single runs.** 14 seeded faults, 8 controls, one run per framework or strategy. No confidence intervals; differences are descriptive.
6. **Model limits.** EOA-only adversary; no reentrancy, proxy or cross-contract reasoning; role mappings inside structs are not recognized; constructor arguments are synthesized; the coverage strategy is a static proxy.
7. **Shared hardware.** Evaluation and ablation runs shared four cores, so absolute times include contention.
8. **No external baselines.** No other tool was run, so no comparison with external tools is made.

Disclosures (11): First launch failed in the driver (no tool output); Discovery paths missing from run records; Equivalent mutant found during the post-run audit; Empty dependency list in the freeze record; Prior implementation exceeded its nominal limit; Ablation finished by two processes; A narrower old check produced a TN the new framework did not; Unlabeled real defects on a natural contract; Concurrency; Absolute references in derived summaries (fixed during the audit); The confirmation criterion of the time metrics was enforced after the fact. Details: §7.10 of [`PHASE3_1.md`](PHASE3_1.md).
