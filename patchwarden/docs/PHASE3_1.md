# patchwarden Phase 3.1 — Generalizable Semantic Exploration and Independent Evaluation

Phase 3.1 extends the Phase 3 repository without rewriting the framework: every Phase 1–3 component,
command and test is kept (the 42 Phase 1–3 test files are byte-identical to `patchwarden-phase3.zip`, §11). There is no patch
generation, no zero-day, completeness or baseline-superiority claim, and no automated interaction with
deployed contracts: every execution is a local Foundry test EVM or a local Anvil node, under an EOA-only
adversary model.

**Results at a glance** (frozen implementation, protocol v2, every number from `results/phase3_1/`; author tier excludes the one equivalent mutant):

* **Seeded faults** (13 valid): Phase 3.1 TP 8 · FP 0 · FN 1 · TN 0 · UNKNOWN 4 · UNSUPPORTED 0 (recall over decided 0.8889); Phase 3 TP 1 · FP 0 · FN 9 · TN 0 · UNKNOWN 3 · UNSUPPORTED 0 (recall 0.1).
* **Benign controls** (8): Phase 3.1 TP 0 · FP 1 · FN 0 · TN 0 · UNKNOWN 7 · UNSUPPORTED 0; Phase 3 TP 0 · FP 1 · FN 0 · TN 1 · UNKNOWN 6 · UNSUPPORTED 0. No control reached a strict TN (a held check with nothing left undone) within the new framework's hard limit.
* **Finding precision** (author): Phase 3.1 0.9091, Phase 3 0.5. The independent tier is pending for all 39 cases.
* **Exploration ablation** (live, hard 90 s): seeded faults found by semantic 8, semantic_cost 9, semantic_no_sdg 8, deterministic 8, random 6, coverage 8 (of 14, incl. the equivalent mutant). Paired time to the first correct finding on the 5 faults every strategy found: semantic_cost 13.4 s, semantic 15.9 s, deterministic 16.5 s, semantic_no_sdg 22.6 s, random 24.3 s, coverage 28.6 s. The dependency graph shortened that time compared with its ablation (`semantic` vs `semantic_no_sdg`) but found no more defects than deterministic ordering; single runs, descriptive only.
* **Budgets:** the new framework never exceeded its hard 240 s limit by more than 0.24 s; the prior implementation's soft limit let one run reach 840 s (stopped by the external guard).
* **Seeded faults are synthetic** and of the families the templates target; the natural contracts are out of scope (UNSUPPORTED). No zero-day, completeness or baseline-superiority claim is made.


## 1. Task 1 — a stricter, reviewable evaluation oracle

**Protocol v2** (`bench/score.automatic_cell_v2`, `patchwarden.bench_protocol/2`) keeps Phase 3's root-cause
matcher and changes what may count as a negative:

* **TN requires positive negative verification.** A benign case is TN only if at least one relevant
  property *held within bounds* and no relevant check was left undone. A benign case where nothing
  relevant was checked (no candidate inferred, or every candidate rejected at applicability) is
  `UNKNOWN / not_exercised`. Phase 3 scored such a case TN; that vacuous TN is gone.
* **An inconclusive result is never a negative.** Any relevant check that is inconclusive, timed out,
  not run, an unconfirmed counterexample or a violation of an *unresolved* hypothesis makes the case
  UNKNOWN, with a reason code (`inconclusive`, `timed_out`, `not_run`, `unconfirmed`,
  `hypothesis_only`).
* **Misses are explained.** FN is split into `missed_after_check` (relevant checks held within bounds,
  yet the labeled defect exists, i.e. a bound or model limit) and `no_relevant_check`.
* **Rejections are recorded apart from verification.** Every case's `check_breakdown` lists relevant
  checks by outcome (held / violated / inconclusive / timed out / not run / unsupported) and the
  applicability rejections separately (task 2).

**Three result tiers** (`bench/score.tier_matrices`), never mixed:

1. `automatic`: the automatic cells against the labels as given;
2. `author_adjudicated`: the author's decision where one exists, else the automatic cell, with
   `LABEL_INVALID` cases excluded and listed;
3. `independently_validated`: only cases that carry an independent adjudication, with consensus
   required. All other cases are counted as `pending` and never filled in.

**Root-cause annotations** (`bench/annotations.py`, `patchwarden.rootcause_annotation/1`). For every case
and framework the evaluator writes one annotation per claimed finding, and one per missed defect or per
benign case's negative evidence. Each annotation links four things:

* the **requirement**: statement, origin, validation status, applicability conditions and assumptions,
  with `accepted_automatically: false`;
* the **affected statement**: code-map site, source text and match verdict;
* the **execution effect**: witness steps, Foundry/Anvil confirmation, and the observed pre/post state
  on the independent Anvil replay;
* the **ground-truth evidence**: label, lines, code, source and justification.

Each annotation also carries the automatic and author decisions and an empty `independent_review` block
with the questions a reviewer answers. A Markdown review sheet per case renders the same content.

Tests: `tests/unit/test_phase31_oracle.py`.

## 2. Task 2 — negative controls that are actually exercised

* **Development controls** (`examples/phase2/`, DEV only): three author-written pairs, each a correct
  contract with a seeded-defect twin.
  * `role-delegation`: the owner appoints admins, admins grant and revoke operators, and anyone may
    renounce their own role.
  * `ledger-vault`: repeated deposits, withdrawals and internal transfers, with unchecked debits after
    an explicit check.
  * `escrow-stages`: a three-party staged escrow with terminal states.
* **Held-out controls** (`bench/heldout31/`, TEST only, §6): eight OpenZeppelin-based contracts unused in
  Phases 1–3. They cover role delegation (`AccessControl`), two-step ownership (`Ownable2Step`), pausing
  (`Pausable`), escrow and refund state machines (`Escrow`, `RefundEscrow`), repeated pull payments
  (`PaymentSplitter`), vesting (`VestingWallet`) and an ERC20 with burns (v4.9).
* **Recording.** For every control, applicability rejections, inconclusive / timed-out / not-run checks
  and successful negative verifications are recorded separately (`check_breakdown`, `negative_evidence`
  annotations). A control is TN only with a held relevant check.
* **Making the templates apply to library code** (task 3, developed on DEV only). OpenZeppelin routes
  authorization through `_checkOwner()` and balance updates through internal `_update` helpers. In
  Phase 3 this left the templates unexercised on the OpenZeppelin controls.

## 3. Task 3 — generalized semantic-property inference (developed on DEV only)

* **Inter-procedural effects** (`analysis/effects.py`):
  * internal-call arguments are bound to the callee's parameters, so `_balances[from]` inside a helper
    resolves to `msg.sender` or to an entry-function parameter;
  * helpers that return one simple thing are summarized: `_msgSender()` → `msg.sender`, and getters such
    as `owner()` → the storage variable;
  * local variables carry their value's kind;
  * a read-then-write through a local copy (`b = m[k]; m[k] = b - v`) is recognized as a
    read-modify-write;
  * every effect records whether it executes inside an `unchecked` block (Slither scope).
* **Arithmetic** (`discovery/infer.arithmetic`, `no_wraparound`):
  * operators `+=`, `-=` and `*=` (a multiplier assumed ≥ 1, stated explicitly);
  * scalar, caller-keyed and **parameter-keyed** entries (`m[k]`);
  * **checked/unchecked semantics decided per update**: below 0.8 updates wrap; at 0.8 and above they
    wrap only inside `unchecked`, otherwise the template is *rejected* with the reason "checked
    arithmetic reverts". Phase 3 left this case undecided.
* **Authorization through helpers** (`analysis/slither_runner.predicates_in_irs`): comparisons of helper
  results (`owner() != _msgSender()`) become `msg.sender == _owner` predicates, including private
  variables inherited from a parent. `authority_integrity` is then inferred for OpenZeppelin `Ownable`.
  Role mappings inside structs (`AccessControl`) remain unrecognized (§10).
* **Inter-function relationships** feed exploration (§4): `enables`, `data_flow`, authorization and
  asset-flow edges of the semantic dependency graph order sequences, and templates that measure
  around the last call get dependency prefixes (e.g. `init(); run(x)`).
* **Inferred requirements stay hypotheses.** Conclusions remain `confirmed_violation_inferred_hypothesis`
  and annotations set `accepted_automatically: false`.

DEV evidence (development runs, not the held-out result):

* three Phase 3 FNs (now DEV) are found and replay-confirmed by the new templates and exploration:
  `integer_overflow_mul` (`*=`), `integer_overflow_mapping_sym_1` (parameter key) and
  `integer_overflow_multitx_multifunc_feasible` (`init()` prefix);
* the OpenZeppelin `ERC20` (Phase 3 benign token) now yields `no_wraparound` on its unchecked updates
  and `transfer_conservation`;
* the OpenZeppelin `Ownable` vault yields `authority_integrity`.

Tests: `tests/unit/test_phase3_inference.py` (unchanged) and `tests/integration/test_phase31_explore.py`.

## 4. Task 4 — semantic-guided transaction exploration (`discovery/explore.py`)

* **One pool of units.** The explorer works on a single pool of (candidate property, call sequence)
  units, the same pool for every strategy:
  * contract-wide properties: every sequence up to the depth inference chose;
  * pinned relational properties: their pinned sequence;
  * templates that measure around the last call: every sequence of length ≤ 3 ending with the measured
    call.
* **Strategies** order the pool:
  * `semantic`: candidate priority, plus sequence relevance from the dependency graph (`enables`,
    authorization, asset-flow, shared-storage pairs and the property's own function last), minus a
    penalty per unrelated pair and per extra step, with per-candidate rank decay so every candidate is
    reached early under a budget;
  * `semantic_cost`: the same per expected unit cost (hand-set, not fitted);
  * `semantic_no_sdg`: ablation, without dependency relevance;
  * `deterministic`: shortest first, baseline order;
  * `random`: seeded;
  * `coverage`: greedy static coverage of functions, adjacent pairs and candidates. This is a static
    proxy, not runtime branch coverage.
* **Execution** reuses Halmos and Foundry (no new EVM executor):
  * harnesses are built in batches of 6, with the stack-too-deep storage-mode fallback, remembered per
    candidate, and per-unit isolation;
  * a violated unit is replayed at once on Foundry and an independent Anvil node;
  * a candidate whose violation is confirmed is closed;
  * a candidate is `PROVED_BOUNDED` only if its whole pool was checked; anything partial is UNKNOWN.

Tests: `tests/unit/test_phase31_explore.py`, `tests/integration/test_phase31_explore.py`.

## 5. Task 5 — hard budgets and live comparisons

* **Hard per-contract limit** (`util/budget.py`, default `time_limit_mode="hard"`):
  * the run's budget is a context variable;
  * every subprocess started through `proc.run` (Halmos, `forge build`, `forge test`) is capped at the
    time remaining and refused once the budget is exhausted;
  * Anvil readiness and JSON-RPC waits are capped too;
  * sequence checks and candidates the limit stopped are recorded as `cut` / `not_run` / `timed_out`;
  * only in-process analysis (Slither) cannot be interrupted, and any overrun is recorded (`overrun_s`).

  Phase 3's soft limit (the first candidate always ran to completion) remains available as
  `--time-limit-mode soft`, to reproduce Phase 3.
* **Budget records** (`summary.budget`): wall, analysis, verification and replay time; candidates
  completed, timed out and not run; sequence checks completed, cut and not run; subprocesses cut or
  refused.
* **Live comparisons.** The exploration ablation (§7.7) runs every strategy live under the same hard
  budget. No number in it comes from a cost simulation.

Tests: `tests/unit/test_phase31_budget.py` (subprocess capping and refusal, scoping, detector refusal,
budget accounting), `tests/integration/test_phase31_explore.py` (live limit respected).

## 6. Task 6 — a fresh, frozen held-out evaluation

* **Cases** (`bench/heldout31/`, `PROVENANCE.md`, built by `scripts/phase31_build_heldout.py` before any
  run on them):
  * **8 independent benign controls** (OpenZeppelin v4.9/v5.x modules unused in Phases 1–3, flattened
    from the copies vendored in FORGE-Curated);
  * **14 seeded faults** (mechanical, line-preserving operators: removed access modifier, removed pause
    modifier, removed state precondition, removed balance check before an unchecked subtraction; seed
    31, at most 2 sites per operator and control). Each was reviewed by the author before any run: 2
    harmless candidates were excluded and 14 kept. The post-run audit found one of the 14 to be an
    equivalent mutant (a shadowed function), so 13 are valid (§7.10);
  * **17 natural SmartBugs contracts** from categories never used before and outside the declared scope
    (seed 31; DEV contracts and every Phase 3 case excluded), kept to measure UNSUPPORTED and
    finding-level precision.

  Natural, unused, *in-scope* vulnerable contracts do not exist locally: every SmartBugs
  access-control and arithmetic contract was used in Phases 1–3. FORGE-Curated projects ship without
  build configuration, so detection on them was never supported. Hence the seeded faults (§10).
* **Freeze** (`bench31 freeze`, `freeze_record.json`):
  * the implementation is copied to `results/phase3_1/frozen/src` and every new-framework run executes
    that copy in a subprocess;
  * the record holds the source-tree, rules, configuration, benchmark manifest/labels and held-out
    source hashes, the pip freeze (recorded empty: the venv has no pip, §7.10), tool and dataset/vendor
    revisions, the seeds and the limits. `environment_manifest.json` complements it after the runs
    without rewriting it.

  Nothing in the frozen copy changes after a test result is seen. Post-freeze changes to orchestration
  and reporting code are listed in `post_freeze_changes.json`, and post-freeze events in §7.10.
* **Label isolation.** The manifest carries no labels, the labels file is read only by the scorer, and
  discovery runs blind on comment-stripped `Target.sol` copies (leak scan clean).
* **Old vs new on identical inputs.** The prior implementation is the Phase 3 code (`patchwarden-phase3.zip`
  `src/`, rules hash `199ab4563110b450`). It runs on the same cases with the same limit and the same
  scorer (protocol v2; v1 cells kept for reference) and the same declared scope (`access_control`,
  `arithmetic`, `state_transition`). Its own soft time-limit semantics are kept, so its overruns are
  reported, not corrected.

## 7. Results (actual)

### 7.1 What ran, and integrity of the frozen artifacts

* **Frozen** 2026-11-03T18:52:41Z. Detector rules hash `f0acc0e40298cddf` (frozen copy and repository recomputed after the runs: `f0acc0e40298cddf` / `f0acc0e40298cddf`); prior implementation (Phase 3) `199ab4563110b450`.
* **Hash re-verification after the runs** (`environment_manifest.json`): frozen_src_tree OK, frozen_config_copy OK, repository_config_used_by_runs OK, old_src_tree OK, benchmark_manifest OK, benchmark_labels OK, heldout_sources OK.
* `freeze_record.json` is unchanged (sha256 `558c5ae22b574740…`).
* **Post-freeze changes** (`post_freeze_changes.json`, diff in `frozen_vs_repo_diff.txt`): `src/patchwarden/bench/annotations.py` (evaluation-side reporting: root-cause annotation sheets); `src/patchwarden/bench/evaluate_phase31.py` (evaluation orchestration); `src/patchwarden/cli.py` (command-line interface); new files only in the repository: `src/patchwarden/bench/audit31.py`, `src/patchwarden/util/paths.py`. All are evaluation-side; none is among the files hashed into the rules hash (`patchwarden/discovery/conclude.py`, `patchwarden/discovery/infer.py`, `patchwarden/discovery/prioritize.py`, `patchwarden/discovery/run.py`, `patchwarden/analysis/*.py`, `patchwarden/properties/*.py`, `patchwarden/symbolic/*.py`, `patchwarden/replay/*.py`), and the recomputed rules hash matches the frozen one. Every new-framework run executed the frozen copy, which was never edited.
* Limits: new framework, hard 240 s per contract, exploration `semantic`. Prior implementation, the same nominal 240 s with its own **soft** semantics, under an external guard of limit + 600 s. Ablation: hard 90 s, strategies semantic, semantic_cost, semantic_no_sdg, deterministic, random, coverage, random seeds [0, 1].
* Toolchain (environment_manifest): forge `1.5.1-stable`, halmos 0.3.3, Z3 4.12.6, Slither 0.11.6, solc 0.8.28 (harness, held-out controls) and 0.4.25 (natural sample), Python 3.12.3.

### 7.2 Completeness: every expected run is accounted for

* **Evaluation:** 78 expected runs (39 cases × 2 frameworks): completed 68, failed 1, timed_out 9.
  * `sbh-25cf813b19` (old): failed: run failed: timed out (external guard)
* **Ablation:** 154 expected runs (22 in-scope cases × 5 strategies + random × 2 seeds): completed 91, timed_out 63.
* `timed_out` means the run ended at its limit with candidates cut or not run. It is recorded, and its undone checks make the case UNKNOWN, never a negative.

### 7.3 Confusion matrices by subset (protocol v2)

**Automatic tier** (no human decision; the frozen labels exactly as given):

|  | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | decided | precision* | recall* | F1* | supported | unknown rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| seeded faults, Phase 3.1 | 8 | 0 | 1 | 0 | 5 | 0 | 9 | 1.0 | 0.8889 | 0.9412 | 1.0 | 0.3571 |
| seeded faults, Phase 3 | 1 | 0 | 10 | 0 | 3 | 0 | 11 | 1.0 | 0.0909 | 0.1667 | 1.0 | 0.2143 |
| benign controls, Phase 3.1 | 0 | 1 | 0 | 0 | 7 | 0 | 1 | 0.0 | n/a | 0.0 | 1.0 | 0.875 |
| benign controls, Phase 3 | 0 | 1 | 0 | 1 | 6 | 0 | 2 | 0.0 | n/a | 0.0 | 1.0 | 0.75 |
| in scope (controls + faults), Phase 3.1 | 8 | 1 | 1 | 0 | 12 | 0 | 10 | 0.8889 | 0.8889 | 0.8889 | 1.0 | 0.5455 |
| in scope (controls + faults), Phase 3 | 1 | 1 | 10 | 1 | 9 | 0 | 13 | 0.5 | 0.0909 | 0.1538 | 1.0 | 0.4091 |
| natural out-of-scope, Phase 3.1 | 0 | 0 | 0 | 0 | 0 | 17 | 0 | n/a | n/a | n/a | 0.0 | 0.0 |
| natural out-of-scope, Phase 3 | 0 | 0 | 0 | 0 | 0 | 17 | 0 | n/a | n/a | n/a | 0.0 | 0.0 |
| all cases, Phase 3.1 | 8 | 1 | 1 | 0 | 12 | 17 | 10 | 0.8889 | 0.8889 | 0.8889 | 0.5641 | 0.3077 |
| all cases, Phase 3 | 1 | 1 | 10 | 1 | 9 | 17 | 13 | 0.5 | 0.0909 | 0.1538 | 0.5641 | 0.2308 |

\* precision, recall and F1 over decided cells (TP, FP, FN, TN); supported = (n − UNSUPPORTED)/n; unknown rate = UNKNOWN/n. Natural out-of-scope cases are UNSUPPORTED by the declared scope, so the "all cases" rows add only UNSUPPORTED cells to the in-scope rows.

**Author-adjudicated tier** (`adjudication_decisions.json`: 14 decisions by the author, not independent; `LABEL_INVALID` cases excluded):

|  | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | decided | precision* | recall* | F1* | supported | unknown rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| seeded faults, Phase 3.1 (excl. h31-d6e60944b2) | 8 | 0 | 1 | 0 | 4 | 0 | 9 | 1.0 | 0.8889 | 0.9412 | 1.0 | 0.3077 |
| seeded faults, Phase 3 (excl. h31-d6e60944b2) | 1 | 0 | 9 | 0 | 3 | 0 | 10 | 1.0 | 0.1 | 0.1818 | 1.0 | 0.2308 |
| benign controls, Phase 3.1 | 0 | 1 | 0 | 0 | 7 | 0 | 1 | 0.0 | n/a | 0.0 | 1.0 | 0.875 |
| benign controls, Phase 3 | 0 | 1 | 0 | 1 | 6 | 0 | 2 | 0.0 | n/a | 0.0 | 1.0 | 0.75 |
| in scope (controls + faults), Phase 3.1 (excl. h31-d6e60944b2) | 8 | 1 | 1 | 0 | 11 | 0 | 10 | 0.8889 | 0.8889 | 0.8889 | 1.0 | 0.5238 |
| in scope (controls + faults), Phase 3 (excl. h31-d6e60944b2) | 1 | 1 | 9 | 1 | 9 | 0 | 12 | 0.5 | 0.1 | 0.1667 | 1.0 | 0.4286 |
| in scope excluding DEV-shared code, Phase 3.1 | 3 | 1 | 1 | 0 | 4 | 0 | 5 | 0.75 | 0.75 | 0.75 | 1.0 | 0.4444 |
| in scope excluding DEV-shared code, Phase 3 | 1 | 1 | 1 | 0 | 6 | 0 | 3 | 0.5 | 0.5 | 0.5 | 1.0 | 0.6667 |

**Independently validated tier:** 0 case(s) validated, 39 pending, for both frameworks. No independent review has taken place, so this tier is empty and every annotation's `independent_review` block is blank.

### 7.4 Finding level (claimed findings only; unresolved hypotheses are never findings)

|  | claimed findings | author: labeled defect (TP) | author: unlabeled real defect | author: false alarm | undecided | finding precision (author) | confirmed unresolved hypotheses (not findings) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Phase 3.1 | 11 | 8 | 2 | 1 | 0 | 0.9091 | 0 |
| Phase 3 | 4 | 1 | 1 | 2 | 0 | 0.5 | 1 |

Finding precision = (labeled + unlabeled real defects) / decided findings. Every claimed finding is a replay-confirmed violation of an *inferred* requirement; none is a verified security defect until an independent reviewer accepts it.

### 7.5 Runtime and time to the first independently confirmed violation

"Independently confirmed" = replayed on Foundry **and** reproduced on an independent local Anvil node (not a human review). The check is per replayed sequence: a Foundry-confirmed event without an Anvil reproduction of the same sequence is not timed and is counted apart (Phase 3.1: 0, Phase 3: 0). The new framework's clock is the exploration timeline from run start, which includes both replays. The prior implementation's is its cumulative analysis + per-candidate verification and replay time in exhaustive order.

|  | subset | process wall s (mean / median / max, incl. failed) | runs over the nominal limit | first confirmed finding s (n, mean / median) | first root-cause-correct finding s (n, mean / median) |
| --- | --- | --- | --- | --- | --- |
| Phase 3.1 | seeded faults | 111.1 / 29.92 / 240.76 | none | 8, 37.99 / 19.18 | 8, 37.99 / 19.18 |
| Phase 3 | seeded faults | 23.4 / 21.06 / 46.46 | none | 1, 45.27 / 45.27 | 1, 45.27 / 45.27 |
| Phase 3.1 | benign controls | 103.36 / 30.06 / 240.61 | none | 1, 14.93 / 14.93 | 0, n/a / n/a |
| Phase 3 | benign controls | 20.71 / 21.29 / 42.55 | none | 1, 21.81 / 21.81 | 0, n/a / n/a |
| Phase 3.1 | natural out-of-scope | 39.27 / 9.46 / 240.48 | none | 1, 14.26 / 14.26 | 0, n/a / n/a |
| Phase 3 | natural out-of-scope | 77.73 / 9.82 / 840.11 | sbh-25cf813b19 | 1, 197.06 / 197.06 | 0, n/a / n/a |
| Phase 3.1 | all | 78.2 / 27.85 / 240.76 | none | 10, 33.31 / 17.7 | 8, 37.99 / 19.18 |
| Phase 3 | all | 46.53 / 20.84 / 840.11 | sbh-25cf813b19 | 3, 88.05 / 45.27 | 1, 45.27 / 45.27 |

Hard vs soft: the largest new-framework overrun of the 240 s limit was 0.24 s (in-process analysis). The prior implementation's soft limit let one run continue until the external guard stopped it (§7.2). Wall-clock comparisons between the two are therefore not equal-budget comparisons; §7.7 is the equal-budget comparison.

### 7.6 Prior Phase 3 vs Phase 3.1 on the matching cases (author tier)

| subset | Phase 3 → Phase 3.1 | cases |
| --- | --- | --- |
| seeded_fault | FN -> TP | 5: `h31-13471276fd`, `h31-1ac50f85c9`, `h31-1eb15c855f`, `h31-7f11bccd3a`, `h31-b3f897d922` |
| seeded_fault | FN -> UNKNOWN | 3: `h31-62b1eed9b1`, `h31-92275c260e`, `h31-da2baf20bd` |
| seeded_fault | UNKNOWN -> TP | 2: `h31-6828f151c9`, `h31-9f829bc649` |
| seeded_fault | TP -> TP | 1: `h31-122ef9a697` |
| seeded_fault | UNKNOWN -> UNKNOWN | 1: `h31-27afed7a1c` |
| seeded_fault | LABEL_INVALID -> LABEL_INVALID | 1: `h31-d6e60944b2` |
| seeded_fault | FN -> FN | 1: `h31-fead0d8456` |
| benign_control | UNKNOWN -> UNKNOWN | 6: `h31-0fa50eef5c`, `h31-10c418c593`, `h31-19dd648919`, `h31-3ab262412a`, `h31-4865013bd3`, `h31-e5219b7438` |
| benign_control | FP -> FP | 1: `h31-216ffbadbd` |
| benign_control | TN -> UNKNOWN | 1: `h31-6911b18042` |
| natural_out_of_scope | UNSUPPORTED -> UNSUPPORTED | 17: `sbh-0ffd4f13f8`, `sbh-134d14979d`, `sbh-1f7a43ef00`, `sbh-213dafa8ad`, `sbh-24473c009d`, `sbh-25cf813b19`, `sbh-2d2166de45`, `sbh-349b589f45`, `sbh-63aa2fc74e`, `sbh-6d6d68017a`, `sbh-8852fbfe65`, `sbh-88d852afae`, `sbh-b823995d7c`, `sbh-c648160f51`, `sbh-c6a68cabc4`, `sbh-fcb5dee564`, `sbh-fe5d9d12c9` |

### 7.7 Live exploration ablation (equal hard budgets; no simulation)

22 in-scope cases, hard budget 90 s per contract, frozen rules hash `f0acc0e40298cddf`. Random is averaged over seeds [0, 1]. Defects found are seeded faults with a root-cause TP (automatic tier); false hypotheses are claimed findings on benign controls.

| strategy | defects found / vulnerable | false hypotheses | benign TN | mean time to first correct finding s | units checked | verification s | replay s | candidates completed / timed out | max overrun s | errors |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| semantic | 8.0 / 14 | 1.0 | 0.0 | 32.21 | 207.0 | 1017.1 | 42.5 | 73.0 / 25.0 | 0.04 | 0 |
| semantic_cost | 9.0 / 14 | 1.0 | 0.0 | 22.07 | 234.0 | 1011.8 | 55.3 | 76.0 / 36.0 | 0.12 | 0 |
| semantic_no_sdg | 8.0 / 14 | 1.0 | 0.0 | 29.7 | 242.0 | 1024.8 | 51.6 | 75.0 / 35.0 | 0.12 | 0 |
| deterministic | 8.0 / 14 | 1.0 | 0.0 | 18.77 | 253.0 | 1022.0 | 54.8 | 58.0 / 38.0 | 0.05 | 0 |
| random | 6.0 / 14 | 1.0 | 0.0 | 29.53 | 197.5 | 1051.2 | 37.2 | 54.0 / 27.5 | 0.07 | 0 |
| coverage | 8.0 / 14 | 1.0 | 0.0 | 35.95 | 191.0 | 1039.3 | 54.4 | 76.0 / 30.0 | 0.12 | 0 |

**Paired time to first correct finding** on the 5 seeded faults that *every* strategy (and both random seeds) found (`h31-13471276fd`, `h31-1ac50f85c9`, `h31-1eb15c855f`, `h31-7f11bccd3a`, `h31-9f829bc649`):

| strategy | mean s | median s | max s |
| --- | --- | --- | --- |
| semantic | 15.9 | 16.66 | 18.65 |
| semantic_cost | 13.35 | 12.63 | 15.92 |
| semantic_no_sdg | 22.62 | 20.24 | 37.35 |
| deterministic | 16.52 | 17.54 | 22.99 |
| random | 24.33 | 26.33 | 36.28 |
| coverage | 28.57 | 27.64 | 34.34 |

The driver timed the ablation from the Foundry confirmation. The audit re-read all 154 of 154 ablation discovery outputs (through the run markers where a record lacks the path): 0 of the 72 Foundry-confirmed events lack an Anvil reproduction of the same sequence, so these are also times to an independently confirmed violation (`phase31_metrics.json` → `ablation_independent_confirmation`).

The ablation used the automatic tier and the frozen labels, including the equivalent mutant `h31-d6e60944b2`, which no strategy can detect. Differences of one or two defects on 14 seeded faults, with one run per strategy (two for random), are descriptive, not significant.

### 7.8 Benign controls: negative verification vs undone checks vs applicability rejections

| control | Phase 3.1 cell | held | inconclusive | timed out | not run | rejected at applicability | Phase 3 cell |
| --- | --- | --- | --- | --- | --- | --- | --- |
| h31-0fa50eef5c | UNKNOWN (timed_out) | 0 | 0 | 2 | 0 | 0 | UNKNOWN (inconclusive) |
| h31-10c418c593 | UNKNOWN (not_exercised) | 0 | 0 | 0 | 0 | 0 | UNKNOWN (not_exercised) |
| h31-19dd648919 | UNKNOWN (inconclusive) | 0 | 1 | 0 | 0 | 0 | UNKNOWN (not_exercised) |
| h31-216ffbadbd | FP (claimed_finding) | 0 | 0 | 0 | 0 | 0 | FP (claimed_finding) |
| h31-3ab262412a | UNKNOWN (timed_out) | 0 | 0 | 4 | 0 | 0 | UNKNOWN (inconclusive) |
| h31-4865013bd3 | UNKNOWN (inconclusive) | 0 | 1 | 0 | 0 | 0 | UNKNOWN (not_exercised) |
| h31-6911b18042 | UNKNOWN (timed_out) | 0 | 0 | 3 | 6 | 0 | TN (negative_verified) |
| h31-e5219b7438 | UNKNOWN (inconclusive) | 0 | 1 | 0 | 0 | 0 | UNKNOWN (not_exercised) |

### 7.9 Per case

| case | subset | label / category | Phase 3.1 (code) | author | Phase 3 (code) | author | wall s new / old |
| --- | --- | --- | --- | --- | --- | --- | --- |
| h31-0fa50eef5c | benign_control | benign / None | UNKNOWN (timed_out) | UNKNOWN | UNKNOWN (inconclusive) | UNKNOWN | 240.06 / 24.55 |
| h31-10c418c593 | benign_control | benign / None | UNKNOWN (not_exercised) | UNKNOWN | UNKNOWN (not_exercised) | UNKNOWN | 0.3 / 0.29 |
| h31-122ef9a697 | seeded_fault | vulnerable / state_transition | TP (root_cause_match) | TP | TP (root_cause_match) | TP | 240.03 / 45.28 |
| h31-13471276fd | seeded_fault | vulnerable / access_control | TP (root_cause_match) | TP | FN (no_relevant_check) | FN | 24.95 / 19.81 |
| h31-19dd648919 | benign_control | benign / None | UNKNOWN (inconclusive) | UNKNOWN | UNKNOWN (not_exercised) | UNKNOWN | 30.75 / 20.05 |
| h31-1ac50f85c9 | seeded_fault | vulnerable / access_control | TP (root_cause_match) | TP | FN (no_relevant_check) | FN | 21.87 / 10.46 |
| h31-1eb15c855f | seeded_fault | vulnerable / access_control | TP (root_cause_match) | TP | FN (no_relevant_check) | FN | 18.7 / 11.55 |
| h31-216ffbadbd | benign_control | benign / None | FP (claimed_finding) | FP | FP (claimed_finding) | FP | 14.94 / 21.82 |
| h31-27afed7a1c | seeded_fault | vulnerable / state_transition | UNKNOWN (timed_out) | UNKNOWN | UNKNOWN (inconclusive) | UNKNOWN | 240.04 / 40.36 |
| h31-3ab262412a | benign_control | benign / None | UNKNOWN (timed_out) | UNKNOWN | UNKNOWN (inconclusive) | UNKNOWN | 239.94 / 41.45 |
| h31-4865013bd3 | benign_control | benign / None | UNKNOWN (inconclusive) | UNKNOWN | UNKNOWN (not_exercised) | UNKNOWN | 27.2 / 16.81 |
| h31-62b1eed9b1 | seeded_fault | vulnerable / access_control | UNKNOWN (inconclusive) | UNKNOWN | FN (no_relevant_check) | FN | 26.13 / 16.78 |
| h31-6828f151c9 | seeded_fault | vulnerable / access_control | TP (root_cause_match) | TP | UNKNOWN (inconclusive) | UNKNOWN | 240.1 / 42.35 |
| h31-6911b18042 | benign_control | benign / None | UNKNOWN (timed_out) | UNKNOWN | TN (negative_verified) | TN | 240.17 / 20.46 |
| h31-7f11bccd3a | seeded_fault | vulnerable / access_control | TP (root_cause_match) | TP | FN (no_relevant_check) | FN | 28.17 / 22.06 |
| h31-92275c260e | seeded_fault | vulnerable / arithmetic | UNKNOWN (time_limited) | UNKNOWN | FN (no_relevant_check) | FN | 240.24 / 23.07 |
| h31-9f829bc649 | seeded_fault | vulnerable / access_control | TP (root_cause_match) | TP | UNKNOWN (inconclusive) | UNKNOWN | 166.34 / 24.55 |
| h31-b3f897d922 | seeded_fault | vulnerable / arithmetic | TP (root_cause_match) | TP | FN (no_relevant_check) | FN | 240.08 / 18.43 |
| h31-d6e60944b2 | seeded_fault | vulnerable / access_control | UNKNOWN (inconclusive) | LABEL_INVALID | FN (no_relevant_check) | LABEL_INVALID | 26.74 / 16.73 |
| h31-da2baf20bd | seeded_fault | vulnerable / state_transition | UNKNOWN (inconclusive) | UNKNOWN | FN (no_relevant_check) | FN | 29.52 / 20.32 |
| h31-e5219b7438 | benign_control | benign / None | UNKNOWN (inconclusive) | UNKNOWN | UNKNOWN (not_exercised) | UNKNOWN | 26.92 / 11.43 |
| h31-fead0d8456 | seeded_fault | vulnerable / access_control | FN (no_relevant_check) | FN | FN (no_relevant_check) | FN | 0.31 / 0.33 |
| sbh-0ffd4f13f8 | natural_out_of_scope | vulnerable / other | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 9.26 / 8.74 |
| sbh-134d14979d | natural_out_of_scope | vulnerable / reentrancy | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 7.86 / 7.46 |
| sbh-1f7a43ef00 | natural_out_of_scope | vulnerable / denial_of_service | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 5.73 / 5.82 |
| sbh-213dafa8ad | natural_out_of_scope | vulnerable / front_running | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 5.31 / 5.75 |
| sbh-24473c009d | natural_out_of_scope | vulnerable / time_manipulation | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 5.87 / 6.0 |
| sbh-25cf813b19 | natural_out_of_scope | vulnerable / unchecked_low_level_calls | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 240.04 / n/a |
| sbh-2d2166de45 | natural_out_of_scope | vulnerable / reentrancy | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 62.2 / 63.23 |
| sbh-349b589f45 | natural_out_of_scope | vulnerable / front_running | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 0.3 / 0.3 |
| sbh-63aa2fc74e | natural_out_of_scope | vulnerable / other | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 21.66 / 22.03 |
| sbh-6d6d68017a | natural_out_of_scope | vulnerable / time_manipulation | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 5.06 / 5.35 |
| sbh-8852fbfe65 | natural_out_of_scope | vulnerable / reentrancy | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 44.19 / 45.26 |
| sbh-88d852afae | natural_out_of_scope | vulnerable / unchecked_low_level_calls | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 34.44 / 34.57 |
| sbh-b823995d7c | natural_out_of_scope | vulnerable / bad_randomness | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 4.94 / 4.92 |
| sbh-c648160f51 | natural_out_of_scope | vulnerable / short_addresses | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 172.36 / 21.27 |
| sbh-c6a68cabc4 | natural_out_of_scope | vulnerable / bad_randomness | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 0.3 / 0.24 |
| sbh-fcb5dee564 | natural_out_of_scope | vulnerable / denial_of_service | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 8.31 / 9.55 |
| sbh-fe5d9d12c9 | natural_out_of_scope | vulnerable / unchecked_low_level_calls | UNSUPPORTED (out_of_scope) | UNSUPPORTED | UNSUPPORTED (out_of_scope) | UNSUPPORTED | 22.11 / 223.71 |

### 7.10 Disclosures (post-freeze events, corrections and evidence gaps)

1. **First launch failed in the driver (no tool output).** The frozen copy of `patchwarden.toml` resolved relative data paths against its own directory, so every new-framework run failed at task lookup before any analysis. All records of that launch were discarded and the driver was fixed to run with the repository configuration, after checking it is byte-identical to the frozen copy (`_checked_config`). The frozen detector was not touched.
2. **Discovery paths missing from run records.** The driver did not store the `_path` key that `run_discovery` adds only in memory, so all 78 evaluation records and the 126 of 154 ablation records written before the fix carry `discovery: null`. Scoring used the discovery content directly, so no cell changed. Summaries and audits recover each path from the run markers (`<runs>/<case>.<tag>.path`); every output was found except that of the one failed run, which produced none. The driver now stores the path.
3. **Equivalent mutant found during the post-run audit.** `h31-d6e60944b2` removed `onlyOwner` from `Ownable.transferOwnership`, which `Ownable2Step` overrides (and never calls), so the mutation has no effect. The pre-run label review wrongly accepted it. The frozen labels were not regenerated; the author tier marks the case `LABEL_INVALID` for both frameworks. A shadowing check over all 14 seeded faults found no other case.
4. **Empty dependency list in the freeze record.** The venv was created by `uv` and has no `pip`, so `freeze_record.json` recorded `pip_freeze: []`. The record was not rewritten. `environment_manifest.json` lists the 65 installed distributions via `importlib.metadata`, captured after the runs from the same venv with no installation in between.
5. **Prior implementation exceeded its nominal limit.** With Phase 3's soft limit, one run (`sbh-25cf813b19`) continued for 840 s and was stopped by the evaluation's external guard (limit + 600 s). It is recorded as a failed run (cell UNSUPPORTED by scope), not omitted.
6. **Ablation finished by two processes.** After the evaluation ended, a second resumable ablation process was started on the four in-scope cases the first process had not reached, keeping four concurrent runs as during the evaluation. Both processes run the same frozen code, budget and seeds. A job both could start would be overwritten by an equivalent complete record. `ablation31.json` was regenerated from all records after both finished.
7. **A narrower old check produced a TN the new framework did not.** On `BurnToken` (OpenZeppelin ERC20 v4.9), Phase 3's two `no_wraparound` checks on the pinned `[f, f]` sequence held in 20 s (TN). Phase 3.1 checks up to 21 prefix-extended sequences per candidate and reached the 240 s hard limit (UNKNOWN). A larger bounded model costs decided negatives under the same budget.
8. **Unlabeled real defects on a natural contract.** On the honeypot `sbh-fe5d9d12c9` (labeled only for an unchecked call), both frameworks confirmed a hidden hard-coded ownership backdoor. The author recorded it as an unlabeled defect; the case stays UNSUPPORTED by scope.
9. **Concurrency.** Two evaluation runs and two ablation runs shared four cores. Absolute times include contention, and all strategies and both frameworks ran under it.
10. **Absolute references in derived summaries (fixed during the audit).** The summarizer and the annotation writer read discovery and replay files through the absolute paths recorded during the runs, and the summaries stored absolute references. On another machine those reads would silently find nothing (annotation sheets without replay evidence). Both now read through `patchwarden.util.paths.resolve()` and store repository-relative references. Regenerating on this machine changed only reference strings: one field in `phase31_evaluation.json`, two in `phase31_evaluation_adjudicated.json`, one in `phase31_metrics.json` and `replay_file` in 10 annotation sets. No cell, decision or metric changed, and no raw evidence file was modified.
11. **The confirmation criterion of the time metrics was enforced after the fact.** The driver and the first version of the audit timed the first *Foundry-confirmed* violation; the Anvil reproduction that the definition requires was recorded but not checked by that code. The audit now requires a Foundry-confirmed and Anvil-reproduced replay of the same sequence, for each timed event. Every evaluation finding (11 new, 4 prior), the prior implementation's confirmed hypothesis, and all 72 Foundry-confirmed events of the 154 ablation runs have one, so no reported time changed.


## 8. Commands

```bash
export PATH=/root/.foundry/bin:$PATH
source .venv/bin/activate

# held-out sources (run once, before any tool run on them) and ingest
python scripts/phase31_build_heldout.py
patchwarden ingest --dataset heldout31
patchwarden bench31 build                       # results/phase3_1/benchmark/{manifest,labels}.json

# freeze, then evaluate old vs new and run the live exploration ablation
patchwarden bench31 freeze --old-src /path/to/phase3/src --time-limit 240 \
  --ablation-budget 90 --seeds 0,1 --workers 2
patchwarden bench31 eval
patchwarden bench31 ablation
patchwarden bench31 summarize --decisions results/phase3_1/adjudication_decisions.json

# audit: completeness, tier summaries, subset metrics, portable export and its verification
patchwarden bench31 audit
python scripts/phase31_environment_manifest.py   # environment manifest, post-freeze changes, diff
python scripts/phase31_fill_results.py scripts/phase31_results_template.md   # §7 of this report
python scripts/phase31_final_report.py           # docs/PHASE3_1_REPORT.md (concise, from the same artifacts)
# the same audit in an extracted copy, reading results only from that copy
patchwarden_RESOLVE_ROOT=$PWD PYTHONPATH=$PWD/src python -m patchwarden bench31 audit

# archive: build it, verify it from an extracted copy, rebuild with the record, list what changed
python scripts/phase31_archive.py build
python scripts/phase31_archive.py verify /path/to/new/empty/dir   # writes results/phase3_1/zip_verification.json
python scripts/phase31_archive.py build
python scripts/phase31_archive.py check

# one contract, semantic exploration under a hard limit
patchwarden discover --task phase2-examples:counter-overflow-vulnerable --time-limit 120 --explore semantic

# tests
pytest tests/unit
pytest tests/integration
```

## 9. Exact test commands and outputs

The full suite's output is in `results/phase3_1/pytest_full_run.log` (§12). Commands:

```bash
pytest tests/unit                      # no external tools
pytest tests/integration               # real slither / halmos+z3 / forge / anvil
pytest tests/unit/test_phase31_*.py tests/integration/test_phase31_explore.py   # Phase 3.1 only
```

## 10. Remaining limitations

1. **Seeded faults are synthetic and in-family.**
   * The 14 held-out vulnerable cases come from mechanical operators that remove access, pause, state or
     balance checks. They are exactly the fault families the tool's templates target.
   * Recall on them is not recall on natural vulnerabilities, and no natural, unused, in-scope
     vulnerable contract exists locally.
   * Labels are the operator's site, reviewed by the author before any run; the review is not
     independent.
2. **The adjudication is the author's.** The `author_adjudicated` tier is the author's judgment. The
   independent tier is empty: every case is `pending`, and every annotation's `independent_review` block
   is blank.
3. **Benign controls are few and partly DEV-related.**
   * 8 controls cannot estimate specificity precisely.
   * Three inherit OpenZeppelin `Ownable` v5, whose pattern was used during development, and `BurnToken`
     shares the ERC20 design of the Phase 3 token (DEV). Results excluding them are reported
     (`in_scope_excluding_dev_shared`).
   * The wrappers are author-written; only the library logic is third-party.
4. **Hard budgets make many negatives UNKNOWN.** A TN needs every relevant property's whole pool checked
   within the limit. OpenZeppelin harnesses (e.g. `ERC20.transferFrom`, contract-wide properties over 5+
   entry points) need far more Halmos time than the limit allows. UNKNOWN is the honest outcome, and
   specificity on decided cases rests on few cases.
5. **Model limits.**
   * EOA-only adversary, one symbolic attacker plus the deployer.
   * State transitions guarded by roles the attacker does not hold cannot be driven: the DEV escrow's
     stage defect is undetected and its state templates stay inconclusive.
   * Role mappings inside structs (`AccessControl`) are not recognized as authorization.
   * No reentrancy, proxy or cross-contract reasoning.
   * Constructor arguments are synthesized.
6. **Exploration is static-guided.** `coverage` is a static proxy (functions, pairs, candidates), not
   runtime branch coverage. Only templates that measure around the last call get dependency prefixes;
   other relational templates are checked on their pinned sequence. Exploration weights are hand-set on
   DEV.
7. **Prior implementation's time semantics.** Phase 3 enforces a soft limit, so it can overrun the same
   nominal limit. Its overruns are reported, not corrected, and wall-clock comparisons are therefore not
   equal-budget comparisons. The ablation (§7.7) is the equal-budget comparison.
8. **Concurrency.** Evaluation and ablation runs shared four cores (two each). Absolute times include
   contention; comparisons are within the same conditions.
9. **Single runs, small samples.** Each case ran once per framework/strategy (random over 2 seeds). No
   confidence intervals or significance tests are reported.
10. **No zero-day, completeness or superiority claim.** Every defect found is seeded or labeled, proofs
    are bounded, and no baseline (SmartInv, PropertyGPT, ItyFuzz) was run.
11. **Soft vs hard time budgets.** The new framework enforces a hard per-contract limit. The prior Phase 3
    implementation ran with its own soft limit, so it could exceed the nominal limit: one run took 840 s. It
    could also finish quickly by checking fewer or narrower properties. Its decided cells are not
    equal-budget results; only the ablation (§7.7) compares strategies under equal hard budgets.
12. **Synthetic vs natural defects.** All in-scope vulnerable cases are seeded faults, mechanical and
    in-family; one turned out to be equivalent. Recall on them says nothing about natural vulnerabilities.
    The 17 natural contracts are out of scope, so for them only UNSUPPORTED accounting and finding-level
    precision are measured.
13. **Strict negatives are rare under the budget.** No benign control reached a strict TN with the new
    framework within 240 s: library-scale harnesses need more Halmos time than the limit allows. The
    specificity of the new framework is therefore unmeasured. This is not a claim that it is low or high.
14. **Evidence gaps.**
    * The freeze record's dependency list is empty (no pip in the venv). The dependency list in
      `environment_manifest.json` was captured after the runs.
    * The independent review tier is empty.
    * The evaluation records written before the driver fix carry `discovery: null`. Their discovery
      outputs are recovered from the run markers.
    * Build workspaces, Foundry replay projects and caches are not in the archive; witnesses, replays,
      `discovery.json` and run logs are.
    * Dataset-derived task sources (`data/`) are not in the archive either. Re-running discovery, or
      regenerating the annotation sheets' source excerpts, needs `patchwarden ingest` of the pinned dataset
      revisions (`environment_manifest.json`).

## 11. Files changed relative to Phase 3

Computed by content hash against `patchwarden-phase3.zip` (`scripts/phase31_archive.py changes`): **56 new files, 19 modified, 0 removed**.

* **New source** (7): `src/patchwarden/bench/annotations.py`, `src/patchwarden/bench/audit31.py`, `src/patchwarden/bench/evaluate_phase31.py`, `src/patchwarden/bench/seeded.py`, `src/patchwarden/discovery/explore.py`, `src/patchwarden/util/budget.py`, `src/patchwarden/util/paths.py`.
* **Modified source and configuration** (16): `patchwarden.toml`, `src/patchwarden/analysis/effects.py`, `src/patchwarden/analysis/slither_runner.py`, `src/patchwarden/bench/findings.py`, `src/patchwarden/bench/rootcause.py`, `src/patchwarden/bench/score.py`, `src/patchwarden/cli.py`, `src/patchwarden/datasets/controls.py`, `src/patchwarden/datasets/registry.py`, `src/patchwarden/discovery/infer.py`, `src/patchwarden/discovery/run.py`, `src/patchwarden/properties/templates.py`, `src/patchwarden/replay/anvil_replay.py`, `src/patchwarden/symbolic/detect.py`, `src/patchwarden/toolchain/halmos.py`, `src/patchwarden/util/proc.py`.
* **New tests** (8): `tests/integration/test_phase31_explore.py`, `tests/unit/test_phase31_audit.py`, `tests/unit/test_phase31_budget.py`, `tests/unit/test_phase31_build.py`, `tests/unit/test_phase31_explore.py`, `tests/unit/test_phase31_oracle.py`, `tests/unit/test_phase31_paths.py`, `tests/unit/test_phase31_seeded.py`.
* **Benchmark, examples, docs and scripts:** 22 held-out sources under `bench/heldout31/sources/`; `bench/heldout31/PROVENANCE.md`, `bench/heldout31/examples.json`, `bench/heldout31/label_review.json`, `bench/heldout31/natural_sample.json`, `docs/PHASE3_1.md`, `docs/PHASE3_1_REPORT.md`, `examples/phase2/EscrowStagesCorrected.sol`, `examples/phase2/EscrowStagesVulnerable.sol`, `examples/phase2/LedgerVaultCorrected.sol`, `examples/phase2/LedgerVaultVulnerable.sol`, `examples/phase2/RoleDelegationCorrected.sol`, `examples/phase2/RoleDelegationVulnerable.sol`, `scripts/phase31_archive.py`, `scripts/phase31_build_heldout.py`, `scripts/phase31_environment_manifest.py`, `scripts/phase31_fill_results.py`, `scripts/phase31_final_report.py`, `scripts/phase31_results_template.md`, `scripts/phase31_review_queue.py`.
* **Other modified files:** `README.md`, `docs/RESULT_SCHEMAS.md`, `examples/phase2/examples.json`.

No Phase 1–3 test was deleted or changed in this phase. The post-freeze subset of these changes is evaluation-side only (orchestration, annotation reporting and CLI; none is hashed into the detector's rules hash). It is listed in `results/phase3_1/post_freeze_changes.json`.


## 12. Test results

Final full run, after the last code change of the audit (log: `results/phase3_1/pytest_full_run.log`):

```bash
export PATH=/root/.foundry/bin:$PATH
.venv/bin/python -m pytest -q -rs -p no:cacheprovider
```

* **Outcome:** `300 passed in 518.96s (0:08:38)`, exit code 0 (started 2026-11-04T03:59:12Z, ended 2026-11-04T04:07:51Z).
* **Skipped:** 0.
* **Collected:** 256 unit + 44 integration = 300 tests; 44 of them are Phase 3.1 tests.
* Earlier full runs on the same day, each superseded by a later code change of the audit: 296 of 296 passed in 551.7 s (before the portability fix of the summaries and its two tests) and 298 of 298 in 534.9 s (before the Foundry + Anvil criterion of the time metrics and its two tests); both exit code 0.
* The integration tests run the real Slither, Halmos with Z3, Foundry and Anvil locally. No test contacts a deployed contract or a remote network.

Archive verification (`results/phase3_1/zip_verification.json`). The archive was extracted into an empty directory and checked there:

* **Integrity:** 3770 members, CRC check passed. Freeze-record hashes recomputed from the archive alone: frozen_src_tree OK, frozen_config_copy OK, repository_config OK, benchmark_manifest OK, benchmark_labels OK, heldout_sources OK. Rules hash of the archived frozen copy / `src/`: `f0acc0e40298cddf` / `f0acc0e40298cddf` (recorded `f0acc0e40298cddf`).
* **Unit tests from the copy** (imports from the copy's `src/`: True): `253 passed, 3 skipped in 3.31s`, exit code 0; skipped: SKIPPED [1] tests/unit/test_phase31_build.py:29: held-out sources or sb-heists tasks not available; SKIPPED [1] tests/unit/test_phase31_build.py:38: held-out sources or sb-heists tasks not available; SKIPPED [1] tests/unit/test_phase31_build.py:59: held-out sources or sb-heists tasks not available.
* **Audit re-run inside the copy**, reading results only from the copy (`patchwarden_RESOLVE_ROOT`): exit code 0. Byte-identical to the shipped files: `completeness.json` yes, `phase31_evaluation.json` yes, `phase31_evaluation_adjudicated.json` yes, `phase31_metrics.json` yes, `export/export_manifest.json` yes.
* **Files the re-run changed:** annotations: 62 (annotation sheets: 31 JSON, 31 Markdown). The copy has no dataset-derived task sources (`data/` is not shipped), so annotation sheets regenerated there have no source excerpts. Differences beyond the source excerpts: 0.
* **Export in the copy:** 241 files, hash mismatches 0, absolute paths left 0.

