# patchwarden Phase 3 — Independent Evaluation and Semantic-Guided Exploration

Phase 3 makes two kinds of change to the Phase 2.1 system, keeping every verified component and
passing test:

1. an **independent evaluation infrastructure** (`src/patchwarden/bench/`) that locates each tool's
   findings in the source, matches them to benchmark-labeled defects by **root cause** (not by
   function overlap), adjudicates ambiguous cases, and scores confusion matrices with coverage
   reported separately from precision/recall — built so that patchwarden *and* future baselines
   (SmartInv, PropertyGPT, ItyFuzz, …) are scored by the identical procedure;
2. detection/verification improvements aimed at real semantic violations on unseen code:
   **root-cause matching**, **cost-aware exploration**, two **narrowly scoped arithmetic /
   asset-conservation templates**, and **compatibility fixes** (target selection, constructor
   arguments, bounded dynamic arrays).

Out of scope, as required: no patch generation; no claim of zero-day discovery (every defect is
either authored in a controlled example or already labeled in a public benchmark); no claim of
formal completeness or of baseline superiority. Development and test data are strictly separated,
and no hidden benchmark label is read during discovery.

**Results at a glance** (actual, `results/phase3/`; rules frozen before the run; every number is from an artifact). On 22 TEST cases scored with one root-cause matcher:

* **Primary matrix:** new TP 5 · FP 0 · FN 10 · TN 0 · UNKNOWN 5 · UNSUPPORTED 2; old TP 0 · FP 0 · FN 15 · TN 1 · UNKNOWN 2 · UNSUPPORTED 4.
* **New framework:** 5 root-cause true positives where the old framework had 0, all on unchecked 0.4.x arithmetic, all replay-confirmed and independently reproduced on Anvil.
* **False positives:** 0 for the new framework, 0 for the old.
* **Adjudicated (author, not independent):** 9 0.8.x cases are label-invalid. Recall over decided cases is 0.625 for new and 0.0 for old.
* **Cost-aware prioritization:** reaches 5 of 5 defects at 5–40 s per contract, where semantic and baseline reach 4. That is a one-defect difference on a small set.
* **Disclosures:** six problems were found during the run and are corrected or disclosed in §7.6, including a deployability regression on a benign control and a mislabeled rules hash.
* **Claims:** no zero-day, completeness or baseline-superiority claim is made.


## 1. Task 1 — root-cause-aware ground-truth matching (`bench/`)

Phase 2.1 scored a true positive when a replay-confirmed violation's witness *touched* a labeled
function. That over-credits: an unrelated violation in the same function (e.g. an authorization
bypass in a function labeled for an arithmetic bug) counted as a TP. Phase 3 replaces this with a
procedure (`bench/rootcause.py`, `PROTOCOL_VERSION = patchwarden.bench_protocol/1`) fixed before any
run and identical for every tool.

**Evaluation-side code map (`bench/codemap.py`).** From the case's blind source (same line numbers
as the benchmark file, no labels), the evaluator computes each function's span and header line, its
storage writes, value transfers and guard reads, each with a line. The map is the same for every
tool and every framework version, so findings are located identically.

**Findings format (`bench/findings.py`, `patchwarden.findings/1`).** Every tool is converted to one
per-case record: run status, and a list of findings each with a `claim`
(`finding` / `hypothesis` / `candidate`), a requirement family, the functions it involves, and the
source **sites** it is about. For patchwarden the sites are computed from the witness by
`effect_sites`: the writes to observed variables and the value transfers in each executed step
(**direct** sites), plus writes in an earlier step to a variable a later step's guard reads (the
**enabling** causal chain). Only a `finding` (a replay-confirmed violation of an applicable
hypothesis) counts as a detection; patchwarden's unresolved violations are `hypothesis` and
unconfirmed ones are `candidate`, kept for transparency.

**Root-cause verdict.** A finding matches a labeled defect only if (1) its requirement family can
express the labeled category (`CATEGORY_FAMILIES`), and (2) a finding site is a labeled line
(`statement_match`) or the labeled line is a function header the finding exercises
(`header_match`, the SmartBugs style for a missing-guard / misnamed-constructor label). A finding
that only touches a labeled function elsewhere is `same_function_other_site` → **needs human
review**, never an automatic TP. A family mismatch is `category_mismatch`; an unrelated location is
`no_location_match`.

**Labels (`TP/FP/FN/TN/UNKNOWN/UNSUPPORTED`) and adjudication (`bench/score.py`).** The automatic
cell comes from the label, the run status, the finding verdicts and the tool's reported checks
(§details in the module). An **inconclusive check is never a negative** (it is UNKNOWN), a
category outside the tool's declared scope or a case the tool cannot compile/model is UNSUPPORTED,
and a same-function finding forces UNKNOWN pending review. Every case produces an
`patchwarden.adjudication/1` record that keeps the automatic cell, the finding verdicts, the labeled
source lines and the evidence, lists why review is required, and holds an `adjudications` list.
Independent adjudications (agreement required) take precedence over the author's, which takes
precedence over the automatic cell; the automatic cell is never overwritten.

Regression tests: `tests/unit/test_phase3_bench.py` (effect sites follow the causal chain; statement
and header matches are TP; an unrelated violation in the labeled function is REVIEW/no-match, never
TP; hypotheses never count; the six cells; adjudication precedence and conflict).

## 2. Task 2 — balanced external evaluation set (`bench/manifest.py`, `bench/build.py`)

**Manifest vs labels.** `manifest.json` (`patchwarden.benchmark_manifest/1`) is the only file a tool
runner reads: case ids, task ids, dataset paths, source hashes, groups, split and the tool scope —
**no labels**. `labels.json` (`patchwarden.benchmark_labels/1`) holds the labels, their source and
justification, and is read only by the scorer.

**Deduplication and revision grouping.** Cases are grouped by a union of exact duplicates
(comment/whitespace-normalised sha256), near duplicates (Jaccard ≥ 0.9 over token 5-shingles), and
**revisions** (the same `category/file` across the 0.4.x and 0.8.x trees). A group that contains any
development contract is forced to the `dev` split, so no revision of a seen contract can enter
TEST. The builder asserts this.

**Selection rule (frozen).** Vulnerable in-model: every `arithmetic` SmartBugs-curated task (both
trees) whose `category/file` is not in the development registry. Vulnerable out-of-model, kept to
preserve UNSUPPORTED: the first two `reentrancy` and `unchecked_low_level_calls` tasks by path (one
of each pair is a Phase 2.1 development contract and is forced to `dev`, so TEST holds one of each).
Benign controls: the OpenZeppelin-based contracts in `bench/external/`.

Built result (`results/phase3/benchmark/build_summary.json`): 36 cases in 21 groups; TEST has 22
cases (20 vulnerable, 2 benign) in 13 groups, and 14 vulnerable cases are in `dev`.

**Benign controls.** `bench/external/benign/` holds two small contracts written by the author for
this evaluation, before any TEST run, on top of audited OpenZeppelin v5 code. The OpenZeppelin code
was flattened with `forge flatten` from the tree vendored in FORGE-Curated (provenance in
`bench/external/benign/PROVENANCE.md`); only that part is third-party.

* `BenignOwnedVault`: owner guard from OZ `Ownable`, a per-account ether ledger, checked 0.8
  arithmetic.
* `BenignToken`: OZ `ERC20` with supply-conserving transfers, plus a public `faucet` that lets any
  caller mint, which is intended for a test token.

Their expected label (no defect in the tested families) follows from OpenZeppelin's design, 0.8
checked arithmetic and the stated intent of the wrappers, and was fixed before any run.

**Coverage vs precision/recall.** `bench/score.matrix` reports `coverage_decided = decided/all`
and `supported = (all − UNSUPPORTED)/all` next to precision and recall over decided cells only, so
full-set coverage is never conflated with accuracy on decided cases.

## 3. Task 3 — semantic property inference (`discovery/infer.py`, `properties/templates.py`)

**New templates, narrowly scoped, with explicit assumptions.**

* `no_wraparound` (family `arithmetic`). For a function with a single direct `+=` / `-=` on an
  observable `uint` scalar or `m[msg.sender]` entry whose amount comes from a parameter, the entry
  must stay monotone (non-decreasing for `+`, non-increasing for `-`). It is checked as a two-call
  `[f, f]` sequence measured **around the last call**, because a single update from the zero initial
  value can never wrap — the first call establishes a non-zero value, the second can overflow it.
  Applicability records `wrapping_arithmetic_possible`: **true** for solc < 0.8 (unchecked
  arithmetic wraps), **undecided** (→ unresolved) for ≥ 0.8 (checked unless inside an `unchecked`
  block, which the facts do not track). SafeMath-style updates lower to internal calls, not a
  direct `rmw`, so they are not matched.
* `transfer_conservation` (family `asset_conservation`). For a function that debits
  `bal[msg.sender]` and credits `bal[<address param>]` in the same `address→uint` ledger, the total
  held by sender and recipient is conserved. The assertion is overflow-safe (no subtraction is
  evaluated unless the monotone direction already holds), so a wraparound shows up as a violation
  rather than reverting the harness.

**Uncertainty is preserved.** When the compiler semantics cannot establish that arithmetic wraps,
the candidate is *unresolved*, not *applicable* — its violations are reported in their own class and
are never counted as confirmed defects without validation. Every property stays traceable to code
evidence (the write effects it was derived from) or to an independent requirement.

Controlled examples (DEV, `examples/phase2/`): `counter-overflow-vulnerable` / `-corrected` (a
scalar counter under solc 0.4.25) and `token-ledger-vulnerable` / `-corrected` (an ERC20-like
transfer). Tests:

* `tests/unit/test_phase3_inference.py`: compiler-gated applicability, SafeMath not matched, the
  transfer shape.
* `tests/integration/test_phase3_bench.py`: the counter pair end to end. The vulnerable variant is
  found, replay-confirmed and root-cause matched as a TP, and does not match an unrelated
  access-control label. The corrected variant holds within bounds and scores TN.

The token-ledger pair holds in both variants, because its overflow is not EOA-reachable within the
bounds (§9, item 4).

## 4. Task 4 — cost-aware exploration (`discovery/prioritize.py`, `bench/prioritization.py`)

A new `cost_aware` strategy ranks checkable candidates greedily by **semantic value per expected
second**. `expected_cost` is a transparent linear function of code-only features (the number of
sequences a candidate's harness enumerates — from depth and, for contract-wide properties, the
entry-point count — and whether a relational template runs the sequence twice), so a ranking can be
computed before any Halmos run. The coefficients (`COST_MODEL`) were **set by hand** before the TEST
run, from rough per-sequence runtimes seen on development runs. They were **not** fitted (an earlier
draft of this document and of the code comment wrongly said they were; corrected, see §7.6). They are
frozen and were never adjusted on TEST data. A post-hoc least-squares fit on development runs only
(`bench/costmodel.fit_from_runs`, `results/phase3/costmodel_dev_fit.json`) is reported in §7.5 as a
diagnostic: both the hand-set and the fitted model are poor point predictors of cost.

The comparison (`bench/prioritization.py`) replays `semantic`, `cost_aware`, `baseline` and
`random` orders on each contract's exhaustive run under identical **per-contract wall-clock
budgets** (a candidate is started only while elapsed measured cost is below the budget). It reports,
per budget: confirmed defects (root-cause-matched), false hypotheses checked, verification overhead,
and time to the first correct finding (random averaged over seeds). Tests:
`tests/unit/test_phase3_costaware.py`.

## 5. Task 5 — Solidity compatibility (`pipeline.py`, `analysis/slither_runner.py`, harness)

* **Target selection** (`select_target`): candidates are deployable contracts only — interfaces,
  libraries and abstract contracts are excluded, including **legacy abstract contracts** (a
  pre-0.6 `contract` with unimplemented functions, e.g. parity's `WalletAbi`). The
  unimplemented-function check skips **shadowed** functions (interface declarations overridden by an
  inherited implementation) and Slither's synthetic `slitherConstructor*` pseudo-functions; the
  shadowed-function rule was added after the TEST run exposed the omission (§7.6). Among candidates, selection prefers the
  contract named like the target file, then more state-mutating entry points, then more state
  variables. The chosen contract and the full candidate ranking are recorded in
  `discovery.target_selection`.
* **Constructor arguments** (`synthesize_value`): a constructor's parameters are filled with typed
  defaults (addresses → the deployer, integers → representative magnitudes, `string` → a literal,
  `T[]` → a one-element array), recorded as an explicit assumption. Concrete arguments (including
  strings and arrays) are ABI-encoded and deployed pre-encoded.
* **Bounded dynamic arrays**: a one-dimensional `T[]` of a fixed-size elementary type is modelled
  with a bounded number of symbolic elements (`CheckPlan.dynamic_array_length`, default 2) in the
  harness, the witness and both replays. Nested arrays, arrays of dynamic types and tuples remain
  unsupported and are excluded with a recorded reason.
* **Accurate UNKNOWN/UNSUPPORTED**: unmodeled EVM semantics still yield UNKNOWN or UNSUPPORTED, and
  no general reentrancy or proxy safety is claimed under the EOA-only model.

Tests: `tests/unit/test_phase3_compat.py` (selection skips non-deployable and ranks by code
evidence; synthetic Slither functions ignored; typed constructor synthesis; pre-encoded
deployment), `tests/unit/test_phase3_arrays.py` (bounded array leaves, harness/replay rendering,
witness decoding and calldata encoding).

## 6. Task 6 — controlled research evaluation (`bench/evaluate_phase3.py`)

The driver runs, on every TEST case, the **new** framework (in process) and the **old** Phase 2.1
framework (a subprocess against an extracted copy of `patchwarden-phase2_1.zip`'s `src/`), locates both
frameworks' findings with the one evaluation-side code map, scores automatic cells with the
root-cause matcher, writes an adjudication record per (case, framework), and aggregates confusion
matrices, an old-vs-new per-case table and the cost-aware comparison on the new exhaustive runs.
Labels are read only by the scorer; discovery never sees them. The old source runs exactly as
shipped, so the only difference between the two columns is the framework version.

The Phase 2.1 blind guard (`tests/integration/test_phase21_blind_guard.py`) still applies and is
part of the full test run: ground truth is never opened during discovery.

Two post-run checks use the post-run code and write only their own files:

* `scripts/phase3_deployability_check.py` re-derives target selection for every TEST case;
* `scripts/phase3_live_consistency.py` runs each strategy live with budget 1 to validate the cost
  replay.

Their results are in §7.5 and §7.6.

The corrected scoring of the frozen run (`rescore`, §8) is tested on a synthetic finished run in
`tests/unit/test_phase3_rescore.py`. The test checks five properties:

* the primary matrix keeps the automatic cells;
* `LABEL_INVALID` cases are excluded from the adjudicated matrix and listed;
* a decision for both frameworks applies to both;
* the provenance correction touches only the new framework and keeps the old value under `audit`;
* the frozen primary files stay byte-identical.

## 7. Results (actual)

### 7.1 Which code ran

* **New framework (all 22 TEST runs):** rules hash `6f3b787a90163da1`, the code loaded when the single evaluation process started. The original summary and the last 7 case records say `d1a7abae854fb28f` instead. That hash was read from disk after a mid-run source edit, so it describes code that never ran (§7.6).
* **Old framework (Phase 2.1, unchanged):** `32920564ab9868d3`.
* **Post-run code** (the fixes in §7.6; used only by the supplementary run in §7.7, the live consistency check in §7.5 and the deployability check in §7.6): `199ab4563110b450`.
* Per-contract time limit 150 s; 22 TEST cases; declared tool scope access_control, arithmetic.

### 7.2 Primary confusion matrices: benchmark labels as given, root-cause matched

|  | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | decided | precision* | recall* | coverage | supported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **new (Phase 3)** | 5 | 0 | 10 | 0 | 5 | 2 | 15 | 1.0 | 0.3333 | 0.6818 | 0.9091 |
| old (Phase 2.1) | 0 | 0 | 15 | 1 | 2 | 4 | 16 | n/a | 0.0 | 0.7273 | 0.8182 |

\* precision and recall over decided cells only (TP+FP, TP+FN). coverage = decided/all and supported = (all − UNSUPPORTED)/all are reported separately. FP and FN are measurements, not failures.

### 7.3 Adjudicated matrices (author adjudication, not independent)

Decisions: `results/phase3/adjudication_decisions.json` (18 entries, adjudicator "patchwarden author (Claude)", independent: false). 9 cases are adjudicated `LABEL_INVALID` and are excluded from the decided set; the same decisions apply to both frameworks. The excluded cases are the 0.8.x revisions, whose labeled wraparound cannot occur under ≥ 0.8 checked arithmetic (§7.6).

|  | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | decided | precision* | recall* | coverage | supported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **new, adjudicated** | 5 | 0 | 3 | 0 | 3 | 2 | 8 | 1.0 | 0.625 | 0.6154 | 0.8462 |
| old, adjudicated | 0 | 0 | 8 | 1 | 1 | 3 | 9 | n/a | 0.0 | 0.6923 | 0.7692 |
| new, per revision group (13 groups) | 5 | 0 | 3 | 0 | 3 | 2 | 8 | 1.0 | 0.625 | 0.6154 | 0.8462 |
| old, per revision group (13 groups) | 0 | 0 | 8 | 1 | 1 | 3 | 9 | n/a | 0.0 | 0.6923 | 0.7692 |

The per-group rows equal the per-case rows: once the label-invalid 0.8.x revisions are excluded, every revision group has one case left.

**Finding level (new framework, claimed findings only):** 6 root-cause TP, 0 FP, 0 unlabeled defect, 1 undecided. Precision over decided findings is 1.0. The old framework made no claimed finding.

### 7.4 Old → new, per case (final cells)

| old → new | cases |
| --- | --- |
| LABEL_INVALID → LABEL_INVALID | `tokensalechallenge.sol` (0.8.x), `integer_overflow_multitx_multifunc_feasible.sol` (0.8.x), `integer_overflow_minimal.sol` (0.8.x), `integer_overflow_mul.sol` (0.8.x), `overflow_simple_add.sol` (0.8.x), `overflow_single_tx.sol` (0.8.x), `integer_overflow_mapping_sym_1.sol` (0.8.x), `integer_overflow_1.sol` (0.8.x), `timelock.sol` (0.8.x) |
| FN → TP | `integer_overflow_1.sol` (0.4.x), `integer_overflow_minimal.sol` (0.4.x), `overflow_simple_add.sol` (0.4.x), `timelock.sol` (0.4.x), `overflow_single_tx.sol` (0.4.x) |
| FN → FN | `integer_overflow_multitx_multifunc_feasible.sol` (0.4.x), `integer_overflow_mul.sol` (0.4.x), `integer_overflow_mapping_sym_1.sol` (0.4.x) |
| UNSUPPORTED → UNSUPPORTED | `0x0cbe050f75bc8f8c2d6c0d249fea125fd6e1acc9.sol` (0.4.x), `0x23a91059fdc9579a9fbd0edc5f2ea0bfdb70deb4.sol` (0.4.x) |
| TN → UNKNOWN | `benign-token` (0.8.x) |
| UNKNOWN → UNKNOWN | `benign-owned-vault` (0.8.x) |
| UNSUPPORTED → UNKNOWN | `tokensalechallenge.sol` (0.4.x) |

* `benign-token` (TN → UNKNOWN) is the deployability regression (§7.6, item 2); its post-fix result is in §7.7.
* `tokensalechallenge.sol` (0.4.x) moves from UNSUPPORTED to UNKNOWN. The new framework synthesizes the constructor's address argument, but the constructor also requires `msg.value == 1 ether`, and the harness deploys with no value. `setUp()` therefore fails ("No successful path found in setUp()"), and both checks are inconclusive, never a negative (§9).

| Case | tree | label | new (auto → final) | old (auto → final) | new reason |
| --- | --- | --- | --- | --- | --- |
| `benign-owned-vault` | 0.8.x | benign | UNKNOWN → UNKNOWN | UNKNOWN → UNKNOWN | a relevant check was inconclusive or not run |
| `benign-token` | 0.8.x | benign | UNKNOWN → UNKNOWN | TN → TN | run failed: AegisError: no deployable contract found in the analysed sou |
| `integer_overflow_1.sol` | 0.4.x | vulnerable | TP → TP | FN → FN | a claimed finding matches the labeled root cause |
| `integer_overflow_mapping_sym_1.sol` | 0.4.x | vulnerable | FN → FN | FN → FN | completed without a root-cause match |
| `integer_overflow_minimal.sol` | 0.4.x | vulnerable | TP → TP | FN → FN | a claimed finding matches the labeled root cause |
| `integer_overflow_mul.sol` | 0.4.x | vulnerable | FN → FN | FN → FN | completed without a root-cause match |
| `integer_overflow_multitx_multifunc_feasible.sol` | 0.4.x | vulnerable | FN → FN | FN → FN | completed without a root-cause match |
| `overflow_simple_add.sol` | 0.4.x | vulnerable | TP → TP | FN → FN | a claimed finding matches the labeled root cause |
| `overflow_single_tx.sol` | 0.4.x | vulnerable | TP → TP | FN → FN | a claimed finding matches the labeled root cause |
| `timelock.sol` | 0.4.x | vulnerable | TP → TP | FN → FN | a claimed finding matches the labeled root cause |
| `tokensalechallenge.sol` | 0.4.x | vulnerable | UNKNOWN → UNKNOWN | UNSUPPORTED → UNSUPPORTED | a relevant check was inconclusive or not run |
| `0x23a91059fdc9579a9fbd0edc5f2ea0bfdb70deb4.sol` | 0.4.x | vulnerable | UNSUPPORTED → UNSUPPORTED | UNSUPPORTED → UNSUPPORTED | category 'reentrancy' outside the tool's declared scope |
| `0x0cbe050f75bc8f8c2d6c0d249fea125fd6e1acc9.sol` | 0.4.x | vulnerable | UNSUPPORTED → UNSUPPORTED | UNSUPPORTED → UNSUPPORTED | category 'unchecked_low_level_calls' outside the tool's declared scope |
| `integer_overflow_1.sol` | 0.8.x | vulnerable | FN → LABEL_INVALID | FN → LABEL_INVALID | completed without a root-cause match |
| `integer_overflow_mapping_sym_1.sol` | 0.8.x | vulnerable | FN → LABEL_INVALID | FN → LABEL_INVALID | completed without a root-cause match |
| `integer_overflow_minimal.sol` | 0.8.x | vulnerable | FN → LABEL_INVALID | FN → LABEL_INVALID | completed without a root-cause match |
| `integer_overflow_mul.sol` | 0.8.x | vulnerable | FN → LABEL_INVALID | FN → LABEL_INVALID | completed without a root-cause match |
| `integer_overflow_multitx_multifunc_feasible.sol` | 0.8.x | vulnerable | FN → LABEL_INVALID | FN → LABEL_INVALID | completed without a root-cause match |
| `overflow_simple_add.sol` | 0.8.x | vulnerable | FN → LABEL_INVALID | FN → LABEL_INVALID | completed without a root-cause match |
| `overflow_single_tx.sol` | 0.8.x | vulnerable | FN → LABEL_INVALID | FN → LABEL_INVALID | completed without a root-cause match |
| `timelock.sol` | 0.8.x | vulnerable | UNKNOWN → LABEL_INVALID | UNKNOWN → LABEL_INVALID | a relevant check was inconclusive or not run |
| `tokensalechallenge.sol` | 0.8.x | vulnerable | UNKNOWN → LABEL_INVALID | UNSUPPORTED → LABEL_INVALID | a relevant check was inconclusive or not run |

Every claimed TP has an adjudication record that cites the labeled code, the matched site and the replayed witness. All 6 TP findings (5 cases) are statement-level matches on the labeled unchecked operation, confirmed by Foundry and independently reproduced on an Anvil node. The one unmatched claimed finding (`ledger_credit` on `Deposit()` in the out-of-scope reentrancy case) is left UNKNOWN and flagged for independent review: the contract keeps deposits below `MinDeposit` without crediting them, and the code does not show whether that is an intended policy or a fund-retention defect.

### 7.5 Cost-aware prioritization (identical per-contract wall-clock budgets)

Costs (verification + replay seconds per candidate) are measured on the new framework's exhaustive TEST runs. Each strategy's recorded order is then replayed under the same per-contract budget: a candidate is started only while the elapsed cost is below the budget, as `run_discovery(time_limit_s=…)` behaves, so the overhead can exceed the budget and the first candidate always runs. Only contracts whose 150 s run was exhaustive can be replayed.

**Live consistency check** (post hoc; `results/phase3/live_consistency/`, rules hash `199ab4563110b450`): each strategy was run live with budget 1 (random: seed 0) on the 8 label-valid contracts. The live run must verify the same candidate the replay starts with and reach the same conclusion as the frozen run: **32/32 consistent**. The Phase 2.1 replay method was validated the same way (39/39); this check adds the new `cost_aware` order and the Phase 3 TEST contracts.

**Label-valid cases (consistent with the adjudicated matrix)** (8 contracts; 5 root-cause-confirmed defects, each case counted once; exhaustive cost 208.59 s; random over 20 seeds)

| budget s / contract | strategy | defects | false hyp. | overhead s | mean time to first correct finding, s (contracts) |
| --- | --- | --- | --- | --- | --- |
| 5 | semantic | 4 | 0 | 131.68 | 9.613 (4) |
|  | cost_aware | 5 | 0 | 109.43 | 9.516 (5) |
|  | baseline | 4 | 0 | 116.34 | 9.613 (4) |
|  | random (mean [min–max]) | 4.45 [4–5] | 0 | 119.32 | 9.364 |
| 10 | semantic | 4 | 0 | 142.99 | 9.613 (4) |
|  | cost_aware | 5 | 0 | 125.01 | 9.516 (5) |
|  | baseline | 4 | 0 | 164.63 | 9.613 (4) |
|  | random (mean [min–max]) | 4.45 [4–5] | 0 | 140.51 | 9.364 |
| 20 | semantic | 4 | 0 | 145.97 | 9.613 (4) |
|  | cost_aware | 5 | 0 | 167.92 | 9.516 (5) |
|  | baseline | 4 | 0 | 167.61 | 9.613 (4) |
|  | random (mean [min–max]) | 4.45 [4–5] | 0 | 157.17 | 9.364 |
| 40 | semantic | 4 | 0 | 186.37 | 9.613 (4) |
|  | cost_aware | 5 | 0 | 167.92 | 9.516 (5) |
|  | baseline | 4 | 0 | 167.61 | 9.613 (4) |
|  | random (mean [min–max]) | 4.45 [4–5] | 0 | 165.88 | 9.364 |
| 80 | semantic | 5 | 0 | 208.59 | 18.098 (5) |
|  | cost_aware | 5 | 0 | 208.59 | 9.516 (5) |
|  | baseline | 5 | 0 | 208.59 | 18.952 (5) |
|  | random (mean [min–max]) | 5 [5–5] | 0 | 208.59 | 14.422 |
| unbounded | semantic | 5 | 0 | 208.59 | 18.098 (5) |
|  | cost_aware | 5 | 0 | 208.59 | 9.516 (5) |
|  | baseline | 5 | 0 | 208.59 | 18.952 (5) |
|  | random (mean [min–max]) | 5 [5–5] | 0 | 208.59 | 14.422 |

**All exhaustive contracts (including the label-invalid 0.8.x revisions)** (15 contracts; 5 root-cause-confirmed defects, each case counted once; exhaustive cost 306.79 s; random over 20 seeds)

| budget s / contract | strategy | defects | false hyp. | overhead s | mean time to first correct finding, s (contracts) |
| --- | --- | --- | --- | --- | --- |
| 5 | semantic | 4 | 0 | 216.31 | 9.613 (4) |
|  | cost_aware | 5 | 0 | 161.24 | 9.516 (5) |
|  | baseline | 4 | 0 | 204.45 | 9.613 (4) |
|  | random (mean [min–max]) | 4.45 [4–5] | 0 | 195.28 | 9.364 |
| 10 | semantic | 4 | 0 | 230.88 | 9.613 (4) |
|  | cost_aware | 5 | 0 | 223.21 | 9.516 (5) |
|  | baseline | 4 | 0 | 256.0 | 9.613 (4) |
|  | random (mean [min–max]) | 4.45 [4–5] | 0 | 233.04 | 9.364 |
| 20 | semantic | 4 | 0 | 236.78 | 9.613 (4) |
|  | cost_aware | 5 | 0 | 266.12 | 9.516 (5) |
|  | baseline | 4 | 0 | 261.9 | 9.613 (4) |
|  | random (mean [min–max]) | 4.45 [4–5] | 0 | 251.31 | 9.364 |
| 40 | semantic | 4 | 0 | 277.18 | 9.613 (4) |
|  | cost_aware | 5 | 0 | 266.12 | 9.516 (5) |
|  | baseline | 4 | 0 | 261.9 | 9.613 (4) |
|  | random (mean [min–max]) | 4.45 [4–5] | 0 | 260.01 | 9.364 |
| 80 | semantic | 5 | 0 | 306.79 | 18.098 (5) |
|  | cost_aware | 5 | 0 | 306.79 | 9.516 (5) |
|  | baseline | 5 | 0 | 306.79 | 18.952 (5) |
|  | random (mean [min–max]) | 5 [5–5] | 0 | 306.79 | 14.422 |
| unbounded | semantic | 5 | 0 | 306.79 | 18.098 (5) |
|  | cost_aware | 5 | 0 | 306.79 | 9.516 (5) |
|  | baseline | 5 | 0 | 306.79 | 18.952 (5) |
|  | random (mean [min–max]) | 5 [5–5] | 0 | 306.79 | 14.422 |

Reading (label-valid table):

* Defects found: 5, 10, 20, 40 s per contract: cost-aware 5, semantic 4, baseline 4, random 4.45 [4–5]; 80 s per contract: cost-aware 5, semantic 5, baseline 5, random 5 [5–5].
* Cost-aware finds more defects than both semantic and baseline at 5, 10, 20, 40 s per contract.
* With no budget every strategy finds all 5. The mean time to the first correct finding is then 9.516 s for cost-aware, 18.098 s for semantic, 18.952 s for baseline and 14.422 s for random (mean over seeds).
* False hypotheses checked: 0 for every strategy and budget. The one undecided finding (`asset_consistency.ledger_credit.17ce7e8b`, §7.4) is not counted. If an independent reviewer rules it a false alarm, it adds one false hypothesis wherever it is started — 5, 10 and 20 s: baseline, random in 15% of seeds; 40 s: baseline, random in 45% of seeds; 80 s and unbounded: semantic, cost_aware, baseline, random in 100% of seeds.
* The strategies differ by at most one defect out of 5, on 8 contracts and one run each. This is descriptive, not a significance result.

**DEV-only cost-model diagnostic** (`results/phase3/costmodel_dev_fit.json`; 33 development runs, 103 candidates):

|  | intercept | s / sequence | contract-wide / entry | relational × | mean abs. error s |
| --- | --- | --- | --- | --- | --- |
| frozen, hand-set (used) | 6.0 | 2.3 | 2.0 | 1.8 | 45.57 |
| least-squares fit (diagnostic only) | -22.173 | 39.866 | 0.002 | 0.295 | 40.68 |

The mean measured cost is 50.25 s. Neither model predicts cost well: the mean absolute error is close to the mean cost itself, and the least-squares fit even reverses the relational multiplier (below 1). Whatever helps cost-aware on TEST is therefore coarse ordering: it checks cheap pinned-sequence candidates before expensive contract-wide ones. It is not accurate cost prediction. The frozen coefficients were not changed.

### 7.6 Post-hoc changes and disclosures

Each of these was found while running or inspecting the frozen TEST evaluation. The primary results (§7.2) are left as produced, and every correction is reported separately.

1. **Mislabeled rules hash.** `rules_hash()` re-read the sources on every call. A source edit made during the run (06:39:54 UTC, after 15 of 22 cases) therefore relabeled the 7 later records and the summary with a hash of code that never ran. The evaluation was one Python process and the analysis runs in process, so the loaded code did not change. Other files edited during the run (the evaluation driver, the CLI and tests) were likewise not reloaded by the running process.
   * Fix: memoized once per process (`lru_cache`), and the driver now computes the hash once at start.
   * Regression test: `test_rules_hash_is_computed_once_per_process`.
   * The corrected file records the real hash and keeps the value written at scoring time under `audit`.
2. **Deployability regression on a TEST benign case (`benign-token`).** My Phase 3 unimplemented-function check counted *shadowed* interface declarations (IERC20's, overridden by OpenZeppelin `ERC20`) as unimplemented. The concrete `BenignToken` was therefore treated as abstract, and the run failed with "no deployable contract": new = UNKNOWN, while old = TN.
   * My first attempted fix (dropping Slither's `is_abstract`) rested on a wrong diagnosis and did not help. Its output is kept in `results/phase3/postfix_attempt1_incorrect_fix/`.
   * The correct fix skips shadowed functions, as `function_facts` already does. Regression test: `test_unimplemented_check_skips_shadowed_and_synthetic_functions`.
   * No other case was affected. Re-deriving target selection for all 22 TEST cases with the post-run code (`results/phase3/deployability_check.json`) reproduces, for 21 cases, exactly the recorded selected contract and every contract's kind and deployability flag. The only difference is `bx-738b1732c2`.
3. **Cost-table double count.** A case that labels several lines counted every matching candidate as a separate defect, giving 6 defects instead of 5. Now one defect per case; regression test `test_cost_table_counts_one_defect_per_case`. Evaluation-only, no re-run.
4. **False documentation claims.**
   * The `COST_MODEL` comment, the `bench/costmodel.py` docstring and an earlier draft of §4 and §9 said the coefficients were least-squares-fitted on DEV. They were set by hand. The texts are corrected; the values are unchanged.
   * The `bench/prioritization.py` docstring said the Phase 3 driver runs a live consistency check of the cost replay. It did not. The docstring is corrected, and the check was run afterwards as a separate step (§7.5).
5. **0.8.x label validity.** All 9 SmartBugs 0.8.x "vulnerable" revisions label plain checked arithmetic: no `unchecked`, assembly or narrowing cast. Under ≥ 0.8 these operations revert, so the labeled wraparound cannot occur. The labels are inherited from the 0.4.x originals. They are adjudicated `LABEL_INVALID` for both frameworks (§7.3); the primary matrix keeps them as given.
6. **Scope of a bounded proof.** In `integer_overflow_multitx_multifunc_feasible` (0.4.x), the `no_wraparound` proof is pinned to `[run(), run()]`. `run()` returns early without `init()`, so the call succeeds but the labeled statement never runs. The proof does not cover `init(); run()`.
   * The cell is FN, scored correctly.
   * The limitation is that a non-vacuity cover checks that the call succeeded, not that the relevant statement executed (§9).

### 7.7 Supplementary post-fix run (separate from the primary result)

| Case | framework | rules hash | selected contract | cell | candidates (checked) |
| --- | --- | --- | --- | --- | --- |
| `benign-token` | new (post-run code) | 199ab4563110b450 | BenignToken | TN | 10 (0) |
| `benign-token` | old (Phase 2.1) | 32920564ab9868d3 | — | TN | — |

The new framework now deploys `BenignToken` and raises no false alarm. The TN is **vacuous**, though: all 10 candidates were rejected at applicability, so nothing was checked.

* 6 `no_wraparound` candidates fail the single-update precondition: OpenZeppelin's `_update` writes the `_balances` mapping twice (debit and credit).
* 4 `idempotent` candidates were rejected because the functions accumulate (read-modify-write).
* `transfer_conservation` was not inferred. OpenZeppelin debits with an assignment from a local (`_balances[from] = fromBalance - value`) inside the internal `_update`, not with a `-=` on `[msg.sender]`, which is the pattern the template requires.

This shows only the absence of a false alarm, not a verified property.

### 7.8 What the benign controls exercised

* `benign-owned-vault` is UNKNOWN for both frameworks, with no false alarm.
  * The new framework proved `ether_outflow_bounded` within bounds (30 sequence checks) and the 150 s limit was reached before the other 5 proposed candidates were checked.
  * `authority_integrity` was not inferred at all. The analysis extracted no authorization predicate for the `onlyOwner` functions: OpenZeppelin v5 compares the results of two internal calls (`owner() != _msgSender()` inside `_checkOwner()`), not `msg.sender` against a state variable (§9).
* `benign-token`: see §7.7. It has a public `faucet(amount)` that lets any caller mint. That is intended for a test token, and the benign label rests on that intent.

Neither framework produced a false positive on any benign control. The evidence is thin, however: two controls, one undecided and one vacuous.


## 8. Commands

```bash
export PATH=/root/.foundry/bin:$PATH
source .venv/bin/activate

# build the frozen benchmark (manifest with no labels + separate labels file)
patchwarden bench-build --output results/phase3/benchmark

# run the controlled evaluation: new vs old (Phase 2.1) on identical TEST cases
#   --old-src points at an extracted copy of patchwarden-phase2_1.zip's src/
patchwarden bench-eval --old-src /path/to/phase2_1/src --time-limit 150 --output results/phase3

# corrected scoring of the frozen run (no re-run): provenance fix, author decisions, cost table;
# writes phase3_evaluation_corrected.json and adjudication_final/, never touching the primary files
python - <<'EOF'
from pathlib import Path
from patchwarden.config import load_config
from patchwarden.bench.evaluate_phase3 import rescore
rescore(load_config("patchwarden.toml"), Path("results/phase3"),
        Path("results/phase3/adjudication_decisions.json"),
        ran_hash_new="6f3b787a90163da1", post_run_hash="199ab4563110b450")
EOF

# supplementary post-fix run of the one affected case (separate output directory)
patchwarden bench-eval --only bx-738b1732c2 --benchmark results/phase3/benchmark \
  --old-src /path/to/phase2_1/src --time-limit 150 --output results/phase3/postfix

# tests
pytest tests/unit            # no external tools
pytest tests/integration     # real slither / halmos+z3 / forge / anvil
```

## 9. Remaining research limitations

1. **Benign controls are few, author-written and weakly exercised.** TEST has two benign controls:
   small author-written wrappers around third-party OpenZeppelin v5 `Ownable`/`ERC20` code. Their
   expected label rests on OpenZeppelin's design, 0.8 checked arithmetic and the wrappers' stated
   intent (for example, the token's public `faucet`). Two controls cannot estimate a specificity,
   and in this run one control was undecided and the other's TN was vacuous (§7.7, §7.8). The
   controlled DEV set adds corrected/benign variants per family, but those are author-written too.
2. **SmartBugs labels are coarse and positive-only.** The vulnerable TEST cases are labeled at
   category/line granularity. Root-cause matching uses the labeled line and the requirement family;
   a coincidental match is possible in principle, which is why every claimed TP has an adjudication
   record and same-function-only findings are held for review rather than auto-counted.
3. **The old-vs-new comparison is one system against its own prior version**, not against SmartInv,
   PropertyGPT or ItyFuzz. The evaluation infrastructure is built to score those baselines
   identically (one findings format, one code map, one scorer), but no baseline was run here, and
   no claim of baseline superiority is made.
4. **Arithmetic/conservation templates are narrow and bounded.** `no_wraparound` matches only direct
   `+=`/`-=` on a scalar or caller-keyed entry with a parameter amount, over two transactions;
   `transfer_conservation` matches only a direct debit/credit transfer. SafeMath, multiplicative
   overflows (e.g. BEC's `cnt * value`), and overflows needing an un-fundable pre-state are out of
   reach and are reported UNKNOWN or held — honestly, not as detections. The token-ledger controlled
   example shows this: its source overflow is not EOA-reachable within the bounds, so the property
   holds in-model. The three adjudicated FNs on TEST are exactly such gaps: `*=`
   (`integer_overflow_mul`), an entry keyed by a parameter (`integer_overflow_mapping_sym_1`), and a
   defect that needs another function to run first (`integer_overflow_multitx_multifunc_feasible`).
5. **Constructor arguments are synthesized, not inferred.** Typed defaults are a *typical*
   configuration recorded as an assumption; they are not the production deployment, so a result can
   be valid for the synthesized state and not for another. The deployment sends no ether, so a
   payable constructor that requires a specific value cannot be set up. Its checks are then
   inconclusive (UNKNOWN, never a negative), as for `tokensalechallenge.sol`, whose constructor
   requires exactly 1 ether (§7.4).
6. **Bounded arrays are bounded.** A `T[]` parameter is modelled with a fixed small number of
   symbolic elements; a defect that needs more elements is out of the explored model.
7. **The cost model is a hand-set heuristic and a poor predictor.** Its coefficients were set by
   hand, not fitted. On DEV runs its mean absolute error (45.57 s) is close to the mean cost
   (50.25 s), and a least-squares fit does little better (§7.5). Any benefit comes from coarse
   ordering, not prediction. The wall-clock budget only stops *new* candidates, so the first always
   runs to completion.
8. **Target selection is heuristic.** Code-only ranking can still pick the wrong contract in an
   unusual multi-contract file; the full candidate ranking is recorded so a wrong pick is visible.
9. **Bounded, EOA-only model.** Proofs hold within the depth, loop and array bounds for an EOA
   adversary from the post-setup state. No general reentrancy or proxy safety is claimed, and
   Halmos's storage model cannot represent array-index overflow writes, so a PROVED_BOUNDED result
   involving dynamic arrays is not a concrete-EVM guarantee.
10. **No unknown-vulnerability, completeness or superiority claim.** Every defect found is authored
    (controlled set) or already labeled (benchmark); nothing here measures discovery of previously
    unknown vulnerabilities, formal completeness, or an advantage over any baseline.
11. **The adjudication is by the author, not independent.** All 18 decisions in
    `results/phase3/adjudication_decisions.json` carry `independent: false`. That file is the
    hand-off point: an independent reviewer adds records with `independent: true`, which take
    precedence (and must agree with each other). Until then the adjudicated matrices are the
    author's judgment; the primary matrices are the labels-as-given result.
12. **Call success is not statement reachability.** Non-vacuity covers check that each call in a
    sequence can succeed, not that a given statement executes. A bounded proof over a pinned
    sequence can therefore hold without ever running the labeled statement, as in
    `integer_overflow_multitx_multifunc_feasible` (§7.6).
13. **Indirect access-control checks are not recognized.** The authorization extraction finds no
    predicate for OpenZeppelin v5's `onlyOwner`, which compares the results of two internal calls
    (`owner() != _msgSender()`) inside `_checkOwner()`. `authority_integrity` is therefore not
    inferred for such contracts (§7.8).
14. **Library-style token code is mostly out of template reach.** OpenZeppelin's `_update` writes
    the balance mapping twice and debits by assignment, so neither `no_wraparound` nor
    `transfer_conservation` applies. The benign-token TN is vacuous (§7.7).
15. **A post-hoc fix was found on TEST.** The deployability fix (§7.6) was found on a TEST case.
    Its supplementary result (§7.7) is reported separately and is not a clean held-out
    measurement; the primary result keeps the pre-fix outcome.
16. **Small sample, single runs.** There are 22 TEST cases in 13 revision groups, 5 adjudicated TPs
    and 2 benign controls. Each case ran once, and timings depend on the machine. No confidence
    intervals or significance tests are reported, and the one-defect cost-aware difference is
    descriptive only.


## 10. Files changed relative to Phase 2.1

Computed by content hash against `patchwarden-phase2_1.zip`: 31 new files, 22 modified, none removed.
No test was deleted. Two earlier expectations changed on purpose, each because Phase 3 deliberately
changed the behavior it pinned:

* `tests/unit/test_harness_gen.py` used `uint256[]` as its example of an unsupported parameter type.
  With bounded dynamic arrays it now expects `uint256[]` to be supported, and uses `uint256[][]`
  and `string[]` as unsupported examples.
* `tests/integration/test_phase2_discovery.py` required every record to carry ranks for exactly
  `semantic`, `baseline` and `random`. It now requires `cost_aware` as well. The first Phase 3 full
  run caught this stale expectation (`results/phase3/pytest_full_run_before_fix.log`: 1 failed,
  255 passed); the final run is `results/phase3/pytest_full_run.log`.

`tests/unit/factories.py` only gained a helper.

* **New evaluation package** `src/patchwarden/bench/`: `codemap.py`, `findings.py`, `rootcause.py`,
  `score.py`, `manifest.py`, `build.py`, `prioritization.py`, `costmodel.py`, `evaluate_phase3.py`.
* **Modified framework code:**
  * `discovery/` — `infer.py` (templates, constructor args), `prioritize.py` (`cost_aware`),
    `run.py` (target selection record, memoized rules hash);
  * `analysis/slither_runner.py` (deployability);
  * `pipeline.py` (`select_target`);
  * `properties/` — `templates.py`, `model.py`, `plan.py`, `harness.py`;
  * `symbolic/` — `detect.py`, `witness.py`;
  * `replay/anvil_replay.py` (bounded arrays, constructor encoding);
  * `datasets/` — `controls.py`, `registry.py` (`bench-external`);
  * `cli.py` (`bench-build`, `bench-eval`).
* **Benchmark and examples:**
  * `bench/external/` (2 benign controls with provenance);
  * `examples/phase2/` (counter-overflow and token-ledger pairs, `examples.json`);
  * `patchwarden.toml` (`[datasets.bench-external]`).
* **Tests:**
  * `tests/unit/test_phase3_{bench,arrays,compat,inference,costaware,resume,rescore}.py`;
  * `tests/integration/test_phase3_bench.py`;
  * updated `tests/unit/factories.py`, `tests/unit/test_harness_gen.py` and
    `tests/integration/test_phase2_discovery.py`.
* **Scripts:** `scripts/phase3_deployability_check.py`, `scripts/phase3_live_consistency.py`,
  `scripts/phase3_fill_results.py` (+ its template).
* **Docs:** this file, `docs/RESULT_SCHEMAS.md`, `README.md`.
