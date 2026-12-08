# patchwarden Phase 3.1 — Generalizable Semantic Exploration and Independent Evaluation

Phase 3.1 extends the Phase 3 repository without rewriting the framework: every Phase 1–3 component,
command and test is kept (the 42 Phase 1–3 test files are byte-identical to `patchwarden-phase3.zip`, §11). There is no patch
generation, no zero-day, completeness or baseline-superiority claim, and no automated interaction with
deployed contracts: every execution is a local Foundry test EVM or a local Anvil node, under an EOA-only
adversary model.

RESULTS_SUMMARY_PLACEHOLDER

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

RESULTS_PLACEHOLDER

## 8. Commands

```bash
export PATH=/root/.foundry/bin:$PATH
source .venv/bin/activate

# held-out sources (run once, before any tool run on them) and ingest
python scripts/phase31_build_heldout.py
patchwarden ingest --dataset heldout31
patchwarden bench31 build                       # results/phase3_1/benchmark/{manifest,labels}.json

# freeze, then evaluate old vs new and run the live exploration ablation
patchwarden bench31 freeze --old-src /path/to/phase3/src --time-limit TIME_LIMIT_PLACEHOLDER \
  --ablation-budget ABLATION_BUDGET_PLACEHOLDER --seeds 0,1 --workers 2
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

FILES_CHANGED_PLACEHOLDER

## 12. Test results

TESTS_PLACEHOLDER
