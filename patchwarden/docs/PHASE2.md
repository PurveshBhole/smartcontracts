# patchwarden Phase 2 — Evidence-Grounded Semantic Property Discovery

> **Superseded in part by [Phase 2.1](PHASE2_1.md).** These parts of this document describe Phase 2
> as delivered and are superseded:
> * the expectation-based evaluation in §7 and §10, whose `no_violation` accepted `inconclusive`;
> * the R1 refinement justification in §5 (now audited, with complete-sequence reachability and
>   effective depth);
> * the single-use, state-machine and account-isolation applicability rules in §4.
>
> The architecture, SDG, templates and Phase 1.1 integration are unchanged.

Phase 2 extends patchwarden from *checking given properties* to *generating and investigating
property hypotheses* from Solidity source, without vulnerability labels. Every hypothesis is
derived deterministically from Slither facts, carries its evidence, assumptions and
applicability conditions, and is verified by the **unchanged** Phase 1.1 Halmos checker,
witness extraction and Foundry/Anvil confirmation.

There is no patch generation, no LLM inference and no real-world exploit automation. Replays run
only in a local Foundry test EVM and a local Anvil node, and dataset labels stay hidden in blind
mode.

```
blind task view ──► Slither facts (+ write effects, guard comparisons)
                         │
                         ▼
               Semantic Dependency Graph (sdg.json)
                         │
                         ▼
     deterministic inference ──► candidates.json  (proposed / rejected_not_applicable,
                         │                          evidence, assumptions, applicability)
                         ▼
       prioritization: semantic + baseline ──► ranking.json
                         │
                         ▼
  Phase 1.1 Detector (Halmos+Z3) ─► witness ─► Foundry + Anvil replay   (unchanged)
                         │
                         ▼
   Phase 2 refinement + strict classification ──► discovery.json
                         │
   (optional) explicit validation reviews ──► re-classification only
   (evaluation only) hidden expectations ──► evaluation.json
```

## 1. Reused Phase 1.1 components

| Component | Reuse | Phase 2 change |
|---|---|---|
| `analysis/slither_runner.py`, `facts.py` | all facts | additive: `write_effects`, `guard_comparisons` (new `analysis/effects.py`), `StateVar.enum_values` |
| `analysis/hypotheses.py` | hypothesis ids cited as evidence | none |
| `properties/model.py` | Property schema | provenance rework (Task 1); `target.sequence`; 7 templates; `caller_may_be_deployer`; cover kinds |
| `properties/dsl.py` | DSL | `at<k>.X` intermediate observation points |
| `properties/templates.py` | TemplateCompiler, enumeration | pinned sequences; 7 template builders; `first/all/last_step_success` covers |
| `properties/harness.py` | harness generator | NatSpec-safe comments; opt-in storage mode (fallback only) |
| `symbolic/detect.py`, `classify.py`, `witness.py` | Halmos checking, classification, witnesses | detect: stack-too-deep → storage-mode rebuild (only then) |
| `replay/foundry_replay.py`, `anvil_replay.py` | confirmation | none |
| `pipeline.py` | `_replay_all`, analysis, run contexts | finding classes use origin + validation |
| `datasets/controls.py` | local example adapter | `Phase2ExamplesAdapter` |

## 2. Task 1 — property origin vs semantic validation

`Evidence.source` remains the **origin** (`user` → `user_supplied`, `static_analysis` →
`inferred_from_code`, `dataset_guidance` → `dataset_label`). New `Evidence.validation`:

```json
"validation": {"status": "independently_established",
               "evidence": [{"kind": "design_document", "reference": "…", "statement": "…",
                             "reviewer": "…", "date": "…"}],
               "reason": null}
```

* The status is one of `unreviewed` (default for **every** origin, including user-supplied
  properties), `independently_established` (requires at least one evidence item with a
  non-empty `reference` and `statement`; `reviewer_attestation` must name the reviewer), or
  `rejected` (requires a reason or evidence).
* A `requirement_basis` / `reference` citation alone no longer establishes anything.
* Finding classes (`pipeline.finding_class`):
  * `confirmed_security_finding` — the only class with `is_security_finding: true`. It needs
    replay CONFIRMED **and** `independently_established` with evidence present in the record.
  * `confirmed_violation_unreviewed_user_property`
  * `confirmed_violation_inferred_hypothesis`
  * `confirmed_violation_label_hypothesis`
  * `confirmed_violation_rejected_property`
  * `unconfirmed_counterexample`
* Migration: Phase 1.1's `established_requirement` status is gone. The Phase 1.1 example
  property `properties/examples/multitx_owner_integrity.json` now carries explicit
  `design_document` validation evidence. Without it, its confirmed violation would be an
  unreviewed user property.

## 3. Task 2 — Semantic Dependency Graph (`patchwarden.sdg/1`)

Built only from facts (`analysis/sdg.py`) and persisted as `sdg.json`.

**Nodes:** functions, storage variables (type, slot, mapping keys, enum members),
authorization predicates, external interactions, environment inputs.

**Edges:**

| Edge | Meaning |
|---|---|
| `calls` | internal call |
| `reads` | state read (`in_guard`) |
| `writes` | state write, with write effects |
| `guard_compares` | storage comparison inside `require`/`assert` |
| `guarded_by` | function → authorization predicate |
| `auth_reads` | predicate → variable it depends on |
| `interacts` | external interaction (`sends_value`) |
| `reads_env` | environment dependency |
| `enables` | **state-transition dependency**: A writes a variable that B reads in a guard |
| `data_flow` | A writes a variable B reads outside guards |

**Summaries:** per variable — writers, unguarded entry writers, guard readers, predicates,
write effects. Per function — enablers and `needs_prior_transaction`.

Write effects come from SlithIR (`analysis/effects.py`):
* one record per storage write, with mapping-key provenance (`msg.sender`, `param:x`, …);
* the operation: `assign` / `rmw` (+operator, operand) / `toggle` / `delete`;
* the assigned value kind: `constant:<v>` (enum members resolved to integers), `param:<x>`,
  `msg.sender`, `msg.value`, `env:<x>`, `storage:<v>`, `expr`.

Guard comparisons capture the storage side, operator and other side, including `!flag`
(`== false`).

## 4. Tasks 3–4 — deterministic inference and relational templates

`discovery/infer.py` produces candidates in fixed order. Each candidate has a stable content-hash
id, `applicability` (each condition evaluated with details), `evidence` (SDG edges, write
effects, guards, predicates, enum members), `assumptions`, and the generated
`patchwarden.property/1` spec. Origin is `inferred_from_code` and validation is `unreviewed`.
Candidates whose conditions fail are kept with status `rejected_not_applicable` and the reason.

| Family | Template (relation) | Applicability conditions (all must hold) | Adversary |
|---|---|---|---|
| authorization integrity | `authority_integrity` | read by an authorization predicate; observable; **polarity**: a per-caller mapping must be guarded as "entry set", not only "entry unset" (one-time markers are rejected) | unauthorized EOA, depth 1–2 from SDG `enables` |
| asset consistency | `ether_outflow_bounded` | some entry point sends ether; victim funded via a parameter-less credit function if one exists | unauthorized EOA |
| asset consistency | `ledger_credit` | payable entry point does `L[msg.sender] += msg.value`; sends no ether | any caller |
| asset consistency | `account_isolation` (independent-account isolation) | per-account ledger decreased somewhere; a second account (`@user1`) can be funded in setup | unauthorized EOA ≠ victim |
| asset consistency | `equivalent_operations` (equivalent-operation behaviour) | two payable credit operations on the same `L[msg.sender]`, identical parameter types, no ether sent | two distinct accounts, equal values and starting balances |
| single use | `single_use` | boolean marker assigned `true` (per caller, per key parameter, or global); not reset by the same function | same caller twice (same key) |
| state transition | `step_transitions` | constant-valued state variable with ≥ 1 guarded transition (`require(v == a); v = b`); only constant assignments | unauthorized EOA, per-step check |
| state transition | `terminal_absorbing` | as above, plus assigned values never required by any guard (terminal) | unauthorized EOA |
| idempotency | `idempotent` (idempotency) | assignments from inputs/constants on observable state; toggles, accumulators, deletes and computed values are excluded with reasons; no external effects; fixed-size arguments | same caller, identical inputs |

**`step_transitions`.** The allowed set is the guarded transitions. If every guarded transition
is `k → k+1` and the variable is an enum with ≥ 3 members, an unguarded writer of `w` is
generalised to `w-1 → w`. This generalisation is recorded in the rationale and lowers the
evidence score.

Relational templates compile to the existing fixed-sequence plans:
* a pinned `target.sequence` (e.g. `[f, f]`);
* intermediate observations `at1.X` (state after the first call);
* equal-input assumptions (`s1.arg0 == s0.arg0`);
* per-step callers for two-account relations.

**Covers:**
* `first_step_success` / `all_steps_success` are *required*: a relation that can never execute
  is inconclusive, not proved.
* `last_step_success` is optional, assumption-free, and feeds the refinement below.

## 5. Task 5 — integration with the Phase 1.1 pipeline

Each proposed candidate's property goes through `Detector.detect_property` → Halmos+Z3 →
Phase 1.1 classification → witness → `_replay_all` (Foundry + Anvil), all unchanged. Phase 2
adds three things around it:

* **Per-function non-vacuity refinement** (`discovery/conclude.refine`). Phase 1.1 makes a
  check UNKNOWN when no step of its sequence can execute (e.g. `settle()` alone before
  `lock()`). The refinement upgrades the *property* to PROVED_BOUNDED only if all of these hold:
  * there is no coverage blocker or missing result;
  * every non-proved check is a complete PASS whose *only* failed cover is
    `function_reachable`;
  * every function of those sequences executes as the last step of another checked sequence
    (`last_step_success` REACHABLE).

  The Phase 1.1 status is kept next to `refined_status`.
* **Stack-too-deep fallback.** Only when a property's harness build fails with "Stack too deep"
  are its harnesses regenerated with storage-backed inputs and observations (same checks) and
  rebuilt. Results record `harness_mode`. Harnesses that compile are unchanged.
* **Replay policy.** Violating sequences are replayed shortest first, stopping at the first
  CONFIRMED witness (at most 3 attempts per candidate).

## 6. Task 6 — prioritization

`discovery/prioritize.py` always records two rankings of the proposed candidates.

* **`semantic`** — a greedy ranking by
  `0.45·dependency_relevance + 0.35·evidence_quality + 0.20·uncovered_states`, ties broken by id.
  * `dependency_relevance`: security relevance, unguarded entry writers of the observed state,
    value flow, cross-account write keys, `enables` dependencies.
  * `evidence_quality`: strongest evidence kind (auth predicate 0.9 > guard 0.8 > enum 0.6 >
    write effect 0.5), breadth, −0.1 for a generalisation step.
  * `uncovered_states`: multi-transaction depth needed, and the share of (function, variable)
    pairs not covered by higher-ranked candidates (recomputed after every pick).

  The weights are fixed design choices, not tuned on any data.
* **`baseline`** — feature-free and deterministic: family order, then the declaration order of
  the first function, then id. It exists so the semantic strategy can be evaluated against an
  independent ordering later.

`--budget N` checks only the top N of the selected strategy; the rest are `not_checked`.

## 7. Task 7 — controlled examples (`examples/phase2/`, dataset `phase2-examples`)

| Example | Family | Variant | Seeded defect / intent (ground truth, hidden in blind mode) |
|---|---|---|---|
| `owned-vault-vulnerable` / `-corrected` | access control | pair | `proposeOwner()` lacks the owner check (two-transaction takeover) |
| `shared-wallet-vulnerable` / `-corrected` | accounting | pair | `withdrawFor()` debits any account and pays the caller |
| `staged-escrow-vulnerable` / `-corrected` | state transition | pair | `settle()` lacks the `Locked` check (Open → Settled) |
| `airdrop-vulnerable` / `-corrected` | single use | pair | `claim()` never checks the claimed marker |
| `check-in-registry` | single use | negative control | repeat check-ins are **intended**: the inferred single-use property is invalid |
| `round-game` | state transition | negative control | restart is **intended**: inferred terminal/transition properties are invalid |
| `settings` | idempotency | negative control | toggle, counter and block marker: the rules must **reject** these relations |

Expectations per example are ground truth (`ground_truth.json`). Only `patchwarden
evaluate-discovery` reads them. `examples/phase2/reviews.json` holds explicit validation
decisions (requirement evidence, not labels) that are used only when passed.

## 8. Task 8 — strict result classification

Every record keeps these axes separate:

| Axis | Values |
|---|---|
| candidate status | `proposed`, `rejected_not_applicable` |
| verification status | `VIOLATED`, `PROVED_BOUNDED`, `UNKNOWN`, **`UNSUPPORTED`** (could not be compiled or modelled), not checked |
| refined status | see §5 |
| replay status | `CONFIRMED`, `UNCONFIRMED`, `NOT_REPLAYED` |
| origin | see §2 |
| validation status | see §2 |

These axes combine into one **conclusion**, with a reason:

* `not_applicable`
* `not_checked`
* `unsupported`
* `inconclusive`
* `holds_within_bounds`
* `unconfirmed_counterexample`
* `confirmed_violation_inferred_hypothesis`
* `confirmed_violation_unreviewed_user_property`
* `confirmed_violation_label_hypothesis`
* `confirmed_violation_rejected_property`
* `confirmed_security_finding`

A replay-confirmed violation of an inferred hypothesis is **not** a vulnerability. Only
`confirmed_security_finding` sets `accepted_as_security_finding: true`. Reviews
(`patchwarden review`) re-classify existing results without re-verification.

## 9. Task 9 — research-ready output

Each `patchwarden discover` run writes the following files.

| File | Contents |
|---|---|
| `sdg.json` | the graph |
| `candidates.json` | all candidates, including rejected ones |
| `ranking.json` | both strategies with per-feature scores |
| `results/<id>.json` | full Phase 1.1 property results |
| `replays/<id>.json` | full replay records |
| `discovery.json` | `patchwarden.discovery/1` records and summary (below) |

Each `discovery.json` record contains:
* id, family, template, relation, title, functions, variables;
* candidate status and rejection reason, applicability, evidence, assumptions, property spec;
* ranks under both strategies;
* verification: status, refined status and reason, per-sequence summaries with Halmos runtime,
  coverage, bounds;
* the first violating witness, and replay status, attempts and per-attempt checks;
* provenance and the review applied;
* **conclusion and reason**;
* runtimes (verification, Halmos, replay).

The summary holds counts by conclusion and family, the rank of the first confirmed violation
under each strategy (descriptive) and the runtime breakdown.

## 10. Results

Final demo run `20261101T185726Z-discovery-demo-6be611` (`patchwarden discovery-demo`, blind mode): **ok: true** — 11/11 examples agree with all their hidden expectations (30/30 expectations); 5/5 review checks pass.

| Example | Variant | Candidates (proposed / rejected) | Checked | Conclusions | Expectations agreed | Runtime |
|---|---|---|---|---|---|---|
| `owned-vault-vulnerable` | vulnerable | 5 / 0 | 5 | confirmed_violation_inferred_hypothesis 2, holds_within_bounds 2, inconclusive 1 | 3/3 | 98 s |
| `owned-vault-corrected` | corrected | 5 / 0 | 5 | holds_within_bounds 4, inconclusive 1 | 3/3 | 94 s |
| `shared-wallet-vulnerable` | vulnerable | 5 / 3 | 5 | confirmed_violation_inferred_hypothesis 2, holds_within_bounds 3, not_applicable 3 | 5/5 | 299 s |
| `shared-wallet-corrected` | corrected | 5 / 3 | 5 | holds_within_bounds 5, not_applicable 3 | 5/5 | 257 s |
| `staged-escrow-vulnerable` | vulnerable | 4 / 0 | 4 | confirmed_violation_inferred_hypothesis 2, holds_within_bounds 1, inconclusive 1 | 2/2 | 42 s |
| `staged-escrow-corrected` | corrected | 4 / 0 | 4 | holds_within_bounds 2, inconclusive 2 | 2/2 | 32 s |
| `airdrop-vulnerable` | vulnerable | 2 / 0 | 2 | confirmed_violation_inferred_hypothesis 1, holds_within_bounds 1 | 1/1 | 11 s |
| `airdrop-corrected` | corrected | 2 / 1 | 2 | holds_within_bounds 1, inconclusive 1, not_applicable 1 | 1/1 | 7 s |
| `check-in-registry` | negative_control | 2 / 0 | 2 | confirmed_violation_inferred_hypothesis 1, holds_within_bounds 1 | 1/1 | 11 s |
| `round-game` | negative_control | 4 / 0 | 4 | confirmed_violation_inferred_hypothesis 2, holds_within_bounds 1, inconclusive 1 | 2/2 | 39 s |
| `settings` | negative_control | 2 / 3 | 2 | holds_within_bounds 2, not_applicable 3 | 5/5 | 10 s |

Key expectations (template → observed conclusion):

| Example | Property | Expected | Intent | Observed |
|---|---|---|---|---|
| `owned-vault-vulnerable` | `authority_integrity(owner)` | violation | defect | confirmed_violation_inferred_hypothesis |
| `owned-vault-vulnerable` | `authority_integrity(pendingOwner)` | violation | defect | confirmed_violation_inferred_hypothesis |
| `owned-vault-vulnerable` | `idempotent(setFee(uint256))` | no_violation | correct | holds_within_bounds |
| `owned-vault-corrected` | `authority_integrity(owner)` | no_violation | correct | holds_within_bounds |
| `owned-vault-corrected` | `authority_integrity(pendingOwner)` | no_violation | correct | holds_within_bounds |
| `owned-vault-corrected` | `idempotent(setFee(uint256))` | no_violation | correct | holds_within_bounds |
| `shared-wallet-vulnerable` | `ether_outflow_bounded()` | violation | defect | confirmed_violation_inferred_hypothesis |
| `shared-wallet-vulnerable` | `account_isolation()` | violation | defect | confirmed_violation_inferred_hypothesis |
| `shared-wallet-vulnerable` | `ledger_credit(deposit())` | no_violation | correct | holds_within_bounds |
| `shared-wallet-vulnerable` | `ledger_credit(receive)` | no_violation | correct | holds_within_bounds |
| `shared-wallet-vulnerable` | `equivalent_operations()` | no_violation | correct | holds_within_bounds |
| `shared-wallet-corrected` | `ether_outflow_bounded()` | no_violation | correct | holds_within_bounds |
| `shared-wallet-corrected` | `account_isolation()` | no_violation | correct | holds_within_bounds |
| `shared-wallet-corrected` | `ledger_credit(deposit())` | no_violation | correct | holds_within_bounds |
| `shared-wallet-corrected` | `ledger_credit(receive)` | no_violation | correct | holds_within_bounds |
| `shared-wallet-corrected` | `equivalent_operations()` | no_violation | correct | holds_within_bounds |
| `staged-escrow-vulnerable` | `step_transitions(stage)` | violation | defect | confirmed_violation_inferred_hypothesis |
| `staged-escrow-vulnerable` | `terminal_absorbing(stage)` | violation | invalid_hypothesis | confirmed_violation_inferred_hypothesis |
| `staged-escrow-corrected` | `step_transitions(stage)` | no_violation | correct | holds_within_bounds |
| `staged-escrow-corrected` | `terminal_absorbing(stage)` | no_violation | correct | holds_within_bounds |
| `airdrop-vulnerable` | `single_use(claim())` | violation | defect | confirmed_violation_inferred_hypothesis |
| `airdrop-corrected` | `single_use(claim())` | no_violation | correct | holds_within_bounds |
| `check-in-registry` | `single_use(checkIn())` | violation | intended_behaviour | confirmed_violation_inferred_hypothesis |
| `round-game` | `step_transitions(phase)` | violation | intended_behaviour | confirmed_violation_inferred_hypothesis |
| `round-game` | `terminal_absorbing(phase)` | violation | intended_behaviour | confirmed_violation_inferred_hypothesis |
| `settings` | `idempotent(togglePause())` | not_applicable | intended_behaviour | not_applicable |
| `settings` | `single_use(ping())` | not_applicable | intended_behaviour | not_applicable |
| `settings` | `idempotent(ping())` | not_applicable | intended_behaviour | not_applicable |
| `settings` | `idempotent(setFee(uint256))` | no_violation | correct | holds_within_bounds |
| `settings` | `authority_integrity(owner)` | no_violation | correct | holds_within_bounds |

Validation reviews (`examples/phase2/reviews.json`, applied by re-classification only):

| Example | Property | Review | Before | After |
|---|---|---|---|---|
| `owned-vault-vulnerable` | `authority_integrity` | independently_established | confirmed_violation_inferred_hypothesis | confirmed_security_finding |
| `airdrop-vulnerable` | `single_use` | independently_established | confirmed_violation_inferred_hypothesis | confirmed_security_finding |
| `check-in-registry` | `single_use` | rejected | confirmed_violation_inferred_hypothesis | confirmed_violation_rejected_property |
| `round-game` | `terminal_absorbing` | rejected | confirmed_violation_inferred_hypothesis | confirmed_violation_rejected_property |
| `round-game` | `step_transitions` | rejected | confirmed_violation_inferred_hypothesis | confirmed_violation_rejected_property |

Rank at which each strategy reaches the first replay-confirmed violation (descriptive, one contract each; lower = earlier):

| Example | semantic | baseline |
|---|---|---|
| `owned-vault-vulnerable` | 1 | 1 |
| `shared-wallet-vulnerable` | 1 | 4 |
| `staged-escrow-vulnerable` | 1 | 1 |
| `airdrop-vulnerable` | 1 | 1 |
| `check-in-registry` | 1 | 1 |
| `round-game` | 1 | 1 |

Tests (final run, after the last code change): `pytest tests` — **194 passed, 0 failed, 0 skipped in 319 s**.
Phase 2 test files: `test_phase2_discovery.py` 8, `test_phase2_effects.py` 3, `test_phase2_inference.py` 9, `test_phase2_prioritize_conclude.py` 10, `test_phase2_provenance.py` 6, `test_phase2_sdg.py` 3, `test_phase2_templates.py` 12.
Phase 1.1 regression check after the Phase 2 changes: `patchwarden demo` (run
`results/demo/20261101T191227Z-demo-2411be`) still reports `ok: true`, 9/9 checks, known-exploit
reproduction 2/2. With its validation evidence, the Phase 1.1 two-transaction example remains a
`confirmed_security_finding`.

Toolchain (unchanged from Phase 1.1): forge/anvil/cast 1.5.1-stable, Halmos 0.3.3 (`--solver z3`),
Z3 4.12.6, Slither 0.11.6, solc 0.8.28 for all Phase 2 examples, Python 3.12.3.

Observations from the final run (all from the recorded JSON):

* **No security finding without validation evidence.** Before reviews, every replay-confirmed
  violation is `confirmed_violation_inferred_hypothesis`. That covers the four seeded defects,
  the escrow's invalid terminal hypothesis and both negative controls' intended behaviour. After
  `examples/phase2/reviews.json`, exactly two are `confirmed_security_finding`: owner integrity in
  the vulnerable `OwnedVault` and single use in the vulnerable `Airdrop`, each backed by
  `design_document` evidence. The intended behaviours are `confirmed_violation_rejected_property`.
* **Refinement.** Four `holds_within_bounds` conclusions rely on the Phase 2 per-function
  refinement; the Phase 1.1 status is UNKNOWN in each. They are both authority properties of the
  corrected `OwnedVault` (`acceptOwnership()` cannot run before `proposeOwner`) and both stage
  properties of the corrected escrow (`settle()` cannot run before `lock()`).
* **Storage-mode fallback.** Two properties used it after a "Stack too deep" build failure:
  `ether_outflow_bounded` in both `SharedWallet` variants.
* **Applicability rejections** (recorded with reasons):
  * three per wallet: idempotency of read-modify-write functions;
  * three in `Settings`: a toggle, a block marker and a block-valued assignment;
  * one in the corrected `Airdrop`: `require(!claimed[msg.sender])` is a one-time marker, not an
    authorization list.
* **Inconclusive** results are honest. They are mostly idempotency relations whose second call can
  never succeed (e.g. `acceptOwnership(); acceptOwnership()`), so the required
  `all_steps_success` cover is unreachable.

Development fixes found by running the controlled examples (all covered by tests):

* **NatSpec.** A property title containing `@user1` broke harness compilation via a NatSpec tag;
  comment text is now sanitised.
* **Stack depth.** The symbolic harness exceeded solc's stack limit for depth-2 wallet sequences;
  added the storage-mode fallback.
* **Authorization polarity.** Phase 1's authorization heuristic made a one-time claim marker look
  like an authorization list; added the polarity applicability condition.
* **Replay cost.** Replaying every violating sequence was slow; replay now stops at the first
  confirmed witness, shortest sequence first.

## 11. Known limitations

* **Syntactic evidence.** Effects and guards come from SlithIR patterns.
  * Not recognised as guards: `if (…) revert()`, custom errors behind helper calls, inline
    assembly.
  * Struct members and arrays are summarised coarsely.
  * Internal-callee parameters are reported under the callee's names.
  * A missed guard can produce an invalid hypothesis (e.g. `Locked` inferred terminal in the
    vulnerable escrow). The classification then keeps it an unreviewed hypothesis, but it is
    noise.
* **Evidence is not intent.** `CheckInRegistry` and the vulnerable `Airdrop` have identical
  structure. No rule can tell them apart, which is exactly why replay-confirmed violations of
  inferred properties are never promoted without validation evidence.
* **Limited families and conditions.**
  * Five families only. Ledgers must be `mapping(address => uint)`.
  * Account isolation needs a parameter-less payable credit function to fund one victim
    (`@user1`, 1 ether).
  * Equivalent operations need identical parameter types.
  * Idempotency covers only assignments from inputs/constants with fixed-size arguments.
  * The state-machine rule's linear-enum generalisation is a heuristic.
* **Phase 2 refinement.** Per-function non-vacuity is an interpretation layered on Phase 1.1
  results. The Phase 1.1 status is always kept next to it, and it relies on assumption-free
  `last_step_success` covers.
* **Cost.** Every ordered sequence up to the depth is a separate Halmos run, executed
  sequentially. Example: two depth-2 properties over four entry points (20 sequences each) took
  ~4–5 minutes for `SharedWallet`. There is no parallelism.
* **Harness size.** The storage-mode fallback is used only after a "Stack too deep" build
  failure. Very large properties can still fail to compile and are then UNKNOWN.
* **Prioritization.** The weights are untuned design choices. "First confirmed-violation rank"
  is descriptive on single authored contracts. No claim is made that the semantic strategy
  outperforms the baseline.
* **Evaluation.** The controlled set is small, and its expectations were written by the same
  author as the rules. Agreement shows the mechanics behave as specified; it is not evidence of
  real-world precision, recall or unknown-vulnerability discovery, and none is claimed.
* **Validation evidence.** It is checked for presence and form (kind, reference, statement,
  reviewer), not for truth.
* **Scope.** Adversary model, environment and single-contract scope are as in Phase 1.1: EOA
  only, no re-entrancy or callbacks, external contract calls unmodeled (UNKNOWN). Blind mode
  hides comments and ground truth; identifiers stay visible, though the rules never use names as
  evidence.

