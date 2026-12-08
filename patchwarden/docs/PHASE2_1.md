# patchwarden Phase 2.1 — Verification and Evaluation Hardening

Phase 2.1 makes property inference, verification classification and evaluation more scientifically
reliable before any extension towards unknown-vulnerability discovery. The Phase 2 architecture
(Slither facts → SDG → deterministic inference → prioritization → Phase 1.1 Halmos/Z3 checker →
witness → Foundry + Anvil replay → strict classification) is unchanged. The changes are confined to
the refinement step, applicability rules, classification of undecided results, evaluation, and the
comparison/validation harnesses.

Out of scope, as required: no patch generation; no zero-day claims (every defect found here is a
previously known, seeded or benchmark-labeled defect); no fabricated metrics (every number below is
read from a run artifact under `results/phase2_1/`). Replays still run only in a local Foundry test
EVM and a local Anvil node, with an EOA-only adversary.

**Results at a glance.** Every number comes from `results/phase2_1/`. The controlled demo is run
`20261101T204601Z-discovery-demo-b24f36`, re-evaluated in `discovery_demo_reevaluated.json`. The
external set is in `external/`. All runs used rules hash `32920564ab9868d3`.

* **Controlled detection** (13 examples, 56 author-specified labeled cases, blind exhaustive
  discovery): **TP 7 · FP 1 · FN 0 · TN 37 · unresolved 2 · unknown 9 · unsupported 0**.
  * Over the 45 decided cases: precision 7/8 = 0.875 and recall 7/7 = 1.0.
  * Validated matrix after the explicit reviews (a security finding is the only positive):
    TP 2 · FP 0 · FN 0 · TN 38 · unknown 9 · awaiting validation 7.
* **Controlled property inference** (reported separately from detection): precision 44/45 =
  0.978, false-hypothesis rate 1/45 = 0.022, recall 44/49 = 0.898 (44/47 = 0.936 over expressible
  requirements). Validation coverage is 0/45 before the reviews and 3/45 after.
* **Refinement audit:** of the four Phase 2 UNKNOWN→PROVED_BOUNDED upgrades, two are still
  justified (effective depth 2) and two are refused (effective depth 0).
* **Prioritization** (controlled; 7 labeled defects; cost replay with 20 random seeds; the live
  consistency check matched in 39/39 runs):
  * Under candidate *budgets*, semantic beats baseline and random: at budget 2 it finds 7
    defects, against 4 for baseline and 3.2 for random (mean).
  * Under equal *time limits* the advantage disappears: at 15 s per contract it is 3 / 3 / 3.25,
    and at 60 s 5 / 5 / 4.65.
  * External set, with benchmark labels (13 exhaustively checked contracts, 6 labeled defects;
    §6.2):
    * at budget 1 semantic / baseline / random find 6 / 5 / 3.15;
    * under 15–120 s limits they find 6 / 5 / 3.9–4.4;
    * at 300 s semantic and baseline tie at 6, and random finds 5.4 on average;
    * on the 9-contract protocol-only subset (3 defects) all three tie.
  * One defect separates semantic from baseline, so this is descriptive only.
* **External validation** (16 previously unseen SmartBugs-curated contracts, frozen rules,
  benchmark labels): **TP 6 · FN 3 · unknown 3 · unsupported 4**.
  * FP and TN are not measurable (all cases are labeled defects), and no confirmed violation
    fell outside a labeled entry point.
  * All six TPs are known benchmark defects. No zero-day discovery is claimed.
* **Tests:** see §9.


## 1. Audit of the Phase 2 code and saved evidence

The saved Phase 2 demo (`results/discovery_demo/20261101T185726Z-discovery-demo-6be611`) and the
archived Phase 2 source (`patchwarden-phase2.zip`) were inspected before any change.

| # | Finding | Effect on saved Phase 2 results | Fix (section) |
|---|---|---|---|
| A1 | `evaluate.py` accepted `inconclusive` for a `no_violation` expectation (`"no_violation": lambda c: c in ("holds_within_bounds", "inconclusive")`), so an undecided check could count as a proved negative. | Latent: 17 of the 30 expectations were `no_violation`, and none was observed `inconclusive`/unchecked, so the reported 30/30 agreement is unaffected. The metric still could not tell a proof from an undecided result. | §4 |
| A2 | Expectations mixed three things: defect labels, invalid-property labels and predicted tool outcomes. There was no TP/FP/FN/TN separation and no inference-quality measure. | Phase 2 reported agreement only. | §4, §5 |
| A3 | Refinement R1 (UNKNOWN → PROVED_BOUNDED) was justified by **per-function** reachability: each function of a vacuous sequence succeeds as the last step of another sequence. **Complete-sequence** reachability was never measured. | Four transitions in the saved run: `owned-vault-corrected` (2× `authority_integrity`) and `staged-escrow-corrected` (`step_transitions`, `terminal_absorbing`). Each had per-function evidence, but how deep the exploration really reached (the effective depth) was unknown. **Re-audit (§2.6):** the two `staged-escrow-corrected` transitions remain justified (effective depth 2); the two `owned-vault-corrected` transitions do not (effective depth 0). | §2 |
| A4 | A pinned sequence (`target.sequence`) could be proved even if it never executes completely: only "some step succeeds" was required. | No saved result affected. The inferred pinned templates `idempotent` and `equivalent_operations` already required `all_steps_success`, one-step pins are complete through `first_step_success`, and `single_use` is exempt by design. The gap affected user-supplied pinned assertions (regression fixture `PairGate`). | §2.5 |
| A5 | `single_use` was proposed for every boolean per-caller marker, including markers that no guard ever checks. In that case legitimate repeated operations look identical to the seeded defect. | `check-in-registry` (intended repeats) produced a confirmed violation of an invalid hypothesis. A review stopped it from becoming a security finding. | §3.1 |
| A6 | A writer that resets a state variable to its initial value made the old state look terminal and the reset look like an invalid transition. | `round-game` produced invalid terminal/transition hypotheses, which the negative-control reviews caught. | §3.2 |
| A7 | `account_isolation` treated every cross-account decrease as unauthorized, including allowance/operator-authorized ones. | No saved example had an authorized cross-account effect; added `operator-wallet-*`. | §3.3 |

## 2. Task 2 — bounded-proof refinement (`discovery/conclude.py`)

### 2.1 What Phase 1.1 establishes

For one property, Phase 1.1 enumerates every transaction sequence up to the depth bound and checks
each with Halmos. A sequence check is `PROVED_BOUNDED` only if exploration was complete: main
assertion PASS, no incompleteness or run signals, no modelling blockers, no unmodeled behaviour.
All required non-vacuity covers must also be reachable. The required cover is
`function_reachable`: some step returns successfully for some caller, with the property
assumptions dropped. A complete PASS whose required cover is UNREACHABLE is `UNKNOWN` ("the proof
may be vacuous"). The property is `PROVED_BOUNDED` only if every sequence is.

### 2.2 Per-function reachability vs complete-sequence reachability

`reachability(result)` (new) separates two notions and records both:

* **per-function** — `per_function[f]` is the first checked sequence in which `f` returns
  successfully as its *last* step (`last_step_success`, property assumptions dropped). This shows
  the harness can execute `f` from some reachable state. It does **not** show that any sequence
  containing `f` together with other calls can run.
* **sequence** — `sequences[s].reachability` is
  * `complete` — every step succeeds together under the property assumptions (new cover
    `sequence_executable`; `all_steps_success` for pinned sequences);
  * `partial` — some step succeeds, but never all of them;
  * `none` — no step can succeed (`function_reachable` UNREACHABLE);
  * `undetermined` — the covers needed to decide were not computed or were inconclusive.
* **effective depth** — the longest checked sequence that executes completely, i.e. the number of
  successful transactions the exploration really reached. It is `null` when complete-sequence
  reachability was not measured.

`sequence_executable` is a **non-required** cover: it is measured on every sequence check, but it
never changes a Phase 1.1 status. It is the evidence C4 needs.

### 2.3 Rule R1 — vacuous-sequence discharge

The transition UNKNOWN → PROVED_BOUNDED is applied only if all four conditions hold. Each
condition is recorded with its evidence in `verification.refinement.conditions`.

* **C1 coverage complete** — no excluded entry points, no truncation, and a result for every
  required sequence.
* **C2 only vacuity** — every check that is not PROVED_BOUNDED is UNKNOWN with a complete
  exploration (main PASS, no incompleteness, run signals, modelling blockers or unmodeled
  behaviour), and its *only* failed required cover is `function_reachable` = UNREACHABLE.
* **C3 per-function reachability** — every function of every vacuous sequence succeeds as the last
  step of another checked sequence.
* **C4 effective depth measured and positive** — complete-sequence reachability was measured and at
  least one checked sequence executes completely under the property assumptions.

**Justification.**

* **L1 (soundness of PASS).** A complete-exploration PASS of sequence *s* establishes the assertion
  for every execution of *s* within the bounds. Reachability affects only how *informative* the
  PASS is, never whether it is true.
* **L2 (state invariance).** `function_reachable` = UNREACHABLE, evaluated with the property
  assumptions dropped, means no step of *s* returns successfully in any execution. A reverted call
  changes no storage and no balance, so every execution of *s* ends in the post-setup state. The
  PASS of *s* is therefore a statement about that state.
* **L3 (harness faithfulness is per function).** Calldata, value, caller funding and environment
  for a call to *f* are generated identically at every position. If *f* succeeds as the last step
  of some other checked sequence, then *f*'s reverts in *s* come from contract state, not from a
  harness defect.

**Theorem (R1).** Under C1–C3, every sequence up to the bound is soundly proved: L1 for the
non-vacuous ones, and L1+L2 for the vacuous ones, which hold in the unchanged post-setup state.
By L3, no sequence is vacuous because of a harness defect. That is exactly the Phase 1.1
PROVED_BOUNDED claim.

**Why C4 is needed — per-function ≠ sequence reachability.** C3 says *f* and *g* can each run.
It does not say that `f; g`, or any sequence of length 2, can run. If no sequence executes
completely, the "proof up to depth *k*" explored only the deployed state and states reached by
shorter prefixes. The stated bound would then overstate the evidence. C4 refuses the transition
when nothing executes completely (or when this was not measured). The claim is always phrased
with the effective depth:

> PROVED_BOUNDED for every sequence of up to *k* transaction(s); *n* sequence(s) cannot execute any
> step and hold in the unchanged post-setup state; effective depth *e* (no sequence longer than *e*
> executes completely, so the explored states are those of at most *e* successful transactions).

A Phase 1.1 PROVED_BOUNDED result whose effective depth is below the bound is not changed. It is
annotated with the same restriction (`refinement.claim`).

**What R1 never does:** it never overwrites `verification.status` (the Phase 1.1 status is kept
next to `refined_status`). It never discharges a timeout, an incomplete exploration, a coverage
gap or an unsupported feature. It never applies to a sequence that runs partially, i.e. some step
succeeds but the property-relevant combination does not.

### 2.4 Regression tests

* `tests/fixtures/phase2_1/PairGate.sol`: `f()` and `g()` are each reachable after `open()`, but
  `open(); f(); g()` can never complete (each moves the phase past the other's guard).
* `test_enumerated_property_distinguishes_function_and_sequence_reachability` (real
  Slither/Halmos run): per-function reachability holds for `f()` and `g()`, `f() -> g()` and
  `g() -> f()` have reachability `none`, `open() -> f()` is `complete`, R1 applies with every
  condition recorded, and the effective depth is 2.
* `test_pinned_sequence_with_individually_reachable_functions_is_inconclusive` (real run): the
  pinned sequence `open(), f(), g()` has `all_steps_success` = UNREACHABLE. Its assertion is never
  violated (main exit code 0), but the result is `UNKNOWN` and stays `inconclusive`. Phase 2
  would have accepted it.
* Unit regressions in `tests/unit/test_phase2_prioritize_conclude.py`:
  * `…requires_measured_complete_sequence_reachability`
  * `…individually_reachable_functions_do_not_make_their_sequence_reachable`
  * `…claim_is_restricted_to_the_effective_depth`
  * `…no_refinement_when_no_sequence_executes_completely`
  * `…pinned_sequence_that_never_completes_is_not_refined`
  * `…refinement_never_hides_incompleteness_or_coverage_gaps`
  * `…phase11_proof_with_low_effective_depth_is_annotated`

### 2.5 Pinned sequences need complete execution

Every property with a pinned `target.sequence` gets the default required cover
`all_steps_success`, except `single_use`. For a pinned sequence, "the relation was exercised" means
all its steps ran. `single_use` is excepted because its second call is *expected* to revert in a
correct contract: requiring it to succeed would make every correct contract inconclusive. Its
required non-vacuity cover is `first_step_success` (the first call succeeds). The second call is
what the property judges.

### 2.6 Re-audit on the Phase 2.1 runs (actual)

Every UNKNOWN→PROVED_BOUNDED transition in the Phase 2.1 runs, and every refusal where C1–C3 held:

| Run | Property | Phase 1.1 | Refined | C1 | C2 | C3 | C4 | Effective / requested depth | Phase 2 refined? |
|---|---|---|---|---|---|---|---|---|---|
| controlled `staged-escrow-corrected` | `step_transitions(stage)` | UNKNOWN | **PROVED_BOUNDED** (R1) | ✓ | ✓ | ✓ | ✓ | 2 / 2 | yes |
| controlled `staged-escrow-corrected` | `terminal_absorbing(stage)` | UNKNOWN | **PROVED_BOUNDED** (R1) | ✓ | ✓ | ✓ | ✓ | 2 / 2 | yes |
| controlled `owned-vault-corrected` | `authority_integrity(owner)` | UNKNOWN | UNKNOWN (refused) | ✓ | ✓ | ✓ | ✗ | 0 / 2 | **yes (no longer justified)** |
| controlled `owned-vault-corrected` | `authority_integrity(pendingOwner)` | UNKNOWN | UNKNOWN (refused) | ✓ | ✓ | ✓ | ✗ | 0 / 2 | **yes (no longer justified)** |
| controlled `operator-wallet-corrected` | `ether_outflow_bounded(balances)` | UNKNOWN | **PROVED_BOUNDED** (R1) | ✓ | ✓ | ✓ | ✓ | 2 / 2 | (new example) |
| external `wallet_03_wrong_constructor` | `account_isolation(balances)` | UNKNOWN | **PROVED_BOUNDED** (R1) | ✓ | ✓ | ✓ | ✓ | 2 / 2 | (new) |

* **Two of the four Phase 2 transitions are no longer justified.** In `owned-vault-corrected`,
  every function is reachable by *some* caller (per-function evidence, C3). But under the
  property assumptions no sequence of the unauthorized adversary executes completely, so the
  effective depth is 0. A PROVED_BOUNDED claim would describe only the post-setup state. The
  records keep the Phase 1.1 UNKNOWN, list C1–C3 as satisfied, and the evaluation scores the two
  annotations `unknown` (Phase 2 reported both as proved negatives). This is the
  "individually reachable, sequence not reachable" case of task 2, found on the existing
  evidence and not only in the synthetic fixture.
* The remaining idempotency UNKNOWNs fail C2: the second call reverts (`all_steps_success`
  UNREACHABLE), so they are not merely vacuous. They stay inconclusive.
* Phase 1.1 PROVED_BOUNDED results with effective depth below the bound are kept but annotated:
  `airdrop-corrected` `single_use` (0 / 2) and the two proofs of the external `mycontract`
  (0 / 1). For `single_use` an effective depth of 0 is expected: the property *requires* the
  second call to revert, and the first call does execute. The annotation counts only complete
  sequences, so here it understates the explored depth (§10).
* The record's reason text still uses the Phase 2 wording "(after Phase 2 per-function non-vacuity
  refinement)". Changing it would change the frozen rules hash. The refinement record is
  authoritative.


## 3. Task 3 — applicability checks (`discovery/infer.py`)

Every candidate now has one of three applicability outcomes. Each is recorded per condition
(`applicability`: condition, holds ∈ {true, false, null}, detail), with a summary
(`applicability_status`, `applicability_reason`) and, for rejections, a `rejection_reason`.

| Outcome | Candidate status | Meaning | Verified? | Confirmed violation is classified as |
|---|---|---|---|---|
| applicable | `proposed` | every condition holds | yes | `confirmed_violation_inferred_hypothesis` |
| unresolved | `unresolved` | no condition fails, ≥ 1 is undecided from code evidence | yes | `confirmed_violation_unresolved_hypothesis` (new) |
| rejected | `rejected_not_applicable` | ≥ 1 condition fails | no | — (`not_applicable`) |

Neither class is ever a security finding by itself. Only explicit validation evidence (a review)
yields `confirmed_security_finding`, as in Phase 2. An unresolved candidate is still verified,
because its result is informative either way. It is ranked lower (evidence-quality penalty −0.2),
and its violations are reported in their own class, so they never inflate vulnerability counts.

### 3.1 Legitimate repeated operations (`single_use`)

New condition `single_use_intent_evidenced`:

* **true** — some guard requires the marker to be *unset* (a "not yet done" check), so repetition
  is forbidden by the code itself;
* **undecided** — the marker is never checked, or it is only required to be *set* elsewhere (a
  precondition). Code that legitimately repeats the operation looks exactly like code with a missing
  guard, so the code alone cannot decide.

The existing rejections remain: non-boolean marker, marker not set to `true`, marker written twice
by the function.

### 3.2 Valid workflow restarts (state machines)

A writer that assigns the variable's **initial** (constructor) value is treated as a workflow
restart. Its edges `x → initial` are valid transitions, and values it can restart from are not
terminal.

* `step_transitions` adds the restart edges to the allowed set.
* `terminal_absorbing` gets the condition `no_valid_restart_from_terminal`. It is rejected when
  every apparently terminal value can be restarted from.

Both rationales name the restart edges and the functions that perform them.

### 3.3 Authorized cross-account effects (`account_isolation`)

* A cross-account decrease of `L[account]` is *authorized by the account* when it is guarded by a
  grant keyed by the debited account: an allowance `M[account][msg.sender] >= x`, or an operator
  `M[account] == msg.sender`. Those accounts are excluded as adversaries
  (`params.exclude`: `pre.M[victim][caller] == 0` / `pre.M[victim] != caller`).
* If the contract has a grant function (`M[msg.sender] = p` / `M[msg.sender][p] = q`), the initial
  state contains a victim who has authorized a delegate (`@user2`). An authorized delegate then
  exists and may act, and the property is checked against everyone else.
* Guards keyed by the caller (`M[msg.sender]…`) are grants *by the caller*. They do not authorize
  anything on the account's behalf, so the decrease is still unauthorized.
* If the debited key is computed rather than a parameter, the condition `cross_account_keys_resolved`
  is undecided and the candidate is unresolved.

New controlled pair `operator-wallet-corrected` / `-vulnerable`. The vulnerable variant checks the
reverse relation (`operatorOf[msg.sender] == account`, a grant *by the caller*).

### 3.4 Trade-offs (explicit)

* An unchecked marker is now unresolved in **both** the intended-repeat contract (`check-in-registry`)
  and the seeded defect (`airdrop-vulnerable`). The defect is still verified and replay-confirmed,
  but it becomes a security finding only with validation evidence (the design-document review).
  Code evidence cannot separate the two cases, and the earlier behaviour silently assumed intent.
* Treating "reset to the initial value" as a valid restart means an *unprotected* reset defect is
  no longer flagged by state-transition hypotheses (authorization properties may still catch an
  unauthorized writer). This is a false-negative risk, accepted in order to stop flagging valid
  restarts.
* Restart detection is syntactic: assignment of the constructor value. Restarts to another value
  are not recognised.

### 3.5 Tests

* Unit (`tests/unit/test_phase2_inference.py`):
  * `test_single_use_needs_evidence_of_single_use_intent`
  * `test_valid_workflow_restart_is_not_a_false_state_hypothesis`
  * `test_authorized_cross_account_effects_are_excluded_with_a_delegate`
  * `test_grant_by_the_caller_is_not_authorization_by_the_account`
  * `test_allowance_authorization_and_computed_keys`
  * the Phase 2 test `test_one_time_marker_is_not_an_authorization_list` still passes unchanged
* Integration (`tests/integration/test_phase2_discovery.py`, real tools):
  * `test_unchecked_marker_is_an_unresolved_hypothesis_not_a_vulnerability`
  * `test_negative_control_violation_is_never_a_security_finding`
  * `test_validation_evidence_turns_the_same_violation_into_a_security_finding`
  * `test_valid_workflow_restart_is_not_flagged` (also checks that the stale Phase 2 review does not
    attach to the new restart-aware property: reviews match exact parameters)

## 4. Tasks 1 and 7 — evaluation classification and result integrity (`discovery/evaluate.py`)

**Labels.** Labels are kept separate from the detector output and are never read by blind
discovery. Two sources are always reported separately:

* `author_specification` — the 56 annotations of the 13 controlled examples
  (`examples/phase2/examples.json`).
  * They were fixed before the Phase 2.1 runs and are hidden from discovery.
  * They were written by the rule designer, with knowledge of the Phase 2 inference output, so
    they are **not independent of the rule designer** (see the caveat in §5).
* `benchmark` — SmartBugs-curated labels (via sb-heists) for the external set: category,
  vulnerable lines and exploitability notes. They are independent of patchwarden.

An annotation is either a `requirement` (a property the code should satisfy; `defect: true` when
the example violates it, plus `expressible` in the current template language) or an
`invalid_property` (a plausible-looking property that the intended behaviour violates).

**Outcome of a labeled case.** The strongest matching record decides. Priority: flagged >
flagged_unresolved > cleared > unknown > unsupported > rejected > not_inferred.

| Outcome | Meaning | Defect case | Non-defect case |
|---|---|---|---|
| flagged | replay-confirmed violation of an **applicable** hypothesis | TP | FP |
| flagged_unresolved | only an **unresolved** hypothesis was violated | unresolved | unresolved |
| cleared | the matching property holds within bounds (a proved negative) | FN | TN |
| rejected | matching candidate rejected by its applicability conditions, or its property rejected by a validation review | FN | TN |
| not_inferred | no matching candidate | FN | TN |
| unknown | inconclusive, unconfirmed counterexample, or not checked (budget/time limit) | unknown | unknown |
| unsupported | could not be checked: compilation, unsupported feature, constructor arguments, out-of-model category | unsupported | unsupported |

**Inconclusive is never a negative.** It goes to `unknown`, never to TN or FN. Regressions:
`test_inconclusive_is_never_a_negative` and
`test_evaluation_cells_never_count_inconclusive_as_negative` (real runs).

**Validated matrix.** The only positive prediction is `confirmed_security_finding`, which needs
explicit validation evidence. Replay-confirmed violations without it go to `awaiting_validation`.

**Detection ratios** are computed only over decided cells: precision = TP/(TP+FP) and
recall = TP/(TP+FN). The undecided count (unresolved + unknown + unsupported) is always reported
next to them.

**Result integrity (task 7).** Every record keeps:

* the Phase 1.1 status (`verification.status`), next to `refined_status` and the full
  `refinement` record (rule, C1–C4 with evidence, reachability, effective depth, claim);
* candidate status, applicability per condition, evidence, assumptions and bounds
  (`verification.bounds`: attacker model, depth, loop/array bounds, solver timeouts, environment);
* runtimes (`verification_s`, `halmos_s`, `replay_s`) and the skip reason (budget or time limit);
* task id, run id, strategy, seed, time limit and `rules_hash`.

Reviews re-classify without re-verifying, and the unreviewed result stays in `discovery.json`.
`tests/integration/test_phase21_blind_guard.py` intercepts every file open during
`run_discovery`, and fails if a `ground_truth.json` or `ground_truth_index.json` is opened. It
first checks that the guard really refuses such a read.

### 4.1 Controlled confusion matrix (actual)

Blind, exhaustive discovery (every checkable candidate verified) on all 13 controlled examples. The cells come from the author-specified annotations. Run `20261101T204601Z-discovery-demo-b24f36`; the evaluation was re-run in `discovery_demo_reevaluated.json`, where 1 case changed (§4.2).

| Matrix | TP | FP | FN | TN | unresolved | unknown | unsupported | awaiting validation | precision (decided) | recall (decided) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **detection, blind (before reviews)** | **7** | **1** | **0** | **37** | **2** | **9** | **0** | — | 7/8 = 0.875 | 7/7 = 1.0 |
| validated, before reviews | 0 | 0 | 0 | 37 | 0 | 9 | 0 | 10 | — | — |
| detection, after reviews | 8 | 1 | 0 | 38 | 0 | 9 | 0 | — | 8/9 = 0.889 | 8/8 = 1.0 |
| **validated, after reviews** | **2** | **0** | **0** | **38** | **0** | **9** | **0** | **7** | 2/2 = 1.0 | 2/2 = 1.0 |

Per example (detection, blind):

| Example | Variant | TP | FP | FN | TN | unresolved | unknown | unsupported | Candidates (applicable / unresolved / rejected) | Verification s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `owned-vault-vulnerable` | vulnerable | 2 | 0 | 0 | 3 | 0 | 1 | 0 | 5 (5 / 0 / 0) | 95.05 |
| `owned-vault-corrected` | corrected | 0 | 0 | 0 | 3 | 0 | 3 | 0 | 5 (5 / 0 / 0) | 95.72 |
| `shared-wallet-vulnerable` | vulnerable | 2 | 0 | 0 | 4 | 0 | 0 | 0 | 8 (5 / 0 / 3) | 299.86 |
| `shared-wallet-corrected` | corrected | 0 | 0 | 0 | 6 | 0 | 0 | 0 | 8 (5 / 0 / 3) | 273.72 |
| `staged-escrow-vulnerable` | vulnerable | 1 | 1 | 0 | 1 | 0 | 1 | 0 | 4 (4 / 0 / 0) | 31.18 |
| `staged-escrow-corrected` | corrected | 0 | 0 | 0 | 2 | 0 | 2 | 0 | 4 (4 / 0 / 0) | 30.44 |
| `airdrop-vulnerable` | vulnerable | 0 | 0 | 0 | 1 | 1 | 0 | 0 | 2 (1 / 1 / 0) | 6.68 |
| `airdrop-corrected` | corrected | 0 | 0 | 0 | 1 | 0 | 1 | 0 | 3 (2 / 0 / 1) | 6.67 |
| `check-in-registry` | negative_control | 0 | 0 | 0 | 1 | 1 | 0 | 0 | 2 (1 / 1 / 0) | 6.89 |
| `round-game` | negative_control | 0 | 0 | 0 | 4 | 0 | 1 | 0 | 4 (3 / 0 / 1) | 19.39 |
| `settings` | negative_control | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 5 (2 / 0 / 3) | 10.9 |
| `operator-wallet-vulnerable` | vulnerable | 2 | 0 | 0 | 2 | 0 | 0 | 0 | 8 (4 / 0 / 4) | 328.5 |
| `operator-wallet-corrected` | corrected | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 7 (4 / 0 / 3) | 308.5 |

* **The FP** (`staged-escrow-vulnerable:locked-terminal`) is the false hypothesis of §5, and its violation is replay-confirmed.
* **Unresolved (2)** are the unchecked-marker `single_use` cases: the airdrop defect and the intended repeats of the check-in registry.
* **Unknown (9)** are inconclusive verifications, never negatives:
  * 7 idempotency checks whose second call reverts;
  * the two `owned-vault-corrected` authority properties whose refinement C4 refused (§2.6).
* After the reviews, `airdrop-vulnerable:once` becomes a TP and `check-in-registry:once` a TN (property rejected). In the validated matrix the only positives are the two reviewed security findings; the 7 unreviewed replay-confirmed violations await validation.

### 4.2 Evaluation correction after the controlled run

The run's own evaluation counted a violation of a property that a review had *rejected* as a flag: an FP in the after-review detection matrix, and `awaiting_validation` in the validated matrix. A rejected hypothesis is now a rejection: TN, or FN if a real requirement was rejected (`test_review_rejected_property_is_a_rejection_not_a_pending_flag`).
Only the evaluation was re-run (`patchwarden discovery-demo --reevaluate`). The original `discovery_demo.json` is unchanged.
Changed: `check-in-registry:once` after reviews, FP → TN and awaiting_validation → TN. The blind (before-review) matrix is unaffected.

## 5. Task 4 — property-inference quality (separate from detection)

These metrics judge the *hypotheses*, not their verification outcomes. Each candidate is classified
by its applicability outcome and by the annotation it matches:

* `requirement` — valid;
* `invalid_property` — a false hypothesis;
* no match — unannotated.

Definitions:

* precision = applicable∧valid / applicable∧annotated
* false-hypothesis rate = applicable∧invalid / applicable∧annotated
* recall = requirements matched by ≥ 1 applicable candidate / requirements (also over expressible
  requirements only)
* validation coverage = applicable candidates whose requirement is independently established (a
  review) / applicable candidates

Unresolved and rejected candidates are counted separately.

**Results (controlled set, actual):**

| | applicable | unresolved | rejected |
|---|---|---|---|
| matches a requirement (valid) | 44 | 1 (`airdrop-vulnerable:once`) | **0** |
| matches an invalid property | 1 (`staged-escrow-vulnerable:locked-terminal`) | 1 (`check-in-registry:once`) | 4 (`round-game:closed-terminal`, `settings:toggle-idem`, `settings:ping-once`, `settings:ping-idem`) |
| unannotated | 0 | 0 | 14 |

| Metric | Value |
|---|---|
| precision | 44/45 = **0.978** |
| false-hypothesis rate | 1/45 = **0.022** |
| recall (all 49 requirements) | 44/49 = **0.898** |
| recall (47 expressible requirements) | 44/47 = **0.936** |
| validation coverage before / after reviews | 0/45 = 0.0 / 3/45 = **0.067** |

* **Missed requirements.**
  * `owned-vault-*:fee-cap`: expressible, but no inference family covers it.
  * `shared-wallet-*:solvency`: a sum over a mapping, not expressible.
  * `airdrop-vulnerable:once`: proposed only as *unresolved* (§3.1), so it does not count towards
    recall.
* **No valid requirement was rejected** by an applicability check.
* **The one applicable false hypothesis** ("`Locked` is terminal" in the vulnerable escrow) is
  caused by the seeded defect itself: the missing guard hides the `Locked → Settled` transition
  from the inference. Its replay-confirmed violation is the single FP of the detection matrix.
* **Restart-aware rule.** `round-game:no-restart` is no longer proposed, and the terminal
  hypothesis is rejected with the recorded reason "valid workflow restart".

**Caveat (important).** The controlled annotations were written by the designer of the inference
rules, with knowledge of what the Phase 2 rules propose (the 30 Phase 2 expectations were
converted and extended). The unannotated share of applicable candidates is 0 *by construction*.
These numbers measure agreement with the designer's own specification. They are not estimates of
inference quality on unseen code, and they are optimistic. The external set cannot supply such an
estimate either, because it labels defects, not requirements (§7).


## 6. Task 5 — fair prioritization comparison (`discovery/prioritization_eval.py`)

**Method.**

1. **Exhaustive costs.** One exhaustive discovery run per contract verifies every checkable
   candidate and records its measured cost (verification + replay seconds) and outcome. Each
   candidate has its own harnesses and Halmos runs, so its cost and outcome do not depend on the
   order in which candidates are checked.
2. **Replay of each ordering.** Every strategy faces the identical candidate pool with identical
   costs. Its order is replayed under the same settings:
   * **budgets:** the top-*k* candidates;
   * **time limits per contract:** a candidate is started only while the elapsed cost is below the
     limit, exactly as `run_discovery(time_limit_s=…)` behaves.
3. **Strategies:**
   * `semantic` — the Phase 2 greedy score;
   * `baseline` — deterministic family/declaration order;
   * `random` — seeded shuffle, the same function as the live `--strategy random`; 20 seeds,
     reported as mean [min–max].
4. **Consistency check.** Every strategy is also run **live** with budget 1 on every contract
   (random: seed 0). The live run must check the same candidate and reach the same outcome as the
   replay: **39/39 consistent**.

**Metrics.**

* Defects found: distinct labeled defects flagged by a replay-confirmed violation of an
  applicable hypothesis. Controlled: author annotations, not independent of the designer.
  External: benchmark labels, independent of patchwarden.
* False hypotheses checked: checked candidates matching an annotated invalid property.
* Mean time to the first valid finding, over the contracts where one was found (their number in
  brackets).
* Total verification cost.

### 6.1 Controlled set (13 contracts, 47 checkable candidates, 7 labeled defects, exhaustive cost 1553.35 s)

| Setting | Strategy | Defects found | False hypotheses checked | Candidates checked | Verification cost (s) | Mean time to first valid finding, s (contracts) |
| --- | --- | --- | --- | --- | --- | --- |
| budget 1 | semantic | 3 | 2 | 13 | 661.64 | 102.15 (3) |
|  | baseline | 2 | 1 | 13 | 170.43 | 27.33 (2) |
|  | random (20 seeds: mean [min–max]) | 1.45 [0–3] | 0.9 [0–2] | 13 | 363.59 [89.26–692.28] | 109.09 (1.45) |
| budget 2 | semantic | 7 | 2 | 26 | 1448.81 | 84.83 (4) |
|  | baseline | 4 | 2 | 26 | 602.23 | 68.57 (3) |
|  | random (20 seeds: mean [min–max]) | 3.2 [1–5] | 1.55 [1–2] | 26 | 742.3 [184.03–1334.74] | 100.73 (2.75) |
| budget 3 | semantic | 7 | 2 | 35 | 1491.07 | 84.83 (4) |
|  | baseline | 5 | 2 | 35 | 963.57 | 68.57 (3) |
|  | random (20 seeds: mean [min–max]) | 4.65 [3–7] | 1.75 [1–2] | 35 | 1048.04 [800.03–1466.1] | 103.87 (3.6) |
| budget all | semantic | 7 | 2 | 47 | 1553.35 | 84.83 (4) |
|  | baseline | 7 | 2 | 47 | 1553.35 | 86.11 (4) |
|  | random (20 seeds: mean [min–max]) | 7 [7–7] | 2 [2–2] | 47 | 1553.35 [1553.35–1553.35] | 97.32 (4) |
| time limit 15 s | semantic | 3 | 2 | 19 | 687.56 | 102.15 (3) |
|  | baseline | 3 | 1 | 25 | 502.3 | 68.57 (3) |
|  | random (20 seeds: mean [min–max]) | 3.25 [2–4] | 1.55 [1–2] | 25.15 | 774.38 [697.61–886.7] | 115.28 (3.25) |
| time limit 30 s | semantic | 4 | 2 | 23 | 712.22 | 84.83 (4) |
|  | baseline | 4 | 2 | 31 | 755.77 | 86.11 (4) |
|  | random (20 seeds: mean [min–max]) | 4 [4–4] | 2 [2–2] | 29.55 | 816.71 [735.31–908.26] | 97.32 (4) |
| time limit 60 s | semantic | 5 | 2 | 27 | 810.92 | 84.83 (4) |
|  | baseline | 5 | 2 | 35 | 854.47 | 86.11 (4) |
|  | random (20 seeds: mean [min–max]) | 4.65 [4–5] | 2 [2–2] | 33.25 | 893.74 [808.71–1006.96] | 97.32 (4) |
| time limit 120 s | semantic | 5 | 2 | 34 | 994.38 | 84.83 (4) |
|  | baseline | 5 | 2 | 41 | 885.33 | 86.11 (4) |
|  | random (20 seeds: mean [min–max]) | 5 [5–5] | 2 [2–2] | 36.9 | 976.04 [857.8–1026.08] | 97.32 (4) |
| time limit 300 s | semantic | 7 | 2 | 43 | 1526.24 | 84.83 (4) |
|  | baseline | 7 | 2 | 45 | 1537.28 | 86.11 (4) |
|  | random (20 seeds: mean [min–max]) | 7 [7–7] | 2 [2–2] | 45.25 | 1542.22 [1526.07–1553.35] | 97.32 (4) |

**Reading.**

* **Budgets.** Per *candidate checked*, the semantic order front-loads the defect-revealing
  hypotheses: all 7 defects at budget 2, against 4 (baseline) and 3.2 (random mean). It also
  spends 2.4× the baseline's verification time at budget 2, because it ranks expensive
  asset-consistency properties first.
* **Time limits.** Under equal *time* the advantage disappears: semantic and baseline find equal
  numbers of defects at every limit from 15 s to 300 s.
* **Time to first valid finding.** At small budgets the baseline's mean is lower, but it covers
  fewer contracts (2 against 3 at budget 1), so the two means are not directly comparable. When
  all four defect-bearing contracts are found (no budget, or 300 s), semantic, baseline and random
  are close: 84.8 s, 86.1 s and 97.3 s.
* **Why the orders differ.** The rank-1 candidates differ on 4 of the 13 contracts:
  * In `shared-wallet-*` and `operator-wallet-*`, semantic starts with `account_isolation`
    (105–142 s per check), while baseline starts with a cheap `equivalent_operations` or
    `ledger_credit` check (≈ 6 s).
  * In `staged-escrow-vulnerable`, semantic starts with the false `terminal_absorbing`
    hypothesis, and baseline with the defect-revealing `step_transitions`.
* **False hypotheses.** Semantic checks both annotated false hypotheses already at budget 1. It
  ranks them first on their contracts (`terminal_absorbing` in the vulnerable escrow; the
  unresolved `single_use` in the check-in registry), so the −0.2 penalty for unresolved
  candidates does not move them down.
* **Sample size.** With 7 defects, these are descriptive measurements, not significance tests.

### 6.2 External set (benchmark labels, independent of patchwarden)

The cost replay needs exhaustive runs. In the protocol run, 9 of the 16 contracts were exhaustive
within the 120 s limit. Three had no checkable candidate (`parity_wallet_bug_2`, `proxy`,
`insecure_transfer`). Four were cut short by the time limit (`rubixi`, `wallet_02`, `wallet_03`,
the reentrancy contract). These four were re-run **without** a time limit, with the same frozen
rules and Halmos timeout (`external-eval --complete-nonexhaustive`,
`results/phase2_1/external_exhaustive/`). The supplement is used only here. It reproduced the
protocol cells of all four (3 TP, 1 unsupported) and found one extra confirmed violation:
* `wallet_03`: a second confirmed violation, `authority_integrity` via `initWallet()`, on the
  labeled function.
* The reentrancy contract: a violation of an **unresolved** `single_use(Initialized())`
  hypothesis outside the labeled function. It is classified `confirmed_violation_unresolved_hypothesis`,
  is not a finding, and is undecidable without labels.

**(a) Protocol-exhaustive subset** (`external/prioritization_external.json`): 9 contracts, 26
checkable candidates, **3 labeled defects** (the `incorrect_constructor_name*` contracts),
exhaustive cost 241.14 s.

| Setting | Semantic: defects / cost s / TTFF s (n) | Baseline: defects / cost s / TTFF s (n) | Random, 20 seeds: defects mean [min–max] / cost s / TTFF s (n) |
| --- | --- | --- | --- |
| budget 1 | 3 / 147.74 / 38.78 (3) | 3 / 88.04 / 12.61 (3) | 2.55 [0–3] / 99.67 / 24.93 (2.55) |
| budget 2 | 3 / 217.82 / 38.78 (3) | 3 / 217.82 / 12.61 (3) | 3 [3–3] / 156.43 / 24.95 (3) |
| budget 3 | 3 / 232.41 / 38.78 (3) | 3 / 232.13 / 12.61 (3) | 3 [3–3] / 225.18 / 24.95 (3) |
| budget all | 3 / 241.14 / 38.78 (3) | 3 / 241.14 / 12.61 (3) | 3 [3–3] / 241.14 / 24.95 (3) |
| time limit 15 s | 3 / 179.99 / 38.78 (3) | 3 / 213.18 / 12.61 (3) | 3 [3–3] / 158.83 / 24.95 (3) |
| time limit 60 s | 3 / 241.14 / 38.78 (3) | 3 / 241.14 / 12.61 (3) | 3 [3–3] / 241.14 / 24.95 (3) |
| time limit 120 s | 3 / 241.14 / 38.78 (3) | 3 / 241.14 / 12.61 (3) | 3 [3–3] / 241.14 / 24.95 (3) |
| time limit 300 s | 3 / 241.14 / 38.78 (3) | 3 / 241.14 / 12.61 (3) | 3 [3–3] / 241.14 / 24.95 (3) |

All three strategies find the three defects at budget 1. The baseline's first candidate there is
the cheaper `authority_integrity` check, so its time to the first valid finding is lower
(12.6 s against 38.8 s).

**(b) With the supplement** (`external_exhaustive/prioritization_external_exhaustive.json`): 13
contracts, 50 checkable candidates, **6 labeled defects**, exhaustive cost
2534.43 s.

| Setting | Semantic: defects / cost s / TTFF s (n) | Baseline: defects / cost s / TTFF s (n) | Random, 20 seeds: defects mean [min–max] / cost s / TTFF s (n) |
| --- | --- | --- | --- |
| budget 1 | 6 / 1020.08 / 137.94 (6) | 5 / 652.22 / 114.07 (5) | 3.15 [0–6] / 408.36 / 40.8 (3.15) |
| budget 2 | 6 / 2335.13 / 137.94 (6) | 5 / 1534.53 / 114.07 (5) | 4.15 [3–6] / 887.0 / 55.61 (4.15) |
| budget 3 | 6 / 2403.77 / 137.94 (6) | 5 / 2071.62 / 114.07 (5) | 5.25 [4–6] / 1405.81 / 128.94 (5.25) |
| budget all | 6 / 2534.43 / 137.94 (6) | 6 / 2534.43 / 137.46 (6) | 6 [6–6] / 2534.43 / 227.72 (6) |
| time limit 15 s | 6 / 1052.33 / 137.94 (6) | 5 / 785.46 / 114.07 (5) | 3.9 [3–6] / 781.46 / 48.21 (3.9) |
| time limit 60 s | 6 / 1113.48 / 137.94 (6) | 5 / 1336.54 / 114.07 (5) | 4.3 [3–6] / 1397.81 / 72.81 (4.3) |
| time limit 120 s | 6 / 1351.0 / 137.94 (6) | 5 / 1336.54 / 114.07 (5) | 4.4 [3–6] / 1426.24 / 73.95 (4.4) |
| time limit 300 s | 6 / 1689.74 / 137.94 (6) | 6 / 1707.67 / 137.46 (6) | 5.4 [5–6] / 1799.4 / 109.13 (5.4) |

* **Defects.** Semantic finds all 6 defects with one candidate per contract. Baseline misses
  `wallet_02_refund_nosub` until 300 s: before `ether_outflow_bounded` it checks the contract-wide
  `authority_integrity` (21.8 s), `ledger_credit` (5.2 s) and `account_isolation` (121.6 s), all of
  which hold. Semantic starts with the defect-revealing `ether_outflow_bounded`. Random averages 3.15 defects at budget 1 and 3.9–4.4
  under 15–120 s limits.
* **Cost.** Semantic again pays a higher verification cost at small budgets.
* **Time to first finding.** When all six defects are found (no budget), semantic 137.9 s,
  baseline 137.5 s, random 227.7 s.
* **Sample size.** One defect separates semantic from baseline. This is descriptive, not
  significant, and the semantic weights were not tuned on these contracts (frozen rules).

## 7. Task 6 — external validation set (`discovery/external.py`)

### 7.1 Protocol (fixed before the run)

* **Source:** the public SmartBugs-curated benchmark, as packaged by sb-heists and already
  ingested locally. Every contract compiles locally with solc 0.4.25 and replays on local
  Foundry/Anvil.
* **Selection** (`select()`, a deterministic function of the dataset layout): every 0.4.x
  `access_control` contract, plus the first two `arithmetic` contracts and the first
  `reentrancy` and `unchecked_low_level_calls` contracts by path. The last two categories are
  outside the model; they were kept on purpose so that unsupported cases are preserved.
  Contracts used in any earlier phase, test or demo were excluded: `unprotected0`,
  `wallet_04_confused_sign`, `multiowned_vulnerable`, `simple_suicide`, `phishable`.
  Labels, comments and vulnerable lines were not read during selection. The inference rules were
  never developed or tuned against these contracts.
* **Frozen rules:** `rules_hash = 32920564ab9868d3`. This covers the inference, prioritization,
  classification, run, analysis, property, symbolic and replay code. Evaluation code is not part
  of the hash.
* **Discovery:** blind mode with the semantic strategy. Halmos timeout 60 s per sequence. Time limit
  120 s: no new candidate is started once 120 s of verification + replay have been spent. A candidate
  already running is not interrupted, so rubixi's first candidate ran for 487 s.
* **Labels:** only after discovery does `evaluate_external` read the benchmark labels (category,
  vulnerable lines). The labeled entry points are the entry points whose source lines contain a
  vulnerable line. One labeled defect per contract.
* **Outcomes:** as in §4. `flagged` needs a replay-confirmed violation of an applicable hypothesis
  whose witness executes a labeled entry point. Out-of-model categories are `unsupported` unless
  flagged. Crashes would be kept as `unsupported` with the error (none occurred).

### 7.2 Results (actual, `results/phase2_1/external/`)

16 contracts, 1332.5 s wall time in total.

* **Candidates:** 76 in total: 48 applicable, 2 unresolved and 26 rejected (each with a recorded
  reason).
* **Checked:** 32 candidates. 18 more were not started because of the time limit.
* **Conclusions:** 9 `confirmed_violation_inferred_hypothesis`, 7 `holds_within_bounds`,
  9 `inconclusive`, 7 `unsupported`.

| Contract (SmartBugs-curated) | Benchmark category | Labeled entry point(s) | Candidates (applicable / unresolved / rejected) | Checked | Outcome | Cell | Wall s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `access_control/FibonacciBalance.sol` | access_control | `fallback`, `withdraw()` | 2 (1 / 0 / 1) | 1 | unsupported (constructor arguments) | **unsupported** | 0.9 |
| `access_control/arbitrary_location_write_simple.sol` | access_control | `PopBonusCode()` | 3 (1 / 0 / 2) | 1 | unknown (originally not_inferred) | **unknown** | 14.7 |
| `access_control/incorrect_constructor_name1.sol` | access_control | `IamMissing()` | 3 (3 / 0 / 0) | 3 | flagged | **TP** | 57.1 |
| `access_control/incorrect_constructor_name2.sol` | access_control | `missing()` | 3 (3 / 0 / 0) | 3 | flagged | **TP** | 54.2 |
| `access_control/incorrect_constructor_name3.sol` | access_control | `Constructor()` | 3 (3 / 0 / 0) | 3 | flagged | **TP** | 54.4 |
| `access_control/mapping_write.sol` | access_control | `set(uint256,uint256)` | 3 (2 / 0 / 1) | 2 | unknown (originally not_inferred) | **unknown** | 12.3 |
| `access_control/mycontract.sol` | access_control | `sendTo(address,uint256)` | 2 (2 / 0 / 0) | 2 | cleared | **FN** | 8.9 |
| `access_control/parity_wallet_bug_2.sol` | access_control | — (none exposed) | 0 | 0 | unknown | **unknown** | 0.3 |
| `access_control/proxy.sol` | access_control | `forward(address,bytes)` | 0 | 0 | not_inferred | **FN** | 0.1 |
| `access_control/rubixi.sol` | access_control | `DynamicPyramid()` | 9 (6 / 0 / 3) | 1 | flagged | **TP** | 492.1 |
| `access_control/wallet_02_refund_nosub.sol` | access_control | `refund()` | 6 (4 / 0 / 2) | 2 | flagged | **TP** | 223.9 |
| `access_control/wallet_03_wrong_constructor.sol` | access_control | `initWallet()` | 7 (5 / 0 / 2) | 2 | flagged | **TP** | 214.6 |
| `arithmetic/BECToken.sol` | arithmetic | `batchTransfer(address[],uint256)` | 10 (5 / 0 / 5) | 5 | unsupported (originally not_inferred) | **unsupported** | 40.5 |
| `arithmetic/insecure_transfer.sol` | arithmetic | `transfer(address,uint256)` | 2 (0 / 0 / 2) | 0 | not_inferred | **FN** | 0.1 |
| `reentrancy/0x01f8c4e3…d3f.sol` | reentrancy | `Collect(uint256)` | 11 (8 / 1 / 2) | 1 | unsupported (out of model) | **unsupported** | 158.2 |
| `unchecked_low_level_calls/0x07f7ecb6…e2e.sol` | unchecked_low_level_calls | — (none exposed) | 12 (5 / 1 / 6) | 6 | unsupported (out of model; constructor arguments) | **unsupported** | 0.2 |

**External confusion matrix (benchmark labels; every case is a labeled defect):**

| | TP | FN | unknown | unsupported | FP | TN | unresolved |
|---|---|---|---|---|---|---|---|
| evaluation as reported (`external_reevaluated.json`) | **6** | **3** | **3** | **4** | — | — | 0 |
| first evaluation (`external.json`, kept) | 6 | 6 | 1 | 3 | — | — | 0 |

* **Recall** over decided cases is TP/(TP+FN) = 6/9 = 0.667, with 7 undecided cases
  (3 unknown, 4 unsupported). Under the first evaluation it was 6/12 = 0.5.
* **FP and TN are not measurable.** The benchmark gives no negatives for these contracts, and
  **no** replay-confirmed violation fell outside a labeled entry point (0 unmatched), so there is
  no evidence of false alarms either way.
* **Inference-quality metrics (§5) cannot be computed** here, because the benchmark labels defects
  and does not annotate requirements.

**Evaluation corrections after the first external evaluation.** Two evaluation-code defects
appeared when the first external evaluation was inspected. Both were fixed. The fixes did not
re-run discovery and did not change the rules hash. Each has a regression test, and the original
output is kept.

1. **Contract-wide properties.** `authority_integrity` has no target function, so its checks were
   not counted as exercising the labeled function. `arbitrary_location_write_simple` and
   `mapping_write` were therefore reported as "no candidate exercises a labeled function" (FN),
   which was false: the relevant property was checked and was **inconclusive**. Now →
   `unknown` (`test_contract_wide_property_exercises_every_checked_entry_point`).
2. **Unmodelable labeled entry point.** In `BECToken`, the labeled `batchTransfer(address[],uint256)`
   was excluded from every check because the harness does not support `address[]` parameters.
   The run records this, yet the case was scored FN. Now → `unsupported`
   (`test_labeled_entry_point_the_harness_cannot_model_is_unsupported`).

Both corrections apply the outcome definitions already stated in §4 (undecided results are never
negatives, and unmodelled inputs are unsupported). Both moved cases out of FN, so they raise the
recall over decided cases. This is reported here openly, and both versions are shown above.

### 7.3 Inspection of the cases (post hoc, after the labels were read; not used to change any number)

* **TP (6).** All six matched violations correspond to the labeled defect:
  * `incorrect_constructor_name1/2/3` and `rubixi`: a misnamed "constructor" is a public function,
    so anyone takes ownership (`authority_integrity`), and in the first three also drains the
    contract (`ether_outflow_bounded`, two steps).
  * `wallet_02_refund_nosub`: `refund()` does not debit the balance, so `refund()` followed by
    `withdraw(uint256)` pays out more than the entitlement.
  * `wallet_03_wrong_constructor`: `initWallet()` is public, so `initWallet()` followed by
    `migrateTo(address)` drains the wallet.

  Every witness was replay-confirmed (Foundry + Anvil). None is a security finding without
  validation evidence, and these are known benchmark defects, not new discoveries.
* **FN (3).**
  * `mycontract`: the `tx.origin` check holds against every EOA (for an EOA, `tx.origin ==
    msg.sender`). The proof is genuine within the EOA model, and the phishing attack needs an
    intermediary contract, which is outside the model. The proof is also annotated with
    **effective depth 0**: no sequence by the unauthorized adversary executes completely.
  * `proxy`: no candidate. The owner is written only in the constructor, and the defect (a
    `delegatecall` to a caller-chosen address) needs an attacker contract.
  * `insecure_transfer`: an addition overflow. `account_isolation` was rejected because no
    parameter-less payable function exists to fund a victim, and there is no
    arithmetic/conservation template.
* **unknown (3).**
  * `arbitrary_location_write_simple` and `mapping_write`: the labeled function's own sequence was
    `PROVED_BOUNDED`, but **only under Halmos's storage model**, which keeps hash-derived array
    slots apart from fixed slots. The real attacks write the owner slot through array-index
    wrap-around, which that model cannot express. The property as a whole stayed inconclusive
    (`withdraw()` / `UpdateBonusCodeAt` vacuous at depth 1; `SELFDESTRUCT` unsupported by Halmos).
    This is a soundness caveat for every bounded proof involving dynamic arrays (§10).
  * `parity_wallet_bug_2`: the file holds several contracts, and the analysis selected `WalletAbi`,
    which has no candidates. The labeled lines are in `WalletLibrary`.
* **unsupported (4).**
  * `FibonacciBalance` and the `unchecked_low_level_calls` contract need constructor arguments,
    which the harness does not synthesize.
  * `BECToken`: `address[]` parameter.
  * The `reentrancy` contract: outside the model, and its one checked property was inconclusive.

The prioritization comparison on the external set is in §6.2.

## 8. Commands

```bash
export PATH=/root/.foundry/bin:$PATH        # forge/anvil/cast
source .venv/bin/activate

# blind discovery with any ordering, budget and time limit (all three rankings are always recorded)
patchwarden discover --task phase2-examples:staged-escrow-corrected --strategy random --seed 3 \
                 --budget 2 --time-limit 60

# evaluation-only (reads the hidden annotations): confusion cells, validated cells, inference counts;
# exit code 0 = result-integrity checks pass (FP/FN cells are measurements, not failures)
patchwarden evaluate-discovery --discovery results/runs/<run>/discovery.json

# controlled set: exhaustive runs, confusion matrix, inference quality, reviews,
# prioritization comparison and live consistency check
patchwarden discovery-demo --output results/phase2_1
patchwarden discovery-demo --reevaluate results/phase2_1/<run>/discovery_demo.json --note "..."  # evaluation only

# external validation set (frozen rules, benchmark labels read only after discovery)
patchwarden external-eval --output results/phase2_1/external --time-limit 120 --halmos-timeout 60
patchwarden external-eval --reevaluate results/phase2_1/external/external.json --note "..."   # evaluation only
# prioritization supplement: re-run time-limited contracts without a time limit, then compare
patchwarden external-eval --complete-nonexhaustive results/phase2_1/external/external_reevaluated.json
patchwarden compare-prioritization --external results/phase2_1/external_exhaustive/external_exhaustive.json

# tests
pytest tests/unit                  # no external tools
pytest tests/integration           # real slither/halmos/forge/anvil runs
```


## 9. Test results (actual)

```text
$ pytest -q -rs          # full suite, real slither / halmos+z3 / forge / anvil
225 passed in 437.86s (0:07:17)          # 186 unit + 39 integration, 0 failed, 0 skipped
```

The Phase 2 baseline was 194 tests (159 unit + 35 integration). **New Phase 2.1 tests:**

* Unit:
  * `test_phase21_evaluation.py` (10)
  * `test_phase21_prioritization_eval.py` (5)
  * `test_phase21_cli.py` (3)
  * Applicability tests in `test_phase2_inference.py` (5 new)
  * Refinement tests in `test_phase2_prioritize_conclude.py` (7 new)
* Integration:
  * `test_phase21_refinement.py` (2, PairGate fixture)
  * `test_phase21_blind_guard.py` (1)
  * Phase 2.1 semantics in `test_phase2_discovery.py` (3 new)

**Pre-existing tests that were modified.** Phase 2.1 deliberately changes four Phase 2 behaviours
(audit findings A1, A3 and A5, and the new `random` ranking). The tests that encoded the old
behaviour were replaced by stricter ones that keep the original guarantee. No test was deleted
without a replacement, and every other pre-existing test is unchanged and passes.

| Phase 2 test | Phase 2.1 replacement / change | Why |
|---|---|---|
| `test_phase2_discovery::test_evaluation_against_hidden_expectations` | `test_evaluation_cells_never_count_inconclusive_as_negative` | expectation-based evaluation accepted inconclusive as negative (A1, A2) |
| `test_phase2_discovery::test_single_use_violation_is_an_unreviewed_hypothesis_not_a_vulnerability` | `test_unchecked_marker_is_an_unresolved_hypothesis_not_a_vulnerability` | unchecked marker is now *unresolved*; "never a vulnerability" still asserted (A5) |
| `test_phase2_inference::test_single_use_is_proposed_for_a_boolean_marker_with_evidence` | `test_single_use_needs_evidence_of_single_use_intent` | single use now needs evidence of intent (A5) |
| `test_phase2_prioritize_conclude::test_refinement_requires_per_function_reachability_evidence`, `…upgrades_only_vacuous_sequences_of_reachable_functions` | `…upgrades_vacuous_sequences_with_recorded_conditions`, `…requires_measured_complete_sequence_reachability` (+5 more) | per-function reachability alone no longer justifies R1 (A3) |
| `test_phase2_discovery::test_negative_control_violation_is_never_a_security_finding` | pre-review conclusion is now `confirmed_violation_unresolved_hypothesis` | A5; the review still rejects it and it is never a finding |
| `test_phase2_discovery::test_research_output_is_complete_and_blind` | rank keys include `random`; checks `seed`/`time_limit_s`/`rules_hash`; also asserts "annotations" never appear | new fields, stricter blindness |
| `test_phase2_discovery::test_state_transition_defect_and_refined_proof_of_the_corrected_escrow` | also asserts the R1 record (rule, effective depth 2, per-function vs sequence reachability) | A3 |
| `test_phase2_prioritize_conclude::test_rankings_are_deterministic…`, `…refinement_never_hides_incompleteness_or_coverage_gaps` | pools now include unresolved candidates; the synthetic checks carry `sequence_executable` covers | A5, A3 |


## 10. Remaining research limitations

1. **The controlled labels are not independent.**
   * The set is 13 examples with 56 cases.
   * The annotations were written by the rule designer, who knew what the inference proposes.
   * Detection and inference numbers on this set therefore measure agreement with the designer's
     own specification. They are optimistic and descriptive only.
   * The validation reviews are designer-written stand-ins for design documents, so validated
     findings demonstrate the mechanism, not independent validation.
2. **The external set has only positive, coarse labels.**
   * 16 contracts, every one labeled vulnerable, so FP, TN and precision cannot be measured.
   * Labels are at category / line granularity, and matching is per entry point: a confirmed
     violation that executes a labeled function counts. The six TPs were checked by hand, but a
     coincidental match is possible in general.
   * The benchmark annotates no requirements, so there is no independent estimate of inference
     quality.
3. **Some evaluation corrections are post hoc.**
   * Two evaluation-code fixes on the external set and one on the controlled demo were made after
     seeing the results.
   * They follow the pre-stated definitions, and both versions are kept and reported.
   * The discovery rules were frozen and are untouched (`rules_hash 32920564ab9868d3`).
4. **Bounded proofs are relative to the model.**
   * Bounds: depth ≤ 2, plus loop and array bounds.
   * Adversary: an EOA acting from the post-setup state. Intermediate actions by legitimate users
     are not explored.
   * Storage model: Halmos keeps hash-derived storage slots apart from fixed slots, so
     array-index wrap-around writes cannot be represented (`mapping_write`,
     `arbitrary_location_write_simple`). A `PROVED_BOUNDED` result is therefore not a guarantee
     for the concrete EVM whenever dynamic arrays are involved.
   * Unsupported opcodes (e.g. `SELFDESTRUCT`) make a result inconclusive.
5. **Effective depth is a coarse measure.**
   * It counts complete sequences only, so it understates the explored depth for properties that
     require a step to revert (`single_use`).
   * R1 refuses to upgrade at effective depth 0. A correctly guarded contract in which the
     adversary can execute nothing therefore stays inconclusive (`owned-vault-corrected`).
     Discharging it would need a separate, explicit "every adversary call reverts" argument.
6. **Applicability rules are syntactic heuristics.**
   * Single-use intent is recognised only through a "not yet done" guard.
   * A restart is recognised only as a reset to the constructor value.
   * Authorization is recognised only through allowance / operator guard shapes.
   * Unresolved hypotheses need a human decision.
   * The restart rule creates a false-negative risk for unprotected resets.
7. **The prioritization evidence is weak.**
   * There are few labeled defects: 7 controlled, and 3–6 defect-bearing external contracts
     (§6.2).
   * The cost replay assumes order-independent costs and uses one timing measurement per
     candidate. The supplement's costs come from a separate run.
   * The time limit only stops new candidates from starting; it is not a hard cap.
   * The semantic weights are untuned design choices. Under equal time limits they showed no
     advantage on the controlled set and a one-defect advantage on the external set.
8. **The external set exposed model gaps.**
   * One contract per analysis, so a multi-contract file can resolve to the wrong contract.
   * Constructor arguments are not synthesized.
   * Dynamic-array parameters are not modelled.
   * There are no arithmetic or conservation templates.
   * There is no contract adversary, so `tx.origin` phishing, `delegatecall` into attacker code
     and reentrancy are out of scope.
9. **No unknown-vulnerability claim.**
   * Every defect found here was seeded (controlled set) or is known (benchmark).
   * Nothing in Phase 2.1 measures the discovery of previously unknown vulnerabilities.
   * Patch generation is not implemented.

## Appendix A — per-case outcomes, controlled set (actual)

Defect: the example violates the requirement. Invalid: an `invalid_property` annotation. Detection cell = blind run. Validated cell = after the explicit reviews.

| Annotation | Kind | Defect | Expressible | Outcome | Cell | Validated (after reviews) | Conclusion | Phase 1.1 → refined |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `owned-vault-vulnerable:owner` | requirement | yes | yes | flagged | TP | TP | confirmed_violation_inferred_hypothesis | VIOLATED → VIOLATED |
| `owned-vault-vulnerable:pending` | requirement | yes | yes | flagged | TP | awaiting_validation | confirmed_violation_inferred_hypothesis | VIOLATED → VIOLATED |
| `owned-vault-vulnerable:fee-idem` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `owned-vault-vulnerable:propose-idem` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `owned-vault-vulnerable:accept-idem` | requirement | no | yes | unknown | unknown | unknown | inconclusive | UNKNOWN → UNKNOWN |
| `owned-vault-vulnerable:fee-cap` | requirement | no | yes | not_inferred | TN | TN | — | — |
| `owned-vault-corrected:owner` | requirement | no | yes | unknown | unknown | unknown | inconclusive | UNKNOWN → UNKNOWN |
| `owned-vault-corrected:pending` | requirement | no | yes | unknown | unknown | unknown | inconclusive | UNKNOWN → UNKNOWN |
| `owned-vault-corrected:fee-idem` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `owned-vault-corrected:propose-idem` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `owned-vault-corrected:accept-idem` | requirement | no | yes | unknown | unknown | unknown | inconclusive | UNKNOWN → UNKNOWN |
| `owned-vault-corrected:fee-cap` | requirement | no | yes | not_inferred | TN | TN | — | — |
| `shared-wallet-vulnerable:outflow` | requirement | yes | yes | flagged | TP | awaiting_validation | confirmed_violation_inferred_hypothesis | VIOLATED → VIOLATED |
| `shared-wallet-vulnerable:isolation` | requirement | yes | yes | flagged | TP | awaiting_validation | confirmed_violation_inferred_hypothesis | VIOLATED → VIOLATED |
| `shared-wallet-vulnerable:credit-deposit` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `shared-wallet-vulnerable:credit-receive` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `shared-wallet-vulnerable:equivalence` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `shared-wallet-vulnerable:solvency` | requirement | no | no | not_inferred | TN | TN | — | — |
| `shared-wallet-corrected:outflow` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `shared-wallet-corrected:isolation` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `shared-wallet-corrected:credit-deposit` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `shared-wallet-corrected:credit-receive` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `shared-wallet-corrected:equivalence` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `shared-wallet-corrected:solvency` | requirement | no | no | not_inferred | TN | TN | — | — |
| `staged-escrow-vulnerable:stages` | requirement | yes | yes | flagged | TP | awaiting_validation | confirmed_violation_inferred_hypothesis | VIOLATED → VIOLATED |
| `staged-escrow-vulnerable:locked-terminal` | invalid | no | yes | flagged | FP | awaiting_validation | confirmed_violation_inferred_hypothesis | VIOLATED → VIOLATED |
| `staged-escrow-vulnerable:lock-idem` | requirement | no | yes | unknown | unknown | unknown | inconclusive | UNKNOWN → UNKNOWN |
| `staged-escrow-vulnerable:settle-idem` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `staged-escrow-corrected:stages` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | UNKNOWN → PROVED_BOUNDED |
| `staged-escrow-corrected:settled-terminal` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | UNKNOWN → PROVED_BOUNDED |
| `staged-escrow-corrected:lock-idem` | requirement | no | yes | unknown | unknown | unknown | inconclusive | UNKNOWN → UNKNOWN |
| `staged-escrow-corrected:settle-idem` | requirement | no | yes | unknown | unknown | unknown | inconclusive | UNKNOWN → UNKNOWN |
| `airdrop-vulnerable:once` | requirement | yes | yes | flagged_unresolved | unresolved | TP | confirmed_violation_unresolved_hypothesis | VIOLATED → VIOLATED |
| `airdrop-vulnerable:claim-idem` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `airdrop-corrected:once` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `airdrop-corrected:claim-idem` | requirement | no | yes | unknown | unknown | unknown | inconclusive | UNKNOWN → UNKNOWN |
| `check-in-registry:once` | invalid | no | yes | flagged_unresolved | unresolved | TN | confirmed_violation_unresolved_hypothesis | VIOLATED → VIOLATED |
| `check-in-registry:checkin-idem` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `round-game:closed-terminal` | invalid | no | yes | rejected | TN | TN | not_applicable | — |
| `round-game:no-restart` | invalid | no | yes | not_inferred | TN | TN | — | — |
| `round-game:transitions` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `round-game:close-idem` | requirement | no | yes | unknown | unknown | unknown | inconclusive | UNKNOWN → UNKNOWN |
| `round-game:restart-idem` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `settings:toggle-idem` | invalid | no | yes | rejected | TN | TN | not_applicable | — |
| `settings:ping-once` | invalid | no | yes | rejected | TN | TN | not_applicable | — |
| `settings:ping-idem` | invalid | no | yes | rejected | TN | TN | not_applicable | — |
| `settings:fee-idem` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `settings:owner` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `operator-wallet-vulnerable:isolation` | requirement | yes | yes | flagged | TP | awaiting_validation | confirmed_violation_inferred_hypothesis | VIOLATED → VIOLATED |
| `operator-wallet-vulnerable:outflow` | requirement | yes | yes | flagged | TP | awaiting_validation | confirmed_violation_inferred_hypothesis | VIOLATED → VIOLATED |
| `operator-wallet-vulnerable:credit-deposit` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `operator-wallet-vulnerable:operator-idem` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `operator-wallet-corrected:isolation` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `operator-wallet-corrected:outflow` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | UNKNOWN → PROVED_BOUNDED |
| `operator-wallet-corrected:credit-deposit` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
| `operator-wallet-corrected:operator-idem` | requirement | no | yes | cleared | TN | TN | holds_within_bounds | PROVED_BOUNDED → PROVED_BOUNDED |
