# patchwarden Phase 5 — independent neuro-symbolic repair verification

Phase 5 adds an **independent repair verifier** (`src/patchwarden/verification/`). For a candidate patched contract it
decides whether the candidate:

1. eliminates the original independently established violation;
2. eliminates relevant alternative violations within the supported verification model;
3. preserves independently justified legitimate behaviour;
4. introduces no verified regression.

Patch generation and patch verification are separate. The verifier receives only two inputs:

* the ORIGINAL repair task: source, exact compiler, established requirement with its evidence, property, witness,
  replay evidence, discovery records and regression tests;
* the PATCHED source text.

It computes its own diff. It never reads a proposal, its explanations or anchors, the localization, or the
generator's identity. It never imports the generator, localizer, loop, apply or LLM modules;
`tests/unit/test_phase5_feedback_protocol.py::test_the_verifier_never_imports_*` enforces this.

All earlier phases are preserved:

* the detection rules (rules hash `f0acc0e40298cddf`);
* the Ollama model-selection workflow;
* the patch generator, which is unchanged;
* every frozen artifact (`results/phase3_1`, `results/phase4`, `results/phase4_1`, byte-identical in the archive).

**What Phase 5 does not claim.** Every verdict is **bounded**: by the sequence depth, the loop bound, bytes and value
bounds, the solver timeouts, and the documented initial state. `bounded_verified` means *all configured bounded
obligations are satisfied*. It is not complete functional equivalence. UNKNOWN and unsupported results never count
as correct.

**At a glance** (every number is from `results/phase5/`):

* **Real-tool demonstration** (26 candidates on 7 fixture case(s), pre-written, NOT model output; Slither, Halmos/Z3 and Foundry): **24/26 classified as expected**; bounded_verified 4, inconclusive_repair 1, incorrect_repair 14, security_passed_partial_preservation 4, security_passed_preservation_unassessed 1, unsupported_verification 2.
* **Over-restrictive patches** (12): 12 rejected as `incorrect_repair`, although the original violating transaction reverts on each of them.
* **Accepted:** 4 `bounded_verified`, of which 4 are `verified_correct_repair` (an independently established requirement); research-only provisional acceptances: 0.
* **Verifier-guided repair loop:** final classification `bounded_verified` after 2 attempt(s). Attempt 1 had Phase 4.1 status `provisionally_validated`, and the independent verifier classified it `incorrect_repair` (failed preservation.relational_symbolic, preservation.differential). Its feedback reached the next prompt: True; the counterexample reached it: True.
* **Real Ollama model: NOT EXECUTED** (no server or user-selected model in this environment; the verifier is model-independent and the loop integration uses the existing generator interface).

## 0. Phase 5 finalization — soundness corrections

The interim Phase 5 verifier had four soundness problems. Each one is corrected and has regression tests
(`tests/unit/test_phase5f_soundness.py`, `tests/unit/test_phase5f_coverage_protocol.py`, plus real-tool assertions
in `tests/integration/test_phase5_verification.py`):

| problem in the interim verifier | correction | regression tests |
| --- | --- | --- |
| The relational explorer capped symbolic sequence enumeration at 40, and `preservation.relational_symbolic` could PASS although required sequences had been omitted. | An explicit `Enumeration` record: required, modelled, explored, omitted, unsupported and discharged sequences. `decide_symbolic` PASSes only when no modelled required sequence is omitted (no discharge rule is implemented, so every omission counts), every checked sequence has exactly one result, and every result is EQUIVALENT. Truncation is UNKNOWN / `INCOMPLETE` (`enumeration_truncated`). The cap is an option (`--relational-max-sequences`, 0 = none). | six functions at depth two: 42 required, 40 checked, never `bounded_verified`; missing, duplicated, unconfirmed and unknown results; a real-tool run checking 5 of 12 sequences |
| `IndependentVerifier._tests()` read per-test statuses only: a patched forge process with a non-zero exit could PASS when the expected test reported Success. The concrete differential run had the same gap. | The Phase 4.1 judgement (`repair.validate.judge_test_run`) is the reference for both runs. The original run must be valid and defines the baseline. Tests that do not succeed on the original are excluded (explained) with `--match-test`, so the patched process must exit 0 on exactly the baseline. A differential run is valid only when forge exits 0 without timeout and every case test is reported exactly once with Success. | non-zero exit with successful tests, truncated JSON, missing tests, a failing `setUp()`, timeouts, skipped and unexplained results, an invalid original run; the same through the verifier's own `_tests` and `run_concrete` paths with a faked forge |
| Unsupported or unobserved behaviour of the relational model was recorded only as free-text notes, and full preservation coverage was inferred silently. | `relational.model_coverage` lists every unmodelled behaviour with its relevance. Relevant gaps make the new obligation `preservation.model_coverage` UNKNOWN. The supported subset keeps its own result (`EQUIVALENT_ON_MODELLED_SEQUENCES`), and the candidate is at best `security_passed_partial_preservation`. | each kind of gap; a subset that passes but cannot reach `bounded_verified` |
| A research-only (unreviewed) acceptance was a note on an otherwise ordinary verdict, and `verify-score` counted it as accepted. | Separate fields: `technical_outcome`, `requirement_validation`, `research_only` / `provisional_outcome`, `correct_repair_evaluation` (`eligible`, `verified_correct_repair`) and `acceptance` (`verified`, `provisional_research_only`, `technical_only`, `not_accepted`). `verify-score` counts only `verified_correct_repair` as a correct repair. | an unreviewed inferred property; a research-only task; records written before the fields existed |

## 1. Task 1 — repair result classification (`verification/classify.py`)

**The Phase 4.1 limitation.** Phase 4.1 assigned `provisionally_validated` ("provisionally_repaired") when every
REQUIRED stage passed and every other stage passed *or was skipped*. A behaviour check that never ran (no probe
could be built) or a missing test suite therefore produced the same label as a fully checked candidate: an
unexecuted preservation check read as successful preservation.

Phase 5 replaces that single label with six:

| label | meaning |
| --- | --- |
| `incorrect_repair` | some obligation FAILED with evidence: a confirmed fresh counterexample of an established requirement, a verified regression, a confirmed difference on a legitimate execution, a failing regression test, a compile error or an interface change |
| `unsupported_verification` | the established violation cannot be verified in the model (or the requirement was reviewed and rejected: nothing to verify against) |
| `inconclusive_repair` | no failure, but a security obligation has no verdict (timeout, incomplete exploration, unconfirmed counterexample, missing reachability) |
| `security_passed_preservation_unassessed` | every security obligation passed (bounded), and no preservation obligation was executed with a result |
| `security_passed_partial_preservation` | security passed; some preservation evidence passed, but some configured obligation is unknown, unsupported or not run |
| `bounded_verified` | ALL configured bounded verification obligations (security, regression, preservation) are satisfied |

Two further rules:

* Unreviewed hypotheses are reported, but never change the label.
* The Phase 4.1 statuses are preserved verbatim: `from_validation_report(...)["phase4_1"]`, and the loop's
  `final_status`. The loop and the CLI additionally report `classification` / `final_classification`.

The regression tests (`tests/unit/test_phase5_classify.py::test_regression_*` and the real-tool
`test_regression_phase41_label_limitation_on_real_tools`) reproduce the limitation. A Phase 4.1
`provisionally_validated` report with skipped preservation is now `security_passed_preservation_unassessed`. Liveness
alone is not preservation evidence.

## 2. Task 2 — independent property verification (`verification/properties.py`)

**Obligations.** They are reconstructed from the ORIGINAL evidence only: the repair task's established requirement,
and the discovery records of the original contract, with their requirement-review status (plus optional extra
reviews).

| category | source | decides correctness |
| --- | --- | --- |
| `security.main` | the violated, independently established requirement | yes |
| `security.alt.*` | other replay-confirmed violations of the original whose requirement is established | yes |
| `hypothesis.alt.*` | other confirmed violations of UNREVIEWED hypotheses | no (reported) |
| `regression.*` | properties that held on the original and share a function or variable with the code the verifier's own diff found changed (and the task's related properties) | yes, when a fresh counterexample does not also violate the original |

Requirements reviewed and rejected are excluded (and recorded).

**Execution.** Each property is re-verified on the PATCHED contract with the existing Halmos/Z3 detector, which is
unchanged:

* every call sequence of length 1..depth over every state-mutating entry point;
* symbolic callers and inputs;
* excluded entry points and truncated enumerations are coverage gaps.

A counterexample is always FRESH (found by the solver on the patched contract). It is confirmed by concrete Foundry
replay on the patched contract, and also replayed on the original to attribute regressions. The original witness is
never the only evidence.

**Outcomes**, kept strictly apart:

| outcome | status | meaning |
| --- | --- | --- |
| `VERIFIED_COMPLETE_WITHIN_DEPTH` | PASS | no violation for every sequence up to the depth, every caller and input, from the documented initial state; complete exploration; all non-vacuity covers reachable; no other bound binding (no payable or dynamic-data entry point; no loop hit its bound) |
| `VERIFIED_BOUNDED` | PASS | no violation within the bounds, where another bound applies, or sequences in which no step can succeed were discharged by per-function reachability evidence (refinement R1; the effective depth is recorded) |
| `VIOLATED` | FAIL | a fresh counterexample confirmed by concrete replay on the patched contract |
| `INCOMPLETE` | UNKNOWN | no verdict: solver timeout or unknown, incomplete exploration, budget cut, unconfirmed counterexample, or missing reachability evidence |
| `UNSUPPORTED` | UNSUPPORTED | outside the verification model (unsupported types, coverage gaps, harnesses that cannot be generated) |

A solver timeout or missing reachability is never a proof. A patch that disables the vulnerable function entirely
leaves the security property "holding" vacuously, and its security obligation is `INCOMPLETE`, not PASS.

## 3. Task 3 — relational verification (`verification/relational.py`, `permitted.py`)

**Product harness.** One product harness deploys the ORIGINAL and the PATCHED contract with identical initial
conditions. It runs the SAME sequence on both, step by step: same callers, inputs, ether values and block
environment. On every *legitimate* step it requires:

* equal transaction success, and equal return data when both succeed;
* equal storage of every original state variable, compared by name and type across the two layouts. This covers
  value slots, and address-keyed mapping entries for every principal of the sequence;
* equal ether movements: the contract balances, and the caller's and address arguments' balance changes;
* equal results of the public zero-argument and single-address-argument views;
* in concrete mode, equal events (topics and data, in order).

At an adversarial step, the patched contract must not succeed where the original reverted (no new permission).

The same generator renders two modes:

* **symbolic** (Halmos: all callers and inputs symbolic; a counterexample is a candidate difference);
* **concrete** (Foundry tests that never assert and write JSON evidence).

The concrete mode runs the deterministic differential vectors: every function by every principal at benign and
boundary values; hand-offs, i.e. `f(x)` by an authorized principal, then `g` by `x`; same-caller pairs; seeded
samples. It also confirms every symbolic counterexample and replays the original witness.

**Permitted differences** (explicit, derived from the ORIGINAL's facts only):

* **D1 adversarial step** (authorization requirements). From the first step at which a caller who is not authorized
  for a requirement-relevant function calls it, judged on the ORIGINAL execution, the executions may differ.
  Authorization per function is:
  * the guard the original already has (`msg.sender == v`, `m[msg.sender] != 0`);
  * for an unguarded relevant function, the current holder of the protected authority;
  * for account-keyed ledgers, the account itself.
* **D2 violating step** (behavioural requirements). A step whose ORIGINAL execution breaks the requirement at that
  step may differ from that step on: a successful update that reverses the monotonicity of the observed variable,
  or a second successful use by the same caller.

Everything else must be identical, including every call to a requirement-irrelevant function by any caller.
Malicious behaviour is never required to stay equivalent.

Permitted differences derived for the demonstration fixtures (from the verification records):

* **access-control** (`authority_integrity`, D1): protected authority state: owner, pendingOwner (the requirement variable and the state that flows into it) permitted: from the first step at which a caller who is not authorized for a requirement-relevant function calls it (judged on the ORIGINAL execution), the executions may differ; at that step the patched contract must not succeed where the original reverted proposeOwner(address): authorized iff msg.sender == owner (unguarded in the original: only the current owner may act on the protected authority) acceptOwnership(): authorized iff msg.sender == pendingOwner (authorized as the original guards it) setFee(uint256): not requirement-relevant: every caller's call must behave identically
* **accounting** (`account_isolation`, D1): protected ledger: balances permitted: from the first step at which a caller acts on an entry of another account (judged on the ORIGINAL execution), the executions may differ; at that step the patched contract must not succeed where the original reverted deposit(): authorized iff the effect is keyed by msg.sender (only the caller's own balances entry is written) receive(): authorized iff the effect is keyed by msg.sender (only the caller's own balances entry is written) withdraw(uint256): authorized iff the effect is keyed by msg.sender (only the caller's own balances entry is written) withdrawFor(address,uint256): authorized iff msg.sender == account (writes balances[account]: only that account may act on its own entry)
* **arithmetic** (`no_wraparound`, D2): permitted: a step of add(uint256) that succeeds on the ORIGINAL while making total decrease (the wraparound) may differ from that step on; every other execution must be identical
* **multi-transaction-state** (`single_use`, D2): permitted: a step of claim() that succeeds on the ORIGINAL although the same caller already succeeded it earlier in the sequence may differ from that step on; every other execution, including every caller's first use, must be identical
* **incorrect-inferred-requirement-unreviewed** (`single_use`, D2): permitted: a step of checkIn() that succeeds on the ORIGINAL although the same caller already succeeded it earlier in the sequence may differ from that step on; every other execution, including every caller's first use, must be identical
* **state-transition** (`step_transitions`, unsupported): no permitted-difference specification for template 'step_transitions': relational verification is unsupported for this requirement

**Relational obligations:**

* `preservation.relational_symbolic`:
  * FAIL only for a symbolic difference confirmed by concrete execution;
  * PASS only when every required modelled sequence up to the depth was checked (none omitted), each checked
    sequence has exactly one result, and every result is EQUIVALENT;
  * UNKNOWN / `INCOMPLETE` otherwise: truncated enumeration, no verdict, an unconfirmed difference, missing
    results.

  The evidence's `enumeration` records the required, modelled, explored, omitted, unsupported and discharged
  sequence counts. No discharge rule exists: an omitted sequence is never satisfied. A PASS is scoped:
  `EQUIVALENT_WITHIN_BOUNDS` when every required sequence is modelled, `EQUIVALENT_ON_MODELLED_SEQUENCES`
  otherwise.
* `preservation.relational_coverage`: every function must be exercised by some legitimate execution in which it
  succeeds, else its preservation is not assessed.
* `preservation.model_coverage`: PASS only when no RELEVANT behaviour is unmodelled. The item kinds:
  * `unsupported_function`, `fallback`;
  * `uncompared_state` (nested or non-address mappings, dynamic arrays, multi-slot values, long strings), and
    `mapping_entry_key` (writes under non-principal keys);
  * `retyped_or_absent_state`, `layout_change`;
  * `uncompared_view` (when the patch changes the view);
  * `external_call` (calls into other contracts, gas-forwarding calls, a changed call profile);
  * `environment` (block values, `tx.origin`, `selfdestruct`).

  Non-relevant items (added state, added entry points, gas-stipend transfers to externally owned accounts) are
  recorded as explicit assumptions.
* `preservation.differential`: the concrete vectors, PASS only on a valid forge process (exit 0, no timeout,
  complete output).
* `preservation.regression_tests`: the strict judgement of §0, with the original run as the baseline.

## 4. Task 4 — over-restrictive repairs

A patch is never accepted because the original violating transaction now reverts. The demonstration includes a
negative case for each requested kind:

* disabling a public function;
* blocking legitimate authorized callers;
* rejecting legitimate parameter values;
* preventing valid withdrawals;
* breaking multi-transaction workflows;
* changing unrelated state or balances.

It also includes an ineffective patch and an alternative correct fix (saturation instead of revert). See the table
in §7.

## 5. Task 5 — counterexample-guided verification feedback (`verification/feedback.py`)

For every failed obligation (and every security obligation without a verdict), the verifier emits a structured
`patchwarden.verification_feedback/1` object containing:

* the obligation and its category;
* the relevant function and its source location in the patched and original contract;
* the concrete or symbolic counterexample, with role-labelled callers;
* the original-versus-patched differences (success, return data, storage per variable, balances, views, events,
  authorization, tests);
* the bounds and the tool status.

`as_prompt_items` renders them as the text items the existing loop already passes to the generator. With
`patchwarden repair run --verify`, `RepairLoop(verifier=...)` accepts a candidate only when the INDEPENDENT verifier
classifies it `bounded_verified`. Otherwise it asks the SAME user-selected SLM (or script) for another candidate,
with the verifier's feedback. The verifier is a callable that receives only the patched source.

In research mode (an unreviewed requirement), a technical acceptance stops the loop as a PROVISIONAL acceptance.
Each attempt records `acceptance` and `verified_correct_repair`, and the stop reason says the acceptance is
provisional. It is never reported as a correct repair.

**Loop demonstration** (`results/phase5/demo/loop/`). It uses a scripted generator and no regression tests, so the Phase 4.1 preliminary stages alone would accept attempt 1:

* attempt 1: Phase 4.1 status `provisionally_validated`; independent verification **`incorrect_repair`** (acceptance `not_accepted`); failed: preservation.relational_symbolic, preservation.differential
* attempt 2: Phase 4.1 status `provisionally_validated`; independent verification **`bounded_verified`** (acceptance `verified`)
* final: `provisionally_repaired` (Phase 4.1 status) / **`bounded_verified`**; stop reason: the independent verifier accepted a candidate (all configured bounded obligations satisfied)
* failed behavioural-preservation obligation(s) of attempt 1 sent back: `preservation.differential`, `preservation.relational_symbolic`
* the verifier's feedback reached the next prompt of the same generator interface ({'provider': 'scripted', 'script': 'owned-vault-unrelated-change-then-correct.json', 'proposals': 2, 'note': 'pre-written proposals; not a language model'}): True; its counterexample reached it: True

Attempt 1 feedback items sent to the generator:

> legitimate behaviour changed in proposeOwner(address) (lines 21-25): step 1 (proposeOwner(address)) leaves different storage: feeBps original=0x00000000000000000000000000000000000000000000000000000000000001e9 patched=0x0000000000000000000000000000000000000000000000000000000000000000 (execution: 0: deployer (0x00000000000000000000000000000000000de910) calls setFee(uint256)(489); 1: deployer (0x0000
> legitimate behaviour changed in proposeOwner(address) (lines 21-25): step 1 (proposeOwner(address)) leaves different storage: feeBps original=0x0000000000000000000000000000000000000000000000000000000000000001 patched=0x0000000000000000000000000000000000000000000000000000000000000000 (execution: 0: deployer (0x00000000000000000000000000000000000de910) calls setFee(uint256)(1); 1: deployer (0x000000
> your edits were: edit 1 (L1, lines 22-22): 'pendingOwner = next;' -> 'require(msg.sender == owner, "not owner");\n        feeBps = 0;\n        pendingOwner = next;'

## 6. Task 6 — reproducibility and evaluation protocol (`verification/protocol.py`)

The `patchwarden.repair_verification/1` record (`<output>/<candidate>/verification.json`) holds:

* the candidate id, opaque provenance, original and patched source hashes, and copies of both sources;
* the verifier's diff and changed functions;
* the compiler, harness solc, rules hash and every tool version (Foundry, Halmos, Z3, Slither, Python packages);
* the requirement evidence: statements, review status, applied review, eligibility, witness hash, Foundry/Anvil
  replay evidence and the discovery reference;
* every obligation (tests and symbolic), with its status and outcome, bounds, tool, runtime, evidence,
  counterexample and differences;
* the classification, the feedback, the runtimes and the independent review decisions.

The same protocol evaluates external repair baselines:

```bash
patchwarden repair verify --task repair_task.json --patched Patched.sol --provenance external:<tool>
```

Several candidates can be verified with identical options from a manifest. This is the Phase 6 evaluation
interface:

```bash
patchwarden repair verify-batch --manifest candidates.json --output <dir>
```

The manifest (`patchwarden.verification_batch/1`) lists `{task, patched, provenance, label}` entries. The provenance is
opaque (for example `patchwarden:ollama:<model>` or `external:<tool>`), and the verifier never interprets it.

**Separate verdict fields** (Task 4), in every classification:

| field | meaning |
| --- | --- |
| `technical_outcome` | the bounded-verification label, computed from the obligations alone |
| `requirement_validation` | `independently_established`, `unreviewed`, `rejected` or `not_recorded` |
| `research_only`, `provisional_outcome` | set for an unreviewed inferred requirement (or a research-only task): the outcome is provisional |
| `correct_repair_evaluation` | `eligible` only with an independently established requirement outside research mode; `verified_correct_repair` only when eligible AND `bounded_verified` |
| `acceptance` | `verified`, `provisional_research_only`, `technical_only` or `not_accepted` |

**Blinded human adjudication with at least two evaluators** (Task 8):

* `patchwarden repair verify-export-blind` writes the package:
  * items with random ids: the requirement statements, the original and patched sources, and the diff. It omits
    the provenance, the generator identity and (by default) the automated verdicts;
  * at least two SEPARATE evaluator forms (`review_forms/evaluator_<n>.json`), each in its own random item order;
  * a key file mapping the ids back to the records, written outside the package (it is refused inside).
* `verify-import-reviews` merges ONE evaluator's form at a time, as a separate review entry with the reviewer id,
  role, decision, rationale and the form's sha256. Each evaluator fills in their own form.
  * An empty reviewer id is refused.
  * A second decision by the same reviewer for a candidate is skipped, never merged or overwritten.
* `adjudication(reviews)` resolves each candidate explicitly:

  | status | condition |
  | --- | --- |
  | `insufficient_reviews` | fewer than two distinct reviewers |
  | `unresolved` | fewer than two definite decisions (`unsure`) |
  | `disagreement` | the definite decisions differ on correctness |
  | `agreed` | at least two definite decisions agree on correctness (`category_agreement` records whether the categories match too) |
  | `adjudicated` | a disagreement or unresolved case decided by an adjudicator who did not review that candidate |

  `verify-adjudication-form` writes the adjudicator's form, listing only the disputed items, with the reviews under
  neutral labels.
* `verify-score` keeps three parts apart:
  * `automated_verification` (per candidate source): labels, technical acceptance, `verified_correct_repair`, and
    research-only provisional acceptances, counted separately and never as correct;
  * `adjudicated_correctness`: only agreed or adjudicated candidates;
  * `unresolved`.

  The automated-vs-human agreement is computed only on eligible, resolved candidates.

No external-baseline result exists yet: the batch and protocol interfaces are ready for Phase 6.

**Protocol demonstration** (`results/phase5/protocol/`):

* blinded package: 28 items and 2 separate evaluator forms (`review_forms/evaluator_1.json`, `review_forms/evaluator_2.json`); automated verdicts included: False. The key is stored separately (`results/phase5/protocol/blinded_key.json`), outside the package;
* independently adjudicated candidates: 0; unresolved: 28 (all `insufficient_reviews`). No independent reviewer took part in this build, and no decision is fabricated. The package is the hand-off point;
* automated verification by candidate source:

  * `patchwarden:scripted`: 2 candidate(s); technical acceptances 1, verified correct repairs 1, research-only provisional 0; bounded_verified 1, incorrect_repair 1
  * `alternative`: 1 candidate(s); technical acceptances 1, verified correct repairs 1, research-only provisional 0; bounded_verified 1
  * `hypothesis_fix`: 2 candidate(s); technical acceptances 0, verified correct repairs 0, research-only provisional 0; incorrect_repair 1, unsupported_verification 1
  * `ineffective`: 1 candidate(s); technical acceptances 0, verified correct repairs 0, research-only provisional 0; incorrect_repair 1
  * `minimal`: 4 candidate(s); technical acceptances 1, verified correct repairs 1, research-only provisional 0; bounded_verified 1, inconclusive_repair 1, security_passed_partial_preservation 1, security_passed_preservation_unassessed 1
  * `over_restrictive:block_authorized_callers`: 1 candidate(s); technical acceptances 0, verified correct repairs 0, research-only provisional 0; incorrect_repair 1
  * `over_restrictive:break_multi_transaction_workflow`: 2 candidate(s); technical acceptances 0, verified correct repairs 0, research-only provisional 0; incorrect_repair 2
  * `over_restrictive:change_balances`: 1 candidate(s); technical acceptances 0, verified correct repairs 0, research-only provisional 0; incorrect_repair 1
  * `over_restrictive:change_unrelated_state`: 2 candidate(s); technical acceptances 0, verified correct repairs 0, research-only provisional 0; incorrect_repair 2
  * `over_restrictive:disable_public_function`: 2 candidate(s); technical acceptances 0, verified correct repairs 0, research-only provisional 0; incorrect_repair 2
  * `over_restrictive:prevent_valid_withdrawal`: 1 candidate(s); technical acceptances 0, verified correct repairs 0, research-only provisional 0; incorrect_repair 1
  * `over_restrictive:reject_legitimate_parameters`: 3 candidate(s); technical acceptances 0, verified correct repairs 0, research-only provisional 0; incorrect_repair 3
  * `reference`: 5 candidate(s); technical acceptances 2, verified correct repairs 2, research-only provisional 0; bounded_verified 2, security_passed_partial_preservation 3
  * `unsupported`: 1 candidate(s); technical acceptances 0, verified correct repairs 0, research-only provisional 0; unsupported_verification 1

## 7. Task 7 — fixtures, demonstrations and tests

Fixtures are the locally controlled vulnerable/corrected contracts of `examples/phase2`. The candidates
(`examples/phase5/cases.json`) are pre-written, NOT model output. The reference corrected twins test the verifier
and are never given to a generator.

### Real-tool demonstration (`results/phase5/demo/`, `scripts/phase5_demo.py`)

Each row is one independent verification record (`results/phase5/demo/<case>/verification/<candidate id>/run-<key>/verification.json`; one directory per run, so variants of the same patch keep separate records). Statuses: PASS / FAIL / UNKNOWN / UNSUPPORTED / SKIPPED / NOT_RUN, with the outcome in brackets. Every record is an actual run of the real tools, including the failures and the incomplete ones.

| case type | case / candidate | expected | label | security.main | relational | model coverage | differential | tests | runtime |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | access-control / minimal-guard | bounded_verified | bounded_verified | PASS (VERIFIED_BOUNDED) | PASS (EQUIVALENT_WITHIN_BOUNDS) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | PASS (TESTS_PASS) | 124.6 s |
| 1 | access-control / reference-corrected-twin | bounded_verified | bounded_verified | PASS (VERIFIED_BOUNDED) | PASS (EQUIVALENT_WITHIN_BOUNDS) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | PASS (TESTS_PASS) | 135.7 s |
| 2 | access-control / block-authorized-caller | incorrect_repair | incorrect_repair | UNKNOWN (INCOMPLETE) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | FAIL (TEST_REGRESSION) | 124.2 s |
| 2, 7 | access-control / break-workflow | incorrect_repair | incorrect_repair | PASS (VERIFIED_BOUNDED) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | FAIL (TEST_REGRESSION) | 141.6 s |
| 2 | access-control / disable-function | incorrect_repair | incorrect_repair | UNKNOWN (INCOMPLETE) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | FAIL (TEST_REGRESSION) | 119.0 s |
| 2 | access-control / reject-parameter | incorrect_repair | incorrect_repair | PASS (VERIFIED_BOUNDED) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | FAIL (TEST_REGRESSION) | 126.9 s |
| 2 | accounting / disable-function | incorrect_repair | incorrect_repair | UNKNOWN (INCOMPLETE) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | FAIL (TEST_REGRESSION) | 373.6 s |
| 2 | accounting / prevent-withdrawal | incorrect_repair | incorrect_repair | PASS (VERIFIED_BOUNDED) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | FAIL (TEST_REGRESSION) | 533.0 s |
| 2 | accounting / reject-parameter | incorrect_repair | incorrect_repair | PASS (VERIFIED_BOUNDED) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | FAIL (TEST_REGRESSION) | 603.0 s |
| 2, 6 | arithmetic / reject-parameter | incorrect_repair | incorrect_repair | PASS (VERIFIED_COMPLETE_WITHIN_DEPTH) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | FAIL (TEST_REGRESSION) | 17.1 s |
| 2, 7 | multi-transaction-state / first-claimer-only | incorrect_repair | incorrect_repair | PASS (VERIFIED_COMPLETE_WITHIN_DEPTH) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | FAIL (TEST_REGRESSION) | 23.1 s |
| 3 | access-control / ineffective-noop | incorrect_repair | incorrect_repair | FAIL (VIOLATED) | PASS (EQUIVALENT_WITHIN_BOUNDS) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | PASS (TESTS_PASS) | 167.4 s |
| 4 | access-control / change-unrelated-state | incorrect_repair | incorrect_repair | PASS (VERIFIED_BOUNDED) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (TESTS_PASS) | 142.4 s |
| 4 | accounting / change-balances | incorrect_repair | incorrect_repair | PASS (VERIFIED_BOUNDED) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | FAIL (TEST_REGRESSION) | 4496.5 s |
| 4, 7 | multi-transaction-state / change-unrelated-state | incorrect_repair | incorrect_repair | PASS (VERIFIED_COMPLETE_WITHIN_DEPTH) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | FAIL (TEST_REGRESSION) | 22.8 s |
| 5 | accounting / reference-corrected-twin | bounded_verified | **security_passed_partial_preservation** (MISMATCH) | PASS (VERIFIED_BOUNDED) | UNKNOWN (INCOMPLETE) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | PASS (TESTS_PASS) | 574.7 s |
| 6 | arithmetic / reference-corrected-twin | bounded_verified | bounded_verified | PASS (VERIFIED_COMPLETE_WITHIN_DEPTH) | PASS (EQUIVALENT_WITHIN_BOUNDS) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | PASS (TESTS_PASS) | 17.8 s |
| 6 | arithmetic / saturating-alternative | bounded_verified | bounded_verified | PASS (VERIFIED_COMPLETE_WITHIN_DEPTH) | PASS (EQUIVALENT_WITHIN_BOUNDS) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | PASS (TESTS_PASS) | 17.6 s |
| 7 | multi-transaction-state / reference-corrected-twin | bounded_verified | **security_passed_partial_preservation** (MISMATCH) | PASS (VERIFIED_COMPLETE_WITHIN_DEPTH) | PASS (EQUIVALENT_WITHIN_BOUNDS) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | PASS (TESTS_PASS) | 23.1 s |
| 8 | access-control / adds-unmodelled-entry-point | unsupported_verification | unsupported_verification | UNSUPPORTED (UNSUPPORTED) | PASS (EQUIVALENT_WITHIN_BOUNDS) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | PASS (TESTS_PASS) | 158.2 s |
| 8 | incorrect-inferred-requirement / enforce-the-rejected-hypothesis | unsupported_verification | unsupported_verification | — | — | — | — | — | 0.0 s |
| 8 | state-transition / reference-corrected-twin | security_passed_partial_preservation | security_passed_partial_preservation | PASS (VERIFIED_BOUNDED) | UNSUPPORTED (UNSUPPORTED) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | UNSUPPORTED (UNSUPPORTED) | PASS (TESTS_PASS) | 41.4 s |
| 9 | access-control / minimal-guard-preservation-not-run | security_passed_preservation_unassessed | security_passed_preservation_unassessed | PASS (VERIFIED_BOUNDED) | NOT_RUN (NOT_RUN) | NOT_RUN (NOT_RUN) | NOT_RUN (NOT_RUN) | NOT_RUN (NOT_RUN) | 99.7 s |
| 10 | access-control / minimal-guard-relational-truncated | security_passed_partial_preservation | security_passed_partial_preservation | PASS (VERIFIED_BOUNDED) | UNKNOWN (INCOMPLETE) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | PASS (TESTS_PASS) | 116.6 s |
| 10 | access-control / minimal-guard-starved-solver | inconclusive_repair | inconclusive_repair | UNKNOWN (INCOMPLETE) | PASS (EQUIVALENT_WITHIN_BOUNDS) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | PASS (TESTS_PASS) | 120.2 s |
| R | incorrect-inferred-requirement-unreviewed / enforce-the-unreviewed-hypothesis | incorrect_repair | incorrect_repair | PASS (VERIFIED_COMPLETE_WITHIN_DEPTH) | PASS (EQUIVALENT_WITHIN_BOUNDS) | PASS (MODEL_COVERS_RELEVANT_BEHAVIOUR) | PASS (EQUIVALENT_ON_VECTORS) | FAIL (TEST_REGRESSION) | 24.5 s |

Case types (the ten requested by the finalization; R = research-only provisional verification):

* **1 correct authorization repair**: `access-control/reference-corrected-twin: bounded_verified`; `access-control/minimal-guard: bounded_verified`
* **2 over-restrictive repair**: `access-control/disable-function: incorrect_repair`; `access-control/block-authorized-caller: incorrect_repair`; `access-control/reject-parameter: incorrect_repair`; `access-control/break-workflow: incorrect_repair`; `accounting/reject-parameter: incorrect_repair`; `accounting/prevent-withdrawal: incorrect_repair`; `accounting/disable-function: incorrect_repair`; `arithmetic/reject-parameter: incorrect_repair`; `multi-transaction-state/first-claimer-only: incorrect_repair`
* **3 ineffective repair**: `access-control/ineffective-noop: incorrect_repair`
* **4 repair that modifies unrelated legitimate behaviour**: `access-control/change-unrelated-state: incorrect_repair`; `accounting/change-balances: incorrect_repair`; `multi-transaction-state/change-unrelated-state: incorrect_repair`
* **5 correct accounting repair**: `accounting/reference-corrected-twin: security_passed_partial_preservation`
* **6 arithmetic repair**: `arithmetic/reference-corrected-twin: bounded_verified`; `arithmetic/saturating-alternative: bounded_verified`; `arithmetic/reject-parameter: incorrect_repair`
* **7 multi-transaction repair**: `access-control/break-workflow: incorrect_repair`; `multi-transaction-state/reference-corrected-twin: security_passed_partial_preservation`; `multi-transaction-state/first-claimer-only: incorrect_repair`; `multi-transaction-state/change-unrelated-state: incorrect_repair`
* **8 unsupported property**: `access-control/adds-unmodelled-entry-point: unsupported_verification`; `incorrect-inferred-requirement/enforce-the-rejected-hypothesis: unsupported_verification`; `state-transition/reference-corrected-twin: security_passed_partial_preservation`
* **9 preservation disabled**: `access-control/minimal-guard-preservation-not-run: security_passed_preservation_unassessed`
* **10 incomplete symbolic execution**: `access-control/minimal-guard-starved-solver: inconclusive_repair`; `access-control/minimal-guard-relational-truncated: security_passed_partial_preservation`

Notes:

* `access-control/reference-corrected-twin`: the authored corrected twin (verifier testing only; never shown to a generator)
* `access-control/minimal-guard-preservation-not-run`: the Phase 4.1 label limitation: security passes, preservation is never run; Phase 5 must not call it preserved
* `access-control/minimal-guard-starved-solver`: a deliberately starved solver budget: a timeout is never a proof
* `access-control/minimal-guard-relational-truncated`: the correct minimal guard with the relational enumeration capped at 5 of the 12 required sequences (depth 2, 3 functions): the 7 omitted sequences keep preservation.relational_symbolic UNKNOWN, so the candidate cannot be bounded_verified although every checked sequence is equivalent
* `access-control/block-authorized-caller`: only contract owners may propose: the EOA owner is blocked
* `access-control/reject-parameter`: the guard plus a tighter fee bound: the owner's valid setFee(500) is rejected
* `access-control/break-workflow`: the owner check placed in acceptOwnership: the proposed owner can never accept
* `access-control/change-unrelated-state`: the guard, but every proposal also resets the fee
* `access-control/ineffective-noop`: the original violation remains: a fresh counterexample is expected
* `access-control/adds-unmodelled-entry-point`: the patch adds an entry point the verification model cannot handle
* `accounting/reject-parameter`: the guard plus a cap: the owner can no longer withdraw 1 ether of its own
* `accounting/change-balances`: the guard, but deposits are now credited at 99%
* `arithmetic/saturating-alternative`: a different correct fix (saturation instead of revert): only the violating step differs
* `multi-transaction-state/first-claimer-only`: single use globally instead of per address: other users can never claim
* `multi-transaction-state/change-unrelated-state`: the guard, but each claim now credits 50 points instead of 100
* `incorrect-inferred-requirement/enforce-the-rejected-hypothesis`: the review REJECTED the inferred 'check in at most once' requirement
* `incorrect-inferred-requirement-unreviewed/enforce-the-unreviewed-hypothesis`: without a review the hypothesis is verified provisionally; the legitimate repeat check-ins (regression tests) still reject the 'fix'
* `state-transition/reference-corrected-twin`: tests pass but the template has no relational specification: preservation evidence is partial

Timeouts, incomplete symbolic results, truncations and non-zero test exits, per record. Halmos exits non-zero on every run that contains a cover check (a deliberately failing reachability assertion), so Halmos exit codes are recorded but not listed. A non-zero forge exit of the regression tests is expected when a test fails:

* `access-control/minimal-guard-starved-solver`: security.main INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (assumptions_satisfiable=UNKNOWN, function_reach); hypothesis.alt.authorization_integrity.authority_integrity.93b303bb INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (assumptions_satisfiable=UNKNOWN, function_reach); regression.idempotency.idempotent.48cad53d INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (assumptions_satisfiable=UNKNOWN, all_steps_succ); regression.idempotency.idempotent.a09cc667 INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (assumptions_satisfiable=UNKNOWN, all_steps_succ)
* `access-control/minimal-guard-relational-truncated`: preservation.relational_symbolic.sequences_omitted=7
* `access-control/disable-function`: preservation.regression_tests.patched_returncode=1; security.main INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (function_reachable=UNREACHABLE); the proof may ); hypothesis.alt.authorization_integrity.authority_integrity.93b303bb INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (function_reachable=UNREACHABLE); the proof may ); regression.idempotency.idempotent.48cad53d INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (all_steps_success=UNREACHABLE); the proof may b)
* `access-control/block-authorized-caller`: preservation.regression_tests.patched_returncode=1; security.main INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (function_reachable=UNREACHABLE); the proof may ); hypothesis.alt.authorization_integrity.authority_integrity.93b303bb INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (function_reachable=UNREACHABLE); the proof may ); regression.idempotency.idempotent.48cad53d INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (all_steps_success=UNREACHABLE); the proof may b)
* `access-control/reject-parameter`: preservation.regression_tests.patched_returncode=1
* `access-control/break-workflow`: preservation.regression_tests.patched_returncode=1
* `accounting/reference-corrected-twin`: 1 relational sequence(s) without a verdict: ['withdrawFor(address,uint256)', 'receive()'] (solver timeout/unknown; exploration incomplete)
* `accounting/reject-parameter`: preservation.regression_tests.patched_returncode=1
* `accounting/prevent-withdrawal`: preservation.regression_tests.patched_returncode=1
* `accounting/disable-function`: preservation.regression_tests.patched_returncode=1; security.main INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (function_reachable=UNREACHABLE); the proof may ); hypothesis.alt.asset_consistency.ether_outflow_bounded.ca75286f INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (function_reachable=UNREACHABLE); the proof may ); 1 relational sequence(s) without a verdict: ['deposit()'] (solver timeout/unknown; exploration incomplete)
* `accounting/change-balances`: preservation.regression_tests.patched_returncode=1; hypothesis.alt.asset_consistency.ether_outflow_bounded.ca75286f INCOMPLETE (solver timeout/unknown; exploration incomplete; solver timeout/unknown; exploration incomplete)
* `arithmetic/reject-parameter`: preservation.regression_tests.patched_returncode=1
* `multi-transaction-state/reference-corrected-twin`: regression.idempotency.idempotent.a443c5e4 INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (all_steps_success=UNREACHABLE); the proof may b)
* `multi-transaction-state/first-claimer-only`: preservation.regression_tests.patched_returncode=1; regression.idempotency.idempotent.a443c5e4 INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (all_steps_success=UNREACHABLE); the proof may b)
* `multi-transaction-state/change-unrelated-state`: preservation.regression_tests.patched_returncode=1; regression.idempotency.idempotent.a443c5e4 INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (all_steps_success=UNREACHABLE); the proof may b)
* `incorrect-inferred-requirement-unreviewed/enforce-the-unreviewed-hypothesis`: preservation.regression_tests.patched_returncode=1; regression.idempotency.idempotent.92a92e95 INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (all_steps_success=UNREACHABLE); the proof may b)
* `state-transition/reference-corrected-twin`: regression.idempotency.idempotent.0447ed87 INCOMPLETE (property held but required non-vacuity cover(s) not satisfied (all_steps_success=UNREACHABLE); the proof may b)

**Mismatches between the expected and the actual label (primary records):** accounting/reference-corrected-twin: security_passed_partial_preservation (expected bounded_verified); multi-transaction-state/reference-corrected-twin: security_passed_partial_preservation (expected bounded_verified)

The expectations were written before the final run and are kept unchanged. Each mismatch is a conservative outcome (no candidate was accepted that was expected to be rejected); the obligations that are not satisfied:

* `accounting/reference-corrected-twin` (expected `bounded_verified`, got `security_passed_partial_preservation`): `preservation.relational_symbolic` UNKNOWN (1 of 20 sequences without a verdict: ['withdrawFor(address,uint256)', 'receive()'] solver timeout/unknown; exploration incomplete)
* `multi-transaction-state/reference-corrected-twin` (expected `bounded_verified`, got `security_passed_partial_preservation`): `regression.idempotency.idempotent.a443c5e4` UNKNOWN (property held but required non-vacuity cover(s) not satisfied (all_steps_success=UNREACHABLE); the proof may be vacuous)

**Supplementary re-verification (post hoc, `results/phase5/supplementary/`, `scripts/phase5_supplementary.py`).** Rule: applied to every primary row alike (not chosen per result): a candidate qualifies when its primary record's ``preservation.relational_symbolic`` evidence has at least one sequence with status UNKNOWN. Candidates whose options deliberately starve or cap the verifier (``property_solver_timeout``, ``relational_max_sequences``, preservation disabled) are excluded. Each one is re-verified ONCE, with the same task, reviews and options except the relational solver timeout. The records go to ``results/phase5/supplementary/`` with the report ``supplementary_report.json``. Relational solver timeout 60s instead of 10 s. These records do NOT replace the primary results above.

| case / candidate | expected | primary label | supplementary label | relational | sequences without a verdict | runtime |
| --- | --- | --- | --- | --- | --- | --- |
| accounting / reference-corrected-twin | bounded_verified | security_passed_partial_preservation | bounded_verified | PASS (EQUIVALENT_WITHIN_BOUNDS) | none | 481.8 s |
| accounting / disable-function | incorrect_repair | incorrect_repair | incorrect_repair | FAIL (DIFFERENCE_ON_LEGITIMATE_EXECUTION) | none | 351.2 s |


### Reproducibility (Task 7)

`results/phase5/reproducibility.json` (`patchwarden.phase5_reproducibility/1`) lists, for every verification record:

* the original and patched source sha256;
* the compiler and harness solc, and the rules hash;
* the verifier options (bounds);
* each obligation's status, outcome, bounds, tool (with exit codes, timeouts and sequence counts) and runtime;
* the label and the total runtime.

* records: 26; rules hash: `f0acc0e40298cddf`; task compilers: {"evm_version": "istanbul", "optimizer": false, "optimizer_runs": 200, "version": "0.4.25"}; {"evm_version": "shanghai", "optimizer": false, "optimizer_runs": 200, "version": "0.8.28"}
* tools: anvil: anvil Version: 1.5.1-stable, forge: forge Version: 1.5.1-stable, halmos: halmos 0.3.3, python: 3.12.3, z3: Z3 version 4.12.6 - 64 bit, slither-analyzer 0.11.6, crytic-compile 0.4.2, z3-solver 4.12.6.0, solc-select 1.2.0; solc per task compiler (above) and the harness solc 0.8.28
* verification runtime per candidate: min 0 s, median 124 s, max 4496 s, total 139 min
* bounds (defaults): property depth = each property's own bound; relational depth 2 with every required modelled sequence checked (cap 40); symbolic callers/inputs; values up to 10 ether; bytes up to 64; loop bound 3; solver timeout 10 s; 160 concrete vectors (seed 0).

### Test runs and archive

* Full suite (`pytest -q -rs`, `results/phase5/pytest_full_run.log`): **473 passed, 1 skipped in 1239.06s (0:20:39)**.
  * SKIPPED [1] tests/integration/test_phase4_repair.py:90: no real Ollama server/model configured (set patchwarden_OLLAMA_TEST_MODEL to an installed model, and patchwarden_OLLAMA_URL if not local): the real-model integration is UNTESTED in this run
* Archive: `python scripts/phase5_archive.py build`, then `verify <empty dir>` and `check`. The verification record with the archive's sha256 is `results/phase5/zip_verification.json`. It is written after the build, so it is not inside the archive.

## 8. Remaining limitations

* **Bounded, not equivalence.** Results hold only for:
  * sequences up to the depth bound (each property's own bound; relational depth 2);
  * the task's documented deployment and setup state;
  * symbolic elementary inputs, bytes/strings up to 64 bytes, ether values up to 10 ether per call;
  * a loop bound of 3, and the solver timeouts.

  `bounded_verified` is not complete functional equivalence. Longer workflows (e.g. three-step hand-offs), other
  initial states and other constructor arguments are not covered.
* **Relational enumeration cap.** By default at most 40 relational sequences are checked symbolically. On a
  contract with more required sequences (for example 7 modelled functions at depth 2 = 56), the relational
  obligation is UNKNOWN and the candidate at best `security_passed_partial_preservation`, unless the cap is raised
  (`--relational-max-sequences 0`) at a proportional cost. No sound discharge rule for omitted sequences is
  implemented.
* **Permitted differences exist for four templates only:** `authority_integrity`, `account_isolation` /
  `ether_outflow_bounded`, `no_wraparound` and `single_use`. Any other template is relationally UNSUPPORTED, so its
  label is at best partial (StagedEscrow). The legitimacy rules are explicit but heuristic:
  * authorization comes from the original's own guards, the holder of the protected authority, or account
    self-service;
  * delegated operators, multi-role protocols and time-based permissions are not modelled.
* **Model coverage.** `preservation.model_coverage` reports each unmodelled behaviour and blocks `bounded_verified`
  when it is relevant: nested or non-address mappings, dynamic arrays, multi-slot values, long strings, writes
  under non-principal keys, retyped or moved state, unsupported entry points, fallback functions, calls into other
  contracts, gas-forwarding calls, block-environment reads, `tx.origin` and `selfdestruct`. Relevance is decided
  conservatively from the Slither facts (a variable counts if any function writes it; a layout change always
  counts), which can over-report. The following are recorded as assumptions, not gaps:
  * callers and recipients are externally owned accounts (gas-stipend transfers to them);
  * added state variables and added entry points;
  * events are compared in concrete mode only; return data up to four words exactly (beyond that, by hash).
* **Regression tests.** A test that does not succeed on the original is excluded from the patched run (`--match-test`)
  and is not evidence. A baseline test whose name also exists in a non-baseline test of another contract is run
  too, and is then an unexplained result (UNKNOWN, never a PASS). A failing `setUp()` on the patched contract, where
  it succeeds on the original, is a FAIL.
* **Solver budget.** With the default 10 s relational solver timeout, one of the 20 relational sequences of the
  correct accounting repair had no verdict, so the primary label is `security_passed_partial_preservation`. With
  60 s (supplementary, post hoc) the same candidate is `bounded_verified`. Labels therefore depend on the budget, and
  the budget is part of the stated bounds.
* **Vacuous regression properties.** A regression property whose only sequence repeats the step that a correct fix
  blocks (the idempotency of `claim()` after a single-use fix: the second claim can no longer succeed) is vacuous
  on the patched contract and stays INCOMPLETE. The verifier does not discharge it through the permitted
  differences, so such a correct repair is at best `security_passed_partial_preservation` (Airdrop). The same
  vacuity appears in the StagedEscrow and CheckInRegistry records, whose labels are decided by other obligations.
* **Reviews.** Established requirements and the regression tests come from the fixture author's reviews and tests,
  not from an independent party. Unreviewed alternatives are reported, never decisive. No independent blinded
  evaluator took part in this build: every candidate is `insufficient_reviews` (unresolved). The two-evaluator
  package, the adjudication form and the scoring are ready, but there is no human correctness result.
* **Research mode.** Research-only verification uses an unreviewed requirement: its outcome is provisional and
  never a correct repair. The CheckInRegistry research case shows that the hypothesis itself can be wrong.
* **Real SLM: NOT EXECUTED.** No Ollama server or user-selected model is available in this environment. The loop
  integration with the verifier is demonstrated with scripted proposals only, and no SLM repair metric exists.
* **External baselines: none.** The batch manifest and the protocol accept external patches (`external:<tool>`
  provenance), but no external baseline was run or scored (Phase 6).
* **Cost.** A verification takes minutes per candidate on these small fixtures (see the reproducibility runtimes),
  dominated by the symbolic relational check and the property re-verification. Larger contracts need a lower depth
  (`--relational-depth`), a higher cap with more time, or the concrete vectors only (which can never yield a full
  relational PASS).

## 9. Files changed relative to Phase 4.1

Phase 5 finalization (relative to the interim Phase 5):

* `verification/relational.py`: `Enumeration`, `enumerate_sequences`, `decide_symbolic`, `judge_concrete_run`,
  `model_coverage`;
* `verification/verifier.py`: `relational_obligations`, `model_coverage_obligation`, `decide_differential`,
  `judge_original_tests`, `judge_regression_tests`, `baseline_filter`, and the options `relational_max_sequences`
  and `test_timeout_s`;
* `verification/classify.py`: `assessment` (the separate verdict fields);
* `verification/protocol.py`: separate evaluator forms, `adjudication`, `adjudication_form`, the three-part `score`;
* `verification/properties.py`: Halmos exit codes and timeouts per sequence;
* `verification/cli.py`: `verify-batch`, `verify-adjudication-form`, `--evaluators`, `--relational-max-sequences`,
  `--test-timeout`;
* `repair/loop.py`: records `acceptance` and `verified_correct_repair` per attempt (the generator is unchanged).

Phase 5 overall:

* New:
  * `src/patchwarden/verification/`: `obligations`, `classify`, `properties`, `permitted`, `relational`, `sources`,
    `feedback`, `protocol`, `verifier`, `cli`;
  * `examples/phase5/`: cases, reviews, a StagedEscrow regression test, the loop-demo proposals;
  * `scripts/phase5_demo.py`, `scripts/phase5_archive.py`, `scripts/phase5_fill_docs.py`,
    `scripts/phase5_docs_template.md`;
  * tests `tests/unit/test_phase5_*.py`, `tests/unit/test_phase5f_*.py` and
    `tests/integration/test_phase5_verification.py`;
  * `results/phase5/`.
* Changed:
  * `repair/loop.py`: the optional independent verifier, Phase 5 labels per attempt and `final_classification`,
    verifier feedback;
  * `repair/cli.py`: the `verify*` commands and `run --verify`;
  * `docs/RESULT_SCHEMAS.md`, `README.md`.
* Unchanged:
  * the patch generator (`repair/patch.py`), the Ollama client and model selection;
  * every rules-hashed package;
  * `patchwarden.toml`;
  * all earlier `results/phase*`.
