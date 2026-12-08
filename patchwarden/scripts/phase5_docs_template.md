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

<!--GLANCE-->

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

<!--PERMITTED-->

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

<!--LOOP-->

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

<!--PROTOCOL-->

## 7. Task 7 — fixtures, demonstrations and tests

Fixtures are the locally controlled vulnerable/corrected contracts of `examples/phase2`. The candidates
(`examples/phase5/cases.json`) are pre-written, NOT model output. The reference corrected twins test the verifier
and are never given to a generator.

<!--DEMO-->

### Reproducibility (Task 7)

<!--REPRO-->

<!--TESTS-->

## 8. Remaining limitations

<!--LIMITS-->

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
