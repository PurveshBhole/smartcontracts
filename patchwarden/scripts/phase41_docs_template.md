# patchwarden Phase 4.1 — repair validation hardening and real Ollama testing

Phase 4.1 continues the Phase 4 repair subsystem without changing its architecture. All Phase 1–4 modules,
tests and frozen artifacts are preserved. The detection rules are unchanged (rules hash `f0acc0e40298cddf`, as
recorded at the Phase 3.1 freeze), and every new module lives in `src/patchwarden/repair/`.

**What Phase 4.1 does not claim.** Every repair outcome stays **provisional**. Behaviour probes are concrete,
differential evidence on a few inputs, not functional equivalence (Phase 5). No cloud model is used, no model is
trained, and no model is ever selected, downloaded or substituted by patchwarden.

**At a glance** (every number is from `results/phase4_1/`):

<!--GLANCE-->

## 1. Task 1 — patch-validation replay mode (`repair/patch_replay.py`)

**The weakness.** Phase 4 read the evidence of the *confirmation* replay (`replay/foundry_replay.py`), whose
Foundry test ends with `assertTrue(violated)`. On a repaired contract that test fails by design, so the validator
could not require the test to pass. It accepted "not reproduced" once the evidence was fresh and matched the
witness, without checking three things:

* whether the witness inputs still satisfied the property's assumptions;
* whether the harness itself had failed;
* why a step reverted.

An unrelated revert, a harness failure after the evidence was written, or a witness that no longer satisfies the
assumptions all counted as mitigation.

**The fix.** A separate harness, `AegisPatchValidation`, is rendered from the same plan: the same deployment,
inputs, calldata, environment schedule and observations. It **never asserts the outcome**. Each case writes its
own `aegis-out/<case>.json` with a fresh run token, the case name, per-step success and revert data, the assumption
flags, the property value, optional storage/ETH snapshots and `completed: true`. A failing patch-validation test
therefore always means the harness failed, never that the vulnerability was fixed. The confirmation replay is
unchanged (it is in the rules-hashed `replay/` package).

| outcome | stage | meaning |
| --- | --- | --- |
| `VIOLATION_PERSISTS` | FAIL | fresh, matching evidence; the property is violated after the original witness |
| `PREVENTED_BY_CHECK` | PASS | the property holds; the first newly reverting step was stopped by a check the patch introduced or modified; later reverts are its consequences |
| `NO_VIOLATION` | PASS | every step succeeds, the post-assumptions hold and the property holds: the patch changed the effect |
| `UNEXPECTED_REVERT` | UNKNOWN | the property holds only because a step reverts for a reason not attributable to the patch (not counted as mitigation) |
| `HARNESS_FAILURE` | UNKNOWN | forge timed out, exited non-zero, or the harness test did not pass (e.g. the patched constructor reverts) |
| `EVIDENCE_INVALID` | UNKNOWN | the witness does not match the plan; the evidence is missing, stale, from another run, incomplete or structurally different from the witness; or the witness no longer satisfies the property's assumptions |

**Revert attribution** (`attribute_revert`) decodes the revert data: empty, `Error(string)`, `Panic(uint256)` or a
custom error. A revert is attributed to the patch only in these cases:

* its message does not occur anywhere in the original contract;
* the patch added or modified a check with that message in a function on the step's internal call path (call
  reach from the original Slither facts);
* it is a custom error the patch raises;
* it is `Panic(0x01)` from an assert the patch added, or `Panic(0x11/0x12)` where the patch removed `unchecked`;
* it is a message-less revert, the patch added a check on the call path, and the original path (its functions and
  their modifiers) had no message-less check that could explain it.

A step that already reverted in the confirmed replay on the original contract is not attributed.

Regression tests reproducing the original weakness: `tests/unit/test_phase41_patch_validation.py`
(`test_regression_*`, against the Phase 4 rule kept in the test). Real-tool outcomes on OwnedVault:
`tests/integration/test_phase41_validation.py`.

| patch on OwnedVault | replay stage |
| --- | --- |
| none (original) | FAIL `VIOLATION_PERSISTS` |
| `require(msg.sender == owner, "not owner")` in `proposeOwner` | PASS `PREVENTED_BY_CHECK` |
| `require(msg.sender == owner)` (no message) | PASS `PREVENTED_BY_CHECK` (silent-check rule) |
| `pendingOwner = address(0)` | UNKNOWN `UNEXPECTED_REVERT` (the pre-existing `"not proposed"` check) |
| constructor reverts | UNKNOWN `HARNESS_FAILURE` (`setUp failed: patchwarden: target deployment failed`) |

## 2. Task 2 — regression-test judging (`validate.judge_test_run`)

`_tests()` now delegates to a pure judge. **PASS** requires all of the following:

* no process timeout;
* forge exit code 0;
* parseable results;
* every expected test (every `test*`/`invariant*` function declared in the task's test files, with comments
  ignored) reported exactly once with status `Success`;
* no unexplained result (e.g. a failing `setUp()`, or a test absent from the files).

A parsed successful test never overrides a failed process. **FAIL** means a test ran and failed, or the test
files do not compile against the patched contract. Everything else is **UNKNOWN**:

* a timeout, even with partial successes;
* unparseable output;
* a non-zero exit with no failing test;
* missing, skipped, duplicated or unexplained results.

Negative tests cover each case (`test_tests_*`).

## 3. Task 3 — one absolute inference deadline (`llm/ollama.InferenceDeadline`)

A run creates one deadline at its start (`start + inference_s`, monotonic clock, never extended). It is shared by:

* SLM reranking (`make_reranker(..., deadline=)`);
* patch generation (`OllamaPatchGenerator.deadline`);
* structured-output retries (`chat_structured`);
* transport retries and backoff sleeps (`OllamaClient._request`).

Its rules:

* each request's socket timeout is capped at the time left;
* no request, retry or structured-output attempt starts after the deadline;
* a request in flight is cut at it;
* a retry is refused if its backoff would reach it.

The generator then reports `budget_exhausted`, and the loop records the attempt as `stopped_by_inference_deadline`
and stops (`stop_reason: inference deadline reached`), keeping the attempts made so far.

Actual model and retry costs are recorded per run in `repair_result.json → inference`:

* the deadline with its events;
* model wall time;
* rerank, generation and total usage: chat calls, tokens, server and client time, transport attempts and retries,
  timeouts, deadline cuts and refusals, backoff time, and structured retries.

Failed calls are recorded too: an error carries its `ChatRecord`. Scripted generators make no model request and
are not stopped by the deadline. Tests: `tests/unit/test_phase41_inference_deadline.py`. They use a fake clock and
transport, and real-time loop runs whose 60 s request timeout is cut by a 1 s deadline.

## 4. Task 4 — liveness versus behavioural preservation (`repair/behaviour.py`)

The `functionality` stage is kept and is labelled **function liveness** (`details.obligation`). It checks only
that some caller can still complete each previously live function in the bounded symbolic model.

The new `behaviour_preservation` stage runs **differential concrete probes**. They use the patch-validation
harness on the original and on the patched contract, from the same deployment. The original side is cached per
task.

| obligation | probes | FAIL | UNKNOWN |
| --- | --- | --- | --- |
| `authorized_calls` | each public state-changing function called once by the deployer with benign arguments; authorized hand-offs: the deployer calls `f(X)` where `f` writes a variable that guards `g`, then `X` calls `g` | a call that succeeded before is blocked by a check the **patch** introduced | blocked for another reason |
| `parameter_ranges` | the same calls with boundary values (0, max, min; false) | — | a value the original accepted is rejected (the valid range is not specified: flagged) |
| `state_updates` | probes that succeed on both sides: storage words of the original's variables (value slots; mapping entries for the principals) and property observations | — | they differ, or the layout changed (unsupported) |
| `asset_consistency` | ETH balances (target, deployer, principals) and balance-like mapping entries | — | they differ |
| `witness_variants` | the property's own sequence with the caller replaced by each principal and numeric inputs at boundaries, judged **on the original by the property, assumption by assumption** | an *authorized* variant (out of scope only through a caller assumption: the caller is the owner, the pending owner or the account itself) that succeeded before is blocked by the patch's own check | an authorized variant behaves differently for another reason; violating variants are expected to change; variants excluded only by the adversary model (`caller != DEPLOYER`: the deployer is trusted, not authorized), by an argument or environment assumption, or permitted in scope, are reported, not judged |

**A development finding, fixed before the final runs.** The first version treated *every* variant outside the
property's assumptions as legitimate. On the shared wallet, the account-isolation property excludes the deployer as
an attacker (`caller != DEPLOYER`), so "the deployer calls `withdrawFor(victim, x)`" was out of scope and had to be
preserved. That is exactly what the intended requirement forbids, so the correct guard was flagged and the case was
inconclusive. The harness now records every assumption separately, and only variants excluded through a *caller*
assumption count as authorized. The rule is covered by
`test_regression_deployer_excluded_only_by_the_adversary_model_is_not_judged`. With real tools on the shared
wallet:

* the correct guard PASSes: the account holder's own `withdrawFor` still succeeds, and the four deployer variants
  are not judged;
* `revert("withdrawFor disabled")` FAILs `witness_variants`, because the account holder can no longer withdraw.

How the stage status is set:

* FAIL if an obligation fails;
* UNKNOWN if an obligation found an unjudged difference (the candidate is then inconclusive);
* PASS if every checked obligation passed;
* SKIPPED if nothing could be checked.

Unsupported obligations are marked UNKNOWN (`unsupported: true`) and listed, but do not by themselves block.
Real-tool results on OwnedVault:

| patch | behaviour_preservation |
| --- | --- |
| owner guard in `proposeOwner` | PASS (5/5 obligations) |
| `revert("ownership proposals are disabled")` | FAIL `authorized_calls`: the owner's `proposeOwner` is blocked by the patch's own revert |
| owner guard misplaced in `acceptOwnership` | FAIL `authorized_calls`: the hand-off (owner proposes X, X accepts) is blocked; the replay, liveness and symbolic stages all pass this patch |
| `pendingOwner = address(0)` | UNKNOWN: hand-off broken without a check of its own, and storage differs |

## 5. Task 5 — real Ollama integration

<!--REALSLM-->

## 6. Task 6 — localization evaluation (`repair/loceval.py`)

**Independent annotations.** For each of the 10 vulnerable/corrected fixture pairs in `examples/phase2`, the
fault location is derived **mechanically from the code diff** of the two files (comments and whitespace ignored):

* the vulnerable lines the corrected twin replaces or deletes;
* for an insertion, the vulnerable line before which code is inserted.

The annotations do not depend on the localizer, its scores, the Phase 4 labels or a model, and they are read only
after localization, to score it (`results/phase4_1/localization/fault_annotations.json`).

**Procedure.** Blind discovery runs on each vulnerable fixture. Every replay-confirmed violation is localized
with the heuristic `static`, `counterexample` and `combined` modes. Accuracy is scored at function level (the
candidate's function region contains an annotated line) and at statement level (its focus lines contain one).

<!--LOCEVAL-->

## 7. Task 7 — tests, demonstrations, archive

<!--TESTS-->

## 8. Remaining limitations

<!--LIMITS-->

## 9. Files changed relative to Phase 4

* New:
  * `src/patchwarden/repair/patch_replay.py`, `behaviour.py`, `loceval.py`;
  * `scripts/phase41_*.py`;
  * `examples/phase4_1/`;
  * tests `tests/unit/test_phase41_{patch_validation,inference_deadline,behaviour,loceval}.py` and
    `tests/integration/test_phase41_validation.py`;
  * the shared fixture `tests/integration/conftest.py`;
  * `results/phase4_1/`.
* Changed:
  * `repair/validate.py`: the replay stage, `judge_test_run`, `behaviour_preservation`, liveness labelling and
    feedback;
  * `repair/loop.py`: the deadline, cost records, the original facts passed to the validator, and the
    `_make_reranker` factory adapter;
  * `repair/llm/ollama.py`: `InferenceDeadline`, `InferenceBudgetExhausted`, and records attached to errors;
  * `repair/patch.py`: deadline-aware generator and reranker;
  * `repair/cli.py` and `scripts/phase4_ablation_smoke.py`: deadline-aware reranker factories;
  * `tests/integration/test_phase4_repair.py`: its fixture moved to the conftest;
  * `docs/RESULT_SCHEMAS.md`, `README.md`.
* Unchanged: every rules-hashed package (`analysis/`, `properties/`, `symbolic/`, `replay/`,
  `discovery/{infer,prioritize,conclude,run}.py`), `patchwarden.toml`, and all `results/phase*` directories of
  earlier phases.
