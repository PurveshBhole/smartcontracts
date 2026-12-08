# patchwarden Phase 4.1 — repair validation hardening and real Ollama testing

Phase 4.1 continues the Phase 4 repair subsystem without changing its architecture. All Phase 1–4 modules,
tests and frozen artifacts are preserved. The detection rules are unchanged (rules hash `f0acc0e40298cddf`, as
recorded at the Phase 3.1 freeze), and every new module lives in `src/patchwarden/repair/`.

**What Phase 4.1 does not claim.** Every repair outcome stays **provisional**. Behaviour probes are concrete,
differential evidence on a few inputs, not functional equivalence (Phase 5). No cloud model is used, no model is
trained, and no model is ever selected, downloaded or substituted by patchwarden.

**At a glance** (every number is from `results/phase4_1/`):

* **Scripted demonstration** (pre-written proposals, NOT model output; every Phase 4.1 stage): 8/10 cases provisionally repaired, 2 refused as required:
  * **missing-access-control**: provisionally_repaired (attempts: 1=provisionally_validated)
  * **disabling-patch-rejected**: provisionally_repaired (attempts: 1=rejected@regression_tests, 2=provisionally_validated)
  * **disabling-patch-no-tests**: provisionally_repaired (attempts: 1=rejected@behaviour_preservation, 2=provisionally_validated)
  * **unrelated-revert**: provisionally_repaired (attempts: 1=rejected@functionality, 2=provisionally_validated)
  * **misplaced-guard-no-tests**: provisionally_repaired (attempts: 1=rejected@behaviour_preservation, 2=provisionally_validated)
  * **incorrect-accounting**: provisionally_repaired (attempts: 1=provisionally_validated)
  * **arithmetic-wraparound**: provisionally_repaired (attempts: 1=provisionally_validated)
  * **multi-transaction-state**: provisionally_repaired (attempts: 1=provisionally_validated)
  * **invalid-inferred-property**: refused (default); research mode (provisional): not_repaired
  * **rejected-requirement**: refused (default); research mode also refused: the requirement was reviewed and rejected (the behaviour is intended); there is nothing to repair
* **Localization** (heuristic, 14 confirmed violations on 8 fixtures with diff-derived annotations): static top-1/top-3 function 57%/71%; counterexample top-1/top-3 function 93%/100%; combined top-1/top-3 function 100%/100%
* **Real Ollama model: NOT EXECUTED.** No model was selected: --model is required and patchwarden never picks one; the Ollama server at http://127.0.0.1:11434 is not reachable either.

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

**Real-SLM evaluation: NOT EXECUTED.** Reason: no model was selected: --model is required and patchwarden never picks one; the Ollama server at http://127.0.0.1:11434 is not reachable either.

* Server check (2026-11-04T19:29:16Z): http://127.0.0.1:11434 reachable = False; error: cannot reach the Ollama server at http://127.0.0.1:11434: [Errno 111] Connection refused.
* No Ollama binary or server exists in the build environment, and no model was selected by the user. Downloading the Ollama runtime was not attempted again: an earlier attempt was blocked by the environment's permission policy.
* Consequently **no real-SLM repair-success metric exists**. The scripted demonstration (`results/phase4_1/scripted_demo/`) uses pre-written proposals and is never counted as SLM output, and the mock-server tests exercise plumbing only.

How to execute it (on a machine with Ollama and an installed model you choose):

```bash
python scripts/phase41_real_ollama.py --model <installed-model> --base-url http://127.0.0.1:11434 --ablation
```

For each defect family (access control, accounting, arithmetic, multi-transaction state), the driver records under `results/phase4_1/real_ollama/`:

* the exact model name, digest, details and options;
* every prompt and raw response, and every structured-output and transport attempt;
* runtimes, tokens, patches and every validation stage.

It writes `summary.json` with metrics computed only from those real runs. With `--ablation` it also runs the five localization configurations under identical conditions. Without the server or the named model it records NOT EXECUTED and does nothing else. The integration test `test_real_ollama_model_produces_validated_candidates` runs when `patchwarden_OLLAMA_TEST_MODEL` names an installed model.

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

Per confirmed violation (every confirmed violation of every fixture):

| mode | n | top-1 function | top-3 function | top-1 statement | top-3 statement |
| --- | --- | --- | --- | --- | --- |
| static | 14 | 8/14 (57%) | 10/14 (71%) | 8/14 (57%) | 8/14 (57%) |
| counterexample | 14 | 13/14 (93%) | 14/14 (100%) | 7/14 (50%) | 7/14 (50%) |
| combined | 14 | 14/14 (100%) | 14/14 (100%) | 8/14 (57%) | 8/14 (57%) |

Per fixture (its first confirmed violation, so every fixture weighs the same):

| mode | fixtures | top-1 function | top-3 function | top-1 statement | top-3 statement |
| --- | --- | --- | --- | --- | --- |
| static | 8 | 62% | 75% | 62% | 62% |
| counterexample | 8 | 100% | 100% | 62% | 62% |
| combined | 8 | 100% | 100% | 62% | 62% |

| fixture | annotated lines | status | violations (template: static / counterexample / combined top-1 function, top-1 statement) |
| --- | --- | --- | --- |
| airdrop-vulnerable | [15] | evaluated | single_use: ✓✓ / ✓✓ / ✓✓ |
| counter-overflow-vulnerable | [15] | evaluated | no_wraparound: ✓✓ / ✓✓ / ✓✓ |
| escrow-stages-vulnerable | [37] | no_confirmed_violation | - |
| ledger-vault-vulnerable | [27] | evaluated | no_wraparound: ✗✗ / ✓✗ / ✓✗; transfer_conservation: ✗✗ / ✓✗ / ✓✗ |
| operator-wallet-vulnerable | [32] | evaluated | account_isolation: ✗✗ / ✓✗ / ✓✗; ether_outflow_bounded: ✗✗ / ✓✗ / ✓✗ |
| owned-vault-vulnerable | [22] | evaluated | authority_integrity: ✓✓ / ✓✓ / ✓✓; authority_integrity: ✓✓ / ✗✗ / ✓✓ |
| role-delegation-vulnerable | [23] | evaluated | authority_integrity: ✓✓ / ✓✓ / ✓✓; single_use: ✓✓ / ✓✓ / ✓✓ |
| shared-wallet-vulnerable | [29] | evaluated | account_isolation: ✗✗ / ✓✗ / ✓✗; ether_outflow_bounded: ✗✗ / ✓✗ / ✓✗ |
| staged-escrow-vulnerable | [21] | evaluated | terminal_absorbing: ✓✓ / ✓✓ / ✓✓; step_transitions: ✓✓ / ✓✓ / ✓✓ |
| token-ledger-vulnerable | [22] | no_confirmed_violation | - |

`combined_rerank` (SLM reranking) and the model-based comparison of no localization, static, counterexample, combined and combined-with-reranking repair: **NOT EXECUTED** (no user-selected model; see Task 5). The harness for that comparison is `scripts/phase41_real_ollama.py --ablation`, which runs every configuration with the same generator object, seed, attempt limit, inference deadline and validation, and never puts a reference patch in a prompt.

Statement level for an insertion is scored against the vulnerable line *after* the insertion gap, which can be a block opener (e.g. `unchecked {` in LedgerVault) rather than the statement the localizer focuses on: statement-level numbers for insertions are conservative.

## 7. Task 7 — tests, demonstrations, archive

### Scripted demonstration (pre-written proposals, NOT model output)

`results/phase4_1/scripted_demo/` (`examples/phase4_1/demo_cases.json`; Phase 4 cases plus `unrelated-revert` and `misplaced-guard-no-tests`), validated with every Phase 4.1 stage:

| case | outcome | per attempt: status @ failed stage (replay outcome; behaviour) |
| --- | --- | --- |
| missing-access-control | provisionally_repaired | 1: provisionally_validated (PREVENTED_BY_CHECK; PASS) |
| disabling-patch-rejected | provisionally_repaired | 1: rejected @ regression_tests (PREVENTED_BY_CHECK; SKIPPED); 2: provisionally_validated (PREVENTED_BY_CHECK; PASS) |
| disabling-patch-no-tests | provisionally_repaired | 1: rejected @ behaviour_preservation (PREVENTED_BY_CHECK; FAIL); 2: provisionally_validated (PREVENTED_BY_CHECK; PASS) |
| unrelated-revert | provisionally_repaired | 1: rejected @ functionality (UNEXPECTED_REVERT; UNKNOWN); 2: provisionally_validated (PREVENTED_BY_CHECK; PASS) |
| misplaced-guard-no-tests | provisionally_repaired | 1: rejected @ behaviour_preservation (PREVENTED_BY_CHECK; FAIL); 2: provisionally_validated (PREVENTED_BY_CHECK; PASS) |
| incorrect-accounting | provisionally_repaired | 1: provisionally_validated (PREVENTED_BY_CHECK; PASS) |
| arithmetic-wraparound | provisionally_repaired | 1: provisionally_validated (PREVENTED_BY_CHECK; PASS) |
| multi-transaction-state | provisionally_repaired | 1: provisionally_validated (PREVENTED_BY_CHECK; PASS) |
| invalid-inferred-property | refused (default); research mode (provisional): not_repaired | 1: rejected @ regression_tests (PREVENTED_BY_CHECK; SKIPPED) |
| rejected-requirement | refused (default); research mode also refused: the requirement was reviewed and rejected (the behaviour is intended); there is nothing to repair | - |

### Test runs and archive

* Full suite (`pytest -q -rs`, `results/phase4_1/pytest_full_run.log`): **398 passed, 1 skipped in 776.12s (0:12:56)**.
  * SKIPPED [1] tests/integration/test_phase4_repair.py:90: no real Ollama server/model configured (set patchwarden_OLLAMA_TEST_MODEL to an installed model, and patchwarden_OLLAMA_URL if not local): the real-model integration is UNTESTED in this run
* Archive: `python scripts/phase41_archive.py build`, then `verify <empty dir>` (extracts the archive and checks every member's CRC; that every `results/` member of `patchwarden-phase4.zip` and `patchwarden-phase3_1.zip` is byte-identical; the rules hash of the archive source and of the frozen Phase 3.1 copy against the freeze record; and runs the unit, Phase 4 and Phase 4.1 unit tests from the copy), and `check`. The verification record, with the archive's sha256, is `results/phase4_1/zip_verification.json`. It is written after the build, so it is not inside the archive.

## 8. Remaining limitations

* **No real-SLM result.** Without a reachable Ollama server and a user-selected model, every model-dependent
  measurement is NOT EXECUTED:
  * real repairs per defect family;
  * SLM reranking;
  * the five-way localization comparison with a model.

  The implementation is in place and tested against a mock server.
* **Behaviour probes are concrete and few.** They comprise:
  * single deployer calls with benign arguments and boundary values;
  * hand-offs through variables that guard another function;
  * the property's own sequence with substituted callers and boundary inputs.

  They do not explore arbitrary multi-actor flows, struct/array parameters (reported unsupported), nested-mapping
  storage, or tokens held in other contracts. A PASS is not functional equivalence (Phase 5).
* **Legitimacy is not specified.** Authorized principals are:
  * the deployer, for single-call and hand-off probes;
  * for witness variants, callers the property itself excludes through a caller assumption (the owner, or the
    account itself). Variants excluded only by the adversary model (`caller != DEPLOYER`), by an argument or by the
    environment are not judged.

  Only a block by the patch's own check counts as a FAIL; any other difference is UNKNOWN for a human to judge.
  Some correct patches may therefore end inconclusive, and some narrowing outside the probes goes unseen.
* **Revert attribution is heuristic.** It uses revert messages, custom-error selectors, panic codes, call reach and a
  scan for message-less checks. An empty revert on a path with pre-existing message-less checks is reported as
  ambiguous (UNEXPECTED_REVERT), and modifier bodies are found by a regex.
* **The localization evaluation is small and self-authored.** It covers 10 development fixture pairs with one seeded
  defect each (with no confirmed violation in blind discovery, hence nothing to localize: escrow-stages-vulnerable, token-ledger-vulnerable), so the numbers are descriptive. Annotations are mechanical diff locations; for insertions,
  statement-level hits are scored against the line after the gap.
* **The inference deadline is wall-clock and absolute.** Validation time between attempts also consumes it, so a
  long validation leaves less time for later model requests. This is by design, and is recorded per run.
* **Unchanged from Phase 4:** symbolic re-checks are bounded, regression tests are only as good as the task
  supplies, and all outcomes are provisional.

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
