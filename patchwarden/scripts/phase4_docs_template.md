# patchwarden Phase 4 — Ollama-based neuro-symbolic fault localization and automated patch generation

Phase 4 adds a modular repair subsystem (`src/patchwarden/repair/`). It repairs a **replay-confirmed violation of
an established requirement**:

1. it localizes the likely root cause from the counterexample, static facts and the Semantic Dependency
   Graph;
2. it asks a **user-selected small language model on an Ollama server** for a minimal, structured,
   root-cause-oriented patch;
3. it applies the patch only inside an isolated workspace;
4. it validates the patch in stages and feeds every failure back to the model, within bounded budgets.

All Phase 1–3.1 code, tests, detection rules (rules hash `f0acc0e40298cddf`, unchanged) and frozen Phase 3.1
artifacts are preserved. The `repair` command group is an addition, and `patchwarden.toml` is not modified.

**What Phase 4 does not claim.** Every repair outcome is **provisional**. Compilation, counterexample replay,
bounded symbolic re-checks and tests are evidence, not a proof that a repair is correct or behaviour-preserving.
Independent verification and behavioural-preservation proofs belong to Phase 5. No cloud model is used, no model
is trained or fine-tuned, and no model is ever selected or downloaded silently.

RESULTS_PLACEHOLDER

## 1. Architecture

```
discovery.json (blind run, with requirement reviews)
      │
      ▼
repair task ── eligibility (Task 6) ──► refused / research-only
      │   (source + exact compiler, requirement + validation evidence, complete witness,
      │    Foundry/Anvil replay with observed pre/post state, covers, related properties)
      ▼
FaultLocalizer (Task 2) ── ranked, anchored candidates (heuristic) ── [optional SLM reranking]
      │
      ▼
PatchGenerator (Task 3) ── OllamaPatchGenerator (selected model, JSON-schema output, Pydantic)
      │                      ScriptedPatchGenerator (tests and deterministic demos; not a model)
      ▼
apply (Task 4) ── allowed files/regions, exact original text, policy ──► isolated workspace
      │
      ▼
Validator (Task 4) ── compile · interface · counterexample replay · regression tests ·
      │                symbolic re-check · functionality (reachability) · related properties
      ▼
RepairLoop (Task 5) ── structured feedback, duplicates, budgets, best candidate ──► repair_result.json
```

| module | role |
| --- | --- |
| `repair/llm/ollama.py` | standard-library Ollama client: `/api/version`, `/api/tags`, `/api/show`, `/api/chat` (non-streaming, JSON-schema `format`), retries, timeouts, chat records |
| `repair/llm/settings.py` | settings file (base URL, saved default model, inference options per model) |
| `repair/llm/select.py` | explicit model establishment (flag, explicit saved default, or interactive choice) |
| `repair/task.py` | repair tasks from discovery records; eligibility |
| `repair/localize.py` | `FaultLocalizer`: counterexample-guided backward slicing, candidates, modes |
| `repair/patch.py` | `PatchProposal` schema, prompt, `PatchGenerator`, `OllamaPatchGenerator`, `ScriptedPatchGenerator`, SLM reranker |
| `repair/apply.py` | anchored application, policy, diff, normalized hash |
| `repair/workspace.py` | synthetic, label-free task directories for analysing any source text |
| `repair/validate.py` | staged validation |
| `repair/loop.py` | bounded repair loop and artifacts |
| `repair/ablation.py` | localization ablation runner |
| `repair/demo.py` | demonstrations (`examples/phase4/demo_cases.json`) |
| `repair/cli.py` | `patchwarden repair …` |

The Ollama client knows nothing about repair; prompts and schemas come from the caller.

## 2. Task 1 — Ollama integration and model selection

* **Server.** The base URL defaults to `http://127.0.0.1:11434`, set by `--base-url` or the settings file.
  Connectivity is checked (`GET /api/version`) before a model is established. Environment HTTP proxies are
  bypassed by default, because an Ollama server is a local or LAN service (`use_env_proxy = true` restores
  them).
* **Models.** `GET /api/tags` lists the installed models with name, digest, size, parameter size and
  quantization. `POST /api/show` records the details and capabilities of the selected model, its context length
  and a hash of its template.
* **Selection: never silent, never a download.** A model is established before any patch generation in one of
  three ways:
  * `--model TAG` (exact installed tag; an untagged name also matches `name:latest`);
  * `--model default` (an explicit request for the default saved by `repair configure`);
  * an interactive numbered choice from the installed models, available only when a terminal is attached.
  A non-interactive run without `--model` is an error, and so is an unknown tag. The client implements no
  pull/create/delete endpoint, so it cannot change what is installed.
* **Inference options** (globally and per model): `temperature`, `num_ctx` (context length), `seed` (sent on
  every request; deterministic where the model/runtime supports it), `num_predict` (output token limit),
  `top_p`, `top_k`, `timeout_s` (inference timeout) and `keep_alive`.
* **Structured responses.** `POST /api/chat` is called with `stream: false` and `format` set to the JSON schema
  of the expected object (`$ref`s inlined, string lengths bounded). Pydantic validates the reply. An invalid
  reply is retried up to `structured_retries` times, and each retry tells the model what was wrong.
* **Retries.** Transient failures are retried with exponential backoff: connection refused or reset, HTTP 5xx,
  and a malformed JSON body. HTTP 4xx and model-not-found errors are not retried. Inference timeouts are not
  retried by default, because a retry doubles the cost of a slow model.
* **Records** (`patchwarden.llm_chat_record/1`, one per chat call): the exact model name and digest, the base URL,
  the options sent, a hash of the schema and of the messages, every transport attempt, `done_reason`, token
  counts (prompt/output), server-side durations and the wall time. The established model is recorded as
  `patchwarden.llm_selection/1`.

### Connecting a custom Ollama model

1. Run an Ollama server you control (`ollama serve`; for a LAN server, start it with
   `OLLAMA_HOST=0.0.0.0:11434` and keep it on a trusted network).
2. Install the model on that server yourself. Either pull a published tag (`ollama pull qwen2.5-coder:7b`), or
   build your own from a local GGUF file with a Modelfile:
   ```
   FROM ./my-solidity-slm.Q4_K_M.gguf
   PARAMETER num_ctx 16384
   ```
   and `ollama create my-solidity-slm:1 -f Modelfile`. patchwarden never downloads or creates models.
3. Point patchwarden at the server and check it:
   ```bash
   patchwarden repair configure --base-url http://192.168.1.20:11434
   patchwarden repair status
   patchwarden repair models
   ```
4. Optionally save it as the default and tune it. The options are applied to that model only:
   ```bash
   patchwarden repair configure --default-model my-solidity-slm:1
   patchwarden repair configure --for-model my-solidity-slm:1 --num-ctx 16384 --temperature 0.1 --num-predict 2048 --timeout 900
   ```
5. Run with it explicitly. `--model default` uses the saved default; omitting `--model` in a terminal asks you
   to choose:
   ```bash
   patchwarden repair run --task repair_task.json --provider ollama --model my-solidity-slm:1 --non-interactive
   ```

The model needs to follow a JSON schema (Ollama structured outputs, server ≥ 0.5) and to fit the prompt in its
context: the prompt holds the whole contract, typically 2–6 k tokens for the examples. Code-specialised
instruction models such as `qwen2.5-coder` are suitable. Smaller models fail more often; failures are recorded
and fed back, never hidden.

Settings live in their own TOML file. The path is `--settings`, otherwise `$patchwarden_REPAIR_CONFIG`, otherwise
`~/.config/patchwarden/repair.toml`. See `examples/phase4/repair.toml`.

## 3. Task 2 — neuro-symbolic fault localization

`FaultLocalizer` uses only blind evidence:

* the violated requirement (the property spec: template and parameters);
* the complete witness (ordered transactions with callers, arguments and values);
* the observed state change from the independent Anvil replay;
* Slither facts: per-function storage write effects with value provenance (`param:x`, `storage:y`,
  `msg.sender`, …), read-modify-write operators, `unchecked` flags, authorization predicates, guard comparisons
  and internal calls;
* the Semantic Dependency Graph (`enables`, `data_flow` and `guarded_by` edges).

Benchmark labels, ground truth and reference fixes are never read. The task contains none of them, and the
synthetic analysis workspace has no ground-truth file.

**Counterexample-guided backward slicing** (mode `combined`):

1. The relevant set starts with the variables the property observes and those the replay saw change.
2. Walking the witness from the last step to the first, every write to a relevant variable in an executed
   function, including writes through internal calls and modifiers, joins the slice.
3. Its data sources join the relevant set: storage values, read-modify-write operands, and keys and values
   drawn from attacker inputs. A second backward pass catches sources that earlier steps wrote.
4. Guards of sliced functions are recorded.
5. Dependency-graph `enables` / `data_flow` edges between executed functions give the transaction
   dependencies.
6. Writers of relevant variables that the witness did not execute are included at a lower weight.

**Candidates.** There is one candidate per (function, fault class). The classes are
`missing_authorization_guard`, `incorrect_state_update`, `accounting_update`, `arithmetic_overflow` and
`missing_state_check`. Each candidate carries:

* the anchor: file, contract, function, line range, byte range and region hash;
* the focus lines and the relevant statements;
* the existing guards and the dependencies;
* the witness steps that executed it;
* the reasons, plus context (callers, callees, modifiers, storage reads and writes);
* a score, together with the feature values behind it.

The score uses hand-set weights (`WEIGHTS` in `localize.py`, set on development examples):

| feature | weight |
| --- | --- |
| template match | 0.25 |
| no guard | 0.20 |
| attacker-controlled value | 0.15 |
| executed by the witness | 0.15 |
| sibling functions guarded (inconsistent guarding) | 0.10 |
| enables the violating step | 0.05 |
| slice distance | 0.07 |
| step proximity | 0.03 |

**The ranking is heuristic**: the score is not a probability, and the output says so.

**Modes** (Task 9):

| mode | evidence used |
| --- | --- |
| `none` | no localization; the whole contract is editable |
| `static` | the property and static facts only, no witness |
| `counterexample` | the functions the witness executed, later steps first, and their direct writes of variables observed changing; no static slicing or dependency graph |
| `combined` | all of the above |
| `combined_rerank` | `combined`, then the selected SLM orders the candidates (structured output) and the final order is 0.5 × heuristic + 0.5 × model rank; both are recorded |

The allowed patch locations are the function regions of the top three candidates, or the whole contract for
`none`.

## 4. Task 3 — context-aware SLM patch synthesis

`PatchProposal` (Pydantic, `extra="forbid"`) contains `requirement_id`, `summary` and 1–6 `edits`. Each edit has:

* `file`;
* `location_id` (the candidate it addresses);
* `anchor` (contract, function, and line hints);
* `original` (exact text to replace) and an optional `original_sha256`;
* `replacement`;
* a short `explanation`.

There is no full-file replacement mode. The prompt (`patchwarden.repair_prompt/1`) holds:

* the line-numbered contract and its exact solc version;
* the violated requirement and its statements;
* the counterexample, with caller roles (deployer or attacker) and arguments;
* the observed state change;
* the top three ranked regions, with their rationale, statements and dependencies;
* context: state variables, modifiers, pragma and imports, and each candidate's callers, callees and storage
  reads and writes;
* the allowed patch locations;
* the structured feedback of the last three failed attempts.

The system message asks for the smallest root-cause fix. It also forbids several changes: pragma, imports and
the interface must stay as they are, edits must stay within the allowed locations, and no function may be
made to always revert.

Free-form line numbers and explanations are recorded but never trusted.

## 5. Task 4 — patch application and preliminary validation

**Application** (`apply.py`), in an isolated workspace inside the run directory:

* the file must be allowed;
* `original_sha256`, when present, must match the original text;
* the original text is located by the code itself, exactly or else whitespace-insensitively. Only matches lying
  entirely inside an allowed region count. Ambiguous matches are resolved by the anchored function and then by
  the line hint, or rejected.
* overlapping edits are rejected.

A static policy then rejects:

* changed pragma or import directives;
* any newly introduced `selfdestruct`, `delegatecall`, `callcode`, inline assembly or `tx.origin`;
* a patch that changes no code.

Dataset files, ground truth and the original task are never written.

**Validation stages** (`validate.py`):

| stage | PASS / FAIL / UNKNOWN |
| --- | --- |
| `compile` | `forge build` with the task's exact solc version; FAIL with diagnostics |
| `interface` | every public/external function of the original still exists (Slither facts of the patched source) |
| `counterexample_replay` | the **original witness** replayed on the patched contract (Foundry). PASS only if the evidence is trustworthy and the violation is not reproduced (the reverted steps are reported). FAIL if it is reproduced. UNKNOWN otherwise. |
| `regression_tests` | the task's legitimate-functionality Foundry tests against the patched contract |
| `symbolic_recheck` | the violated property re-checked by Halmos with the same bounds. PASS on `PROVED_BOUNDED`, or on *bounded no-violation* (below). FAIL on a new counterexample, which is reported back. UNKNOWN otherwise, **never a pass**. |
| `functionality` | per-function **liveness** from the non-vacuity covers, before vs after (below). A function that could return successfully before and now provably cannot has been **disabled**: FAIL |
| `related_properties` | properties that held on the original and share a function with the edit, re-checked (bounded). A new violation is a FAIL. A complete exploration with no violation whose only gaps are vacuity covers counts as "no regression (vacuous)" and is recorded as such |

**Bounded no-violation.** After a correct access-control fix, the attacker of the property harness cannot
complete any sequence. Phase 2.1 refinement then keeps the property `UNKNOWN` (C4: effective depth 0), even
though every check is a complete-exploration PASS. Repair validation accepts that result as `PASS` with
`claim: bounded_no_violation`, recording the effective depth, when three things hold:

* refinement conditions C1 (complete coverage), C2 (only vacuity) and C3 (per-function reachability) all hold;
* nothing is violated;
* the separate `functionality` stage shows that every previously reachable function is still reachable for
  some caller.

The detection rules are unchanged, and the Phase 2.1 status is recorded next to it.

**Liveness.** A function counts as *alive* in a result if any cover shows it can return successfully:

* `function_reachable` REACHABLE on a sequence made of that function only (the property's caller
  restriction is dropped);
* `first_step_success` REACHABLE when it is the first step, or `last_step_success` REACHABLE when it is the
  last;
* `all_steps_success` or `sequence_executable` REACHABLE for any of its steps;
* in the original only: it succeeded in the replayed witness.

It counts as *disabled* only on strong evidence: `function_reachable` UNREACHABLE on a sequence made of that
function only, or `first_step_success` UNREACHABLE where it is the first step, and no remaining evidence that it
can succeed. A failed *last* or *complete* step is not evidence of disabling. After a correct single-use or
access-control fix, the repeated or unauthorized step should fail.

**Candidate status.** A candidate is `rejected` if any stage FAILs. It is `provisionally_validated` if every
required stage (compile, interface, counterexample replay, symbolic re-check, functionality) PASSes and nothing
fails or is unresolved. Otherwise it is `inconclusive`.

## 6. Task 5 — counterexample-guided repair feedback loop

Each attempt runs these steps:

1. Generate a proposal from the task, the localization and the feedback so far.
2. Apply it.
3. Detect duplicates: the normalized patched text (comments, whitespace and string-literal contents removed) is
   compared with every earlier attempt. A duplicate is recorded, not validated, and reported back as a
   duplicate with the earlier verdict.
4. Validate the patched contract.
5. Write structured feedback for the next attempt:
   * the failed obligation;
   * compiler diagnostics;
   * whether the original counterexample still reproduces, with the step outcomes;
   * the failing test names and revert reasons;
   * the new symbolic counterexample;
   * the disabled functions;
   * the attempted edits.

**Budgets:** `--max-attempts`, `--inference-budget` (total model time, which also caps the per-request
timeout), `--validation-budget` (compilation, testing and symbolic time; subprocesses are capped by a hard
budget) and `--total-budget`.

**Best candidate:** chosen by validation status, then by progress through the stages, then by the smaller
patch. It is never called verified.

**Final status:** `provisionally_repaired`, `inconclusive`, `not_repaired`, `ineligible`, `aborted` (for
example, the server became unreachable) or `error`. Every candidate, prompt, generation record, proposal,
application result, diff, patched file, validation and feedback item is kept (`attempts/NN/`).

## 7. Task 6 — property-validity safeguards

* **Default eligibility** requires the conclusion `confirmed_security_finding`. That conclusion already means
  the violation is VIOLATED, replay-CONFIRMED, and that the requirement is `independently_established` with
  explicit validation evidence (Phase 2 reviews). In addition, the violation must have been reproduced on the
  independent Anvil node.
* An automatically inferred, unreviewed property is **not sufficient**. `confirmed_violation_inferred_hypothesis`,
  `..._unresolved_hypothesis` and `..._unreviewed_user_property` are refused, unless `--research-unreviewed`
  opts in explicitly. Research-mode tasks are marked `provisional` and `research_only` in the task, in every
  prompt and in every result.
* A requirement that review **rejected** (intended behaviour) and label-derived properties are never eligible.
* Passing tests never establish correctness on their own. The final status is provisional in every case.

## 8. Task 7 — CLI and reproducibility

```bash
patchwarden repair models [--base-url URL] [--json]           # installed models
patchwarden repair status                                     # settings + connectivity
patchwarden repair configure --base-url URL --default-model TAG --for-model TAG --num-ctx N --seed N --show
patchwarden discover --task phase2-examples:owned-vault-vulnerable --reviews examples/phase4/reviews.json --output runs/
patchwarden repair task --discovery runs/<run>/discovery.json --candidate <id> \
    --tests examples/phase4/tests/OwnedVaultRegression.t.sol --output repair_task.json
patchwarden repair localize --task repair_task.json --mode combined --output localization.json
patchwarden repair run --task repair_task.json --provider ollama --model qwen2.5-coder:7b --non-interactive \
    --max-attempts 4 --inference-budget 1800 --validation-budget 2400 --total-budget 3600 --seed 0
patchwarden repair run --task repair_task.json --provider scripted --script examples/phase4/scripts/owned-vault-correct.json
patchwarden repair inspect results/repair_runs/<run>                     # run summary
patchwarden repair inspect results/repair_runs/<run> --attempt 2 --diff --feedback --prompt
patchwarden repair ablation --tasks t1.json t2.json --provider ollama --model TAG --configs none,static,counterexample,combined,combined_rerank --output abl/
patchwarden repair demo --provider scripted --output results/phase4/demo
```

Every run writes structured JSON:

* `repair_task.json`, `localization.json` and `repair_result.json`;
* per attempt: `prompt.json`, `generation.json` (with the chat records), `proposal.json`, `apply.json`,
  `patch.diff`, `patched_<file>`, `validation.json`, `feedback.json` and `attempt.json`;
* `run.log.jsonl`.

The schemas are in [`RESULT_SCHEMAS.md`](RESULT_SCHEMAS.md#phase-4-additions-see-phase4md). For reproducible
benchmark runs, use `--non-interactive` with an explicit `--model` and `--seed`. The task's source hash, the
model digest and the inference options are recorded.

DEMO_PLACEHOLDER

## 10. Task 9 — research ablation support

`patchwarden repair ablation` runs the five localization configurations on the same repair tasks. Every
configuration gets the **same generator object** (same model, digest and options), the same attempt and time
budgets, and the same validation. For each task and configuration it records:

* localization accuracy (top-1 / top-3, function and statement level), when evaluation labels are given with
  `--labels`;
* the patch compilation rate and provisional repair success;
* runtime (total, inference, validation), the patch size of the best candidate, attempts and tokens.

Labels are read only after a run, to score it; they never reach the localizer, the prompt or the model.

ABLATION_PLACEHOLDER

## 11. Tests

TESTS_PLACEHOLDER

## 12. Limitations

1. **No real SLM was exercised in this phase's runs.**
   * No Ollama server was available in the build environment, and installing the Ollama runtime there was not
     permitted.
   * The Ollama path is tested end to end against a mock Ollama server: the full client, structured output,
     retries, CLI and real validation.
   * The real-server integration test (`tests/integration/test_phase4_repair.py::test_real_ollama_model_produces_validated_candidates`)
     is skipped. **Real-model behaviour is untested.**
2. **The demonstrations use scripted proposals.** They exercise localization, application, validation, feedback
   and eligibility deterministically. They say nothing about how often an SLM proposes such patches.
3. **Validation is preliminary.**
   * Symbolic re-checks are bounded (the same bounds as discovery).
   * The `functionality` stage compares reachability within those bounds, for the harness's actors.
   * Regression tests exist only where the task provides them.
   * A patch can pass every stage and still be wrong outside the bounds or the tests.
4. **Localization is heuristic.** It ranks within the facts Slither provides. Effects through external calls,
   assembly or inheritance-heavy code are less complete, and the weights were set by hand on development
   examples.
5. **Detection-model limits carry over** (EOA-only adversary, single-caller harness). A violation that needs
   several cooperating roles cannot be confirmed, so it cannot become a repair task. The multi-role
   `escrow-stages` example stays inconclusive in discovery, as Phase 3.1 documented.
6. **Single-file targets only.** Repair supports tasks whose detector source is a single file copied into the
   task directory.
7. **The ablation is support, not a result.** The runner and its metrics are implemented and exercised. No
   comparative ablation with a real SLM was run, and no localization configuration is claimed to be better.

## 13. Files changed relative to Phase 3.1

FILES_PLACEHOLDER
