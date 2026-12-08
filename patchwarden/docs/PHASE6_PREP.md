# patchwarden Phase 6 preparation — verification hardening and fair baseline evaluation

This phase prepares a reproducible, fair comparison between patchwarden and compatible smart-contract detection and
repair baselines. It does **not** report a final comparison. The final held-out benchmark is frozen, and no tool —
patchwarden included — has been run on its fresh subsets. The controlled pilot (Part F) tests the protocol on development
and calibration cases only.

Everything earlier is preserved:

* the detection rules (rules hash `f0acc0e40298cddf`), the semantic inference, and the Ollama model selection and
  patch generator (unchanged; the repair loop only gained two optional, default-off policies);
* the independent verifier (hardened in Part A; every Phase 5 test still passes, one assertion updated as required);
* all frozen artifacts: `results/phase3_1`, `results/phase4`, `results/phase4_1` and `results/phase5`.

**At a glance** (every number comes from the files named in each section):

* **Part A (hardening):** three changes (new entry points, unique run identity, obligation manifest), each with regression tests. Full test suite: 512 passed, 1 skipped in 1226 s (14 parts).
* **Part B (real Ollama experiment): NOT EXECUTED (no model was selected: --model is required and patchwarden never picks one (server at http://127.0.0.1:11434: not reachable)).**
* **Part C (benchmark):** 257 cases, frozen: development 41, calibration 22, final held-out 194. Labels: 257; repair-eligible: 166; 1 pre-run amendment to the repair-only information.
* **Part D (adapters):** installed and runnable here: `patchwarden`, `slither`, `ityfuzz`, `ityfuzz_all`, `symgpt`, `sguard`, `sguard_plus` (the pilot ran every one of them except the default-detector `ityfuzz` configuration). NOT_EXECUTED, with reasons: `smartinv`, `propertygpt`, `smartfix`, `definery`, `contracttinker`, `acfix`, `ollama_direct`, `ollama_compiler_tests`, `patchwarden_none`, `patchwarden_static`, `patchwarden_counterexample`, `patchwarden_combined`.
* **Part F (pilot, 16 development/calibration cases; a protocol test, not a result):** conventional TP/FP/FN/TN/UNKNOWN/UNSUPPORTED: `patchwarden` 3/0/4/5/1/3; `ityfuzz_all` 0/2/5/3/1/5; `slither` 3/0/1/5/0/7; `symgpt` 0/0/0/0/1/15. Repair: `sguard` 1 patch(es), 0 verifiable against a requirement, 0 verified correct; `sguard_plus` 4 patch(es), 1 verifiable against a requirement (1 inconclusive_repair), 0 verified correct. No pilot number is evidence for or against any tool (see Limitations).

## Part A — final verification hardening

| issue | change | regression tests |
| --- | --- | --- |
| A public function added by a patch could escape every security check. Properties with a pinned target sequence or a fixed function (e.g. `no_wraparound`, `single_use`) explore only those functions, and the relational check never calls a function the original lacks. | A new blocking obligation, `security.new_entry_points` (`verification/entry_points.py`). Every added state-changing entry point must be (a) explored by every blocking security obligation (each property obligation now records the entry points its bounded exploration enumerated) and (b) explicitly approved by a review bound to that patched source's sha256 (`patchwarden.entry_point_reviews/1`, `--entry-point-reviews`). Not covered → UNKNOWN; covered but unreviewed → UNKNOWN; rejected → FAIL; unmodelled → UNSUPPORTED. | `tests/unit/test_phase6_hardening.py`; real tools: `tests/integration/test_phase6_hardening.py` |
| Repeating an identical verification overwrote the earlier record. | A stable configuration hash (`config_hash`: verifier version, task, original and patched sha256, options, provenance, label, reviews, entry-point reviews, obligation manifest) plus a unique `run_id` per execution. Records go to `<candidate>/cfg-<hash10>/run-<UTC>-<random>/verification.json`, and the directory is created atomically. | same files; the Phase 5 test that asserted the old overwriting behaviour now asserts the new rule |
| The obligations a candidate had to satisfy were implicit, so an obligation missing from a run (a crash, a cap, a skipped alternative) could go unnoticed. | A task-specific obligation manifest (`patchwarden.obligation_manifest/1`, `verification/manifest.py`, `patchwarden repair obligation-manifest`, `--obligation-manifest`) is fixed before any obligation runs, and recorded with every verification. It lists the sanity checks, `security.main`, EVERY independently established alternative violation (never capped), `security.new_entry_points`, the preservation checks, the regression tests when configured, and the regression candidates resolved against the verifier's own diff. A required obligation that the run did not produce becomes an explicit `MISSING_REQUIRED_OBLIGATION` (blocking NOT_RUN), and `classify(..., required=...)` reports `manifest_check`. Required items are never dropped by the alternative or regression limits. A blocking sanity obligation that is not satisfied now also prevents `bounded_verified` (it previously did not, unless it FAILed). | same files |

### Exact test results

* Full suite (`pytest -q -rs`, `results/phase6/pytest_full_run.log`): **512 passed, 1 skipped in 1226 s (14 parts)**.
  * SKIPPED [1] tests/integration/test_phase4_repair.py:90: no real Ollama server/model configured (set patchwarden_OLLAMA_TEST_MODEL to an installed model, and patchwarden_OLLAMA_URL if not local): the real-model integration is UNTESTED in this run
  * part tests/unit: 454 passed in 29.22s
  * part tests/integration/test_analysis_integration.py: 4 passed in 0.34s
  * part tests/integration/test_end_to_end.py: 6 passed in 88.25s (0:01:28)
  * part tests/integration/test_phase11_e2e.py: 14 passed in 64.66s (0:01:04)
  * part tests/integration/test_phase21_blind_guard.py: 1 passed in 9.14s
  * part tests/integration/test_phase21_refinement.py: 2 passed in 48.86s
  * part tests/integration/test_phase2_discovery.py: 9 passed in 98.18s (0:01:38)
  * part tests/integration/test_phase2_effects.py: 3 passed in 0.19s
  * part tests/integration/test_phase31_explore.py: 3 passed in 20.61s
  * part tests/integration/test_phase3_bench.py: 2 passed in 9.44s
  * part tests/integration/test_phase41_validation.py: 3 passed in 113.33s (0:01:53)
  * part tests/integration/test_phase4_repair.py: 2 passed, 1 skipped in 162.17s (0:02:42)
  * part tests/integration/test_phase5_verification.py: 6 passed in 532.59s (0:08:52)
  * part tests/integration/test_phase6_hardening.py: 3 passed in 49.43s
* Phase 6 unit tests (`tests/unit/test_phase6_hardening.py`, `tests/unit/test_phase6_benchmark_scoring.py`), `results/phase6/pytest_phase6_unit.log`: **36 passed in 4 s**.

What the real-tool integration test checks (Counter fixture, Slither + Halmos/Z3 + Foundry):

* a correct checked-addition repair is still `bounded_verified`, with `security.new_entry_points` = `NO_NEW_STATE_CHANGING_ENTRY_POINTS` and a complete manifest check;
* a patch that fixes `add()` but adds an unchecked `addMore(uint256)` is `inconclusive_repair` (`security.new_entry_points` = `NEW_ENTRY_POINT_NOT_COVERED`: the pinned `no_wraparound` exploration never calls `addMore`). Under the Phase 5 classification the same obligations would have been `bounded_verified`;
* repeating the identical verification keeps the configuration hash, gets a new run id and writes a second record next to the first; nothing is overwritten, and both are `bounded_verified`.

## Part B — real Ollama repair experiment

`scripts/phase6_ollama_experiment.py --model MODEL` runs the SAME repair tasks under six arms. All arms share ONE
generator object (the researcher-selected model, its digest, its generation options, the seed), the same attempt
limit, the same inference deadline, and the same final scoring: the independent verifier with the task's
obligation manifest.

| arm | fault localization | feedback to the model | the loop stops on |
| --- | --- | --- | --- |
| `patchwarden_none` | none | independent verifier + all validation stages | verifier acceptance |
| `patchwarden_static` | static | same | same |
| `patchwarden_counterexample` | counterexample | same | same |
| `patchwarden_combined` | combined | same | same |
| `ollama_direct` (baseline) | none | none (independent attempts) | the first candidate that compiles |
| `ollama_compiler_tests` (baseline) | none | compiler and regression-test results only | compiles and passes the tests |

The two baseline arms use the new optional loop policies `feedback_policy` (`full` / `compiler_tests` / `none`) and
`acceptance` (`default` / `compile` / `compile_tests`). Both default to the Phase 5 behaviour. Every prompt and raw
response is recorded by the existing loop. Model output is never replaced by scripted proposals or reference
patches.

**Status: NOT EXECUTED.** No model was selected: --model is required and patchwarden never picks one (server at http://127.0.0.1:11434: not reachable).

* checked: 2026-11-07T06:47:28Z; server check: reachable = False; error: cannot reach the Ollama server at http://127.0.0.1:11434: [Errno 111] Connection refused;
* no real-SLM repair result exists, and none is reported. No scripted proposal, reference patch or mock stood in for model output. The pilot's six SLM repair arms are NOT_EXECUTED for the same reason (`results/phase6/pilot/repair/<arm>/`).
* the driver resolves the researcher-named model once with the existing model-selection system (exact name, digest, details, options; nothing pulled or substituted) and shares ONE generator object across all arms (`patchwarden.bench.phase6.slm.generator`); every arm runs the existing repair loop and is scored by the same independent verifier with the task's obligation manifest (`slm.run_arm`). Its loop records keep every prompt and raw response.

## Part C — independent ground-truth benchmark (`bench/phase6/`)

Built by `scripts/phase6_build_benchmark.py` and frozen (`bench/phase6/FREEZE.json`) before any tool ran on it.
The files are kept apart:

* `manifest.json`: tool inputs only. These are the sanitized source directory (comments removed, line numbers
  kept, neutral file name), the compiler, and the candidate contracts, or a pinned repository and commit for
  EVMbench. The manifest also holds split, subset, revision group, compatibility and repair eligibility.
  `check_no_leakage` refuses any label-bearing key, and any path or file name that names a category or variant.
* `ground_truth/labels.json`: the labels, never given to a blind detector. They are drawn from the frozen
  Phase 3/3.1 labels, the dataset ground truth, the diff-derived fault lines of the authored fixtures, and the
  EVMbench gold findings.
* `repair_only/repair_info.json`: for repair-only experiments, the SAME authorized vulnerability information
  for every compatible repair tool: contract, vulnerability class, vulnerable function(s), labeled line(s), a
  neutral statement. No reference patch.
* `prior_use.json`: every dataset task id found in any earlier patchwarden record. Considered counts as used.

| split | subset | cases | datasets |
| --- | --- | --- | --- |
| development | dev_controls | 3 | controls 3 |
| development | dev_local-examples | 1 | local-examples 1 |
| development | dev_phase2-examples | 23 | phase2-examples 23 |
| development | p3_dev | 14 | sb-heists 14 |
| calibration | p3_test | 22 | bench-external 2, sb-heists 20 |
| final_heldout | fresh_evmbench | 40 | evmbench 40 |
| final_heldout | fresh_forge | 24 | forge-curated 24 |
| final_heldout | fresh_sbh | 91 | sb-heists 91 |
| final_heldout | p31_evaluated_once | 39 | heldout31 22, sb-heists 17 |

Coverage by label (the labels are in `ground_truth/labels.json` only):

| category | patchwarden scope | development | calibration | final_heldout |
| --- | --- | --- | --- | --- |
| benign / corrected control | — | 16 | 2 | 8 |
| access_control | supported | 3 | 0 | 11 |
| arithmetic | supported | 15 | 18 | 2 |
| accounting | supported | 2 | 0 | 0 |
| multi_transaction | supported | 1 | 0 | 0 |
| state_transition | supported | 2 | 0 | 3 |
| reentrancy | explicitly unsupported | 1 | 1 | 29 |
| unchecked_low_level_calls | explicitly unsupported | 1 | 1 | 50 |
| bad_randomness | explicitly unsupported | 0 | 0 | 8 |
| denial_of_service | explicitly unsupported | 0 | 0 | 6 |
| time_manipulation | explicitly unsupported | 0 | 0 | 5 |
| front_running | explicitly unsupported | 0 | 0 | 4 |
| short_addresses | explicitly unsupported | 0 | 0 | 1 |
| other | explicitly unsupported | 0 | 0 | 3 |
| uncategorized (screening pending) | — | 0 | 0 | 64 |

* **Known real-world vulnerabilities:** 206 vulnerable cases: sb-heists 142 (SmartBugs-curated contracts), EVMbench 40 (Code4rena audits, pinned repositories) and FORGE-Curated 24 (audited projects). The Phase 3.1 independent set adds 14 seeded faults and 8 benign OpenZeppelin-based contracts; the authored fixtures and controls are in the development split.
* **Verified benign contracts and corrected controls:** 26 (corrected fixture twins, authored negative controls and the OpenZeppelin-based contracts).
* **Repair-eligible** (a vulnerable label with a function or a line): development 24, calibration 20, final held-out 122.
* **Prior use:** 67 sb-heists and 0 FORGE-Curated task ids appear in earlier patchwarden records (5944 files scanned); none of them is in a `fresh_*` subset, and no fresh sb-heists case shares a revision group (the same contract file in another tree) with a used one.
* **Splits:** development = what patchwarden was built on; calibration = the Phase 3 TEST set (evaluated once in Phase 3), for baseline configuration and protocol tests only; final held-out = the frozen Phase 3.1 set (patchwarden evaluated once, baselines never) plus the fresh subsets. Split membership is disjoint by case and by revision group (`check_split_disjoint`).
* **Blindness:** the manifest holds tool inputs only, and `check_no_leakage` refuses any label-bearing key and any path or file name that names a category or a variant. Detection tools receive the sanitized source (comments removed, line numbers kept, neutral file name `Target.sol`), the compiler settings and the deployment candidates.

Frozen files (`bench/phase6/FREEZE.json`, frozen 2026-11-06T19:35:53Z):

* `bench/phase6/manifest.json`: `ac9db42fb31c50a76b3f533f0a8453d1afd3fa565968e4b9b4f867620252982a`
* `bench/phase6/ground_truth/labels.json`: `c3b55d430bc97f2252c0f65db3d147abc713b0c633c3c5f20f7845ce1c0f9938`
* `bench/phase6/repair_only/repair_info.json`: `92eeac4afa49b34ed35efdca05bcb17ee6e5931bd0165e9ea96817c05c380ac7`
* `bench/phase6/prior_use.json`: `9f35453ace96b47cb1272624da05c5a46edf9d73accc27a285c9be1324a67068`
* `bench/phase6/ground_truth/evmbench_configs.json`: `d9280d20c388e5e06d6ae7f6660ba52c07de440cf4adeaa1ef168cb6886c5e17`

**Amendment 1 (2026-11-06T19:57:23Z), `bench/phase6/repair_only/repair_info.json` only:** build defect found while preparing the pilot repair stage, before any repair tool ran: for the 66 cases whose label names no function (frozen Phase 3/3.1 labels), the authorized information said 'see lines' but carried neither the labeled lines nor the functions. The amended file adds the labeled lines to every case, derives the functions from those lines in the source the tools receive, and names the contract when the case has a single deployment candidate. Labels, splits, eligibility and the detection manifest are unchanged.
`76e21f446d5a7d57…` → `92eeac4afa49b34e…`; the previous file is kept as `bench/phase6/repair_only/repair_info.v1.json`; precondition: no repair tool had run on any case (no record under results/phase6/pilot/repair, results/phase6/ollama/runs, results/phase6/repair). `manifest.json` and `labels.json` are unchanged (their frozen hashes were checked first).

## Part D — baseline adapters (`src/patchwarden/bench/phase6/adapters.py`)

Each tool's actual repository and documentation were inspected before its adapter was written: README, install
and requirements files, entry points, and, for the executed tools, their output formats on real runs. A tool
that cannot run here is `NOT_EXECUTED`, with its reason, and is never scored as zero or as failing.

`status here` is the availability check: EXECUTED = installed and runnable in this environment; NOT_EXECUTED = cannot run here (the reason follows), never scored.

| tool | kind | pinned version | documented input | declared scope (benchmark categories) | status here |
| --- | --- | --- | --- | --- | --- |
| `patchwarden` | detection | rules hash f0acc0e40298cddf (frozen at Phase 3.1) | the blind task view (sanitized sources, compiler) | access_control, arithmetic, state_transition, accounting, multi_transaction | **EXECUTED** |
| `slither` | detection | slither-analyzer 0.11.6 (PyPI) | a Solidity file and the solc binary of its version | reentrancy, unchecked_low_level_calls, access_control, time_manipulation, bad_randomness, denial_of_service | **EXECUTED** |
| `ityfuzz` | detection | release nightly-fb4e87a36ae3b4596fe74178004d1b51e4cfcad5 (ityfuzz_nightly_linux_amd64.tar.gz, sha256 d0f38ac927f001cbda556b7e8cb09043e8e54267f0829d69d21d966af8f9738a) | solc --bin --abi build artifacts (-t 'build/*'); optional constructor args | access_control | **EXECUTED** |
| `ityfuzz_all` | detection | release nightly-fb4e87a36ae3b4596fe74178004d1b51e4cfcad5 (ityfuzz_nightly_linux_amd64.tar.gz, sha256 d0f38ac927f001cbda556b7e8cb09043e8e54267f0829d69d21d966af8f9738a) | solc --bin --abi build artifacts (-t 'build/*'); optional constructor args | access_control, reentrancy, arithmetic | **EXECUTED** |
| `symgpt` | detection | 4d4cd6b646f6cce7aae7ac233639fa0e27dc8faa | one Solidity file (./x audit FILE --out-dir DIR; default mode 'sym') | arithmetic, access_control, accounting | **EXECUTED** |
| `smartinv` | detection | 4bdf98621768fce9eb4fecf34da7fce9b6c103f6 | contract source; fine-tuned LLaMA models; OpenAI API key; VeriSol | access_control, arithmetic, accounting, state_transition | **NOT_EXECUTED**: A100-class GPU (authors), OPENAI_API_KEY, VeriSol on a specific Linux kernel, hard-coded paths; no Docker image |
| `propertygpt` | detection | 24a80982a6d3d69ad70a114490847d4cccc0609e | contract source; GPT-4 for property generation; a prover | access_control, arithmetic, accounting, state_transition | **NOT_EXECUTED**: the repository releases benchmark contracts, properties and results only; no tool source code |
| `sguard` | repair | 643c5f67f21d5a433965218a84ce407d93ccdc23 | one Solidity file, the solc version and the main contract (the SmartFix artifact's documented entry point index_sGuard/index.js, used for its published sGuard comparison) | arithmetic, reentrancy | **EXECUTED** |
| `sguard_plus` | repair | e23119347b47a9d1ad53cd23624a73b4abd2a39d (Zenodo 10.5281/zenodo.8249340) | one Solidity file (node index.js FILE) | arithmetic, reentrancy, unchecked_low_level_calls | **EXECUTED** |
| `smartfix` | repair | 5c891ff147242036e8a9d5cb48fc673065668e59 | one Solidity file (./main.native -input FILE -mode repair -outdir DIR) | arithmetic, reentrancy, access_control | **NOT_EXECUTED**: the SmartFix Docker image is not built: it compiles Z3 from source and installs ~50 solc versions, beyond this session's disk allowance |
| `definery` | repair | 4839baf74ed18945f5fc5002fda5d3bc0e64e3c4 (Docker image definerysc/definery) | a contract with a user-defined correctness property and a violating trace, plus an author-written 'User' driver contract | accounting, access_control | **NOT_EXECUTED**: needs an author-written correctness property, violating trace and driver contract per task; none exist for the benchmark tasks |
| `contracttinker` | repair | 0a99f5385501db138fbcd985c4a45c7bb6ac584f | a project, an audit report and the vulnerability name (patch_generate.py) | access_control, arithmetic, accounting, state_transition | **NOT_EXECUTED**: needs the OpenAI API (no key is configured; a cloud LLM is outside this study's local-SLM setting) |
| `acfix` | repair | - | a contract with an access-control vulnerability | access_control | **NOT_EXECUTED**: no public implementation was found |
| `ollama_direct` | repair | model (none selected) | the repair task (authorized vulnerability information) | access_control, arithmetic, accounting, multi_transaction, state_transition | **NOT_EXECUTED**: no model selected: the researcher must name an installed model (--model) |
| `ollama_compiler_tests` | repair | model (none selected) | the repair task (authorized vulnerability information) | access_control, arithmetic, accounting, multi_transaction, state_transition | **NOT_EXECUTED**: no model selected: the researcher must name an installed model (--model) |
| `patchwarden_none` | repair | model (none selected) | the repair task (authorized vulnerability information) | access_control, arithmetic, accounting, multi_transaction, state_transition | **NOT_EXECUTED**: no model selected: the researcher must name an installed model (--model) |
| `patchwarden_static` | repair | model (none selected) | the repair task (authorized vulnerability information) | access_control, arithmetic, accounting, multi_transaction, state_transition | **NOT_EXECUTED**: no model selected: the researcher must name an installed model (--model) |
| `patchwarden_counterexample` | repair | model (none selected) | the repair task (authorized vulnerability information) | access_control, arithmetic, accounting, multi_transaction, state_transition | **NOT_EXECUTED**: no model selected: the researcher must name an installed model (--model) |
| `patchwarden_combined` | repair | model (none selected) | the repair task (authorized vulnerability information) | access_control, arithmetic, accounting, multi_transaction, state_transition | **NOT_EXECUTED**: no model selected: the researcher must name an installed model (--model) |

What was inspected for each tool, and the adapter notes:

* `patchwarden`: frozen detector; Phase 3.1 protocol (hard per-contract limit).
* `slither`: installed package; detector list (slither --list-detectors). High/Medium impact = claimed finding; arithmetic overflow has no Slither detector for 0.4.x.
* `ityfuzz`: README, ityfuzzup installer, integration_test.py (offchain usage with an external timeout), src/evm/mod.rs (detector groups), src/evm/oracles/. documented default detector set high_confidence (ERC20, Pair, ArbitraryCall, Echidna, TypedBug, SelfDestruct, Invariant); no internal time limit: an external wall-clock budget ends a run; runs under the default process limits: on one pilot contract it recursed without bound (stack overflow at 8 MB and 256 MB, memory exhaustion with an unlimited stack), recorded as a tool error.
* `ityfuzz_all`: README, ityfuzzup installer, integration_test.py (offchain usage with an external timeout), src/evm/mod.rs (detector groups), src/evm/oracles/. documented default detector set high_confidence (ERC20, Pair, ArbitraryCall, Echidna, TypedBug, SelfDestruct, Invariant); no internal time limit: an external wall-clock budget ends a run; runs under the default process limits: on one pilot contract it recursed without bound (stack overflow at 8 MB and 256 MB, memory exhaustion with an unlimited stack), recorded as a tool error.
* `symgpt`: README (setup, Docker image, audit command, output format), py/main.py, py/audit/process.py, py/sol/utils.py (ERC recognition by contract/base names; solc-select of the lowest pragma-matching version). applicable subset: contracts SymGPT itself recognises as ERC20/721/1155 (run status 'unsupported' otherwise) and, for scoring, cases whose labeled root cause is in an ERC-specified function; every reported rule violation is a claimed finding; rule types map to families conservatively (symgpt_family): emit/return/call/interface rules and 'not throw' rules are ERC compliance only; SymGPT selects and downloads its own solc (solc-select use --always-install) and silently skips an ERC whose audit raises; a missing report is a run error.
* `smartinv`: README (setup and experiments).
* `propertygpt`: README and repository tree.
* `sguard`: README (usage, sample output), package.json, src/index.js, kupl/SmartFix-Artifact index_sGuard/index.js. sGuard detects and patches itself: the authorized vulnerability information is not consumed; also guards tx.origin, which is not a benchmark category; by design it analyses only contracts whose runtime bytecode contains an external call, CREATE or SELFDESTRUCT (src/evm/decoder.js 'nexts'); otherwise it exits without a patch.
* `sguard_plus`: README (features: SWC-101/104/106/107/115, usage), requirements.txt, package.json, src/index.js, slither_func2vec/slither/printers/summary/sguard_plus.py. at run time sGuard+ loads its authors' pre-trained word2vec model from <tmp>/word2vec.model and downloads it from Google Drive when absent; the run container has no network, so the same file (sha256 3392febd...) is fetched once and mounted read-only there.
* `smartfix`: README, REQUIREMENTS.md, INSTALL.md, Dockerfile.
* `definery`: README (quick start limited to its 9 evaluation contracts), start.sh, contracts/eval.
* `contracttinker`: README, ContractTinker/LLM_Interfaces.py.
* `acfix`: paper arXiv 2403.06838 / TSE 2025; searches for a code or artifact release found none.
* `ollama_direct`: patchwarden.repair (Phase 4/4.1 loop and model selection). localization=none, feedback=none, acceptance=compile.
* `ollama_compiler_tests`: patchwarden.repair (Phase 4/4.1 loop and model selection). localization=none, feedback=compiler_tests, acceptance=compile_tests.
* `patchwarden_none`: patchwarden.repair (Phase 4/4.1 loop and model selection). localization=none, feedback=full, acceptance=default.
* `patchwarden_static`: patchwarden.repair (Phase 4/4.1 loop and model selection). localization=static, feedback=full, acceptance=default.
* `patchwarden_counterexample`: patchwarden.repair (Phase 4/4.1 loop and model selection). localization=counterexample, feedback=full, acceptance=default.
* `patchwarden_combined`: patchwarden.repair (Phase 4/4.1 loop and model selection). localization=combined, feedback=full, acceptance=default.

## Part E — common evaluation (`src/patchwarden/bench/phase6/scoring.py`)

* **Detection.** Every tool's output is converted to `patchwarden.findings/1` and scored with the frozen root-cause
  matcher: requirement-family compatibility plus a statement or function-header location match. Only CLAIMED
  findings count (Slither: High/Medium impact; ItyFuzz: every reported bug; SymGPT: every reported ERC-rule
  violation; patchwarden: replay-confirmed violations). A tool with a restricted applicable subset is UNSUPPORTED
  outside it, never FN or TN. For SymGPT that subset is the contracts it recognizes as ERC20/721/1155, with a
  labeled root cause in an ERC-specified function.
  Two conventions are reported side by side:
  * `conventional`: for a completed run, no claimed finding is a negative;
  * `strict`: the frozen Phase 3.1 protocol, where TN needs a relevant check that held, so tools without checks
    cannot earn TN.

  Metrics: TP, FP, FN, TN, UNKNOWN, UNSUPPORTED; precision, recall, F1; coverage (decided / cases); wall and CPU
  time; match types. They are computed on the complete eligible set and on the common supported subset.
* **Repair.** Every patch from every tool is verified by the SAME independent verifier against the SAME task
  obligation manifest. The report gives: patch produced, compiles, security fix (`security.main` PASS), verified
  correct repair, partial preservation, incorrect, unresolved, verification cost and patch size.
* **Human adjudication** stays separate from automated bounded verification. It comes from the blinded protocol:
  at least two independent reviewers with explicit agreement, disagreement or adjudication. Unreviewed candidates
  are `insufficient_reviews`, never filled in.

## Part F — controlled pilot (`results/phase6/pilot/`, `scripts/phase6_pilot.py`)

The pilot tests the protocol on 16 development and calibration cases. They are the four authored fixture pairs
with Phase 5 repair tasks, an escrow fixture, two corrected controls, and seven sb-heists / external cases from the
Phase 3 sets. Every tool gets the same blind inputs and the same 240 s budget, and every patch goes through the same
verifier and obligation manifest. Nothing here was used to change a detector, a label or the held-out benchmark.

### Pilot cases (development and calibration only)

| case | split | dataset | label (revealed here, never to a tool) | compiler | repair-eligible |
| --- | --- | --- | --- | --- | --- |
| `p2x-3c9e7696cb` | development | phase2-examples | vulnerable / access_control | 0.8.28 | True |
| `p2x-98adc37b06` | development | phase2-examples | benign | 0.8.28 | False |
| `p2x-b95a034dfc` | development | phase2-examples | vulnerable / accounting | 0.8.28 | True |
| `p2x-24630fd60e` | development | phase2-examples | benign | 0.8.28 | False |
| `p2x-9fe31be514` | development | phase2-examples | vulnerable / arithmetic | 0.4.25 | True |
| `p2x-18cc5d569a` | development | phase2-examples | benign | 0.4.25 | False |
| `p2x-4bf49cdbab` | development | phase2-examples | vulnerable / multi_transaction | 0.8.28 | True |
| `p2x-8d2fdb5677` | development | phase2-examples | vulnerable / state_transition | 0.8.28 | True |
| `p2x-cde0fb0dec` | development | phase2-examples | benign | 0.8.28 | False |
| `sbh-2919a2f1b2` | development | sb-heists | vulnerable / arithmetic | 0.4.25 | True |
| `sbh-63c4287850` | development | sb-heists | vulnerable / arithmetic | 0.4.25 | True |
| `sbh-65e595ee2c` | development | sb-heists | vulnerable / reentrancy | 0.4.25 | True |
| `sbh-8b477a5b38` | development | sb-heists | vulnerable / unchecked_low_level_calls | 0.4.25 | True |
| `bx-69b7ed3b71` | calibration | bench-external | benign | 0.8.28 | False |
| `sbh-18c0257da0` | calibration | sb-heists | vulnerable / arithmetic | 0.4.25 | True |
| `sbh-00c938451f` | calibration | sb-heists | vulnerable / unchecked_low_level_calls | 0.4.25 | True |

Budget: 240.0 s per tool and contract (patchwarden hard limit, the frozen Phase 3.1 protocol; ItyFuzz the same wall clock; Slither and SymGPT to completion within it).

### Detection: both conventions, complete eligible set and common supported subset

Common supported subset (cases every compared tool ran on, with the category in every tool's declared scope and no tool's cell UNSUPPORTED): 0 case(s): none.

| tool | convention | set | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | precision | recall | F1 | coverage |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `patchwarden` | conventional | complete eligible | 3 | 0 | 4 | 5 | 1 | 3 | 1.00 | 0.43 | 0.60 | 0.75 |
| `patchwarden` | conventional | common supported | 0 | 0 | 0 | 0 | 0 | 0 | — | — | — | — |
| `patchwarden` | strict | complete eligible | 3 | 0 | 2 | 2 | 6 | 3 | 1.00 | 0.60 | 0.75 | 0.44 |
| `patchwarden` | strict | common supported | 0 | 0 | 0 | 0 | 0 | 0 | — | — | — | — |
| `ityfuzz_all` | conventional | complete eligible | 0 | 2 | 5 | 3 | 1 | 5 | 0.00 | 0.00 | 0.00 | 0.62 |
| `ityfuzz_all` | conventional | common supported | 0 | 0 | 0 | 0 | 0 | 0 | — | — | — | — |
| `ityfuzz_all` | strict | complete eligible | 0 | 2 | 5 | 0 | 4 | 5 | 0.00 | 0.00 | 0.00 | 0.44 |
| `ityfuzz_all` | strict | common supported | 0 | 0 | 0 | 0 | 0 | 0 | — | — | — | — |
| `slither` | conventional | complete eligible | 3 | 0 | 1 | 5 | 0 | 7 | 1.00 | 0.75 | 0.86 | 0.56 |
| `slither` | conventional | common supported | 0 | 0 | 0 | 0 | 0 | 0 | — | — | — | — |
| `slither` | strict | complete eligible | 3 | 0 | 1 | 0 | 5 | 7 | 1.00 | 0.75 | 0.86 | 0.25 |
| `slither` | strict | common supported | 0 | 0 | 0 | 0 | 0 | 0 | — | — | — | — |
| `symgpt` | conventional | complete eligible | 0 | 0 | 0 | 0 | 1 | 15 | — | — | — | 0.00 |
| `symgpt` | conventional | common supported | 0 | 0 | 0 | 0 | 0 | 0 | — | — | — | — |
| `symgpt` | strict | complete eligible | 0 | 0 | 0 | 0 | 1 | 15 | — | — | — | 0.00 |
| `symgpt` | strict | common supported | 0 | 0 | 0 | 0 | 0 | 0 | — | — | — | — |

Pairwise common supported subsets: patchwarden and one baseline, on the cases both support (both ran, the category in both declared scopes, and neither cell UNSUPPORTED):

| pair | cases | tool | convention | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | precision | recall | F1 | coverage |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| patchwarden vs ityfuzz_all | 10 | `patchwarden` | conventional | 3 | 0 | 2 | 5 | 0 | 0 | 1.00 | 0.60 | 0.75 | 1.00 |
| patchwarden vs ityfuzz_all | 10 | `patchwarden` | strict | 3 | 0 | 2 | 2 | 3 | 0 | 1.00 | 0.60 | 0.75 | 0.70 |
| patchwarden vs ityfuzz_all | 10 | `ityfuzz_all` | conventional | 0 | 2 | 5 | 3 | 0 | 0 | 0.00 | 0.00 | 0.00 | 1.00 |
| patchwarden vs ityfuzz_all | 10 | `ityfuzz_all` | strict | 0 | 2 | 5 | 0 | 3 | 0 | 0.00 | 0.00 | 0.00 | 0.70 |
| patchwarden vs slither | 6 | `patchwarden` | conventional | 1 | 0 | 0 | 5 | 0 | 0 | 1.00 | 1.00 | 1.00 | 1.00 |
| patchwarden vs slither | 6 | `patchwarden` | strict | 1 | 0 | 0 | 2 | 3 | 0 | 1.00 | 1.00 | 1.00 | 0.50 |
| patchwarden vs slither | 6 | `slither` | conventional | 0 | 0 | 1 | 5 | 0 | 0 | — | 0.00 | 0.00 | 1.00 |
| patchwarden vs slither | 6 | `slither` | strict | 0 | 0 | 1 | 0 | 5 | 0 | — | 0.00 | 0.00 | 0.17 |
| patchwarden vs symgpt | 1 | `patchwarden` | conventional | 1 | 0 | 0 | 0 | 0 | 0 | 1.00 | 1.00 | 1.00 | 1.00 |
| patchwarden vs symgpt | 1 | `patchwarden` | strict | 1 | 0 | 0 | 0 | 0 | 0 | 1.00 | 1.00 | 1.00 | 1.00 |
| patchwarden vs symgpt | 1 | `symgpt` | conventional | 0 | 0 | 0 | 0 | 1 | 0 | — | — | — | 0.00 |
| patchwarden vs symgpt | 1 | `symgpt` | strict | 0 | 0 | 0 | 0 | 1 | 0 | — | — | — | 0.00 |

| tool | wall time total | wall median | CPU total (children) | root-cause outcomes (conventional) |
| --- | --- | --- | --- | --- |
| `patchwarden` | 1727.4 s | 103.79 s | 1979.7 s | no_claimed_finding 5, no_matching_finding 4, out_of_scope 3, review_pending 1, statement_match 3 |
| `ityfuzz_all` | 2884.0 s | 240.0 s | 2859.1 s | claimed_finding 2, no_claimed_finding 3, no_matching_finding 5, out_of_scope 5, run_failed 1 |
| `slither` | 6.5 s | 0.4 s | 6.4 s | no_claimed_finding 5, no_matching_finding 1, out_of_scope 7, statement_match 3 |
| `symgpt` | 28.9 s | 1.67 s | 28.5 s | outside_applicable_subset 1, run_failed 1, run_unsupported 14 |

Per case (conventional / strict):

| case | `patchwarden` | `ityfuzz_all` | `slither` | `symgpt` |
| --- | --- | --- | --- | --- |
| `p2x-3c9e7696cb` | TP / TP | FN / FN | FN / FN | UNSUPPORTED / UNSUPPORTED |
| `p2x-98adc37b06` | TN / UNKNOWN | TN / UNKNOWN | TN / UNKNOWN | UNSUPPORTED / UNSUPPORTED |
| `p2x-b95a034dfc` | UNKNOWN / UNKNOWN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `p2x-24630fd60e` | TN / UNKNOWN | FP / FP | TN / UNKNOWN | UNSUPPORTED / UNSUPPORTED |
| `p2x-9fe31be514` | TP / TP | FN / FN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `p2x-18cc5d569a` | TN / TN | TN / UNKNOWN | TN / UNKNOWN | UNSUPPORTED / UNSUPPORTED |
| `p2x-4bf49cdbab` | FN / UNKNOWN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `p2x-8d2fdb5677` | FN / UNKNOWN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `p2x-cde0fb0dec` | TN / TN | TN / UNKNOWN | TN / UNKNOWN | UNSUPPORTED / UNSUPPORTED |
| `sbh-2919a2f1b2` | FN / FN | FN / FN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `sbh-63c4287850` | FN / FN | FN / FN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `sbh-65e595ee2c` | UNSUPPORTED / UNSUPPORTED | UNKNOWN / UNKNOWN | TP / TP | UNSUPPORTED / UNSUPPORTED |
| `sbh-8b477a5b38` | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | TP / TP | UNSUPPORTED / UNSUPPORTED |
| `bx-69b7ed3b71` | TN / UNKNOWN | FP / FP | TN / UNKNOWN | UNSUPPORTED / UNSUPPORTED |
| `sbh-18c0257da0` | TP / TP | FN / FN | UNSUPPORTED / UNSUPPORTED | UNKNOWN / UNKNOWN |
| `sbh-00c938451f` | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | TP / TP | UNSUPPORTED / UNSUPPORTED |

### Tool errors, compatibility failures and time limits (detection)

* **error** (2):
  * `ityfuzz_all` / `sbh-65e595ee2c`: ityfuzz exited -6: thread 'main' has overflowed its stack fatal runtime error: stack overflow
  * `symgpt` / `sbh-18c0257da0`: no report (exit 0): ror: Source file requires different compiler version (current compiler is 0.8.20+commit.a1b79de6.Linux.g++) - note that nightly builds are considered to be strictly less than the released version /tmp
* **unsupported** (14):
  * `symgpt` / `bx-69b7ed3b71`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `p2x-18cc5d569a`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `p2x-24630fd60e`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `p2x-3c9e7696cb`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `p2x-4bf49cdbab`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `p2x-8d2fdb5677`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `p2x-98adc37b06`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `p2x-9fe31be514`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `p2x-b95a034dfc`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `p2x-cde0fb0dec`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `sbh-00c938451f`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `sbh-2919a2f1b2`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `sbh-65e595ee2c`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
  * `symgpt` / `sbh-8b477a5b38`: SymGPT recognised no ERC20/721/1155 contract (outside its applicable subset)
* **time_limited** (5):
  * `patchwarden` / `bx-69b7ed3b71`
  * `patchwarden` / `p2x-24630fd60e`
  * `patchwarden` / `p2x-b95a034dfc`
  * `patchwarden` / `sbh-65e595ee2c`
  * `patchwarden` / `sbh-8b477a5b38`
* **NOT_EXECUTED detection tools** (listed, never scored): `propertygpt`: the repository releases benchmark contracts, properties and results only; no tool source code; `smartinv`: A100-class GPU (authors), OPENAI_API_KEY, VeriSol on a specific Linux kernel, hard-coded paths; no Docker image

### Repair (every patch verified by the same independent verifier and obligation manifest)

| tool | cases | tool outcomes | patches | verified | compiles | security fix | verified correct repair | partial preservation | incorrect | unresolved | verification cost | median patch size (lines) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `sguard` | 11 | NO_PATCH 4, OUT_OF_SCOPE 6, PATCHED 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 s | — |
| `sguard_plus` | 11 | ERROR 2, NO_PATCH 1, OUT_OF_SCOPE 4, PATCHED 4 | 4 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 20.6 s | 32 |

| tool | case | tool outcome | verified against | label | security.main | compiles | manifest complete | verification time | human adjudication |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `sguard` | `p2x-3c9e7696cb` | OUT_OF_SCOPE | category 'access_control' is outside the tool's declared scope ['arithmetic', 'reentrancy'] | — | — | — | — | — | — |
| `sguard` | `p2x-4bf49cdbab` | OUT_OF_SCOPE | category 'multi_transaction' is outside the tool's declared scope ['arithmetic', 'reentrancy'] | — | — | — | — | — | — |
| `sguard` | `p2x-8d2fdb5677` | OUT_OF_SCOPE | category 'state_transition' is outside the tool's declared scope ['arithmetic', 'reentrancy'] | — | — | — | — | — | — |
| `sguard` | `p2x-9fe31be514` | NO_PATCH | results/phase5/demo/arithmetic/repair_task.json | — | — | — | — | — | — |
| `sguard` | `p2x-b95a034dfc` | OUT_OF_SCOPE | category 'accounting' is outside the tool's declared scope ['arithmetic', 'reentrancy'] | — | — | — | — | — | — |
| `sguard` | `sbh-00c938451f` | OUT_OF_SCOPE | category 'unchecked_low_level_calls' is outside the tool's declared scope ['arithmetic', 'reentrancy'] | — | — | — | — | — | — |
| `sguard` | `sbh-18c0257da0` | NO_PATCH | built from results/phase6/pilot/detection/patchwarden/raw/sbh-18c0257da0/discovery/discovery.json (arithmetic.no_wraparound.b77d1a0a; unreviewed requirement: research mode) | — | — | — | — | — | — |
| `sguard` | `sbh-2919a2f1b2` | NO_PATCH | patchwarden claimed no violation in the named function(s): no requirement to verify against | — | — | — | — | — | — |
| `sguard` | `sbh-63c4287850` | NO_PATCH | patchwarden claimed no violation in the named function(s): no requirement to verify against | — | — | — | — | — | — |
| `sguard` | `sbh-65e595ee2c` | PATCHED | patchwarden claimed no violation in the named function(s): no requirement to verify against | — | — | — | — | — | — |
| `sguard` | `sbh-8b477a5b38` | OUT_OF_SCOPE | category 'unchecked_low_level_calls' is outside the tool's declared scope ['arithmetic', 'reentrancy'] | — | — | — | — | — | — |
| `sguard_plus` | `p2x-3c9e7696cb` | OUT_OF_SCOPE | category 'access_control' is outside the tool's declared scope ['arithmetic', 'reentrancy', 'unchecked_low_level_calls'] | — | — | — | — | — | — |
| `sguard_plus` | `p2x-4bf49cdbab` | OUT_OF_SCOPE | category 'multi_transaction' is outside the tool's declared scope ['arithmetic', 'reentrancy', 'unchecked_low_level_calls'] | — | — | — | — | — | — |
| `sguard_plus` | `p2x-8d2fdb5677` | OUT_OF_SCOPE | category 'state_transition' is outside the tool's declared scope ['arithmetic', 'reentrancy', 'unchecked_low_level_calls'] | — | — | — | — | — | — |
| `sguard_plus` | `p2x-9fe31be514` | PATCHED | results/phase5/demo/arithmetic/repair_task.json | inconclusive_repair | False | True | True | 20.57 | insufficient_reviews |
| `sguard_plus` | `p2x-b95a034dfc` | OUT_OF_SCOPE | category 'accounting' is outside the tool's declared scope ['arithmetic', 'reentrancy', 'unchecked_low_level_calls'] | — | — | — | — | — | — |
| `sguard_plus` | `sbh-00c938451f` | PATCHED | patchwarden claimed no violation in the named function(s): no requirement to verify against | — | — | — | — | — | — |
| `sguard_plus` | `sbh-18c0257da0` | NO_PATCH | built from results/phase6/pilot/detection/patchwarden/raw/sbh-18c0257da0/discovery/discovery.json (arithmetic.no_wraparound.b77d1a0a; unreviewed requirement: research mode) | — | — | — | — | — | — |
| `sguard_plus` | `sbh-2919a2f1b2` | PATCHED | patchwarden claimed no violation in the named function(s): no requirement to verify against | — | — | — | — | — | — |
| `sguard_plus` | `sbh-63c4287850` | ERROR | patchwarden claimed no violation in the named function(s): no requirement to verify against | — | — | — | — | — | — |
| `sguard_plus` | `sbh-65e595ee2c` | PATCHED | patchwarden claimed no violation in the named function(s): no requirement to verify against | — | — | — | — | — | — |
| `sguard_plus` | `sbh-8b477a5b38` | ERROR | patchwarden claimed no violation in the named function(s): no requirement to verify against | — | — | — | — | — | — |

* **NOT_EXECUTED repair tools** (listed, never scored): `acfix`: no public implementation was found; `patchwarden_combined`: no model selected: the researcher must name an installed model (--model); `patchwarden_counterexample`: no model selected: the researcher must name an installed model (--model); `patchwarden_none`: no model selected: the researcher must name an installed model (--model); `patchwarden_static`: no model selected: the researcher must name an installed model (--model); `contracttinker`: needs the OpenAI API (no key is configured; a cloud LLM is outside this study's local-SLM setting); `definery`: needs an author-written correctness property, violating trace and driver contract per task; none exist for the benchmark tasks; `ollama_compiler_tests`: no model selected: the researcher must name an installed model (--model); `ollama_direct`: no model selected: the researcher must name an installed model (--model); `smartfix`: the SmartFix Docker image is not built: it compiles Z3 from source and installs ~50 solc versions, beyond this session's disk allowance
* **Human adjudication:** no independent reviewer took part. Every verified patch is `insufficient_reviews`, and no human-correctness number is reported.
* **Inputs given to each system:** every record stores `inputs_given` (source directory, entry file, compiler, deployment candidates, and the sha256 of every source file). Repair records also store the `authorized_info` given to every repair tool, identical across tools. sGuard and sGuard+ do not consume it: they detect before they patch.
* **Resources:** each record stores wall time, CPU time and peak RSS of the tool's child processes. For Docker tools, CPU and RSS measure the docker client only (`process.resource_scope`).

## Reproducibility

`results/phase6/pilot/environment.json` (`patchwarden.phase6_environment/1`, written by `python scripts/phase6_pilot.py env`):

* platform `Linux-6.18.44-fc-v310-x86_64-with-glibc2.39`, 4 CPUs, Python 3.12.3; patchwarden rules hash `f0acc0e40298cddf` (unchanged from Phase 5);
* forge Version: 1.5.1-stable; anvil Version: 1.5.1-stable; halmos 0.3.3; Slither 0.11.6; Z3 (Python) 4.12.6; Node v22.23.4; Docker version 29.9.2, build a82e528;
* solc used by the pilot: 0.4.25 (sha256 `c9b268750506b88f…`); 0.8.28 (sha256 `9a0fb7e0db2c0641…`);
* ItyFuzz binary sha256 `69d5c3c47dc74d20e1215d473ce263a26879a73a1ee497e14b17572ea69a0ba7`;
* sGuard commit `643c5f67f21d5a433965218a84ce407d93ccdc23` (`src/index_smartfix.js` sha256 `b52f5a109abdbc05…`);
* sGuard+ image `patchwarden/sguardplus:e2311934` id `sha256:405363114efd…`, word2vec model sha256 `3392febd4ba08c99…`;
* SymGPT commit `4d4cd6b646f6cce7aae7ac233639fa0e27dc8faa`, Python 3.12.3, slither-analyzer 0.10.2, z3-solver 4.12.2.0, solc-select 1.2.0, crytic-compile 0.3.11;
* benchmark hashes: as frozen (above), 1 amendment.

Every per-run record (`results/phase6/pilot/detection/<tool>/<case>.json`, `repair/<tool>/<case>.json`) stores the tool's pinned facts, its availability check, the exact inputs given (with sha256), the start and finish time, the exit status, timeouts and errors, the findings or the patch, and wall/CPU/RSS. The raw tool outputs are kept under `raw/`, patchwarden discovery runs under `raw/<case>/discovery/`, the obligation manifests under `obligation_manifests/`, and the verification records under `verification/<case>/<candidate>/cfg-<hash>/run-<id>/`.

Installing the external tools (into `$patchwarden_P6_TOOLS`; third-party code stays outside the repository):

```bash
export patchwarden_P6_TOOLS=$HOME/.patchwarden-p6-tools patchwarden_P6_WORK=/tmp/patchwarden-p6-work
# ItyFuzz: the pinned nightly release
mkdir -p $patchwarden_P6_TOOLS/ityfuzz/bin && curl -fsSL -o $patchwarden_P6_TOOLS/ityfuzz/ityfuzz.tar.gz https://github.com/fuzzland/ityfuzz/releases/download/nightly-fb4e87a36ae3b4596fe74178004d1b51e4cfcad5/ityfuzz_nightly_linux_amd64.tar.gz
echo 'd0f38ac927f001cbda556b7e8cb09043e8e54267f0829d69d21d966af8f9738a  '$patchwarden_P6_TOOLS/ityfuzz/ityfuzz.tar.gz | sha256sum -c - && tar -xzf $patchwarden_P6_TOOLS/ityfuzz/ityfuzz.tar.gz -C $patchwarden_P6_TOOLS/ityfuzz/bin
# sGuard (the SmartFix artifact's runner index_sGuard/index.js is its documented single-file entry point)
git clone https://github.com/duytai/sGuard $patchwarden_P6_TOOLS/sguard && (cd $patchwarden_P6_TOOLS/sguard && git checkout 643c5f67f21d5a433965218a84ce407d93ccdc23 && npm install)
git clone https://github.com/kupl/SmartFix-Artifact /tmp/smartfix && git -C /tmp/smartfix checkout 5c891ff147242036e8a9d5cb48fc673065668e59 && cp /tmp/smartfix/index_sGuard/index.js $patchwarden_P6_TOOLS/sguard/src/index_smartfix.js   # sha256 b52f5a109abdbc05...
# sGuard+: Docker image + the authors' word2vec model (mounted read-only; the container has no network)
C=$(mktemp -d) && cp bench/phase6/docker/sguardplus/Dockerfile $C/ && cp /etc/ssl/certs/ca-certificates.crt $C/proxy-ca.crt   # or the CA bundle of your HTTPS proxy (see the Dockerfile comment)
docker build --build-arg HTTPS_PROXY --build-arg HTTP_PROXY -t patchwarden/sguardplus:e2311934 $C
mkdir -p $patchwarden_P6_TOOLS/sguardplus && curl -fsSL 'https://drive.google.com/uc?id=1P1VrXIMx5Iglm0ek4qcnGuMicxcALaa-&export=download' -o $patchwarden_P6_TOOLS/sguardplus/word2vec.model
sha256sum $patchwarden_P6_TOOLS/sguardplus/word2vec.model   # 3392febd4ba08c993c16631996147156d2104aa62961c83985e4b17e80987c0c
# SymGPT: the pinned commit (code, rule corpora) and a Python 3.12 environment
git clone --filter=blob:none --no-checkout https://github.com/symbolic-gpt/symgpt $patchwarden_P6_TOOLS/symgpt/src && (cd $patchwarden_P6_TOOLS/symgpt/src && git sparse-checkout set --no-cone '/py/' '/erc/' '/x' '/pyproject.toml' '/requirements.txt' '/README.md' '/LICENSE' '/LICENSE-DATA' '/tests/' && git checkout 4d4cd6b646f6cce7aae7ac233639fa0e27dc8faa)
python3.12 -m venv $patchwarden_P6_TOOLS/symgpt/.venv && $patchwarden_P6_TOOLS/symgpt/.venv/bin/pip install -r $patchwarden_P6_TOOLS/symgpt/src/requirements.txt
```

Re-running the pilot (resumable; `--force` re-runs existing records):

```bash
python scripts/phase6_pilot.py env && python scripts/phase6_pilot.py tools
python scripts/phase6_pilot.py detect --tools patchwarden,slither,ityfuzz_all,symgpt
python scripts/phase6_pilot.py repair --tools sguard,sguard_plus,smartfix,definery,contracttinker,acfix,ollama_direct,ollama_compiler_tests,patchwarden_none,patchwarden_static,patchwarden_counterexample,patchwarden_combined
python scripts/phase6_pilot.py score && python scripts/phase6_fill_docs.py
```

## Exact next commands for the complete Phase 6 experiment

Run in this order. The final held-out run happens once, after the protocol is settled, and nothing is tuned on it.

1. **Select and record the SLM** (the researcher's choice; patchwarden never picks, pulls or substitutes one):

   ```bash
   patchwarden repair models                   # the installed models, digests and details on the configured server
   ```

2. **Part B, the real Ollama experiment** (Phase 5 tasks with independently established requirements; six arms,
   one generator object, equal attempts and inference deadline):

   ```bash
   python scripts/phase6_ollama_experiment.py --model MODEL --max-attempts 3 --inference-s 1800 --total-s 3600 --seed 0
   ```

3. **Pilot repair with the SLM arms** (protocol test on development and calibration cases):

   ```bash
   python scripts/phase6_pilot.py repair --model MODEL --force --tools ollama_direct,ollama_compiler_tests,patchwarden_none,patchwarden_static,patchwarden_counterexample,patchwarden_combined
   python scripts/phase6_pilot.py score && python scripts/phase6_fill_docs.py
   ```

4. **Settle the protocol issues the pilot found** (before any held-out run, the same way for every tool):
   * how the verifier handles Halmos artifact-parsing warnings for helper contracts that a patch adds (sGuard+'s
     `sGuardPlus` base), without ever counting an unparsed or missing solver result as a pass;
   * where the repair requirements come from: independently written requirements (repair tasks) for the
     repair-eligible held-out cases, or an explicit restriction to cases with an patchwarden-claimed requirement;
   * ItyFuzz in both configurations (default detectors and `-d all`), reported separately (the commands below).

5. **Screen the FORGE-Curated and EVMbench subsets** (multi-file projects). This needs a project-level input
   (repository or source root plus build) for every adapter, and a finding-level labeling of which findings fall into
   which category. Until then the driver records those cases as NOT_EXECUTED (screening pending). The screening uses
   the benchmark files only, never tool results.

6. **The final held-out run** (frozen hashes are checked first; resumable; results in `results/phase6/heldout/`):

   ```bash
   python scripts/phase6_pilot.py env --split final_heldout --confirm-final
   python scripts/phase6_pilot.py tools --split final_heldout --confirm-final --model MODEL
   python scripts/phase6_pilot.py detect --split final_heldout --confirm-final --tools patchwarden,slither,ityfuzz,ityfuzz_all,symgpt
   python scripts/phase6_pilot.py repair --split final_heldout --confirm-final --model MODEL --tools sguard,sguard_plus,ollama_direct,ollama_compiler_tests,patchwarden_none,patchwarden_static,patchwarden_counterexample,patchwarden_combined
   python scripts/phase6_pilot.py score --split final_heldout --confirm-final
   ```

   Run tools one at a time (or on separate machines) so fixed wall-clock budgets do not compete for CPUs.

7. **Blinded human adjudication** (at least two independent reviewers per candidate; disagreements adjudicated
   explicitly). Use the Phase 5 protocol on the verification records (directories are searched for
   `verification.json`; keep the key away from the reviewers):

   ```bash
   patchwarden repair verify-export-blind --records results/phase6/heldout/verification --output review_pkg --key review_key.json --evaluators 2
   # each evaluator completes review_pkg/review_forms/evaluator_<n>.json independently; then, one import per form:
   patchwarden repair verify-import-reviews --form review_pkg/review_forms/evaluator_1.json --key review_key.json
   patchwarden repair verify-import-reviews --form review_pkg/review_forms/evaluator_2.json --key review_key.json
   patchwarden repair verify-adjudication-form --records results/phase6/heldout/verification --key review_key.json --output adjudication_form.json
   patchwarden repair verify-score --records results/phase6/heldout/verification --output results/phase6/heldout/repair_scores.json
   ```

8. **Archive and verify:** `python scripts/phase6_archive.py build && python scripts/phase6_archive.py verify <empty dir>`.

## Limitations

* **No comparative result yet.** The pilot is a protocol test on 16 development and calibration cases. Its
  numbers are not a held-out comparison, and they support no claim of superiority, equivalence or zero-day discovery.
  patchwarden was built on the development split, including the authored fixtures, and the calibration cases were
  evaluated in Phase 3, so the pilot favours patchwarden by construction. The final held-out benchmark is frozen and
  untouched.
* **No real SLM result.** No Ollama server or researcher-selected model is available here. Part B and the six SLM
  repair arms are NOT EXECUTED, and no number stands in for them.
* **Baselines that could not run** are NOT_EXECUTED with their reason, never zero:
  * SmartInv: GPU-class hardware, an OpenAI key, VeriSol on a specific kernel, hard-coded paths;
  * PropertyGPT: no tool source code is released;
  * SmartFix: the Docker image compiles Z3 from source and installs about 50 solc versions, beyond this session's
    disk allowance;
  * DeFinery: needs an author-written property, a violating trace and a driver contract per task;
  * ContractTinker: needs the OpenAI API, outside the local-SLM setting;
  * ACFix: no public implementation was found.
* **Pilot deviations from the protocol, disclosed:**
  * the patchwarden and ItyFuzz detection runs ran concurrently on 4 CPUs (with Slither, a Docker build and SymGPT at
    times), so the fixed 240 s budgets may have had less CPU than on an idle machine. Runtimes are indicative;
  * ItyFuzz used `-d all` (`ityfuzz_all`), every detector, not only its high-confidence default. Its Reentrancy
    oracle stops at its first report within a second on contracts that send ether with `call`, including two
    benign controls. The held-out commands therefore run both configurations and report them separately;
  * ItyFuzz aborted on one contract (`sbh-65e595ee2c`) with a main-thread stack overflow (default 8 MB stack). To
    check whether this was an environment limit, the pilot tried two more limits (evidence in
    `detection/ityfuzz_all/superseded/`, not scored):
    * a 256 MB stack also overflowed, after about 1 s;
    * an unlimited stack let it fuzz, but the kernel killed it for lack of memory after 17 s at 13.9 GB.

    The recursion is unbounded, so a higher limit is no fix and endangers concurrent runs. The protocol keeps the
    default limits, and the original record (a tool error, scored UNKNOWN) stands;
  * the machine restarted during the ItyFuzz runs. The interrupted case had no record yet; the resumable driver
    ran it and the remaining case afterwards (marked in `detect_baselines.log`);
  * the first SymGPT pilot invocation failed in the adapter (an attribute-name bug, before SymGPT ran). It was fixed
    and re-run with `--force`; the failed log is kept (`detect_symgpt_attempt1_adapter_bug.log`);
  * the repair-only information was amended once, before any repair tool ran (see Part C).
* **Adapter decisions, documented in the tool table:**
  * sGuard+ needed three environment-only fixes to build and run as documented: the `excrytic-compile` typo, a C
    compiler for `pysha3`, and the solc download (its `urllib` User-Agent is refused by binaries.soliditylang.org).
    Its pre-trained word2vec model is mounted, because the container has no network;
  * SymGPT is scored only on its applicable subset: contracts it recognises as ERC20/721/1155, and a labeled root
    cause in an ERC-specified function. Its rule-type → family mapping is ours and conservative. It chooses its own
    compiler (the lowest version matching the pragma) and skips an indented pragma, which made one pilot case fail
    (the original dataset file has the same indentation).
* **Repair verification depends on a requirement.** A baseline patch is verified only against a task the verifier
  can check:
  * the Phase 5 task (an independently established requirement) for the four authored fixtures;
  * otherwise a requirement patchwarden's own pilot discovery claimed in a function named by the authorized information
    (unreviewed: research mode, provisional at best).

  Patches on other cases are reported as produced but unverified, never as correct or incorrect. This ties
  verifiability to patchwarden's detection, a bias the held-out report must state, or remove with independently
  written requirements.
* **Held-out coverage gap.** The fresh held-out subsets add sb-heists categories that patchwarden does not support
  (reentrancy, unchecked calls, randomness, time, front-running, denial of service). Categorized held-out cases in
  patchwarden-supported families are few, and accounting and multi-transaction defects appear only after the
  FORGE-Curated / EVMbench screening (pending, finding-level).
* **Verifier tooling on baseline patches.** sGuard+ adds an abstract base contract (`sGuardPlus`, with an
  internal constructor) to every patch. Halmos cannot parse that contract's build artifact (`KeyError: 'metadata'`)
  and exits non-zero with a global warning. Under the Phase 5 rules, that is never a bounded claim, so the verified
  sGuard+ patch is `inconclusive_repair` (`security.main` UNKNOWN). This comes from the tooling, not from a verdict
  on the patch. It must be resolved before the held-out run, for every tool alike, without relaxing the rule that a
  missing or unparsed solver result never counts as a pass.
* **Bounded verification only.** Every verification label holds within the stated bounds (Phase 5); none is
  functional equivalence. Human correctness needs at least two independent blinded reviews, and none exist yet.
