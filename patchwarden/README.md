# PatchWarden

**An Evidence-Guided Neuro-Symbolic Framework for Smart-Contract Vulnerability Discovery and Verified Repair.**

## Project scope and research phases\n\nThe original Phase 1 specification in the development transcript is detection-focused: Slither analysis, explicit properties, Halmos/Z3 bounded checking, and Foundry replay. It explicitly excludes patch generation, LLM inference, and baseline comparison from Phase 1. The supplied repository is a later, expanded research snapshot: it retains that detection core and also includes subsequent discovery, benchmark, and experimental repair/patch-generation work. These later components should not be presented as Phase 1 deliverables or as evidence that every repair experiment is production-ready. The transcript's final pages show unfinished benchmark work and a session time limit, so the transcript is not a clean final acceptance report.\n\n## Start here: the detection pipeline

PatchWarden finds defects in Solidity contracts in four steps:

1. it infers properties the code should keep, from Slither facts and a dependency graph;
2. it checks bounded call sequences against those properties with Halmos and Z3;
3. it replays every violation as concrete transactions on the original compiled contract (Foundry, with an
   independent Anvil check);
4. it reports a finding only when the replay reproduces the violation.

The detector rules are versioned: v1 is frozen (rules hash `f0acc0e40298cddf`), and v2 to v6 are overlays on it. Each
version was pre-registered before it ran on a benchmark.

**The full record** of the detection work (every change from v1 to v6, each component, which benchmarks were used and
which were not, results, fairness, and comparisons with PropertyGPT, Slither and other tools) is in
**[docs/DETECTION_PIPELINE.md](docs/DETECTION_PIPELINE.md)**.

### Results at a glance

PropertyGPT's benchmark (NDSS 2025), the 35 units without data issues, detected units by the benchmark's own labels.
These are development results: rules v2 to v4 were designed after reading this benchmark's misses.

| Tool | 7 CVE ports | 10 CVE originals | 18 incidents |
|---|---|---|---|
| PropertyGPT (published) | 5 | not reported | 14 (6 without added knowledge) |
| PatchWarden rules v4 | 4 | 6 | 9 |
| PatchWarden rules v4 or its model arm | 4 | 7 | 11 |
| Slither 0.11.6 (our run) | 1 | 1 | 5 |

CGT, integer overflow (SWC-101): the pre-registered test set has 267 contracts judged vulnerable that no arm had run,
and 239 judged not vulnerable. 95% Wilson intervals.

| Row | Precision | Recall | F1 |
|---|---|---|---|
| PatchWarden rules v6, proven | 100% [94.2, 100] | 23.6% [18.9, 29.0] | 0.382 |
| PatchWarden rules v6, proven or possible (separate tier) | 94.7% [88.3, 97.7] | 33.7% [28.3, 39.6] | 0.497 |
| PatchWarden rules v4 | 97.7% [87.9, 99.6] | 15.7% [11.8, 20.6] | 0.271 |
| Slither 0.11.6 | 91.8% [82.2, 96.5] | 21.0% [16.5, 26.2] | 0.342 |

A finding is a replay-confirmed violation of an inferred property: a lead to review, not a proven vulnerability.

### Quick start: run the detector on a contract

```bash
git clone https://github.com/JoydeepRay11/smartcontracts && cd smartcontracts/patchwarden
./scripts/setup_env.sh
export PATH=$PWD/.venv/bin:$HOME/.foundry/bin:$PATH
```

`setup_env.sh` creates `.venv`, installs the package with Slither, Halmos, Z3 and solc-select, installs Foundry if it
is missing, and vendors `forge-std` and `halmos-cheatcodes`. It also clones the Phase 1 datasets, which the detector
does not need. Halmos starts `forge` from `PATH`, so the `export` line is required.

Run the detector on one Solidity file:

```bash
.venv/bin/python -I scripts/detect_file.py tests/fixtures/rules_v6/ret-mul.sol --contract Quote --rules v6
```

```
rules: rules f0acc0e40298cddf+v2.b71272265959+v3.79b778d7621b+v4.8c0491167d99+v5.de0314c034bd+v6.455e7f70fbe3
run: completed in 34.55 s
claimed findings (replay-confirmed violations of inferred properties): 1
  [arithmetic] no_wrap_probe: a successful call to quote(uint256,uint256) wraps no unchecked arithmetic operation
      witness: quote(uint256,uint256)
...
record: results/runs/detect-<time>-ret-mul/findings.json
```

| Option | Meaning |
|---|---|
| `source` | one Solidity file (imports are not resolved) |
| `--contract NAME` | the contract to deploy (default: every contract no other contract inherits) |
| `--solc X.Y.Z` | compiler version (default: the highest released version the pragma allows; 0.4.25 without a pragma). Missing versions are installed through solc-select |
| `--rules v1`…`v6` | rules version (default v6). Run one version per process |
| `--budget S` | hard time budget for the main run in seconds (benchmarks: 240). Tiers and compiling come on top |
| `--out DIR` | output directory (default `results/runs/detect-<time>-<file>`) |

The output directory holds:

* `findings.json`: the findings record, the tiers and the run status;
* `input/`: the blinded input the detector saw;
* `work/`: the discovery record, with every check, witness and replay.

To use the limits of the benchmark runs (4 CPUs, 8 GiB):

```bash
taskset -c 0-3 prlimit --as=8589934592 -- .venv/bin/python -I scripts/detect_file.py path/to/Token.sol --rules v6 --budget 240
```

### Reproduce the benchmark tracks

| Track | Rules | Document | Re-score from the committed records |
|---|---|---|---|
| PropertyGPT, all 47 inputs | v1 | [docs/PROPERTYGPT_TRACK.md](docs/PROPERTYGPT_TRACK.md) | `scripts/pgpt_native.py score --mat <dir>` |
| PropertyGPT, 35-unit subset | v2, v3, v4 and model arms | [docs/PROPERTYGPT_TRACK.md](docs/PROPERTYGPT_TRACK.md) | `scripts/pgpt_v2.py`, `pgpt_v3.py`, `pgpt_v4.py score --mat <dir>` |
| CGT sample 1 | v4 | [docs/CGT_TRACK.md](docs/CGT_TRACK.md) | `scripts/cgt_track.py score` |
| CGT sample 2 | v5, v4 | [docs/CGT_SAMPLE2.md](docs/CGT_SAMPLE2.md) | `scripts/cgt2_track.py score` |
| CGT test set | v6, v4 | [docs/CGT_V6.md](docs/CGT_V6.md) | `scripts/cgt3_track.py score` |

Each document ends with the commands that rebuild the inputs from the public benchmark repositories at the pinned
commits and re-run detection. The benchmark sources are not in this repository; only identifiers, hashes, labels and
our records are. Every runner checks the pre-registered file hashes and refuses to run if one differs. The model arms
call models on Ollama Cloud, and their sampling cannot be reproduced exactly.
[PUBLIC_REPOSITORY.md](PUBLIC_REPOSITORY.md) lists what the public copy leaves out or redacts (replay bundles,
benchmark sources, model prompts) and the checks run before publishing.

### Tests

```bash
.venv/bin/python -m pytest -q tests/unit
```

```bash
.venv/bin/python -m pytest -q tests/integration/test_rules_v6_synthetic.py
```

The integration tests run Slither, Halmos, Z3, Foundry and Anvil on the synthetic contracts in `tests/fixtures/`.
A few older unit tests need the sb-heists dataset tasks (`patchwarden ingest --dataset sb-heists`).

### Where the detection code is

| Path | What it holds |
|---|---|
| `src/patchwarden/analysis/` | Slither facts, write effects, the Semantic Dependency Graph |
| `src/patchwarden/discovery/` | property inference, prioritization, exploration, strict conclusions (frozen v1 rules) |
| `src/patchwarden/properties/`, `symbolic/`, `replay/` | property model and harness, Halmos/Z3 checking and witnesses, Foundry and Anvil replay |
| `src/patchwarden/rules_v2/` … `rules_v6/` | the rules overlays (each `install()`s the earlier ones first) |
| `src/patchwarden/llmprops_v4/` | the model arms' knowledge base (BM25) and view calls |
| `src/patchwarden/bench/` | blind inputs, the benchmark adapters (patchwarden, Slither, …) and the findings record |
| `scripts/detect_file.py` | run one file; `scripts/pgpt_*.py`, `scripts/cgt*_track.py`: the benchmark runners and scorers |
| `bench/`, `results/` | pre-registrations, labels and hashes; scored results and per-contract records |

Section 4 of [docs/DETECTION_PIPELINE.md](docs/DETECTION_PIPELINE.md#4-components) describes each component.

### Toolchain used for the benchmark tracks

| Component | Version |
|---|---|
| Python | 3.13.18 |
| Slither | 0.11.6 |
| Halmos | 0.3.3 |
| Z3 | 4.12.6 |
| Foundry (forge, anvil) | 1.3.6 |
| Harness compiler | solc 0.8.28; targets use the version their pragma allows |

`setup_env.sh` installs the latest Foundry release. To match these runs exactly, install Foundry 1.3.6 into
`~/.foundry/bin`.

---

## Development history

The sections below are the earlier phase records, from the first detector (Phase 1) to the repair pilots. They are
kept as written.

Phase 1 is a working Solidity vulnerability **detection and counterexample-generation pipeline**.
It combines deterministic **static analysis** (Slither), **bounded symbolic property checking**
(Halmos + Z3), and **executable concrete replay** (Foundry, and an independent Anvil JSON-RPC
cross-check) to turn code-derived *hypotheses* into *confirmed findings backed by an
independently reproducible violating transaction*.

> Phase 1 does **not** implement patch generation, LLM inference, or baseline comparison. The
> interfaces are designed so those can be added in later phases (see *Next steps*).

> **Phase 1.1 (verification correctness hardening)** — multi-transaction witnesses that are
> replayed step by step in their recorded blocks; classification that never turns a timeout,
> interruption, incomplete-exploration warning, unmodeled behaviour or missing result into
> `PROVED_BOUNDED`; strict Foundry confirmation (successful run + fresh, matching evidence);
> Anvil replay that sends setup transactions and evaluates the actual property; and requirement
> provenance that separates inferred hypotheses from established security requirements. Details,
> Phase 1 vs 1.1 evidence, test results and limitations: [`docs/PHASE1_1.md`](docs/PHASE1_1.md).

> **Phase 2 (evidence-grounded semantic property discovery)** — PatchWarden now *generates* property
> hypotheses from source code, without labels:
> * a Semantic Dependency Graph built from Slither facts (`patchwarden sdg`);
> * deterministic inference of authorization, asset/balance, single-use and state-transition
>   properties, plus constrained relational templates (idempotency, independent-account
>   isolation, equivalent operations), each with evidence, assumptions and applicability
>   conditions;
> * a semantic prioritizer with a deterministic baseline;
> * verification by the unchanged Phase 1.1 Halmos checker and Foundry/Anvil replay;
> * strict classification: a replay-confirmed violation of an inferred hypothesis is **not** a
>   vulnerability, and only properties with explicit validation evidence yield confirmed
>   security findings.
>
> Run it with `patchwarden discover` and `patchwarden discovery-demo`. Details, controlled examples,
> results and limitations: [`docs/PHASE2.md`](docs/PHASE2.md).

> **Phase 2.1 (verification and evaluation hardening)** — makes the Phase 2 results
> scientifically reliable before any unknown-vulnerability work:
> * an audited bounded-proof refinement that separates per-function from complete-sequence
>   reachability and states the effective depth;
> * applicability checks with explicit applicable / unresolved / rejected outcomes for legitimate
>   repeated operations, valid workflow restarts and authorized cross-account effects;
> * an evaluation where inconclusive is never a negative (TP/FP/FN/TN plus separate unresolved,
>   unknown and unsupported cells);
> * property-inference metrics kept separate from detection metrics;
> * a fair semantic / deterministic / random prioritization comparison under identical budgets
>   and time limits;
> * an external validation set of previously unseen SmartBugs-curated contracts, run with frozen
>   rules.
>
> Details, actual results, the confusion matrix and limitations:
> [`docs/PHASE2_1.md`](docs/PHASE2_1.md).

> **Phase 3 (independent evaluation and semantic-guided exploration)** — an evaluation
> infrastructure built so PatchWarden and future baselines (SmartInv, PropertyGPT, ItyFuzz) can be
> scored identically, plus detection/compatibility improvements:
> * **root-cause-aware** true-positive matching (a finding must be about the labeled root cause,
>   not merely in the same function; ambiguous cases go to a human-review queue);
> * a frozen **external benchmark** (`src/patchwarden/bench/`) with a labels file kept separate from the
>   runner input, deduplication, revision grouping, strict dev/test separation, OpenZeppelin-based
>   benign controls, and coverage reported apart from precision/recall;
> * narrowly scoped **arithmetic** (`no_wraparound`) and **asset-conservation**
>   (`transfer_conservation`) templates with explicit, compiler-dependent assumptions;
> * **cost-aware** prioritization compared against semantic, deterministic and random under
>   identical per-contract wall-clock budgets;
> * **compatibility** fixes: multi-contract target selection, synthesized constructor arguments,
>   bounded dynamic-array inputs;
> * a controlled run comparing the **new and the old (Phase 2.1) framework on the identical cases**,
>   with a per-case adjudication record that independent reviewers can extend.
>
> **Result** (22 frozen TEST cases, SmartBugs-curated labels as given, root-cause matched):
>
> | | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED |
> |---|---|---|---|---|---|---|
> | new (Phase 3) | 5 | 0 | 10 | 0 | 5 | 2 |
> | old (Phase 2.1) | 0 | 0 | 15 | 1 | 2 | 4 |
>
> * All 5 TPs are statement-level matches on unchecked 0.4.x arithmetic, confirmed by Foundry and
>   reproduced on Anvil.
> * The author's adjudication (not independent) rules the 9 0.8.x revisions label-invalid, because
>   checked arithmetic cannot wrap. Over the remaining decided cases, recall is 0.625 for new and
>   0.0 for old.
> * Cost-aware prioritization reaches 5 of 5 defects at 5–40 s per contract, where semantic and
>   baseline reach 4. That is a one-defect, descriptive difference.
> * Six post-hoc problems are disclosed in `docs/PHASE3.md` §7.6, including a deployability
>   regression on a benign control (fixed and re-run separately) and a mislabeled rules hash.
>
> No patch generation, no zero-day / completeness / baseline-superiority claim. Details, the
> confusion matrices and limitations: [`docs/PHASE3.md`](docs/PHASE3.md). Run with
> `patchwarden bench-build` and `patchwarden bench-eval`.

> **Phase 3.1 (generalizable semantic exploration and independent evaluation)**:
> * a stricter oracle (protocol v2): a TN needs a held relevant check, an inconclusive or unexercised
>   result is UNKNOWN, reason codes are recorded, automatic / author / independent results are kept in
>   separate tiers, and root-cause annotations come with review sheets;
> * inference that reaches library code: helper-bound mapping keys, `*=`, parameter keys, per-update
>   checked/unchecked semantics, and authorization through helpers such as OpenZeppelin `_checkOwner()`;
> * a semantic-guided transaction **explorer** over (property, sequence) units, ordered by dependency-graph
>   relations, with deterministic, random, coverage and cost-aware variants;
> * **hard per-contract time limits** with full budget records, and live (not simulated) strategy
>   comparisons;
> * a **frozen, fresh held-out evaluation** of the new framework against the Phase 3 implementation on
>   identical inputs: 8 independent OpenZeppelin controls, 14 seeded faults and 17 unused natural
>   contracts.
>
> **Result** (frozen held-out set, protocol v2, author tier; the independent tier is pending):
> * 13 valid seeded faults: Phase 3.1 found 8 (recall over decided 0.8889), against 1 for Phase 3 (recall 0.1).
> * 8 benign controls: Phase 3.1 FP 1, TN 0, UNKNOWN 7; Phase 3 FP 1, TN 1, UNKNOWN 6.
> * Finding precision (author): 0.9091 vs 0.5.
> * Live ablation (seeded faults found): semantic 8, semantic_cost 9, semantic_no_sdg 8, deterministic 8, random 6, coverage 8.
> * Seeded faults are synthetic, and Phase 3 ran with a soft limit. See `docs/PHASE3_1.md` §7 and §10.
>
> Concise audited report: [`docs/PHASE3_1_REPORT.md`](docs/PHASE3_1_REPORT.md). Details, matrices, ablation
> and limitations: [`docs/PHASE3_1.md`](docs/PHASE3_1.md). Run with
> `patchwarden bench31 build|freeze|eval|ablation|summarize|audit` and `patchwarden discover --explore semantic`.
> `bench31 audit` rebuilds the completeness check, tier summaries, subset metrics and the portable export
> from the raw records. With `patchwarden_RESOLVE_ROOT=<checkout>`, it reads results only from that checkout.
> `scripts/phase31_archive.py build|verify|check` builds the archive and verifies it from an extracted copy
> (`results/phase3_1/zip_verification.json`).

> **Phase 4 (Ollama-based neuro-symbolic fault localization and automated patch generation)**:
> * a dependency-free **Ollama client**: connectivity check, installed models (`/api/tags`, `/api/show`), and
>   `/api/chat` with JSON-schema structured output. It supports retries, per-model temperature, context length,
>   seed, output limit and timeout, and records the model digest, settings, timings and token counts. A model
>   is only ever chosen explicitly (`--model`, `--model default` or an interactive choice), and nothing is ever
>   downloaded;
> * **repair eligibility**: by default only a replay-confirmed (Foundry + Anvil) violation of an *independently
>   established* requirement. Unreviewed hypotheses are admitted only in an explicit research mode, marked
>   provisional, and rejected requirements never;
> * a **FaultLocalizer**: counterexample-guided backward slicing over the witness, Slither write effects and
>   guards, and the Semantic Dependency Graph. It produces ranked, anchored, heuristic candidates in five
>   ablation modes;
> * **structured patches** (Pydantic edits with exact original text and anchors), generated by the selected
>   SLM from a focused prompt and applied only inside allowed regions of an isolated workspace;
> * **staged validation**: compile, interface, original-counterexample replay, regression tests, bounded
>   symbolic re-check, disabled-functionality detection from reachability covers, and related properties;
> * a bounded **feedback loop** (attempt, inference, validation and total budgets; duplicate detection; best
>   candidate), the `patchwarden repair` CLI, demonstrations and an ablation runner.
>
> Every repair is **provisional**. The Ollama path is tested against a mock server; no real model was available
> in the build environment, so real-model behaviour is untested. Details: [`docs/PHASE4.md`](docs/PHASE4.md).

> **Phase 4.1 (repair validation hardening and real Ollama testing)**:
> * a separate **patch-validation replay** (`repair/patch_replay.py`) that never asserts the outcome. It classifies
>   the original counterexample on the patched contract as one of:
>   * `VIOLATION_PERSISTS`;
>   * `PREVENTED_BY_CHECK` (the revert is attributed to a check the patch introduced);
>   * `NO_VIOLATION`;
>   * `UNEXPECTED_REVERT`, `HARNESS_FAILURE` or `EVIDENCE_INVALID` (UNKNOWN, never mitigation);
> * **strict regression-test judging**: a timeout, a non-zero exit, or a missing, skipped or unexplained test is
>   never a pass;
> * **one absolute inference deadline** shared by reranking, generation, structured-output and transport retries,
>   with per-run cost records;
> * **behaviour probes**, original vs patched, kept separate from function liveness: authorized calls and
>   hand-offs, parameter ranges, state updates, asset consistency, and property-judged witness variants. They are
>   conservative (FAIL only when the patch's own check blocks a legitimate call) and are not functional
>   equivalence;
> * **localization evaluation** against annotations derived from the vulnerable/corrected fixture diffs.
>
> Real-SLM evaluation is **NOT EXECUTED** in the build environment (no Ollama server; no model selected).
> `scripts/phase41_real_ollama.py --model <installed model>` runs it. Details: [`docs/PHASE4_1.md`](docs/PHASE4_1.md).

> **Phase 5 (independent neuro-symbolic repair verification)**: `patchwarden.verification` decides, from the ORIGINAL
> repair task and the PATCHED source only (never from the generator), whether a candidate:
>
> 1. eliminates the established violation;
> 2. eliminates the relevant alternative violations;
> 3. preserves legitimate behaviour;
> 4. introduces no verified regression.
>
> It provides:
> * **six labels** (`bounded_verified`, `security_passed_partial_preservation`,
>   `security_passed_preservation_unassessed`, `inconclusive_repair`, `incorrect_repair`,
>   `unsupported_verification`), which fix the Phase 4.1 label that read skipped preservation as success;
> * **independent property verification**: every sequence within the bounds, with fresh counterexamples confirmed by
>   concrete replay. Outcomes are complete-within-depth, bounded, violated, incomplete or unsupported; timeouts and
>   vacuity are never a proof;
> * a **relational product harness** (Halmos symbolic and Foundry concrete), comparing the original and patched
>   contracts on legitimate executions under explicit permitted differences: success, return data, storage,
>   balances, views and events;
> * **structured counterexample feedback** to the same user-selected SLM (`repair run --verify`);
> * a **verification protocol** for PatchWarden and external baselines (`repair verify`, `verify-batch`), with blinded
>   human adjudication by at least two separate evaluators, with explicit disagreement handling
>   (`verify-export-blind`, `verify-import-reviews`, `verify-adjudication-form`, `verify-score`).
>
> The **Phase 5 finalization** corrects four soundness problems of the interim verifier:
> * a truncated relational enumeration could PASS; the required, explored and omitted sequences are now recorded,
>   and any omission is UNKNOWN;
> * a failed forge process could PASS on per-test statuses; the strict Phase 4.1 judgement now applies to the
>   regression tests and the differential run;
> * unmodelled behaviour was not reported explicitly; it now feeds `preservation.model_coverage`;
> * research-only acceptance could be counted as a correct repair; separate technical, requirement-validation,
>   provisional and eligibility fields now prevent this.
>
> It also adds real-tool records for ten case types.
>
> Every verdict is bounded, not functional equivalence. Details: [`docs/PHASE5.md`](docs/PHASE5.md).

> **Phase 6 preparation (verification hardening and fair baseline evaluation)** prepares, but does not yet report,
> the comparison with external baselines:
> * **verification hardening**: a blocking `security.new_entry_points` obligation (an added public function must be
>   explored by every blocking security obligation and approved by a review bound to the patched source), a unique
>   run id next to a stable configuration hash (no record is ever overwritten), and an explicit task-specific
>   obligation manifest (`repair obligation-manifest`; a missing required obligation prevents `bounded_verified`);
> * **a frozen benchmark** (`bench/phase6/`): development, calibration and final held-out splits, with tool inputs,
>   labels and repair-only information in separate files and a leakage check;
> * **baseline adapters** (`patchwarden.bench.phase6.adapters`): Slither, ItyFuzz, SymGPT, sGuard and sGuard+ run here.
>   SmartInv, PropertyGPT, SmartFix, DeFinery, ContractTinker and ACFix are NOT_EXECUTED, each with its reason;
> * **common scoring** of detection (strict and conventional conventions, complete and common supported subsets)
>   and repair (every patch through the same independent verifier and obligation manifest);
> * **a controlled pilot** on 16 development/calibration cases (`scripts/phase6_pilot.py`), and the real-Ollama
>   experiment driver (`scripts/phase6_ollama_experiment.py`: NOT EXECUTED here, as no server or model exists).
>
> Details, pilot records and the exact next commands: [`docs/PHASE6_PREP.md`](docs/PHASE6_PREP.md).

> **Phase 6.1 (independent oracles and final evaluation readiness)** resolves the evaluation-validity issues the Phase 6
> pilot exposed, and keeps every earlier record unchanged:
> * **benchmark-independent repair oracles** (`bench/phase6_1/oracles/`). Each is written from external justification
>   and the original code, never from PatchWarden findings or any patch. Its executable security and legitimate-behaviour
>   tests are validated on the original and self-checked with fix/original/over-restrictive controls, then frozen.
>   Every tool's patch faces the same obligations, with unsupported, unreviewed, inconclusive and incorrect outcomes
>   kept apart;
> * **fail-closed source materialization** from pinned revisions (`scripts/phase61_materialize.py`);
> * **a strictly blind, versioned detector-input projection**, with an immutable adapter input and a file-access
>   audit of every detection adapter;
> * **automated screening of the FORGE-Curated and EVMbench projects**;
> * **blinded two-evaluator review packages**;
> * **a pilot rerun on hash-verified inputs**, with tools run sequentially under equal CPU and memory limits;
> * **a machine-checked readiness gate** (`python scripts/phase61_readiness.py`). The held-out run
>   (`scripts/phase61_pilot.py --split final_heldout --confirm-final`) refuses to start until every protocol and
>   independent-evaluation obligation is met. Missing, unsigned or tampered records count as unmet.
>
> The real Ollama experiment is NOT EXECUTED (no installed model). Verdict: **not ready** for the final held-out run.
> The gate's unmet obligations (held-out inputs, project builds and oracles, independent reviews, screening
> confirmation, the SLM arms) are listed in [`docs/PHASE6_1.md`](docs/PHASE6_1.md).

> **PatchWarden v2 repair pilot (20 sb-heists cases) and hard cases (16)** compare PatchWarden v2's property-gated repair
> with same-model controls and sGuard+, all graded by the hidden sb-heists evaluator, under protocols pre-registered
> before each run.
> **Pilot (20 cases):** controls 19 and 18 repaired, sGuard+ 12 (matching KTH on all 20), PatchWarden v2 4, and its
> exploratory revision 3 8, all with no wrong patches.
> **Hard cases** (bad randomness, denial of service, front-running, time manipulation, other):
> * the controls repair 6 and 5, but submit 10 and 11 wrong patches;
> * sGuard+ repairs 0 (as KTH reports);
> * PatchWarden v2, revision 3 and revision 4 repair 0, 0 and 1. The pre-registered criterion is not met.
>
> The candidate search found correct fixes the controls missed, but model-written properties rarely tell right from
> wrong patches. The coding-agent arm was not run. See [`docs/PILOT_V2.md`](docs/PILOT_V2.md); to reproduce,
> [`docs/PILOT_V2_RUNBOOK.md`](docs/PILOT_V2_RUNBOOK.md).

> **Business-logic benchmarks (built, not yet run):** adapters run the PatchWarden repair arms inside CyberChainBench
> (114 historical DeFi incidents, graded by replaying the incident on a fork) and EVMbench (22 audits, 44 gradable
> vulnerabilities, graded by exploit tests with gold patches), with same-model controls and baselines, a
> pre-registration (`bench/business/protocol.json`) and precision scoring. They are tested here with scripted model
> replies and real Foundry builds; the runs need archive RPC, explorer keys and Docker on your machine. See
> [`docs/BUSINESS_BENCH.md`](docs/BUSINESS_BENCH.md) and [`docs/BUSINESS_BENCH_RUNBOOK.md`](docs/BUSINESS_BENCH_RUNBOOK.md).

---

## What Phase 1 does (and does not) claim

* A **confirmed finding** = a justified, executable property + a symbolic counterexample +
  a concrete replay on the **original compiled contract** that reproduces the violation.
  `CONFIRMED` requires a completed, passing `forge test` run whose freshly written evidence
  (this run's token) records exactly the witness's transactions and a false property assertion.
* Only a confirmed violation of an **independently established requirement** — a property with
  explicit validation evidence (specification, design document, audit requirement or a named
  reviewer's attestation) — is a security finding (Phase 2). A user-supplied property is
  *unreviewed* until such evidence is attached. A confirmed violation of an unreviewed,
  inferred or label-derived property is reported as such, never as a security finding.
* Results are reported in three categories, conservatively:
  * **`VIOLATED`** — a violating execution was established (valid counterexample).
  * **`PROVED_BOUNDED`** — no violation exists in a *completely explored* bounded model **and**
    every required non-vacuity cover is reachable.
  * **`UNKNOWN`** — timeout or interrupted/abnormal Halmos run, solver `unknown`, incomplete
    exploration (loop/depth/width bound, per-check or global warning, unrecognized warning),
    all-paths-reverted, a Python exception, a missing or unreachable required cover, behaviour the
    model does not represent (delegatecall/external code, selfdestruct), an environment input
    not pinned across backends, entry points that could not be modeled, a truncated sequence
    enumeration, or a required sequence without a result. **None of these is ever reported as
    safe.**
* Dataset vulnerability labels are **never** treated as verified executable properties. In
  `blind` mode, labels/descriptions/fixes are withheld from the detector entirely.
* `PROVED_BOUNDED` is **bounded** safety (within explicit transaction-count, loop and input
  bounds and the stated adversary model), not a soundness or completeness claim.

---

## Architecture

```
src/patchwarden/
├── config.py              TOML config + env overrides
├── provenance.py          tool/dataset/vendor versions recorded in every result
├── cli.py                 `patchwarden` command-line interface
├── pipeline.py            orchestration: analyze / detect / replay / exploit-tests
├── demo.py                end-to-end demonstration (Phase 1 cases + multi-tx example)
├── toolchain/
│   ├── pragma.py          npm-semver pragma parsing + compiler selection
│   ├── solc.py            solc-select integration (checksum-verified binaries)
│   ├── foundry.py         workspace generation, forge build/test, artifacts
│   └── halmos.py          Halmos invocation + output parsing
├── datasets/
│   ├── manifest.py        task manifest; blind/guided separation of ground truth
│   ├── sanitize.py        comment/label stripping for blind mode (line-preserving)
│   ├── sbheists.py        sb-heists adapter
│   ├── forge_curated.py   FORGE-Curated adapter
│   └── controls.py        benign control fixtures + locally controlled examples
├── analysis/
│   ├── slither_runner.py  storage layout, calls, authorization, detectors → facts (JSON)
│   ├── effects.py         SlithIR write effects + guard comparisons (Phase 2 facts)
│   ├── sdg.py             Semantic Dependency Graph (patchwarden.sdg/1)
│   └── hypotheses.py      deterministic vulnerability hypotheses from facts
├── discovery/             Phase 2: infer.py (candidates), prioritize.py (semantic + baseline),
│                          run.py (pipeline), conclude.py (refinement + strict classification),
│                          evaluate.py (hidden expectations), demo.py
├── properties/
│   ├── model.py           structured property spec (pydantic)
│   ├── dsl.py             safe pre/post state-reference expression language
│   ├── templates.py       property templates → bounded check plan; sequence enumeration
│   ├── plan.py            check plan, call sequence and environment schedule
│   ├── evaluator.py       safe evaluator of compiled assumptions/assertions (Anvil judge)
│   └── harness.py         check plan → Halmos/Foundry Solidity harness
├── symbolic/
│   ├── detect.py          per-sequence symbolic detection orchestrator
│   ├── classify.py        VIOLATED / PROVED_BOUNDED / UNKNOWN classification + aggregation
│   └── witness.py         multi-transaction witness extraction (patchwarden.witness/2)
└── replay/
    ├── foundry_replay.py  concrete replay on the original contract (confirmation)
    ├── anvil_replay.py    independent live-node (JSON-RPC) reproduction
    └── exploit_tests.py   run a dataset's own exploit tests (known-exploit reproduction)
```

### Pipeline

```
ingest ─► task.json (+ ground_truth.json, guidance.json, original/)   [labels kept separate]
            │
analyze ─► Slither facts + detector warnings + hypotheses  (analysis.json)
            │
detect  ─► properties (synthesized from facts = inferred hypotheses, or user-provided requirements)
            └─ per entry-point sequence of length 1..depth: generate Halmos harness
               (each tx in its own block) → run (Z3, explicit bounds) → classify
               → extract multi-transaction witness                (detect.json, witnesses/)
            │
replay  ─► concrete Foundry test on the ORIGINAL compiled contract, every step in order
            │                                                     (CONFIRMED / UNCONFIRMED)
            └─ independent Anvil node: deploy, setup txs, every step; evaluate the property
                                                                  (replay.json, findings)
```

---

## Installation

Requirements: Python ≥ 3.11, `git`, a C toolchain, and network access to PyPI, GitHub and
`binaries.soliditylang.org`.

```bash
git clone <this-repo> PatchWarden && cd patchwarden
./scripts/setup_env.sh          # venv + package + Foundry + solc + vendored libs + datasets
source .venv/bin/activate
patchwarden doctor                  # verify forge / anvil / cast / halmos / z3
```

`scripts/setup_env.sh` is idempotent. It:

1. creates `.venv` and installs the package (`pip install -e ".[dev]"`),
2. installs **Foundry** (`forge`, `anvil`, `cast`) and the **solc** versions the demo needs
   (0.4.25, 0.8.28, 0.8.30) via `solc-select`,
3. vendors pinned Solidity libraries into `vendor/`
   (`forge-std@v1.11.0`, `halmos-cheatcodes@6da4e69`),
4. clones the datasets at pinned revisions into `data/datasets/`.

**Halmos + Z3** are installed as Python packages (`halmos`, `z3-solver`). The symbolic engine
is **not** written from scratch — PatchWarden drives Halmos.

For the optional *known-exploit reproduction* (`patchwarden exploit-tests`) you also need Node ≥ 20:

```bash
./scripts/install_exploit_tests.sh    # npm ci in the sb-heists Hardhat project
```

### Verified toolchain (Phase 1 environment)

The detection tracks (PropertyGPT, CGT) ran with the newer versions listed under
[Toolchain used for the benchmark tracks](#toolchain-used-for-the-benchmark-tracks).

| Component | Version |
|---|---|
| Python | 3.12.3 |
| Foundry (forge/anvil/cast) | 1.5.1-stable |
| Slither | 0.11.6 |
| Halmos | 0.3.3 |
| Z3 | 4.12.6 |
| solc | 0.4.25, 0.8.28, 0.8.30 (via solc-select) |
| Node / npm (exploit tests only) | v22.23.4 / 10.9.9 |

Datasets (pinned): **sb-heists** `ac0fbc2`, **FORGE-Curated** `c2829d4`.
Every result file embeds a full `provenance` block with these versions, dataset revisions,
Solidity versions, timeouts and bounds.

---

## Commands

```bash
# 1. Ingest a dataset into standardized task manifests
patchwarden ingest --dataset sb-heists --output data/tasks
patchwarden ingest --dataset forge-curated
patchwarden ingest --dataset controls
patchwarden ingest --dataset local-examples   # locally controlled examples (examples/local/)

# List ingested tasks (opaque ids). --show-ground-truth is evaluation-only.
patchwarden tasks --dataset sb-heists --limit 5

# 2. Static + semantic analysis (Slither)
patchwarden analyze --task TASK_ID --mode blind
#   TASK_ID is an opaque id (e.g. sbh-7562b1224d) OR a human alias
#   (e.g. "sb-heists:access_control/unprotected0.sol"). Multi-file tasks take --file.

# 3. Symbolic detection (Halmos + Z3). Properties are synthesized from analysis unless --property is given.
patchwarden detect --task TASK_ID --mode blind
patchwarden detect --task TASK_ID --property properties/examples/access_control_owner.json --replay
#   --depth N overrides the transaction-sequence depth (1..4) of every property.

# Phase 1.1 two-transaction example: no single transaction violates the requirement ...
patchwarden detect --task local-examples:deposit-claim-vault \
               --property properties/examples/multitx_owner_integrity.json --depth 1 --replay
# ... but deposit() -> claimOwnership(address) does; confirmed by Foundry and Anvil
patchwarden detect --task local-examples:deposit-claim-vault \
               --property properties/examples/multitx_owner_integrity.json --depth 2 --replay

# 4. Replay / confirm a counterexample against the original compiled contract
patchwarden replay --task TASK_ID --witness path/to/NAME.witness.json
#   --task is optional (the witness carries its task id).

# 5. Phase 2: semantic property discovery (blind; no labels)
patchwarden ingest --dataset phase2-examples                 # controlled examples (examples/phase2/)
patchwarden sdg --task phase2-examples:staged-escrow-vulnerable
patchwarden discover --task phase2-examples:airdrop-vulnerable [--strategy semantic|baseline|random] \
                 [--seed N] [--budget N] [--time-limit S]
patchwarden review --discovery results/runs/<run>/discovery.json --reviews examples/phase2/reviews.json
patchwarden evaluate-discovery --discovery results/runs/<run>/discovery.json   # evaluation-only
patchwarden discovery-demo [--quick]       # controlled set: confusion matrix, inference metrics, prioritization

# 6. Phase 2.1: external validation set (frozen rules; benchmark labels read only after discovery)
patchwarden external-eval --output results/phase2_1/external
patchwarden compare-prioritization --external results/phase2_1/external/external_reevaluated.json

# Known-exploit reproduction (ground-truth driven; NOT blind discovery)
patchwarden exploit-tests --task sb-heists:access_control/unprotected0.sol

# Full demonstration
patchwarden demo                 # 3 vulnerable + 3 controls + multi-tx example (3 runs) + known-exploit reproduction
patchwarden demo --quick         # 1 vulnerable + 1 control + multi-tx example (depth 1 and 2)
```

`--mode blind` (default) hides all labels/guidance from the detector. `--mode guided` additionally
exposes a redacted audit finding / security requirement (never the reference fix).

Every command writes a structured JSON result (with provenance) under `results/runs/<run_id>/`
(or the demo directory), and prints it to stdout; human log lines go to stderr.

---

## Property specification

A property states *what must hold*, *under which assumptions*, *for which target*, *within which
bounds*, and *why it is justified*. Properties are a validated structured format (no unrestricted
natural-language synthesis in Phase 1). Templates:

| Template | Kind | Meaning |
|---|---|---|
| `authority_integrity` | access_control | an unauthorized caller cannot change an authority variable (scalar) or authorize a new address (mapping) |
| `ether_outflow_bounded` | accounting | an unauthorized caller cannot withdraw more than their ledger entitlement |
| `constructor_only` / `write_once` / `allowed_transitions` | state_transition | state changes only as permitted |
| `invariant` | state_invariant | a state invariant holds after the sequence |
| `pre_post` | function_contract | function pre/postconditions |
| `assertion` | assertion | a user Solidity assertion (via the safe DSL) |

Each property carries **non-vacuity covers** (e.g. *assumptions satisfiable*, *function
reachable*). A `PROVED_BOUNDED` result is downgraded to `UNKNOWN` if a required cover is
unreachable, so proofs cannot be vacuous. Worked examples:
`properties/examples/access_control_owner.json` (a correctly specified executable access-control
property), `properties/examples/benign_control_owner.json` (a benign control test),
`properties/examples/ether_outflow.json`, and `properties/examples/multitx_owner_integrity.json`
(a depth-2 requirement for the two-transaction example).

**Requirement provenance (Phase 1.1, revised in Phase 2).** Origin (`user_supplied`,
`inferred_from_code`, `dataset_label`) and semantic validation (`unreviewed`,
`independently_established` with explicit `validation.evidence`, `rejected`) are separate axes;
see [`docs/PHASE2.md`](docs/PHASE2.md) §2. Every property also records *why* it should hold:
`evidence.requirement_basis` ∈ `user_specified`, `external_specification` (requires a
`reference`), `inferred_from_code` (properties synthesized from static analysis, linked to the
hypothesis ids they came from), `dataset_label`. The claimed basis is metadata only: it never
establishes a requirement by itself. Origin and validation status are carried into detection
results, witnesses and the `findings[]` classification. Inconsistent combinations (e.g. a
synthesized property claiming to be user-specified) are rejected.

### Adversary model

Phase 1 uses one explicit model: **EOA** — the adversary controls externally owned accounts only
(`msg.sender == tx.origin`), deploys no contract code, and calls to non-existent addresses run no
code. Vulnerabilities that require contract-mediated calls (re-entrancy, `tx.origin` phishing) are
**out of scope** and reported as such, not as safe.

Concrete replay runs only in a local sandboxed EVM: the in-process Foundry test EVM and a local
Anvil node started for the replay (no live networks).

---

## Demonstration results (actual)

`patchwarden demo` (final Phase 1.1 run `results/demo/20261101T174047Z-demo-2fc5da`), blind mode, all
results produced by the real tools — no hardcoded outcomes. **`ok: true`, 9/9 checks.**

| Case | Properties (source) | Detection | Foundry replay | Anvil replay | Finding class |
|---|---|---|---|---|---|
| sb-heists `access_control/unprotected0.sol` | 1 (inferred) | **VIOLATED** | **CONFIRMED** | reproduced | inferred property |
| sb-heists `access_control/wallet_04_confused_sign.sol` | 3 (inferred) | **VIOLATED** (1), PROVED_BOUNDED (2) | **CONFIRMED** | reproduced | inferred property |
| sb-heists `access_control/multiowned_vulnerable.sol` | 3 (inferred) | **VIOLATED** (1), PROVED_BOUNDED (2) | **CONFIRMED** | reproduced | inferred property |
| **control** `unprotected-fixed` | 1 (inferred) | PROVED_BOUNDED | — | — | — |
| **control** `wallet-fixed` | 3 (inferred) | PROVED_BOUNDED (3) | — | — | — |
| **control** `missing-fixed` | 2 (inferred) | PROVED_BOUNDED (2) | — | — | — |
| **2-tx example** `deposit-claim-vault`, depth 1 | 1 (established) | UNKNOWN (no violation; `claimOwnership` alone always reverts) | — | — | — |
| **2-tx example** `deposit-claim-vault`, depth 2 | 1 (established) | **VIOLATED** by `deposit() -> claimOwnership(address)` | **CONFIRMED** | reproduced | **established requirement** |
| **2-tx example** `deposit-claim-vault`, depth 2 | 1 (synthesized) | **VIOLATED** by `deposit() -> claimOwnership(address)` | **CONFIRMED** | reproduced | inferred property |

The two-transaction example (`examples/local/DepositClaimVault.sol`) cannot be violated by a single
transaction. Its depth-2 witness has two steps: a deposit of ≥ 1 ether in block 7000001, then
`claimOwnership(newOwner)` in block 7000002. Foundry replays both steps in those blocks, and an
independent Anvil node does the same; both show `owner` changing from the deployer to the
attacker-chosen address. Replaying the witness twice gives identical transactions and states
(see [`docs/PHASE1_1.md`](docs/PHASE1_1.md) §7).

Controls produce **no** violations (no false positives); their applicable properties are
`PROVED_BOUNDED` with all required covers reachable. Findings on synthesized properties are
reported as violations of *inferred* properties; only the user-specified requirement yields a
security finding.

Known-exploit reproduction (`unprotected0` Hardhat test): **2/2 tests pass**. This is ground-truth
driven and is **not** blind discovery.

### Phase 2 discovery demo (actual)

`patchwarden discovery-demo` (run `results/discovery_demo/20261101T185726Z-discovery-demo-6be611`)
covers the four vulnerable/corrected pairs and three negative controls in `examples/phase2/`, in
blind mode:
* 11/11 examples agree with all 30 hidden expectations, and all 5 review checks pass.
* Every seeded defect is found, replay-confirmed (Foundry + Anvil), and reported as a
  `confirmed_violation_inferred_hypothesis`, never as a vulnerability.
* Every corrected contract has no violation.
* The negative controls' intended behaviours are also replay-confirmed violations of inferred
  hypotheses, or are rejected at applicability with recorded reasons.
* Only after explicit validation reviews do two violations become `confirmed_security_finding`.
  Reviewed-and-rejected properties never do.

This is agreement on a small authored set, not a precision/recall estimate. Full tables, runtimes
and limitations: [`docs/PHASE2.md`](docs/PHASE2.md).

### Phase 2.1 evaluation (actual)

Two sets of runs, both with frozen rules (`rules_hash 32920564ab9868d3`):
* the controlled demo, run `results/phase2_1/20261101T204601Z-discovery-demo-b24f36` (13 examples,
  56 author-specified labeled cases, blind exhaustive discovery);
* the external set in `results/phase2_1/external/` (16 previously unseen SmartBugs-curated
  contracts).

| Set | TP | FP | FN | TN | unresolved | unknown | unsupported |
|---|---|---|---|---|---|---|---|
| controlled, blind detection | 7 | 1 | 0 | 37 | 2 | 9 | 0 |
| controlled, validated after reviews (security findings only)¹ | 2 | 0 | 0 | 38 | 0 | 9 | 0 |
| external, benchmark labels (positives only) | 6 | — | 3 | — | 0 | 3 | 4 |

¹ The other 7 replay-confirmed violations await validation evidence.

* **Inconclusive results** are never counted as negatives.
* **Property inference** (controlled, separate from detection): precision 0.978,
  false-hypothesis rate 0.022, recall 0.898.
* **Refinement re-audit:** two of the four Phase 2 refined proofs are no longer justified
  (effective depth 0).
* **Prioritization:**
  * Controlled set: the semantic order finds more defects per candidate checked, but under equal
    time limits it shows no advantage over the deterministic baseline or a random order.
  * External set: semantic finds 6 of 6 labeled defects at budget 1, against 5 for baseline and
    3.15 for random. One defect separates semantic from baseline, so this is descriptive only.
* **Claims:** all defects found are known (seeded or benchmark-labeled); no zero-day discovery
  is claimed.

Details, the full confusion matrices and the limitations: [`docs/PHASE2_1.md`](docs/PHASE2_1.md).

### Reproduce

```bash
patchwarden demo --output results/demo
cat results/demo/*/demo.json          # checks[], experiments[], provenance
```

### Automated tests

```bash
pytest                 # 513 tests: 454 unit + 59 integration (last run, Phase 6 preparation, in 14 parts:
                       # 512 passed, 1 skipped = the real-Ollama test, which needs patchwarden_OLLAMA_TEST_MODEL;
                       # results/phase6/pytest_full_run.log)
pytest tests/unit      # fast, no external tools
pytest tests/integration   # runs slither/halmos/forge/anvil (auto-skipped if tools or datasets are absent)
```

Unit tests cover pragma/version selection, blind-mode sanitization & leakage, property-model
validation, the expression DSL, Halmos output parsing, result classification and aggregation,
multi-transaction witness extraction and plan consistency, harness generation, strict Foundry
confirmation decisions, Anvil property evaluation (evaluator, mapping slots, packed decoding),
requirement provenance, dataset parsing, and manifest mode separation. Integration tests assert
the vulnerable→VIOLATED+CONFIRMED and control→PROVED_BOUNDED discrimination end-to-end. They also
cover the two-transaction example at depth 1 and 2, deterministic replay, and the negatives that
must not be labelled CONFIRMED / reproduced / PROVED_BOUNDED: single-transaction and tampered
replays, stale evidence, a failed build, a within-entitlement withdrawal, a real loop-bound run
and a real timeout. Phase 1.1 details: [`docs/PHASE1_1.md`](docs/PHASE1_1.md).

Phase 2 tests cover:
* the provenance rules;
* SlithIR effects (on real Slither output) and the dependency graph;
* inference with applicability rejections;
* the relational templates and storage-mode harnesses;
* prioritization, refinement, conclusions and reviews;
* end-to-end discovery on six controlled examples, evaluated against their hidden expectations
  ([`docs/PHASE2.md`](docs/PHASE2.md)).

Phase 3 tests cover:
* root-cause matching: effect sites along the witness's causal chain, statement and header matches
  as TPs, and an unrelated violation in the labeled function never counted as a TP;
* scoring: the six cells for vulnerable and benign cases, adjudication precedence, and coverage
  reported apart from precision/recall;
* the corrected re-scoring: `LABEL_INVALID` exclusion, the provenance audit, and frozen files left
  untouched;
* the benchmark: label/manifest separation, deduplication and revision grouping (no revision of a
  development contract in TEST);
* compatibility: target selection, constructor-argument synthesis and pre-encoded deployment,
  bounded dynamic arrays through harness, witness and replay, and deployability with shadowed and
  synthetic functions;
* inference: compiler-gated `no_wraparound`, SafeMath not matched, the transfer shape;
* the cost-aware ranking and budget replay (one defect per case), and the memoized rules hash;
* end to end: the counter-overflow pair found, replay-confirmed and root-cause matched as a TP,
  with the corrected variant a TN ([`docs/PHASE3.md`](docs/PHASE3.md)).

Phase 3.1 tests cover:
* the v2 oracle: a benign TN needs a negative verification, a claimed finding on a benign case is an
  FP, reason codes, separate automatic / author / independent tiers, F1, and root-cause annotations;
* hard budgets: subprocess timeouts capped by the active budget, nothing started once it is
  exhausted, and completed / timed-out / not-run accounting;
* exploration: every strategy orders the same pool, the enabling prefix comes first, the
  deterministic, seeded-random, coverage and cost variants, dependency-graph relations, and
  interleaving under a budget;
* the held-out benchmark: no labels in the manifest, DEV separation, no Phase 3 TEST case reused, a
  configuration that differs from the frozen one refused, seeded operators that keep line numbers;
* the audit: every expected run accounted for, unresolved hypotheses never counted as findings, time to
  confirmation only from a Foundry-confirmed and Anvil-reproduced replay of the same sequence (ablation runs
  found through their markers), portable exports that leave sources untouched, and re-rooted references
  (also under a forced root);
* end to end, with a live hard limit: the overflow is confirmed and scored as a root-cause TP, and the
  corrected pair is a negative verification, not a vacuous TN ([`docs/PHASE3_1.md`](docs/PHASE3_1.md)).

Phase 4 tests cover:
* the Ollama client against a mock server:
  * installed models and exact tag matching;
  * explicit, saved-default and interactive selection, and refusal without a model;
  * no downloads, and the configure / status / models commands;
  * connection failures, malformed bodies, HTTP 5xx retries, 4xx without retry, and timeouts;
  * schema-validated replies with corrective retries, and repeatable requests;
* repair eligibility: established requirements, the research mode, and rejected, label-derived or unconfirmed
  violations;
* fault localization in all five modes;
* anchored patch application and the policy rules;
* duplicate normalization, the patch schema bounds, and the prompt contents;
* the Ollama and scripted generators;
* the bounded loop: feedback, duplicates, budgets, ineligible tasks, server failure, and the ablation runner;
* end to end on OwnedVault with real tools:
  * a scripted disabling candidate rejected and the guard provisionally validated;
  * the Ollama path through the CLI against a mock server;
  * a real-Ollama test, skipped unless `patchwarden_OLLAMA_TEST_MODEL` names an installed model
    ([`docs/PHASE4.md`](docs/PHASE4.md)).

Phase 4.1 tests cover:
* the patch-validation replay classifier, including regression tests that reproduce the Phase 4 acceptance
  weakness: assumptions no longer holding, an unrelated revert, and a harness that failed after writing evidence;
* revert decoding and attribution (messages, custom errors, panics, call reach, message-less checks);
* the regression-test judge: a non-zero exit, timeouts, partial or missing results, `setUp` failures, skipped or
  unexplained tests, and compile errors;
* the shared inference deadline (fake clock and transport; real-time loop and reranker runs);
* behaviour-probe construction and judging;
* diff-derived fault annotations and the real-Ollama driver's NOT EXECUTED paths;
* with real tools on OwnedVault ([`docs/PHASE4_1.md`](docs/PHASE4_1.md)):
  * the replay outcomes (persists, prevented, silent guard, unrelated revert, constructor failure);
  * the behaviour probes (guard PASS; disabling and misplaced guard FAIL; `address(0)` UNKNOWN);
  * regression-test judging on real forge output.

Phase 5 tests cover:
* the six repair labels, with regression tests for the Phase 4.1 acceptance-label limitation (both on its own
  validation-report format and with real tools);
* explicit permitted differences for each supported template;
* the product harness in both modes;
* the concrete differential judgement and deterministic hand-off vectors;
* counterexample decoding;
* obligation reconstruction from the original evidence, the outcome classes, and the verifier's own diff;
* structured feedback, blinded export/import/scoring, and an import check that keeps the verifier independent of the
  generator;
* the loop with the verifier: acceptance only by the verifier, with its feedback in the next prompt;
* with real tools on OwnedVault: a correct, an over-restrictive and an ineffective repair, a run with preservation
  disabled, a relational enumeration capped below the required sequences, and the `repair verify` CLI.

Phase 5 finalization tests (`tests/unit/test_phase5f_*.py`) cover:
* relational enumeration completeness: 6 functions at depth 2, 42 required sequences, only 40 checked, never
  `bounded_verified`;
* strict Foundry acceptance for the regression tests and the concrete differential run: non-zero exits, truncated
  JSON, missing tests, failing `setUp()`, timeouts, skipped and unexplained results;
* explicit model coverage (unsupported entry points, fallback, nested mappings, dynamic arrays, retyped or moved
  state, external calls, environment);
* the separation of research-only acceptance from verified correct repairs in the classification and in
  `verify-score`;
* blinded review with two separate evaluators, agreement, disagreement, adjudication and unresolved cases;
* one record per verification run.

---

## Datasets

* **sb-heists** (`ASSERT-KTH/sb-heists`): 157 SmartBugs-curated contracts (0.4.x + 0.8.x) with
  Hardhat exploit tests. The adapter extracts source, the compiler version (resolved from the
  pragma against the Hardhat compiler list), the DASP category, affected lines, and the exploit
  test — keeping category/lines/tests in **ground truth**, never in the detector input.
* **FORGE-Curated** (`shenyimings/FORGE-Curated`): 208 audited projects with CWE-classified
  findings. The adapter produces one task per (report, project); findings (title, description,
  severity, CWE, code locations) populate `guidance.json` (guided mode) and `ground_truth.json`;
  reference-fix links are redacted from both.

**Blind mode** writes a comment-stripped, neutrally-named (`Target.sol`) detector copy with line
numbers preserved, and a leakage scan refuses to emit any file still containing a label marker.

---

## Supported and unsupported behavior

**Supported (tested, working):**

* sb-heists single-file contracts (0.4.x/0.8.x): ingest → analyze → detect → confirm.
* Access-control (authority integrity, scalar & address-mapping), accounting (bounded ether
  outflow), and state-transition (constructor-only) properties under the EOA model.
* Bounded symbolic checking with Z3 over **every ordered sequence of up to `sequence_depth`
  (≤ 4) transactions** (one harness per sequence, each transaction in its own block); replayable
  multi-transaction witnesses for functions with elementary / `bytesN` / `bytes` / `string` ABI
  parameter types.
* Concrete confirmation on the original compiled contract (strict, evidence-checked) +
  independent Anvil reproduction that executes setup transactions and every witness step and
  evaluates the compiled property.
* FORGE-Curated **analysis** when a project's sources compile standalone (self-contained or with
  resolvable in-tree libraries).

**Unsupported / limited in Phase 1 (reported honestly, never as "safe"):**

* **Re-entrancy and `tx.origin` phishing** — need contract-mediated calls, outside the EOA model.
  The static layer still raises them as *hypotheses*; symbolic confirmation is out of scope.
* **`selfdestruct`** is only partially modeled by Halmos; such checks typically return `UNKNOWN`.
* **Multi-transaction depth**: the default depth is 1 (`--depth` / `bounds.sequence_depth`, ≤ 4).
  The number of sequences grows as n^depth and is capped by `bounds.max_sequences` (default 400);
  truncation makes the property `UNKNOWN`.
* **Conservative non-vacuity**: a function that always reverts from the explored states fails its
  required reachability cover, so the check is `UNKNOWN` rather than `PROVED_BOUNDED`.
* **Environment**: only `block.number`, `block.timestamp` and `block.chainid` are pinned across
  Halmos, Foundry and Anvil; sequences reading other environment fields cannot be
  `PROVED_BOUNDED`.
* **FORGE-Curated detection** generally requires fetching the upstream repo at the audited commit
  (the dataset ships `.sol` only, usually without build config/dependencies). The manifest records
  `imports_unresolved` and the upstream URL/commit; projects with unresolved imports will report
  `COMPILATION_FAILED` from analysis — a dependency issue, not a detection result.
* Entry points with **array/tuple/struct** ABI parameter types are excluded from harnesses and
  recorded as coverage blockers (the property is `UNKNOWN`, never `PROVED_BOUNDED`).
* Very large sequences/properties can exceed solc's stack limit in the symbolic harness
  ("Stack too deep"); the property is then `UNKNOWN` ("harness build failed").

If a tool is unavailable, `patchwarden doctor` reports it and commands fail with a clear message
rather than silently marking functionality as working.

---

## Research constraints honored

* Ground truth is kept separate from detector inputs; blind mode withholds labels, descriptions
  and fixes (enforced by a leakage scan at ingest time).
* Vulnerability **hypotheses** (from static analysis) are distinct from **confirmed findings**
  (VIOLATED + replayed).
* Every confirmed finding has a justified property **and** an independently reproducible violating
  execution (Foundry + Anvil).
* Tool versions, Solidity versions, dataset revisions, timeouts and bounds are recorded in every
  result's `provenance` block.
* No soundness/completeness/"unknown-vulnerability discovery" claims beyond the evidence obtained.

---

## Next implementation step

Phase 1.1 makes multi-transaction checking exact but exhaustive: every ordered sequence up to the
depth is a separate Halmos run, which grows as n^depth. The recommended next step is
**semantic-guided sequence selection** — prune and prioritize sequences with static-analysis
(and, later, LLM-inferred) read/write dependencies, while recording every pruned sequence as a
coverage blocker so that `PROVED_BOUNDED` remains exact. This slots behind
`templates.enumerate_sequences` and the `symbolic/detect.py` orchestrator without changing the
result contract.

Later phases integrate against the interfaces already in place: LLM-based property inference
(the `EvidenceSource` and property model), additional symbolic/fuzzing backends (the
`toolchain` + `symbolic` split), the custom patch-generation model and independent patch
verification (re-running the same properties + replay on a patched contract), and comparative
evaluation against research baselines (the per-run JSON + provenance records).
