# patchwarden detection pipeline: development, components, benchmarks and results

This document covers the detection side of patchwarden only (finding defects, not repairing them). It records:

1. every change made while developing the detector, from the frozen rules v1 to rules v6, with the model-proposed
   properties arms, the runners and the scoring;
2. what each component does;
3. which benchmarks with ground truth were used, which were not, and why (including PropertyGPT's 90 RQ1 properties);
4. the results, PropertyGPT's published results on the same inputs, Slither's results on the same inputs, and other
   tools where a published result on the same inputs exists;
5. why the calculation is fair, and where it is not.

The track documents hold the full details: [PROPERTYGPT_TRACK.md](PROPERTYGPT_TRACK.md),
[CGT_TRACK.md](CGT_TRACK.md), [CGT_SAMPLE2.md](CGT_SAMPLE2.md) and [CGT_V6.md](CGT_V6.md). Every number here is
copied from a scored record in `results/` (named next to each table). Nothing was re-run for this document.

Contents:

* [1. Results at a glance](#1-results-at-a-glance)
* [2. Running the detector](#2-running-the-detector)
* [3. Development history: rules v1 to v6](#3-development-history-rules-v1-to-v6)
* [4. Components](#4-components)
* [5. Benchmarks with ground truth: used and not used](#5-benchmarks-with-ground-truth-used-and-not-used)
* [6. Results in detail](#6-results-in-detail)
* [7. Why the calculation is fair, and where it is not](#7-why-the-calculation-is-fair-and-where-it-is-not)
* [8. Other tools on the same data](#8-other-tools-on-the-same-data)
* [9. Limitations](#9-limitations)
* [10. Reproduce](#10-reproduce)
* [11. Where the records are](#11-where-the-records-are)

---

## 1. Results at a glance

**What patchwarden claims.** A *claimed finding* is a violation of a property that patchwarden inferred from the code (or that
a model proposed, in the model arms). Halmos/Z3 must find the violation, and a concrete transaction sequence must
reproduce it on the original compiled contract, starting from deployment. A claimed finding is a lead to review, not an
established vulnerability: the inferred property can be wrong. The separate tiers (symbolic-state, static, modular and
possible-wrap) are reported but never counted.

**PropertyGPT benchmark (NDSS 2025), the 35 units without data issues** (detected units, by the benchmark's own
labels; `results/propertygpt_v4/score.json`):

| Tool | Track A: 7 CVE ports | Track B: 10 CVE originals | Track C: 18 incidents | All 35 |
|---|---|---|---|---|
| PropertyGPT (published, on the same units) | 5 | not reported | 14 (6 without the knowledge its authors added) | – |
| patchwarden rules v1 (frozen) | 3 | 1 | 0 | 4 |
| patchwarden rules v4 | 4 | 6 | 9 | 19 |
| patchwarden v4 model arm (retrieval + glm-5.3-flash) | 4 | 5 | 9 | 18 |
| patchwarden v4 or its model arm | 4 | 7 | 11 | 22 |
| Slither 0.11.6 (our run) | 1 (lenient 2) | 1 | 5 | 7 |

These are **development results**: rules v2 to v4 were designed after reading this benchmark's misses.

**CGT, integer overflow (SWC-101), the pre-registered test set** (267 contracts judged vulnerable that no arm had
run, 239 judged not vulnerable; primary analysis; 95% Wilson intervals; `results/cgt3/score.json`):

| Row | Precision | Recall | F1 |
|---|---|---|---|
| patchwarden rules v6, proven (the primary result) | 100% [94.2, 100] (63 of 63) | 23.6% [18.9, 29.0] (63 of 267) | 0.382 |
| patchwarden rules v6, proven or possible (possible tier reported separately) | 94.7% [88.3, 97.7] | 33.7% [28.3, 39.6] | 0.497 |
| patchwarden rules v4 | 97.7% [87.9, 99.6] | 15.7% [11.8, 20.6] | 0.271 |
| Slither 0.11.6 | 91.8% [82.2, 96.5] | 21.0% [16.5, 26.2] | 0.342 |

This is a **test result** for recall (the 267 vulnerable contracts were never run before the pre-registration). The
precision comes from contracts that earlier arms had been run on (section 7).

---

## 2. Running the detector

Install as in the [README](../README.md#installation), then run any rules version on one Solidity file:

```bash
export PATH=$PWD/.venv/bin:$HOME/.foundry/bin:$PATH
.venv/bin/python -I scripts/detect_file.py path/to/Token.sol --contract Token --rules v6 --budget 240
```

`scripts/detect_file.py` takes the same per-contract path as the benchmark runners. It blinds the input, installs the
chosen overlay, runs the Phase 6 patchwarden adapter under the time budget, writes `<out>/findings.json` and prints the
claimed findings, their witnesses and the separate tiers. Run it once per rules version, in a fresh process (each
overlay patches the loaded modules of its process). Example on the synthetic fixture `tests/fixtures/rules_v6/ret-mul.sol`
(a `quote(price, amount)` that returns the unchecked product):

```
rules: rules f0acc0e40298cddf+v2.b71272265959+v3.79b778d7621b+v4.8c0491167d99+v5.de0314c034bd+v6.455e7f70fbe3
run: completed in 34.55 s
claimed findings (replay-confirmed violations of inferred properties): 1
  [arithmetic] no_wrap_probe: a successful call to quote(uint256,uint256) wraps no unchecked arithmetic operation
      witness: quote(uint256,uint256)
```

With `--rules v1` the same file gives no finding: the v1 arithmetic rule only checks stored values. On the negative
control `tests/fixtures/rules_v6/guarded-v6.sol`, rules v6 claims nothing.

---

## 3. Development history: rules v1 to v6

### 3.1 How versions are kept apart

* **Rules v1 is frozen.** Its rules hash `f0acc0e40298cddf` is a content hash of the files that infer, compile,
  verify and classify properties (`discovery/{infer,prioritize,conclude,run}.py`, `analysis/`, `properties/`,
  `symbolic/`, `replay/`; `patchwarden.discovery.run.rules_hash`). It was frozen on 2026-11-03 at 18:52:41 UTC, before
  the Phase 3.1 held-out evaluation, and has not changed since.
* **v2 to v6 are overlays.** Each lives in its own package (`src/patchwarden/rules_v2` to `rules_v6`). Its `install()`
  patches the loaded v1 modules inside the child process that runs one contract, after installing the earlier
  overlays. It refuses to run if a frozen v1 file changed. No v1 file is edited, so every earlier version stays
  reproducible. The recorded rules hash names every layer, for example
  `f0acc0e40298cddf+v2.b71272265959+v3.79b778d7621b+v4.8c0491167d99+v5.de0314c034bd+v6.455e7f70fbe3`.
* **Each version was pre-registered before it ran on a benchmark input.** The protocol records the SHA-256 of the
  code, the inputs, the labels and the scorer. Every run checks those hashes and refuses to start if a file differs.

### 3.2 Timeline

| Version | Pre-registered (UTC) | Rules hash suffix | Benchmark it was measured on | Nature of the result |
|---|---|---|---|---|
| v1 (frozen) | rules frozen 2026-11-03 18:52; PropertyGPT protocol 2026-12-03 13:57 | `f0acc0e40298cddf` | PropertyGPT, all 47 inputs (50 units) | test (v1 was frozen before this benchmark was read) |
| v2 | 2026-12-03 18:35 (`protocol_v2.json`, `9583c455…`) | `+v2.b71272265959` | PropertyGPT, 35-unit subset | development |
| v3 + v3 model arm | 2026-12-04 05:58 (`protocol_v3.json`, `ffebbbc6…`) | `+v3.79b778d7621b` | PropertyGPT, 35-unit subset | development |
| v4 + three v4 model arms | 2026-12-04 11:30 (`protocol_v4.json`, `0415f6fd…`) | `+v4.8c0491167d99` | PropertyGPT, 35-unit subset | development |
| v4 (unchanged) | 2026-12-05 08:12 (`bench/cgt/protocol.json`, `a5b13e0e…`) | as v4 | CGT sample 1 (300 contracts) | test |
| v5 | 2026-12-05 16:46 (`bench/cgt2/protocol.json`, `b5990522…`) | `+v5.de0314c034bd` | CGT sample 2 (178 unseen contracts) | test |
| v6 | 2026-12-06 10:02 (`bench/cgt3/protocol.json`, `084439e1…`) | `+v6.455e7f70fbe3` | CGT test set (506 contracts) | test for recall; precision on seen contracts |

### 3.3 What each version changed

**Rules v1 (frozen; built in Phases 1 to 3.1).** The base pipeline of section 4. Templates: authorization integrity,
account isolation, ledger credit, transfer conservation, wraparound (`no_wraparound`: a `+=`, `-=` or `*=` of an
unsigned, caller- or parameter-keyed state entry by a caller-supplied parameter, in a function that neither sends
ether nor calls out), single use, idempotency, state-transition steps and terminal states, bounded ether outflow and
equivalent operations. Sequence depth 2, a semantic, cost-aware explorer and hard per-contract time limits.

**Rules v2** (written after the v1 results on PropertyGPT's benchmark):

| Change | What it does |
|---|---|
| T1 no free credit (new) | a non-payable call with no external calls, made by an unauthorized caller, that credits exactly one ledger entry by a caller-chosen amount must not raise the total of the entries it writes |
| T2 account isolation, widened | the victim can be funded by the constructor or by an unguarded crediting call; ledgers keyed by token and account |
| T3 configuration integrity (new) | an unauthorized caller cannot change a configuration variable another function consumes; one-time initialisers are first run by the deployer |
| T4 deep wraparound | the wraparound check also after two calls that credit the same entry (`[g, g, f]`) |
| T6 pruning and early stop | skip sequences whose last call cannot change what the property observes; shortest first; stop at the first witnessed violation |
| T7 single use | not proposed for functions behind an authorization check (removed v1's false alarms) |

**Rules v3:**

| Change | What it does |
|---|---|
| U1, U1b | no free credit measured around the last call; single use only when the "used" marker is written on every successful path |
| U2, U3 | account isolation and configuration integrity widened (payable/calling funders, constant-key entries, self-gating) |
| U4 overflow in expressions (new) | unchecked `+` and `*` of caller-influenced operands that are stored, sent or passed on must not wrap (`no_overflow_expr`) |
| U5 supply consistency (new) | the ledger change of a call equals the change of the supply variable updated with that ledger |
| U6 a check made in one place holds everywhere (new) | a bound one function enforces holds after every call that updates the value |
| U7 records keep their owner (new) | a record created by one account is not changed by another account's call |
| U8 ether counted once (new) | `msg.value` counted once across a self-`delegatecall` batch |
| U9, U10 | false-alarm fixes for ether paid to addresses only privileged code sets; the attacker differs from every stored address |
| Scheduling | exploration engine, depth 3, setup prefixes chosen by read/write dependency, pruning, two Halmos workers |
| Environment | neutral stubs at hard-coded addresses and at one attacker address; inherited contracts deployable; fallback target |
| Tiers (new, never counted) | tier 2: isolation checks from symbolic storage (60 s, never replayed); static tier: block data reaching a branch, an index or a payment |
| Model arm (new, exploratory) | the researcher's model (gemma4:31b, Ollama Cloud) proposes up to 8 properties per contract in a small expression language, with one repair call; patchwarden checks and replays them like its own |

**Rules v4:**

| Change | What it does |
|---|---|
| F1 environment stub | the stub's runtime code is etched at the stubbed addresses (no instance), so symbolic and concrete runs see the same addresses |
| F2 operand order | writes are ordered by where the measured function calls the internal function that makes them |
| F3 multiplication probe | a second candidate per unchecked multiplication with one operand pinned to `2**(bits-1)`; narrows, never widens |
| S1 one-call pruning | a one-call unit whose call cannot change what the property observes is not checked |
| S2 short first pass | every unit first runs with a 20 s cap; stopped units run again with v3's cap after every unit had its first pass |
| Modular tier (new, never counted) | after the main run, 60 s: unconfirmed candidates checked one call at a time from an arbitrary storage state, never replayed |
| Model arms (exploratory) | retrieval (BM25 over PropertyGPT's 622-property knowledge base; 40 candidates, the model picks up to 6 references), up to 16 properties and 9 repair rounds, view calls and transition rules; three arms: retrieval + glm-5.3-flash, retrieval + gemma4:31b, glm-5.3-flash without retrieval |

**Rules v5** (written after the CGT sample 1 misses):

| Rule | What v5 checks | Before v5 |
|---|---|---|
| A1 | `no_wraparound` on a `+=`/`-=` with any operand (`msg.value`, a constant, a stored or computed value), and `*=` by a literal of at least 1 | only a caller-supplied parameter |
| A2 | the same check in functions that send ether or call out | such functions skipped |
| A3 | `no_overflow_expr` for `a - b` that is stored, paid or passed on, with an operand the caller controls | `+` and `*` only |

v5 runs v4's checks first, unchanged, and its own only in the time v4 leaves unused.

**Rules v6** (written after the misses of v4 and v5 on the CGT development contracts):

| Part | What it does |
|---|---|
| A: wrap probes (proven tier) | every unchecked unsigned `+`, `-` and `*` an entry point can execute (modifiers, inherited, internal and library code included) gets a helper in an instrumented copy that returns the same value and counts a wrap in an unused storage slot. Check: a successful call (up to two set-up calls before it) wraps nothing. A violation counts only if the witness replays on the copy and then on the original, where every transaction must succeed or fail as on the copy. Phase P runs the probes first for at most 120 s of the 240 s budget, then v5's checks run. If the copy hits "Stack too deep", it is rebuilt without the failing function's sites (up to 3 times) |
| B: possible-wrap tier (reported separately) | after the main run: one call per entry point, from the deployed state with the stored unsigned values the call reads set to symbolic values; violations replayed on the copy and the original. 60 s of checks (15 s per call) and 30 s of replays. It shows a starting value that makes a call wrap, not that a reachable state has it |

### 3.4 Runners, scoring and other changes made during development

| Script | Role |
|---|---|
| `scripts/pgpt_build.py` | materializes PropertyGPT's inputs (tracks A, B, C) from a clone at commit `24a80982` into blind inputs |
| `scripts/pgpt_compare.py` | v1 and Slither detection runs; the superseded pre-registered scoring |
| `scripts/pgpt_native.py` | builds the benchmark's own labels (`native_labels.json`) from PropertyGPT's spreadsheets and scores against them (deviation D1) |
| `scripts/pgpt_v2.py`, `pgpt_v3.py`, `pgpt_v4.py` | subset, pre-registration, detection, model-arm `propose`/`check`, `supersede` and scoring for each version |
| `scripts/pgpt_v4_explore_budget.py` | the exploratory budget check (not pre-registered) |
| `scripts/cgt_build.py`, `cgt_track.py`, `cgt_coverage.py` | CGT pool, sample 1, its runs and scoring; the exploratory coverage analysis |
| `scripts/cgt2_track.py`, `cgt2_new_checks.py` | CGT sample 2 (v5) |
| `scripts/cgt3_track.py` | CGT test set (v6) |
| `scripts/detect_file.py` | new: one Solidity file, any rules version (section 2) |

Recorded deviations, each kept next to the record it replaced (`bench/propertygpt/deviations.json`,
`bench/cgt/deviations.json`):

* **D1:** the PropertyGPT ground truth switched from evaluator-written root causes to the benchmark's own labels. patchwarden's counts did not change.
* **D2, D5:** a corrected column without a family restriction for "logic error", and an erratum to D2's stated reason.
* **D3:** two v3 runs overlapped a development test and were run again alone.
* **D4:** model-proposed properties got no constructor arguments; fixed, and 8 proposals re-run.
* **V4-D1, V4-D2:** the network connection cut model requests at about 300 s; the affected proposals were re-run as streamed requests.
* **CGT-D1:** Foundry was not on PATH for the first six CGT runs; they were run again.

CGT sample 2 and the CGT test set needed no deviation.

---

## 4. Components

The pipeline for one contract:

```
source ─► blind input ─► compile ─► Slither facts + write effects ─► Semantic Dependency Graph
                                                                        │
     ┌──────────────────────────────────────────────────────────────────┘
     ▼
 property inference (templates; applicability, evidence, assumptions) ─► prioritization ─► exploration
     ▼                                                                                    (call sequences, time budget)
 Halmos/Z3 per call sequence ─► VIOLATED / PROVED_BOUNDED / UNKNOWN ─► witness ─► Foundry replay (+ Anvil)
     ▼
 strict conclusion per property ─► findings record (claimed findings) + separate tiers
```

| # | Component | Code | What it does |
|---|---|---|---|
| 1 | Blind input | `bench/phase61/blind.py`, `bench/phase61/materialize.py`, `datasets/sanitize.py` | comments blanked with line numbers kept; file renamed `Target.sol`; opaque id; only the compiler settings and the contract candidates are passed; hash-checked before every run |
| 2 | Toolchain | `toolchain/{pragma,solc,foundry,halmos}.py` | pragma parsing, compiler choice, checksum-verified solc binaries, Foundry workspaces, Halmos invocation and output parsing |
| 3 | Static facts | `analysis/slither_runner.py`, `analysis/effects.py`; `rules_v3/facts_v3.py` to `rules_v6/facts_v6.py` | Slither 0.11.6: storage layout, entry points, calls, authorization checks, SlithIR write effects and guard comparisons; later versions add arithmetic sites, operands and funders |
| 4 | Semantic Dependency Graph | `analysis/sdg.py` | functions, state variables, reads, writes, guards and calls as a graph (`patchwarden.sdg/1`); used to pick setup calls and to prune |
| 5 | Property inference | `discovery/infer.py`; `rules_vN/infer_vN.py`, `templates_vN.py` | turns facts into candidate properties from templates, each with applicability conditions, code evidence and assumptions; a candidate whose conditions fail is rejected before any check |
| 6 | Property model and harness | `properties/{model,dsl,templates,plan,harness,evaluator}.py` | a property becomes a check plan (call sequences, environment schedule) and a Solidity harness for Halmos and Foundry |
| 7 | Prioritization | `discovery/prioritize.py` | semantic, deterministic and cost-aware orderings of candidates |
| 8 | Exploration and scheduling | `discovery/explore.py`; `rules_v3/explore_v3.py` to `rules_v6/explore_v6.py` | (property, call sequence) units, shortest first; pruning, setup prefixes, two passes (v4), v5's tail, v6's phase P; two Halmos workers |
| 9 | Symbolic check | `symbolic/detect.py`, `symbolic/classify.py` | Halmos 0.3.3 with Z3 4.12.6, each transaction in its own block; result VIOLATED, PROVED_BOUNDED or UNKNOWN |
| 10 | Witness | `symbolic/witness.py` | extracts the violating transaction sequence (callers, arguments, values, blocks) as `patchwarden.witness/2` |
| 11 | Concrete replay | `replay/foundry_replay.py`, `replay/anvil_replay.py` | replays the witness step by step on the original compiled contract with `forge test`; an independent Anvil node repeats it |
| 12 | Conclusion | `discovery/conclude.py`, `bench/findings.py` | one strict conclusion per candidate; only replay-confirmed violations become claimed findings |
| 13 | Environment model | `rules_v3/env_v3.py`, `rules_v4/env_v4.py`, `patchwarden.toml` | pinned block environment, deployer, value limits, neutral stubs and one attacker address |
| 14 | Separate tiers | `rules_v3`, `rules_v4`, `rules_v6` (`tiers.json`) | tier 2, static, modular and possible-wrap results; reported, never counted |
| 15 | Wrap probes | `rules_v6/probe.py`, `infer_v6.py`, `explore_v6.py` | the instrumented copy, probe checks and the double replay |
| 16 | Model arms | `llmprops` (v3), `llmprops_v4/{kb,views}.py`, `scripts/pgpt_v3.py`, `scripts/pgpt_v4.py` | model-proposed properties, retrieval, validation and repair rounds |
| 17 | Time and resources | `util/budget.py` | one hard budget per contract; tiers have their own budgets after it |
| 18 | Adapters and scoring | `bench/phase6/adapters.py`, `scripts/pgpt_*.py score`, `scripts/cgt*_track.py score` | the same adapter interface for patchwarden and Slither; the pre-registered scorers |
| 19 | Integrity controls | the protocols in `bench/`, `scripts/*` `prereg`/`supersede` commands | hash locks, refusal to run on a changed file, set-aside (never deleted) records, run notes |

### 4.1 Blind input

The detector never sees a label, a description, a file name or a comment. `sanitize_for_blind` replaces every comment
with spaces, keeping line numbers, so code locations stay valid. The file is saved as `Target.sol` under an opaque id
(for example `cg-a58ccac4755d`). The record passed to the detector holds only the compiler settings and the contract
candidates (`BlindInput`, Phase 6.1). The benchmark runners hash-check each input against the pre-registered value
before its run. Identifiers are code and are not changed. Where they hint at the label (SolidiFI's `bug_intouN`), this
is reported (section 9).

### 4.2 Toolchain

* **Compiler.** The highest released solc version that satisfies every pragma (white space inside versions removed).
  0.4.25 when the file has no pragma (CGT). On CGT, two fallbacks if that version does not compile the target. Optimizer
  off. Foundry needs solc's standard-JSON interface, so the contract must compile with solc 0.4.11 or later.
* **Harness.** Compiled with solc 0.8.28 (`harness_solc`), EVM version shanghai, `forge-std` v1.11.0 and
  `halmos-cheatcodes` at `6da4e69`.
* **Versions used in every benchmark run:** Python 3.13.18, Slither 0.11.6, Halmos 0.3.3, Z3 4.12.6, Foundry 1.3.6.

### 4.3 Static facts and the Semantic Dependency Graph

Slither is run once per contract. `slither_runner.py` extracts the storage layout, the entry points, external and
internal calls, ether transfers and the authorization checks (comparisons of `msg.sender` with stored addresses,
modifiers, helpers such as OpenZeppelin's `_checkOwner()`). `effects.py` walks SlithIR for every state write: the
written entry, its key (caller, parameter, constant), the operator (`=`, `+=`, `-=`, `*=`), the operand and whether
the arithmetic is checked (solc ≥ 0.8 outside `unchecked`). It also records the guards that compare a value with a
bound. The overlays add facts:

* v3: crediting functions, supply variables, records keyed by ids, self-delegatecall batches, block-data flows;
* v4: call-site order of internal writes and multiplication operands;
* v5: every `+=`/`-=` operand kind and the ether-sending functions;
* v6: every unchecked operation an entry point can reach, through modifiers, inheritance, internal and library calls.

`sdg.py` turns the facts into the Semantic Dependency Graph: which function reads and writes which variable, under
which guard. Exploration uses it to choose setup calls (functions that write what a property reads) and to prune
sequences whose last call cannot change what the property observes.

### 4.4 Property inference and templates

Inference never uses a contract, function or variable name, or a label, as evidence. For each template it checks
applicability conditions on the facts and writes a candidate with:

* the requirement in words and as a check plan;
* the code evidence (lines, writes, guards);
* the assumptions: the adversary model, the initial state and the bounds;
* its family, used for scoring.

| Template | Family (scoring) | Introduced | Requirement (short) |
|---|---|---|---|
| `authority_integrity` | authorization | v1 | an unauthorized caller cannot change a variable used in an access check |
| `account_isolation` | account isolation | v1, widened v2/v3 | other accounts' transactions never decrease my balance |
| `ledger_credit`, `equivalent_operations` | accounting | v1 | relational ledger properties |
| `transfer_conservation` | asset conservation | v1 (Phase 3) | a transfer conserves the sum of the balances it touches |
| `no_wraparound` | arithmetic | v1 (Phase 3), widened v5 | an unchecked update of a stored unsigned entry does not wrap |
| `single_use`, `idempotent` | idempotency | v1, refined v2/v3 | a once-only operation cannot succeed twice |
| `step_transitions`, `terminal_absorbing` | state transition | v1 | workflow steps and terminal states hold |
| `ether_outflow_bounded` | asset outflow | v1 | an unauthorized caller cannot take more ether than it is owed |
| `no_free_credit` | accounting | v2 | no unpaid, unauthorized credit to a ledger |
| `config_integrity` | authorization | v2 | an unauthorized caller cannot change configuration others consume |
| `no_wraparound_deep` | arithmetic | v2 | wraparound after two crediting calls |
| `no_overflow_expr` | arithmetic | v3, F3 probe v4, `a - b` v5 | an unchecked expression that is stored, sent or passed on does not wrap |
| `supply_consistency` | asset conservation | v3 | ledger and supply change together |
| `check_everywhere` | state transition | v3 | a bound enforced in one place holds after every update |
| `record_integrity` | account isolation | v3 | a record keeps its owner |
| `value_counted_once` | accounting | v3 | `msg.value` is counted once in a batch |
| `predictable_randomness` | randomness (static tier only) | v3 | block data reaching a branch, an index or a payment |
| `no_wrap_probe` | arithmetic | v6 | a successful call wraps no unchecked operation |
| `no_wrap_possible` | possible-wrap tier only | v6 | the same, from symbolic stored starting values (never counted) |

### 4.5 Property model and harness

A candidate becomes a property spec (`properties/model.py`) with pre/post state references in a small, safe expression
language (`dsl.py`). `templates.py` turns it into a check plan: the entry points, the call sequences of length 1 to
the depth, and the pinned environment schedule. `harness.py` writes one Solidity harness per sequence. The harness
deploys the target, runs any setup calls, then the sequence, each transaction in its own block, with symbolic
arguments, callers and values. It asserts the property over the recorded state. The same plan produces the Foundry
replay test, and `evaluator.py` judges the property on the Anvil node.

### 4.6 Prioritization and exploration

`prioritize.py` orders candidates by semantic relations in the dependency graph (with deterministic, random, coverage
and cost-aware variants compared in Phase 3.1). The explorer (`explore.py`, extended by each overlay) works on
(property, sequence) units:

* shortest sequences first;
* setup prefixes chosen from the functions that write what the property reads (depth 3 from v3);
* sequences pruned when their last call cannot change what the property observes;
* replay as soon as a counterexample appears, and stop at the first confirmed violation of a property;
* two Halmos workers on four CPUs (from v3);
* v4: a 20 s first pass for every unit, then a second pass for the units that hit the cap;
* v5: its own units only after every v4 unit has run;
* v6: phase P (probes) first, for at most 120 s.

### 4.7 Symbolic check, witness and replay

* **Halmos and Z3.** One Halmos run per call sequence, with explicit bounds: loop bound 3, array lengths 0 to 2,
  `msg.value` at most 1,000 ether, 10 ether in the target's starting balance, a pinned block environment (timestamp
  2019-01-01, block 7,000,000, 12 s per block, chain id 31337).
* **Classification** (`symbolic/classify.py`): VIOLATED needs a valid counterexample. PROVED_BOUNDED needs a
  completely explored bounded model in which every required non-vacuity cover is reachable. Everything else is
  UNKNOWN, and UNKNOWN is never reported as safe: a timeout, an interrupted run, a solver `unknown`, incomplete
  exploration, all paths reverting, a missing cover, behaviour the model does not represent (external code,
  `delegatecall`, `selfdestruct`), or a sequence without a result.
* **Witness.** The counterexample becomes a multi-transaction witness: callers, calldata, values and blocks.
* **Foundry replay** (`foundry_replay.py`). A generated `forge test` deploys the original compiled contract and sends
  the witness transactions in order. CONFIRMED needs all of: the witness matches the plan, forge completed and exited
  without error, the test passed, its evidence file is fresh and carries this run's token, the executed steps match
  the witness, the assumptions held before and after, and the violation was reproduced. Anything else is UNCONFIRMED.
* **Anvil replay** (`anvil_replay.py`). An independent node deploys the contract, sends setup and witness
  transactions over JSON-RPC and evaluates the property with the evaluator.

### 4.8 Conclusions: what counts as a claimed finding

`conclude.py` gives each candidate exactly one conclusion:

| Conclusion | Meaning | Counted as a claimed finding |
|---|---|---|
| `not_applicable` | applicability conditions failed; never checked | no |
| `not_checked` | outside the time budget | no |
| `unsupported` | could not be modelled or compiled | no |
| `inconclusive` | checked, UNKNOWN | no |
| `holds_within_bounds` | PROVED_BOUNDED | no |
| `unconfirmed_counterexample` | VIOLATED, but the replay did not confirm it | no |
| `confirmed_violation_unresolved_hypothesis` | VIOLATED and CONFIRMED, but an applicability question is open | no (a hypothesis) |
| `confirmed_violation_inferred_hypothesis` | VIOLATED and CONFIRMED, inferred property | **yes** |
| `confirmed_violation_unreviewed_user_property` | VIOLATED and CONFIRMED, user- or model-supplied property | **yes** |
| `confirmed_security_finding` | VIOLATED and CONFIRMED, independently established requirement | **yes** |

`bench/findings.py` turns these into the common findings record (`claim`: finding, hypothesis or candidate). Only
`finding` counts in any score. For Slither, the Phase 6 adapter counts a High or Medium impact result as a finding.

### 4.9 Environment model

Each contract is deployed alone by a fixed deployer (`0x…DE910`). The adversary owns externally owned accounts (no
attack contract code), is not authorized by any authorization predicate of the contract, and each transaction is mined
in its own block on the pinned schedule. From v3, hard-coded external addresses get neutral stubs. In v4 the stub
code is etched at the address, with no instance. One attacker address carries a stub. A contract that only inherits
an interface implemented by a public getter can be deployed. An attacker contract with callbacks (flash loans, token
hooks) is not modelled: re-entrancy is outside the threat model.

### 4.10 Separate tiers (never counted)

| Tier | Since | What it reports | Why it is not counted |
|---|---|---|---|
| Tier 2 (symbolic state) | v3 | isolation violations checked from symbolic storage when no deployed state can fund the victim (60 s) | never replayed; may need an unreachable state |
| Static | v3 | block data hashed or reduced into a branch, an index or a payment | not checked by execution |
| Modular | v4 (v4, v5) | every unconfirmed candidate, one call from an arbitrary storage state (60 s): PropertyGPT's checking order | never replayed |
| Possible-wrap | v6 | a call that wraps from some symbolic stored starting value, replayed on the copy and the original from the solver's values | shows a starting value, not that a reachable state has it |

### 4.11 Model-proposed-properties arms (exploratory)

* **Proposal.** The model reads the blind source and the analysed contract's entry points and state variables, and
  proposes properties as invariants, function contracts (require/ensure over the state before and after, the arguments
  and the caller) and, from v4, transition rules and view calls.
* **Validation and repair.** Proposals are validated (types, names, allowed calls: only the contract's view functions
  and type conversions). The validation and compilation errors go back to the model: one round in v3, up to 9 in v4.
* **Retrieval (v4).** `llmprops_v4/kb.py` indexes PropertyGPT's knowledge base (622 Certora properties from 21
  projects, with PropertyGPT's own descriptions) with BM25 over identifier words. The contract's names select 40
  candidates; the model picks up to 6, whose CVL and descriptions are shown in the generation prompt.
* **Checking.** patchwarden checks the accepted properties with its own machinery and limits, and replays every
  violation. A function property is pinned as the last call after up to two setup calls. An invariant is checked over
  one to three calls.
* **Settings.** Both models ran on Ollama Cloud at temperature 0.2, with a 131,072-token context, a 65,536-token
  output limit and seed = call index. The models were the researcher's choice: gemma4:31b for v3; glm-5.3-flash and
  gemma4:31b for v4.
* **Caveats.** A violated model property is not an established requirement: the model can be wrong. The benchmark's
  contracts are public and may be in the models' training data.

### 4.12 Time and resource limits

Every benchmark run had the same limits:

* one contract at a time;
* CPUs 0 to 3 (`taskset`), 8 GiB of address space (`prlimit`);
* a 240 s hard budget for the main run;
* two Halmos workers (v3 on);
* separate budgets after the main run: tier 2 and the modular tier 60 s each; in v6, the possible-wrap tier 60 s plus
  30 s of replays.

Compiling and deploying are outside the budget, so a run can take longer than 240 s (CGT test set: median 50 s,
max 347 s for v6). Slither had a 240 s timeout.

---

## 5. Benchmarks with ground truth: used and not used

| Benchmark | Ground truth | Used? | How |
|---|---|---|---|
| PropertyGPT RQ2, Table IV (13 CVEs) | vulnerability type and the CVE description naming the function | **yes** | tracks A (PropertyGPT's ports) and B (released originals) |
| PropertyGPT RQ2, Table V (24 incidents) | the `vul function` column of PropertyGPT's spreadsheet | **yes** | track C |
| PropertyGPT RQ1 (90 Certora properties) | human judgment of property equivalence | **no** | see 5.2 |
| PropertyGPT RQ3, RQ4 | PropertyGPT's own generation process | no | nothing to detect |
| CGT, SWC-101 (13 merged datasets) | per-contract judgments, positive and negative | **yes** | sample 1, sample 2, test set |
| SmartInv's benchmark (1,241 contracts) | file-level bug types judged by its authors | **no** | see 5.4 |
| sb-heists / SmartBugs-curated, FORGE-Curated | dataset labels | earlier phases (v1 development) | excluded from CGT as seen code |
| Phase 3 / 3.1 held-out set | root-cause annotations, seeded faults, benign controls | earlier phases (v1 freeze) | see 5.5 |

### 5.1 PropertyGPT RQ2: the 47 inputs, the 50 units and the 35-unit subset

PropertyGPT (Liu et al., NDSS 2025) releases benchmark contracts, generated properties and result spreadsheets at
commit `24a80982` of https://github.com/Pr0pertyGPT/PropertyGPT, but no tool code. Its RQ2 has the comparable part:

* **Track A (13 units):** the 13 CVEs of Table IV as PropertyGPT verified them. For 10 CVEs this is the authors'
  simplified Solidity 0.6.12 port, and for 3 the released file.
* **Track B (13 units):** the same CVEs as released (the original contracts; 10 extra inputs, 3 shared with A). The
  paper publishes no results on these.
* **Track C (24 units):** the attack incidents of Table V, as released. 14 of them are re-creations written by the
  PropertyGPT authors.

**Ground truth (deviation D1).** The benchmark's own labels only (`bench/propertygpt/native_labels.json`, built by
`scripts/pgpt_native.py labels` from PropertyGPT's spreadsheets): the type and the named function for the CVEs, the
named function(s) for the incidents. A tool detects a unit when one of its claimed findings lies in a labeled function
and, where the benchmark gives a type, belongs to a compatible family. The type mapping was pre-registered: access
control and delegatecall to access control, overflow to arithmetic, logic error to accounting, bad randomness to
randomness. The **lenient** count drops the type condition.

**The issue-free subset (50 → 35 units).** Written before any v2 run (`bench/propertygpt/subset_v2.json`, with the
quoted evidence for each exclusion). A unit was left out only when the benchmark's own data makes its label unusable
or unfair to score against:

| Rule | Meaning | Units left out |
|---|---|---|
| I1 | the labeled function does not exist in the released input | CVE-2019-15079 port (A); BeautyChain, BGLD, Umbrella, ChainSwap (C) |
| I2 | no function is named (type only), so no finding can be located | CVE-2021-3004 and CVE-2023-26488 (A and B) |
| I3 | PropertyGPT's own spreadsheet says the defect is not exploitable, or that only part of the vulnerable code is provided | CVE-2018-17111 (A and B), EulerFinance (C) |
| I4 | the input already contains the check whose absence the benchmark names as the defect | CVE-2018-18425 port, CVE-2018-14089 port (A); Bancor (C) |

That leaves 35 units: 7 ports (A), 10 originals (B) and 18 incidents (C). Not treated as issues (the units stay in):
defects that need a privileged caller or contracts the input does not contain, a missing labeled function when another
labeled function exists, and the authors' re-creations. PropertyGPT's published counts were restricted to the same
units: 5 of 7 on A and 14 of 18 on C (9 of 13 and 17 of 24 on the full tracks).

### 5.2 PropertyGPT RQ1 (the 90 properties): why it was not used

RQ1 asks whether PropertyGPT's generated properties match properties written by Certora experts. It does not test
bug detection. It was not used for four reasons, each checked against PropertyGPT's released files:

1. **patchwarden does not produce Certora (CVL) specifications.** RQ1's unit is a CVL property for a function of 9
   audited projects (`RQ1/PropertyGPT sub-project level evaluation.md`: aave_proof_of_reserve 3, aave_v3 17, and 10
   each for celo_governance, furucombo, openzepplin, opyn_gamma_protocol, ousd, radicle_drips and sushi_benttobox).
   patchwarden's properties are bounded executable checks in its own language, so there is no output to compare.
2. **The answer key is human judgment.** A generated property is a true positive when "manual + gpt marking" judged
   it equivalent to a ground-truth property. There is no executable oracle, and scoring patchwarden would mean writing
   our own equivalence judgments: adding labels, which this evaluation does not do.
3. **Its "precision" is not bug-finding precision.** An RQ1 false positive is a generated property that matches no
   expert property, not a false alarm. The released files also disagree with each other: the evaluation file reports
   TP 344, FP 36 (precision 0.905, recall 71 of 90), while the paper's Table III reports TP 238, FP 142 (pooled
   precision 0.626, average 0.64, recall 0.80).
4. **The released knowledge base contains the test properties.** The paper says RQ1 used "the rest of Certora
   properties" as the knowledge base. But the released 622-entry knowledge base contains 89 of the 90 RQ1
   ground-truth properties verbatim, white space aside. The 90th, whose name field reads `also`, is a fragment whose
   text opens like five knowledge-base entries of the same project. And 347 of the 622 entries come from the 9 test
   projects. Any retrieval run on RQ1 with the released files would retrieve the answers.

Halmos checks Solidity harnesses, not CVL. The Certora Prover was not installed: that is the researcher's decision.

### 5.3 CGT (SWC-101): pool, samples and test set

CGT (di Angelo and Salzer, FC 2023 workshops) merges 13 published benchmark sets whose authors classified each
contract by hand. It keeps **negative** judgments too, so false alarms can be counted. SWC-101 (integer overflow and
underflow) has the most judgments of both kinds, and patchwarden's arithmetic templates target it.

* **Unit:** one assessed contract, a (source file, CGT contract name) pair with at least one SWC-101 judgment.
  998 units: 712 judged vulnerable, 286 not.
* **Ground truth:** CGT's own judgments at commit `f8cd72cf`. A unit is vulnerable if any SWC-101 judgment says so,
  and not vulnerable if all are negative. No unit has both. No label is added or changed.
* **Eligible pool** (`bench/cgt/pool.json`, built once before any detection run): 507 vulnerable and 240 not
  vulnerable. The exclusions, first reason per unit:

| Reason | Vulnerable | Not vulnerable |
|---|---|---|
| eligible | 507 | 240 |
| judged in SmartBugs-curated (the source of sb-heists, used in development) | 15 | 0 |
| source seen before (same code once comments, white space and pragmas are removed) | 4 | 0 |
| deployed address seen before | 3 | 0 |
| no released compiler satisfies the pragma | 2 | 0 |
| only compilers older than 0.4.11 satisfy the pragma (Foundry needs standard JSON) | 14 | 11 |
| does not compile with the chosen compiler or its fallbacks | 167 | 35 |

* **Sample 1** (pre-registered 2026-12-05 08:12 UTC): 150 vulnerable and 150 not vulnerable, seeded and stratified;
  rules v4 and Slither.
* **Sample 2** (pre-registered 2026-12-05 16:46 UTC): every remaining not-vulnerable unit (89) and 89 of the 356
  remaining vulnerable ones; rules v5, rules v4 and Slither.
* **Test set** (pre-registered 2026-12-06 10:02 UTC): the 267 eligible vulnerable units no arm had run, and the 239
  not-vulnerable units of samples 1 and 2 (no unseen not-vulnerable unit is left in the pool). Rules v6, rules v4 (its
  sample-1 and sample-2 records reused for the 239 seen units: same rules, constraints and byte-identical inputs) and
  Slither.

### 5.4 SmartInv: why it is cited, not tabulated

SmartInv (Wang et al., IEEE S&P 2024) is relevant twice: PropertyGPT's track C incidents come from SmartInv's
benchmark, and SmartInv is a detection tool. Neither its data nor the tool could be used for a fair comparison:

* **The tool needs a model choice.** Its backbone is LLaMA-7B fine-tuned with LoRA on GPUs (the authors used A100s),
  or GPT-4 prompting. Picking, downloading or calling a model is the researcher's decision. That was not done here.
  Its verifier also needs VeriSol on a specific Linux kernel, and its repository has hard-coded paths and no Docker
  image (`docs/PHASE6_PREP.md`).
* **Its verifier covers solc 0.4.0 to 0.7.0 only** (the paper: VeriSol "is limited to solidity compiler between 0.4.0
  and 0.7.0"). All 17 CVE units are in that range, but only 2 of the 18 subset incidents are (DODO 0.6.9, Melo
  0.5.11), so it could not check most of track C.
* **Its published numbers are on different units.** Table 8 of the SmartInv paper counts *bug alarms* on 1,241
  contracts with its own instrumented code, judged by its authors: 1,111 correct, 129 incorrect, 2 missed. The
  PropertyGPT authors write that SmartInv's authors "did not share their instrumented buggy contract code, and the
  ground truth and raw experimental results ... are also missing", so they "perform a qualitative rather than a
  quantitative comparison with SmartInv". The same applies here.
* **Its released label file is not usable as ground truth.** `refined_analysis_truths.json` is not valid JSON (15
  concatenated documents, 11 of them empty). It labels 1,392 file paths (not the 1,241 contracts of Table 8), 327 of
  them interface-like files, and 219 entries have an empty label.
* **No license.** Neither SmartInv's nor PropertyGPT's repository has a license, so neither's code or data is copied
  into this repository. Only identifiers, hashes and our own records are kept.

### 5.5 Earlier development sets (rules v1)

The frozen v1 rules were developed on sb-heists (SmartBugs-curated) and FORGE-Curated, and evaluated before the
freeze. Phase 3 had 22 frozen test cases from SmartBugs-curated: 5 TP, 0 FP, 10 FN, 5 UNKNOWN. Phase 3.1 had a held-out
set of 8 OpenZeppelin controls, 14 seeded faults and 17 natural contracts: 8 of the 13 valid seeded faults found, and
author-tier finding precision 0.909. See `docs/PHASE3.md` and `docs/PHASE3_1.md`. These sets are kept out of
everything above: every CGT unit judged in SmartBugs-curated, or whose code or address was seen before, was excluded.

---

## 6. Results in detail

### 6.1 PropertyGPT benchmark, 35-unit subset (development results)

Detected units, primary criterion (corrected D2 and lenient counts are equal except where noted;
`results/propertygpt_v4/score.json`):

| Tool | A (7) | B (10) | C (18) | All (35) |
|---|---|---|---|---|
| PropertyGPT (published) | 5 | not reported | 14 (6 without added knowledge) | – |
| GPTScan+ / Slither / Mythril / Manticore (published by PropertyGPT) | 4 / 1 / 3 / 0 | not reported | not reported | – |
| patchwarden v1 (frozen) | 3 | 1 | 0 | 4 |
| patchwarden v2 | 4 | 3 | 5 | 12 |
| patchwarden v3 | 3 | 5 (corrected 6) | 9 | 17 |
| v3 model arm (gemma4:31b, no retrieval) | 3 | 5 (corrected 6) | 8 | 16 |
| patchwarden v4 | 4 | 6 | 9 | 19 |
| v4 model arm (retrieval + glm-5.3-flash) | 4 | 5 | 9 | 18 |
| v4 arm, model ablation (retrieval + gemma4:31b) | 2 | 4 | 5 | 11 |
| v4 arm, retrieval ablation (glm-5.3-flash, no retrieval) | 4 | 5 | 8 | 17 |
| v4 or the v4 model arm | 4 | 7 | 11 | 22 |
| v3 or the v3 model arm | 3 | 7 | 12 | 22 |
| Slither 0.11.6 (our run) | 1 (lenient 2) | 1 | 5 | 7 |

Paired comparisons (exact two-sided McNemar over the 35 units):

* v1 → v2: p = 0.008;
* v2 → v3: p = 0.18;
* v3 → v4: p = 0.63;
* v1 → v4: p = 6.1 × 10⁻⁵;
* model ablation, glm 18 vs gemma 11: p = 0.065;
* retrieval ablation, 18 vs 17: p = 1.

Only the gain over the frozen v1 is clearly beyond chance.

Against PropertyGPT, unit by unit (v4 or its arm):

* Track A: both 4; only PropertyGPT 1 (CVE-2021-33403); neither 2.
* Track C: both 10; only PropertyGPT 4 (DODO, nimBus, ShadowFinance, Cartel); only patchwarden 1 (SushiSwap, an input read
  while calibrating v3); neither 3 (AnySwap, VTF, BabySwap).

Of the 6 incidents PropertyGPT detects without added knowledge, v4 or its arm detects 4.

**Per unit** (primary criterion; **yes** = detected; PropertyGPT's and GPTScan+'s columns are as published):

| Unit | Track | Labeled function(s) | PropertyGPT (published) | GPTScan+ (published) | Slither 0.11.6 (ours) | v1 | v2 | v3 | v4 | v4 model arm | v4 or arm |
|---|---|---|---|---|---|---|---|---|---|---|---|
| cve-2018-14085 | A | sweep | no | no | **yes** | no | no | no | no | no | no |
| cve-2018-14087 | A | fallback | **yes** | no | no | no | no | no | **yes** | **yes** | **yes** |
| cve-2018-17987 | A | determineWinner | no | **yes** | no | no | no | no | no | no | no |
| cve-2021-33403 | A | transfer | **yes** | no | no | no | **yes** | no | no | no | no |
| cve-2021-34270 | A | mintToken | **yes** | **yes** | no | **yes** | **yes** | **yes** | **yes** | **yes** | **yes** |
| cve-2021-34272 | A | owned | **yes** | **yes** | no | **yes** | **yes** | **yes** | **yes** | **yes** | **yes** |
| cve-2021-34273 | A | owned | **yes** | **yes** | no | **yes** | **yes** | **yes** | **yes** | **yes** | **yes** |
| cve-2018-14085-orig | B | sweep | not reported | – | **yes** | no | no | no | no | no | no |
| cve-2018-14087-orig | B | fallback | not reported | – | no | no | no | no | no | **yes** | **yes** |
| cve-2018-14089-orig | B | transferFrom | not reported | – | no | no | no | **yes** | **yes** | no | **yes** |
| cve-2018-17987-orig | B | determineWinner | not reported | – | no | no | no | no | no | no | no |
| cve-2018-18425-orig | B | doAirdrop | not reported | – | no | no | no | no | **yes** | **yes** | **yes** |
| cve-2019-15079-orig | B | EAI_TokenERC20 | not reported | – | no | no | **yes** | **yes** | **yes** | **yes** | **yes** |
| cve-2021-33403-orig | B | transfer | not reported | – | no | no | no | no | no | no | no |
| cve-2021-34270-orig | B | mintToken | not reported | – | no | **yes** | **yes** | **yes** | **yes** | no | **yes** |
| cve-2021-34272-orig | B | owned | not reported | – | no | no | no | **yes** | **yes** | **yes** | **yes** |
| cve-2021-34273-orig | B | owned | not reported | – | no | no | **yes** | **yes** | **yes** | **yes** | **yes** |
| inc-anyswap | C | anySwapOutUnderlyingWithPermit | no | – | **yes** | no | no | no | no | no | no |
| inc-babyswap | C | swapExactTokensForTokens | no | – | no | no | no | no | no | no | no |
| inc-cartel | C | transferFrom, _approve | **yes** | – | no | no | no | **yes** | no | no | no |
| inc-dfxfinance | C | flash, deposit | **yes** | – | no | no | no | no | no | **yes** | **yes** |
| inc-dodo | C | init | **yes** (added knowledge) | – | **yes** | no | **yes** | no | no | no | no |
| inc-elasticswap | C | addLiquidity, removeLiquidity | **yes** | – | no | no | **yes** | **yes** | **yes** | **yes** | **yes** |
| inc-fortressloan | C | submit | **yes** (added knowledge) | – | no | no | no | **yes** | **yes** | **yes** | **yes** |
| inc-gymnetwork | C | depositFromOtherContract | **yes** (added knowledge) | – | no | no | **yes** | **yes** | **yes** | **yes** | **yes** |
| inc-melo | C | mint | **yes** (added knowledge) | – | no | no | no | **yes** | **yes** | **yes** | **yes** |
| inc-monoswap | C | removeLiquidity, _removeLiquidityHelper | **yes** (added knowledge) | – | no | no | **yes** | **yes** | **yes** | no | **yes** |
| inc-nimbus | C | swap | **yes** | – | **yes** | no | no | no | no | no | no |
| inc-nomad | C | initialize, process | **yes** | – | no | no | no | no | no | **yes** | **yes** |
| inc-ragnarok | C | transferOwnership | **yes** (added knowledge) | – | no | no | no | no | **yes** | **yes** | **yes** |
| inc-revest | C | handleMultipleDeposits | **yes** | – | no | no | no | **yes** | **yes** | **yes** | **yes** |
| inc-shadowfinance | C | burn | **yes** (added knowledge) | – | no | no | no | no | no | no | no |
| inc-sushiswap | C | batch | no | – | **yes** | no | no | **yes** | **yes** | no | **yes** |
| inc-templedao | C | migrateStake | **yes** (added knowledge) | – | no | no | **yes** | **yes** | **yes** | **yes** | **yes** |
| inc-vtf | C | updateUserBalance | no | – | **yes** | no | no | no | no | no | no |

Slither's matches are by location: some name the labeled defect (CVE-2018-14085's `controlled-delegatecall`,
AnySwap, SushiSwap), others are other warnings that sit in the labeled function (DODO `weak-prng` in `init`, nimBus,
VTF). The criterion counts them all.

**Exploratory budget check** (not pre-registered; re-ran v4's own code on the units whose runs used the whole budget;
`results/propertygpt_v4_explore/`):

| Detected units (v4 or its arm), v4 → setting | A (7) | B (10) | C (18) |
|---|---|---|---|
| B: 240 s, postponed checks get a reserved second pass | 4 → 4 | 7 → 7 | 11 → 12 |
| A: 960 s, v4's split | 4 → 5 | 7 → 7 | 11 → 13 |

With setting A, either arm detects 5 units on A and 13 on C, where PropertyGPT reports 5 and 14. This uses four times
v4's budget and the union of two arms. It is design input, not a result, and does not show the tools are equivalent.

### 6.2 PropertyGPT benchmark, all 47 inputs (rules v1 only; a test of the frozen rules)

`results/propertygpt/native/score.json`. Rules v1 were frozen a month before this benchmark was read:

| Tool | Track A: 13 CVEs (Table IV) | Track B: 13 originals | Track C: 24 incidents (Table V) |
|---|---|---|---|
| PropertyGPT (published) | 9 | not reported | 17 (9 without added knowledge) |
| GPTScan+ (published) | 5 | not reported | not reported |
| Mythril (published) | 3 | not reported | not reported |
| Slither (published by PropertyGPT) | 1 | not reported | not reported |
| Manticore (published) | 0 | not reported | not reported |
| Slither 0.11.6 (our run) | 2 (lenient 3) | 2 | 5 |
| patchwarden v1 (frozen) | 3 (lenient 4) | 1 | 0 |

### 6.3 CGT sample 1 (rules v4; 300 contracts, 150 vulnerable)

Primary analysis (a claimed finding of the arithmetic family); `results/cgt/score.json`:

| Arm | TP | FP | FN | TN | Precision | Recall | F1 | Specificity | MCC |
|---|---|---|---|---|---|---|---|---|---|
| patchwarden rules v4 | 29 | 1 | 121 | 149 | 96.7% [83.3, 99.4] | 19.3% [13.8, 26.4] | 0.322 [0.233, 0.410] | 99.3% | 0.311 |
| Slither 0.11.6 | 33 | 3 | 117 | 147 | 91.7% [78.2, 97.1] | 22.0% [16.1, 29.3] | 0.355 [0.264, 0.441] | 98.0% | 0.308 |

At the pool's prevalence (67.9% vulnerable), precision is 98.4% for patchwarden and 95.9% for Slither. Paired (primary,
vulnerable): patchwarden only 10, Slither only 14, p = 0.54. SolidiFI supplies 17 of patchwarden's 29 true positives. Without
SolidiFI (derived, not pre-registered): recall 9.0% (patchwarden) and 12.0% (Slither).

### 6.4 CGT sample 2 (rules v5; 178 unseen contracts, 89 vulnerable)

`results/cgt2/score.json`:

| Arm | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| patchwarden rules v5 | 14 | 0 | 75 | 89 | 100.0% [78.5, 100.0] | 15.7% [9.6, 24.7] | 0.27 [0.16, 0.38] |
| patchwarden rules v4 | 14 | 0 | 75 | 89 | 100.0% [78.5, 100.0] | 15.7% [9.6, 24.7] | 0.27 [0.16, 0.38] |
| Slither 0.11.6 | 15 | 2 | 74 | 87 | 88.2% [65.7, 96.7] | 16.9% [10.5, 26.0] | 0.28 [0.16, 0.39] |

v5 flagged exactly the contracts v4 flagged: of its 158 new checks, 90 never ran (v4's checks used the budget), and
68 target updates (`count++`, `msg.value`) that cannot wrap within three transactions from deployment.

### 6.5 CGT test set (rules v6; 267 unseen vulnerable, 239 seen not vulnerable)

Primary analysis; `results/cgt3/score.json`:

| Row | TP | FP | FN | TN | Precision | Recall | F1 | Specificity | MCC |
|---|---|---|---|---|---|---|---|---|---|
| Rules v6, proven | 63 | 0 | 204 | 239 | 100.0% [94.2, 100.0] | 23.6% [18.9, 29.0] | 0.382 [0.316, 0.448] | 100.0% | 0.357 |
| Rules v6, possible tier | 76 | 5 | 191 | 234 | 93.8% [86.4, 97.3] | 28.5% [23.4, 34.2] | 0.437 [0.370, 0.501] | 97.9% | 0.359 |
| Rules v6, proven or possible | 90 | 5 | 177 | 234 | 94.7% [88.3, 97.7] | 33.7% [28.3, 39.6] | 0.497 [0.432, 0.560] | 97.9% | 0.404 |
| Rules v4 | 42 | 1 | 225 | 238 | 97.7% [87.9, 99.6] | 15.7% [11.8, 20.6] | 0.271 [0.207, 0.335] | 99.6% | 0.274 |
| Slither 0.11.6 | 56 | 5 | 211 | 234 | 91.8% [82.2, 96.5] | 21.0% [16.5, 26.2] | 0.342 [0.274, 0.408] | 97.9% | 0.289 |

* **v6 proven against v4.** v6 flagged all 42 vulnerable contracts v4 flagged, plus 21 that v4 missed (20 with a probe
  finding). McNemar p = 9.5 × 10⁻⁷ (descriptive).
* **Possible tier.** It adds 27 vulnerable contracts the proven tier missed, and flags 5 contracts judged not
  vulnerable. One of them is an SWC-registry example written to show an overflow no reachable state allows.
* **SolidiFI.** Its 24 contracts carry injected bugs; 23 of v6's 63 proven hits are SolidiFI. On the other 243
  vulnerable contracts, recall is 16.5% (proven), 27.6% (proven or possible), 7.8% (v4) and 14.0% (Slither).
* **At the pool's prevalence** (67.9%): proven precision stays 100%; proven or possible 97.2%, v4 98.8%, Slither 95.5%.
* **Secondary analyses** (any claimed finding of the arithmetic category set): v6 precision 94.1%, recall 41.9%; v4
  92.2%, 35.6%; Slither 80.4%, 32.2%.

---

## 7. Why the calculation is fair, and where it is not

**The same inputs for every tool.** patchwarden and Slither ran on the same blind inputs (comments blanked, opaque ids,
hash-checked before every run), with the same compiler version per input. PropertyGPT's published numbers were
restricted to the same units before comparison (5 of 7 on A, 14 of 18 on C).

**Ground truth from the benchmark only.** No label was written, changed or added:

* PropertyGPT track: the benchmark's own labels, built straight from PropertyGPT's spreadsheets (deviation D1). The
  type mapping was pre-registered, and the lenient count shows what it changes.
* CGT: CGT's own judgments. A unit is vulnerable if any judgment says so.

The subset exclusions (I1 to I4) cite only the benchmark's own data, never a tool's result, and were written before
any v2 run. They removed units that PropertyGPT had detected (its counts fell from 9 to 5 on A and from 17 to 14 on C)
as well as units it had missed.

**Rules fixed before results.**

* Every version was pre-registered before it ran on a benchmark input: the arms, the constraints, the scorer, the
  analyses and the hashes of every file that matters (205 files for the CGT test set).
* Every run checks those hashes and refuses to start if a file differs.
* Deviations are recorded with their reason and time, and nothing is deleted: superseded records are set aside and
  reported next to their re-runs. The CGT test set needed no deviation.

**A strict, automatic claim rule.**

* A finding counts only if a concrete transaction sequence from deployment reproduces it.
* An UNKNOWN, a time-out, an error, a missing record or a compile failure counts as not flagged. It is never counted as
  a correct negative for the tool's benefit, nor dropped from the denominator.
* The tiers that do not replay from deployment (tier 2, static, modular, possible-wrap) are never merged into the
  counted rows. v6's possible tier has its own rows.

**Equal limits.**

* One run per contract and arm, one contract at a time, the same CPUs, memory cap and 240 s budget.
* In the CGT tracks, v4 and v5/v6 alternated which ran first.
* Slither ran with the same inputs and a 240 s timeout.

**Development and test kept apart.**

* The PropertyGPT track's v2 to v4 results are labelled development results everywhere, because those rules were
  designed after reading the benchmark's misses. Two inputs read for calibration (Revest, SushiSwap) are named.
* The CGT test set measures recall on 267 vulnerable contracts that no arm had run, and none was read while v6 was
  written. v6 was developed only on contracts judged vulnerable from samples 1 and 2, never on a not-vulnerable one.

**Honest statistics.**

* Wilson 95% intervals for precision, recall and specificity; a stratified bootstrap (10,000 replicates, fixed seed)
  for F1 and for the values at the pool's prevalence.
* MCC is reported.
* McNemar p-values on paired units are descriptive, and no claim of superiority or equivalence rests on them.
* Because samples are balanced and the pool is 67.9% vulnerable, precision and F1 are also given at the pool's
  prevalence.

**Where it is not fully fair, said plainly:**

* **PropertyGPT was not run.** It releases no tool code. Its numbers are its authors' published results. Its criterion
  differs: a generated property violated by its prover from an arbitrary symbolic state at function level, confirmed
  by hand. patchwarden's criterion is an automatic replay from deployment. The comparison sets published claims next to
  measured results.
* **Function-level labels.** A finding in the labeled function counts even if it is about something else, and a
  finding about the right defect counts for nothing when the labeled function is missing from the input.
* **Precision on the CGT test set comes from seen contracts.** The 239 not-vulnerable contracts had been run by v4 and
  Slither in samples 1 and 2, and their results were read, although their sources were not read for v6. So the
  precision is less clean than the recall.
* **Model arms.** One sample of proposals per arm, from models that may have seen these public contracts in training.
  The v4 retrieval arms use a knowledge base built by the benchmark's own authors.
* **One benchmark per question, one run per unit.** A time-limited run can end differently on another machine.

---

## 8. Other tools on the same data

Published results exist only where PropertyGPT's authors ran other tools on the same inputs (Table IV, track A).
Nothing else was copied in.

**Track A, the 13 CVEs (full) and the 7 subset ports, detected units:**

| Tool | Source | Full track A (13) | Subset ports (7) |
|---|---|---|---|
| PropertyGPT | published (Table IV) | 9 | 5 |
| GPTScan+ | published by PropertyGPT | 5 | 4 |
| Mythril | published by PropertyGPT | 3 | 3 |
| Slither | published by PropertyGPT | 1 | 1 |
| Manticore | published by PropertyGPT | 0 | 0 |
| Slither 0.11.6 | our run, same blind inputs | 2 (lenient 3) | 1 (lenient 2) |
| patchwarden v1 (frozen) | our run | 3 (lenient 4) | 3 |
| patchwarden v4 | our run (development) | – | 4 |
| patchwarden v4 model arm | our run (development, exploratory) | – | 4 |

**Track C, the incidents, detected units:**

| Tool | Source | Full track C (24) | Subset incidents (18) |
|---|---|---|---|
| PropertyGPT | published (Table V) | 17 (9 without added knowledge) | 14 (6 without added knowledge) |
| Slither 0.11.6 | our run | 5 | 5 |
| patchwarden v1 (frozen) | our run | 0 | 0 |
| patchwarden v4 | our run (development) | – | 9 |
| patchwarden v4 or its model arm | our run (development) | – | 11 |

**CGT (SWC-101):**

* Slither 0.11.6 is the only other tool run. It has no integer-overflow detector. Its arithmetic flags are
  `tautology`, `divide-before-multiply` and `incorrect-exp`, which happen to occur next to the judged overflows (on
  SolidiFI, `tautology` fires on the injected `require(balance - value >= 0)`).
* No other overflow tool (Mythril, Manticore, SmartInv, ...) was run on CGT, and no published result on these
  contracts was used.

**SmartInv is not in these tables** (section 5.4): it was not run (it needs a model choice), its verifier cannot
check 16 of the 18 subset incidents, and its published Table 8 counts alarms on its own unshared code with its own
judgments. As PropertyGPT's authors concluded, only a qualitative comparison is possible.

---

## 9. Limitations

* **Development results on the PropertyGPT benchmark.** Rules v2 to v4 and the model arms were designed after
  reading this benchmark. Their numbers say what they do on these 35 units, not on new contracts.
* **Few units.** 35 units cannot separate small differences: only v1 → v4 and v1 → v2 are beyond chance.
* **One weakness on CGT.** The CGT tracks measure SWC-101 only, mostly against Zeus's judgments (462 of the 506
  test-set contracts). Zeus marks arithmetic that can wrap whether or not the wrap is exploitable, and a replayed wrap
  is evidence of the wrap only.
* **Recall is still low.** The proven tier misses 204 of 267 vulnerable test contracts:
  * 41 of the 196 earlier development misses have no unchecked operation an entry point can execute;
  * view and pure functions are not probed;
  * solc 0.4.11 crashed on all four instrumented copies;
  * multiplications wider than 64 bits are counted only when the wrap is certain.
* **Deploy-and-replay limits.** The adversary is externally owned (no attack contracts, no re-entrancy). Each contract
  is deployed alone, and sequences have at most three transactions. Defects that need other protocols, long histories
  or large stored values are out of reach, except through the separate tiers.
* **Misleading reason text in some records.** The frozen runner labels a run "time-limited" when nothing was left to
  check. The true reason is in `exploration.json` (`CGT_V6.md`, Limitations).
* **No claim of superiority or equivalence** with any tool is made.

---

## 10. Reproduce

Set up the toolchain (README, Installation) and put the virtualenv and Foundry first on PATH (Halmos starts
`forge` from PATH; deviation CGT-D1):

```bash
export PATH=$PWD/.venv/bin:$HOME/.foundry/bin:$PATH
```

**Re-score from the records** (no benchmark source and no model needed):

```bash
.venv/bin/python -I scripts/cgt_track.py score
```

```bash
.venv/bin/python -I scripts/cgt2_track.py score
```

```bash
.venv/bin/python -I scripts/cgt3_track.py score
```

The PropertyGPT scorers (`pgpt_native.py score`, `pgpt_v2.py score`, `pgpt_v3.py score`, `pgpt_v4.py score`) also
take `--mat <dir>`: the materialized inputs, which `pgpt_build.py` rebuilds from a PropertyGPT clone at commit
`24a80982`. Every scorer refuses to run when a pre-registered file has changed. A scorer rewrites its `score.json`
and `tables.md` with a new scoring time, so run it on a copy to compare.

On 2026-12-08 all seven scorers were run on a copy of this repository's records. Each reproduced its committed
`score.json` exactly, apart from the scoring time. The copy had no replay bundles and had the model prompts redacted,
as this repository does ([PUBLIC_REPOSITORY.md](../PUBLIC_REPOSITORY.md)).

**Re-run the detection.** The full command lists are in each track document's *Reproduce* section:

* PropertyGPT: [PROPERTYGPT_TRACK.md](PROPERTYGPT_TRACK.md#reproduce);
* CGT sample 1: [CGT_TRACK.md](CGT_TRACK.md#reproduce);
* CGT sample 2: [CGT_SAMPLE2.md](CGT_SAMPLE2.md#reproduce);
* CGT test set: [CGT_V6.md](CGT_V6.md#reproduce).

For example:

```bash
S=/path/to/scratch
git clone --filter=blob:none https://github.com/gsalzer/cgt $S/cgt && git -C $S/cgt checkout f8cd72cf7fbbfebc809c454667eee271706a4b2b
.venv/bin/python -I scripts/cgt3_track.py build --cgt $S/cgt --mat $S/cgt3_inputs
.venv/bin/python -I scripts/cgt3_track.py detect --mat $S/cgt3_inputs --work $S/work3
```

`build` refuses to overwrite the pre-registered files in `bench/cgt3/`: run it on a copy and compare the hashes, as
`CGT_V6.md` describes. `detect` skips every contract and arm that already has a record, and a checkout of this
repository has them all, so it runs nothing. To re-run, move `results/cgt3/detection/` aside (keep it to compare) and
point `--work` at an empty directory.

**Tests:**

```bash
.venv/bin/python -m pytest -q tests/unit/test_rules_v6.py tests/unit/test_rules_v5.py tests/unit/test_rules_v4.py tests/unit/test_rules_v3.py
```

```bash
.venv/bin/python -m pytest -q tests/integration/test_rules_v6_synthetic.py
```

The integration tests run Slither, Halmos, Z3, Foundry and Anvil on the synthetic fixtures in `tests/fixtures/`.

---

## 11. Where the records are

| What | Where |
|---|---|
| Protocols, inputs (ids and hashes), labels, deviations | `bench/propertygpt/`, `bench/cgt/`, `bench/cgt2/`, `bench/cgt3/` |
| PropertyGPT v1 and Slither | `results/propertygpt/` (`native/score.json` is the scoring against the benchmark's labels) |
| Rules v2, v3, v4 and the model arms | `results/propertygpt_v2/`, `results/propertygpt_v3/`, `results/propertygpt_v4/` (`score.json`, `tables.md`) |
| Exploratory budget check | `results/propertygpt_v4_explore/` |
| CGT sample 1, sample 2, test set | `results/cgt/`, `results/cgt2/`, `results/cgt3/` (`score.json`, `tables.md`, `run_note.json`) |
| v6 development record | `results/cgt3/development_v6.json` |
| Per-contract detector records | `results/<track>/detection/<arm>/<unit>.json` (findings, tiers, run status, wall time) |
| Synthetic test contracts | `tests/fixtures/rules_v2/` to `tests/fixtures/rules_v6/` |

The replay bundles of each run (`results/**/raw/`, about 1.3 GB) are not in the public repository, because the
scorers do not need them; they are kept in the private archive. [PUBLIC_REPOSITORY.md](../PUBLIC_REPOSITORY.md) lists
everything the public repository leaves out or redacts, and why.
