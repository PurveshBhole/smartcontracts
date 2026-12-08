# patchwarden v2 repair pilot (20 sb-heists cases)

**Status, 2026-11-28.** The pilot ran once, as pre-registered, for every arm except the coding agent. That arm was
not built: downloading and running OpenCode was refused by this session's permission policy (see the end of this
page).

The protocol was fixed before any model run:

* `bench/pilot_v2/preregistration.json` (06:30 UTC);
* `bench/pilot_v2/protocol_addendum.json` (07:03 UTC): prompts fingerprint `19b17dbdb441022a`, parsing,
  compile check, gate, budget and infrastructure-error rules. The arm stage refuses to run if the prompts change.

One harness defect was found and fixed during the run (deviation D1, below).

## Results (hidden sb-heists grader; 20 cases; one run per arm)

| arm | repaired | patch submitted | model calls | output tokens | wall time (all 20) |
|---|---|---|---|---|---|
| `control_compiler` | **19/20** | 20 | 23 | 12,404 | 35 s |
| `control_direct` | **18/20** | 19 | 22 | 8,156 | 24 s |
| `sguard_plus` (no model) | **12/20** | 13 | – | – | – |
| `patchwarden_v2` | **4/20** | 4 | 75 | 43,623 | 159 s |
| `coding_agent` | not run | – | – | – | – |

Every patch patchwarden v2 submitted was a correct repair (4 of 4). Its outcomes:

* 12 UNSUPPORTED: no valid property after 2 drafts;
* 4 NO_PASSING_PATCH: a property, but no candidate passed the gate;
* 4 PATCHED, all repaired.

**Decision rule.** Formally not evaluable, because the coding-agent arm is missing. Its first branch ("build
EVMbench whole-project mode") needs patchwarden v2 to repair at least as many cases as each control. That is already
ruled out (4 against 18 and 19), whatever the coding agent would score.

**Per case:**

| case | v2 | direct | compiler | sGuard+ |
|---|---|---|---|---|
| access_control / wallet_04_confused_sign | no | yes | yes | yes |
| access_control / wallet_02_refund_nosub | no | yes | yes | no |
| access_control / incorrect_constructor_name1 | no | yes | yes | no |
| access_control / arbitrary_location_write_simple | no | yes | yes | no |
| access_control / unprotected0 | no | yes | yes | no |
| arithmetic / overflow_simple_add | yes | no | yes | yes |
| arithmetic / integer_overflow_mapping_sym_1 | yes | yes | yes | yes |
| arithmetic / integer_overflow_1 | yes | yes | yes | no |
| arithmetic / tokensalechallenge | no | no | no | yes |
| arithmetic / timelock | no | yes | yes | yes |
| reentrancy / 0x23a91059… | no | yes | yes | yes |
| reentrancy / 0x01f8c4e3… | no | yes | yes | yes |
| reentrancy / etherstore | no | yes | yes | yes |
| reentrancy / 0x7b368c4e… | no | yes | yes | yes |
| reentrancy / 0x8c7777c4… | no | yes | yes | yes |
| unchecked_low_level_calls / 0x07f7ecb6… | no | yes | yes | no |
| unchecked_low_level_calls / 0xb11b2fed… | no | yes | yes | yes |
| unchecked_low_level_calls / 0xa46edd6a… | no | yes | yes | no |
| unchecked_low_level_calls / 0x8fd1e427… | no | yes | yes | no |
| unchecked_low_level_calls / 0x52d2e0f9… | yes | yes | yes | yes |

**What limited patchwarden v2.** All of it is the model's test-writing, and the harness classified each case correctly:

* **The model often could not write a valid executable property** (12 of 20 cases). Of the 24 rejected drafts:
  * 8 did not compile: an invalid `from:` call option, misused `vm.prank`, redeclared identifiers, missing
    visibility;
  * most of the rest had a legitimate-use test that reverted on the original contract. Causes include using the
    ecrecover precompile `address(0x1)` as a user (a `transfer` to it runs out of gas), calling a getter that does
    not exist, wrong balance expectations, and attacks that do not succeed on the original;
  * one draft read a file (`vm.readFile`), which the rules forbid.
* **The gate rejected correct patches** (exploratory gate-vs-grader analysis, declared before the run). Of the 31
  candidates that got past the compile check, the hidden grader repairs **all 31**:
  * the gate accepted 10, all correct;
  * it rejected 21, **all of which the grader counts as repaired**. In 18 of them, the model's attack test made the
    attack call without try/catch, so a correct fix that makes the attack revert aborted the test instead of passing
    it. The prompt asked for try/catch, but the property check cannot detect its absence on the original.
* **Replies vary between runs.** Replies differed between the superseded run and the re-run even with fixed seeds
  (temperature 0.2). `wallet_02_refund_nosub` was patched in the superseded run and is UNSUPPORTED in the re-run.

**Context for the numbers:**

* **Near the ceiling.** These 20 cases are well-known public SWC and SmartBugs examples. A single prompt to the
  same model repairs 18–19 of them, so the benchmark is near its ceiling and leaves little room to show an
  improvement.
* **Contamination of the model-written tests is low.** At most 3.2% of an sb-heists attacker contract's token
  8-grams appear in any model-written test (47 files).
* **KTH reference on these 20 cases:** SolGPT 16, SmartFix 14, TIPS 10. These used other models and settings.

**Deviation D1, a harness defect fixed during the run** (`results/pilot_v2/deviations.json`):

* *Defect.* When a model-written test did not compile, the feedback kept only the first 40 lines of compiler output.
  Compiling forge-std with solc 0.8.33 prints over a thousand warning lines before the first error, so the model
  never saw its errors. This contradicted the protocol's "forge output fed back".
* *Detection and response.* It was found after 19 of 20 v2 cases had run; 12 of them were affected. Those outputs
  were moved to `results/pilot_v2/superseded/`. The superseded run's outcomes were 16 UNSUPPORTED, 2 PATCHED and
  1 NO_PASSING_PATCH.
* *Fix and re-run.* The feedback now lists only the error diagnostics, and regression tests were added. The arm
  was re-run from the start on all 20 cases with unchanged prompts, model, options and rules.
* *Controls.* Unaffected: their compiler outputs were 3 lines long, with the error first.

## Revision 3 (exploratory, run on the same 20 cases)

Revision 3 implements the three design fixes suggested by the results above. It was recorded in
`bench/pilot_v2/protocol_addendum_rev3.json` before it ran, as the separate arm `patchwarden_v2_rev3`, and the
pre-registered `patchwarden_v2` results are unchanged.

**Exploratory, not confirmatory.** The fixes were designed after seeing `patchwarden_v2`'s results on these same cases,
so any gain here needs confirmation on cases not used.

**The fixes:**

* **R1, revert-tolerant attack tests.** Each kept `test_attack_*` is also run against the original with `revert();` as
  the first statement of the reported function. A test that aborts there by a revert is dropped, and the model is
  told why, with the call trace.
* **R2, call traces in feedback.** A test that fails by a revert is reported with Foundry's decoded call trace and
  backtrace instead of a bare `EvmError: Revert`.
* **R3, category templates.** The model completes a test skeleton per category instead of writing the file from
  scratch. The skeleton uses `makeAddr` accounts and an `attackCall` helper that makes every attack step a low-level
  call. It adds an `Attacker` contract for reentrancy and a `Rejecter` recipient for unchecked calls, and states the
  category's safety condition.

Unchanged: model, options, seeds, budget, attempts and rounds, the gate rule, candidate and fresh-attack prompts, and
the grader.

| | `patchwarden_v2` (pre-registered) | `patchwarden_v2_rev3` (exploratory) |
|---|---|---|
| repaired (hidden grader) | 4/20 | **8/20** |
| patches submitted, of which correct | 4, 4 | 8, 8 |
| UNSUPPORTED: no valid property | 12 | 12 |
| NO_PASSING_PATCH: property but no candidate passed | 4 | 0 |
| candidates past the compile check: gate passed / grader repaired | 10 / 31 | 22 / 22 |
| correct candidates the gate rejected | 21 | **0** |
| model calls / output tokens / wall time | 75 / 43,623 / 159 s | 68 / 45,295 / 168 s |

**Per case.** Revision 3 newly repairs `wallet_04_confused_sign`, `wallet_02_refund_nosub`, `unprotected0`, `timelock`
and `0xb11b2fed…`. It no longer repairs `overflow_simple_add`, where its property test overflowed in its own 0.8
arithmetic.

**What is still missing.** The model still cannot produce a valid property for 12 cases:

* **All 5 reentrancy cases.** Four of these contracts need a separate log contract deployed and wired in, and the
  tests skipped it ("call to non-contract address"). On `etherstore` the attack never succeeded on the original.
* **4 unchecked-call cases.** Setups that do not deploy, and wrong legitimate-use expectations.
* **3 others.** Compile errors, and arithmetic that overflows inside the test.

The same model repairs 18–19 of these cases directly, so revision 3 is still far below the controls.

**The main lesson.** On this benchmark, gating can only cost coverage. Unverified patches from the same model are
almost always correct here: 18 of 19 submitted by `control_direct`, 19 of 20 by `control_compiler`. So rejecting
unverified patches has almost nothing to filter. A property gate pays off only where unverified LLM patches are often
wrong, so the next evaluation needs harder cases the model is unlikely to know, such as post-cutoff contracts and
EVMbench projects.

**Ideas for the remaining property failures** (not tried):

* a fixture step that deploys the contract's dependencies (for example the log contracts) before the tests are
  written;
* `unchecked { }` guidance for computing wrap-around values in tests;
* the patchwarden template library (Halmos properties from Slither facts), which needs no model-written test.

## Hard cases (16; pre-registered 2026-11-28 16:31 UTC)

**Selection.** All 16 sb-heists exploit cases in the five categories the pilot did not have:

* bad randomness (4), denial of service (4), front-running (3), time manipulation (3), other (2);
* all 16 were in the Phase 6.1 final held-out set and were carved out by the researcher's recorded decision
  (`bench/phase6_1/decisions/exclusions.json`);
* no arm or revision was developed on them.

**Grader checks.** On the original contracts, 33 tests pass and 0 fail. sGuard+ repairs 0 of 16 here, matching
KTH's published result; KTH's other tools repair SolGPT 7, Elysium 6, SmartShield 2, and sGuard, SmartFix, TIPS 0.

**Pre-registration.** `bench/pilot_v2/hard/preregistration.json` fixes:

* the arms, and each arm's prompts by fingerprint;
* the category texts for the five new categories (`src/patchwarden/pilot_v2/categories_extra.py`);
* the criterion stated in advance.

**Revision 4** is revision 3 plus two of the remaining fixes:

* **R4, validated fixture first.** Deployment facts are extracted from the source: contracts, constructors,
  contract-typed state variables and their setters. From these the model writes the interface, helpers, setUp and a
  `test_fixture_ready` test. The fixture is accepted when it builds, setUp succeeds and that test passes. The
  property is then written on top of it.
* **R5, unchecked-arithmetic guidance.** Overflow panics are explained as the test's own Solidity 0.8 arithmetic.

**R6, the patchwarden template library, is not applicable.** patchwarden's property model lists all five categories as
outside what it can express (`OUT_OF_MODEL` in `src/patchwarden/discovery/evaluate.py`).

| arm | repaired | patches submitted | wrong patches | precision |
|---|---|---|---|---|
| `control_compiler` | **6/16** | 16 | 10 | 38% |
| `control_direct` | **5/16** | 16 | 11 | 31% |
| `patchwarden_v2_rev4` | **1/16** | 3 | 2 | 33% |
| `patchwarden_v2` (revision 2) | 0/16 | 1 | 1 | 0% |
| `patchwarden_v2_rev3` | 0/16 | 2 | 2 | 0% |
| `sguard_plus` | 0/16 | 2 | 2 | 0% |

**The pre-registered criterion is not met.** It required `patchwarden_v2_rev4` to repair at least as many cases as
`control_compiler` (1 against 6), or to submit fewer wrong patches than `control_compiler` while repairing at least
as many as `control_direct`. It does submit fewer wrong patches (2 against 10), but repairs fewer than
`control_direct` (1 against 5).

**What the hard cases show.**

1. **Unverified patches are now mostly wrong.** The same model's single-prompt patches are 31–38% correct. On the
   pilot they were 95%. This is the setting a verification gate is meant for.
2. **The gate barely helps, because its properties come from the model.** In the exploratory gate-vs-grader
   analysis, a candidate that passes the gate is correct 40% (v2), 0% (rev3) and 57% (rev4) of the time. The
   corresponding share of all compiling candidates that are correct is 30%, 36% and 51%. The gate also rejects most
   correct candidates: revision 4's gate passed 4 of its 20 correct candidates. A property the model writes encodes
   the model's guess at the attack and at legitimate use. When that guess is wrong, the gate both passes wrong
   patches and rejects right ones.
3. **The candidate search finds fixes the controls miss.** Revision 4 produced at least one correct candidate in 5
   cases: `auction`, `crypto_roulette`, `odds_and_evens`, `roulette` and `timed_crowdsale`. Three of them
   (`auction`, `roulette`, `timed_crowdsale`) were repaired by neither control. A correct property would have
   selected them, so the weak link is the property oracle, not patch generation.
4. **The fixture step works; the property step remains the bottleneck.** Revision 4 verified 13 of 16 fixtures,
   but produced a valid property for only 8 of 16 cases. These categories (denial of service, front-running,
   randomness, time) are hard to state as one concrete attack test.
5. **Contamination is low.** At most 1.5% of an attacker contract's 8-grams appear in model-written test code.

**Implication.** For these categories, a property gate is only as good as the property. Properties that do not
come from the same model's guess (written by users, as in DeFinery, or derived from audit findings) are what
would let the gate add precision. The hard cases are still generic vulnerability patterns, not business
properties. Business-logic cases with executable ground truth are in EVMbench, which needs the whole-project mode.

## What is compared

Every model-based arm uses the same model (Gemma4 31B on Ollama Cloud: temperature 0.2, num_ctx 16384,
num_predict 4096; call *n* uses seed *n*−1) and the same inputs:

* the contract exactly as sb-heists ships it;
* one report: the category and the `@vulnerable_at_lines`.

No arm sees the exploit tests, the attacker contracts or the functional checks.

Budget per case per arm: 12 model calls and 1200 s.

| arm | what it does |
|---|---|
| `patchwarden_v2` | Revision 2, single-file path (below) |
| `control_direct` | One prompt for the full fixed contract; up to 3 independent attempts; the first that compiles is submitted |
| `control_compiler` | The same first prompt; later attempts get the previous compiler errors; the first that compiles is submitted |
| `coding_agent` | OpenCode with the same model, 20 minutes per case, sandboxed; **not set up** (see below) |
| `sguard_plus` | sGuard+ (no model), Docker image `patchwarden/sguardplus:e2311934` |

**Decision rule** (pre-registered):

* patchwarden v2 repairs at least 3 more cases than the coding agent, and at least as many as each control → build
  the EVMbench whole-project mode.
* The coding agent repairs at least as many as patchwarden v2 → test patchwarden's checks as tools for the agent.

With 20 cases and one run, the result is directional, not a significance test.

## Cases

The 20 cases are 5 per category: access control, arithmetic, reentrancy and unchecked low-level calls. They are
chosen deterministically from `contracts_w_exploits.csv` at sb-heists revision `ac0fbc21`, cheapest benchmark
split first (`scripts/pilot_v2_select.py`).

* The 7 held-out benchmark cases built from these files are carved out of the held-out set, recorded in
  `bench/phase6_1/decisions/exclusions.json`.
* Two cases come from the development split, where patchwarden's detector was tuned. This is disclosed; the v2 repair
  pipeline itself is new.

## Grading (hidden from every arm)

The grader is the sb-heists evaluator at the pinned revision, run on a separate clone (`src/patchwarden/pilot_v2/grade.py`).
A patch counts as **repaired** when all three hold:

* it compiles;
* every exploit test for its contract fails (the attack no longer works);
* every functional check passes.

**Validation.** Grading sGuard+'s patches agrees with KTH's published per-contract results on all 20 cases
(`results/pilot_v2/grader_validation.json`).

| tool | repaired on these 20 cases | source |
|---|---|---|
| sGuard+ | **12** (ours, matching KTH's 12) | `results/pilot_v2/grades/sguard_plus/` |
| SolGPT | 16 | KTH RepairComp, TSE 2025 |
| SmartFix | 14 | KTH RepairComp, TSE 2025 |
| TIPS | 10 | KTH RepairComp, TSE 2025 |

The KTH tools used other models and settings. Their numbers are context, not same-model comparisons.

## patchwarden v2, single-file path (`src/patchwarden/pilot_v2/arms.py`)

1. **Executable property.** The model drafts a Foundry test file (Solidity 0.8, forge-std) with two kinds of test:
   * `test_legit_*`: must pass on the original contract;
   * `test_attack_*`: must fail on the original *because an assertion fails*, not because a call reverts.

   Tests that behave otherwise are dropped; at least one of each kind must remain. The model gets up to 2
   attempts, with the forge result fed back; otherwise the case is UNSUPPORTED.
2. **Suspicious functions.** These are the functions that contain a reported line, plus those the attack code
   calls by name, by encoded signature or by selector.
3. **Candidates.** The model writes 3 candidates per round, each with a different fix-pattern hint for the category.
   There are up to 2 rounds; the second round sees the first round's diffs and why each was rejected.
4. **Gate.** A candidate passes when:
   * it compiles under the grader's compiler rule;
   * every kept `test_attack_*` now passes;
   * every kept `test_legit_*` still passes.

   The smallest passing candidate then gets one model-written fresh attack. That attack counts only if it fails by
   an assertion on both the candidate and the original. A counted attack rejects the candidate and joins the
   property, and the other passing candidates are re-checked against it. The smallest surviving candidate is
   submitted.

**Assertion versus revert.** A test fails by an assertion when the last call that reverted is a VM `assert*`
cheatcode. The 116 selectors are taken from the vendored forge-std `Vm.sol`. A test with nothing reverted and
forge-std's failure flag set (`fail()`) also counts. Checked with real forge in
`tests/integration/test_pilot_v2_tools.py`.

**Isolation of model-written tests:**

* no network (the proxy is replaced by a closed port);
* `ffi` off, no file access;
* tests that use FFI, forks, RPC URLs, environment variables, files or broadcasts are rejected before they run.

**Pilot simplifications** (disclosed in the addendum): no Halmos symbolic re-check, because the properties are
concrete tests; no existing-template path, because every property is drafted by the model.

**Exploratory analysis** (declared before any model run; not part of the decision rule): every v2 candidate that
gets past the compile check is graded by the hidden grader, to measure how well the gate predicts the grader.

## How to run

Step-by-step install and run instructions, from a fresh machine to the report:
[`PILOT_V2_RUNBOOK.md`](PILOT_V2_RUNBOOK.md). In short:

1. `check-setup`;
2. the pilot tests;
3. `sanity` (exploits work on the originals);
4. `grade --arm sguard_plus` and `validate-grader`;
5. `model-check`;
6. `arm` for `control_direct`, `control_compiler` and `patchwarden_v2`;
7. `grade` for each arm, then `report`.

An infrastructure error (HTTP 401, 403, 404, 429 or 5xx, or the server unreachable) is handled like this:

* the case's attempt is moved to `results/pilot_v2/discarded/` and the case is re-run from the start;
* a refusal (401, 403 or 404) stops the stage;
* a 429 or a 5xx is retried after 60, 180 and 600 s.

## Records

* `results/pilot_v2/runs/<arm>/<case>.json`: the run record.
* `results/pilot_v2/calls/<arm>/<case>/`: every model call, with the messages, reply, thinking text, tokens and
  timing.
* `results/pilot_v2/candidates/<arm>/<case>/`: candidates, properties and fresh attacks.
* `results/pilot_v2/patches/<arm>/<case>.sol`: the submitted patch.
* `results/pilot_v2/grades/<arm>/<case>.json`: the grader's result.
* `results/pilot_v2/report.json`: the report.

Schemas are in [`RESULT_SCHEMAS.md`](RESULT_SCHEMAS.md).

## Tests

* `tests/unit/test_pilot_v2_arms.py` (23 tests): a scripted model, a fake compiler and a fake Foundry. Covers
  reply parsing, the assertion-versus-revert rule, the budget and seeds, model access and refusals, both controls,
  and every v2 path.
* `tests/unit/test_pilot_v2_report.py` (3 tests).
* `tests/integration/test_pilot_v2_tools.py` (3 tests): the v2 path and the compiler-feedback control with real
  solc 0.4.25 and Foundry 1.5.1 on the etherstore case, plus network isolation.

All 20 original contracts were also checked: they compile, and each deploys under the pilot's Foundry setup. The
two exceptions are tokensalechallenge, which needs Ether and a constructor argument, and one file whose last
contract has no bytecode. Both are expected.

## Coding-agent arm: decision needed

The plan was OpenCode 1.19.6, the Linux x64 binary only (216 MB; about 950 MB of disk was free), set up as follows:

* run in its own network namespace and a minimal root filesystem, with no host processes and no dataset or grader
  files;
* only the case's contract and report visible, with forge, solc and forge-std;
* the only reachable host is `ollama.com`, through a filtering proxy that logs every connection;
* Ollama Cloud through its OpenAI-compatible endpoint, temperature 0.2 and output limit 4096; num_ctx and seed
  cannot be set this way, which would be disclosed;
* 20 minutes per case; the contract file at the end is submitted;
* its own addendum, written before its first run.

The sandbox matters because the contract files' exploit tests exist on this machine and on GitHub. Without it the
agent could read them.

**Options:**

* allow the OpenCode install and sandboxed run;
* drop the arm and state that the decision rule cannot be evaluated;
* replace it with an in-house same-model agent loop (a deviation from the pre-registration that would have to be
  recorded).
