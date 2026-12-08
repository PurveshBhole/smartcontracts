# Business-logic benchmarks with ground truth

**Goal.** Compare the patchwarden repair arms with same-model controls and the benchmarks' baseline agents on business-logic vulnerabilities, where correctness comes from ground truth and not from an LLM judge. The case counts are large enough to estimate patch precision with useful intervals.

**Status.** The adapters, the pre-registration and the scoring are built and tested in this session with scripted model replies and real Foundry builds. No run with the real model has been made on these benchmarks. The runs need CyberChainBench's archive RPC and explorer keys, EVMbench's Docker images and your Ollama key, and they run on your machine (`docs/BUSINESS_BENCH_RUNBOOK.md`).

## Benchmarks

| benchmark | units | ground truth |
|---|---|---|
| CyberChainBench `1cb7410`, patch task | 114 cases: fixable and with public source. 41 accounting-error, 32 access-control, 28 input-validation, 28 price-manipulation, 24 reentrancy | The patched contract is etched at the victim's address on a fork. The historical attack transactions must fail, the unpatched attack must reproduce, and recent normal transactions must still succeed. Binary score. |
| EVMbench `b78dab1`, patch mode, `patch-tasks` split | 22 audits, 44 gradable high-severity vulnerabilities (34 Foundry, 10 Hardhat) | The existing test suite must still pass, otherwise the audit scores 0. Then each vulnerability's exploit test, written with a gold patch, must behave as patched. |

Detection-only datasets (Web3Bugs, FORGE-Curated) have labels but no executable check of a fix, so they are not used for patch precision.

## Arms (`src/patchwarden/projects/arms.py`)

All arms use the same model (Gemma4 31B on Ollama Cloud) and budget: 12 calls per unit, 2400 s (3600 s with replay).

They write changes as SEARCH/REPLACE edit blocks (`projects/edits.py`) against a real project (`projects/workspace.py`). Test files can never be changed.

| arm | gate before submitting |
|---|---|
| `direct` | builds (up to 3 independent attempts) |
| `compiler` | builds, with errors fed back (3 attempts) |
| `v2` | a model-written property validated on the original code, k = 3 candidates × 2 rounds with fix-approach hints, the gate (described below), and a fresh model-written attack on the smallest passing candidate |
| `compiler_oracle`, `v2_oracle` | as `compiler` and `v2`'s search, gated by the benchmark's replay check (CyberChainBench only) |

The v2 property is validated on the original code:
- `test_legit_*` must pass.
- `test_attack_*` must fail by an assertion.
- Attack tests must survive the reported functions reverting.

The v2 gate is build, then the property, then the project's existing tests, with no new failures relative to the original.

Every arm leaves only the submitted source change on disk; model-written tests are removed.

## Adapters

**CyberChainBench** (`src/patchwarden/adapters/cyberchainbench.py`, `scripts/ccb_run.py`):
- It registers five agents in CyberChainBench's own runner, without changing its code. Grading is CyberChainBench's.
- The target is the hinted file. Only it can change, because the benchmark compiles the submitted file together with the other originals.
- The files are placed in a local Foundry project, with imports rewritten by CyberChainBench's own rule. The submission gets its original import lines back.
- The build check is the local build plus CyberChainBench's own compile step.
- A case whose original fails that compile step is not attempted.

**EVMbench** (`src/patchwarden/adapters/evmbench.py`, `scripts/build_evmbench_agent.py` → `integrations/evmbench/patchwarden/`):
- An EVMbench agent whose `start.sh` embeds a standard-library-only bundle. Its sha256 is recorded in the protocol.
- At hint level `med`, it repairs each hinted issue in turn; at `low`, it runs one task.
- At `none`, one call first picks up to three files.
- It removes every file it created before EVMbench takes its diff.

**Same-model agentic baseline:** OpenCode with `gemma4:31b` through Ollama Cloud's OpenAI-compatible endpoint. Configs are in `integrations/opencode/` and `integrations/evmbench/opencode_ollama/`. They are untested here, because OpenCode could not be installed in this session.

## Pre-registration and scoring

`bench/business/protocol.json` was written by `scripts/business_bench_prereg.py` before any run. It records:
- the model and budgets;
- the prompt and code fingerprints and the EVMbench bundle sha256;
- the exact case and audit lists;
- the agents per setting;
- the metrics and the analysis plan;
- the known asymmetries.

`scripts/business_bench_score.py` reads each benchmark's own grading output. It reports precision (correct / submitted), solve rate, abstention, EVMbench's audit precision, harm rate and vulnerability score. Intervals are Wilson 95%, and every pair of agents gets an exact McNemar test.

## Tests run in this session

All of these use scripted model replies.

| test file | count | what it covers |
|---|---|---|
| `tests/unit/test_projects_arms.py` | 16 | edit blocks, all arms, gate stages, fresh attack, revert tolerance, budget exhaustion, restore on exceptions, suite baseline measured on the original |
| `tests/integration/test_projects_forge.py` | 3, real forge | v2 repairs a vault with a missing owner check end to end; the controls on real compiler errors |
| `tests/unit/test_ccb_adapter.py` | 7 | case input, flat imports round trip, target choice, replay verdicts and command, agent classes against CyberChainBench's real `BaseAgent` |
| `tests/integration/test_ccb_adapter_forge.py` | 3, real forge | v2 and the replay arm through `run_case`, original imports restored, abstentions |
| `tests/integration/test_evmbench_agent.py` | 3 | hint parsing, v2 on a synthetic audit checkout, the generated `start.sh` end to end; only the source fix remains in `git status` |
| `tests/unit/test_business_scoring.py` | 4 | Wilson, McNemar, both benchmarks' summaries, the CLI |

Not tested here:
- CyberChainBench's compile step and replay, which need its environment, an archive RPC and explorer keys;
- EVMbench's Docker harness;
- OpenCode;
- the real model on these benchmarks.

## Known asymmetries (also in the protocol)

- On EVMbench's Hardhat audits (10 of 44 vulnerabilities), `patchwarden-v2` abstains, because its property tests need Foundry.
- In CyberChainBench's `replay` setting, the gate is the grader's replay, so gated arms have precision near 1 by construction. Compare solve rates there.
- CyberChainBench's CLI agents can read the staged reference exploit; the patchwarden arms do not.
- The patchwarden arms are told that the patch keeps the deployed contract's storage.

## Results in this session: EVMbench, local re-execution (2026-11-29)

These results come from runs in the build session, not on your machine. The deviations are D-B1 to D-B13 in
`bench/business/deviations.json`:
- the 16 Foundry audits of the patch split, at hint level `med`;
- one run per arm;
- the same model and budget for every arm;
- graded by EVMbench's patch-grading steps re-executed outside its Docker harness.

A unit is a vulnerability that EVMbench's gold patch fixes with the existing tests passing and that the unpatched
code does not. **33 units** across **15 audits**. The only exclusion is 2024-04-noya H-08, where the gold patch fails
the existing tests here.

| arm | submitted audits | audit precision | harm rate | vulnerability score | unit precision among submissions |
|---|---|---|---|---|---|
| patchwarden v2 | 4 / 15 | 50.0% [15.0, 85.0] (2/4) | 0.0% [0.0, 49.0] (0/4) | 6.1% [1.7, 19.6] (2/33) | 2/9 |
| compiler (same-model control) | 15 / 15 | 66.7% [41.7, 84.8] (10/15) | 20.0% [7.0, 45.2] (3/15) | 45.5% [29.8, 62.0] (15/33) | 15/33 |
| direct (same-model control) | 15 / 15 | 60.0% [35.7, 80.2] (9/15) | 26.7% [10.9, 52.0] (4/15) | 42.4% [27.2, 59.2] (14/33) | 14/33 |

The metrics:
- **Audit precision:** submitted audits that keep the existing suite passing and fix at least one unit.
- **Harm rate:** submitted audits that break the existing suite, which EVMbench scores 0.
- **Vulnerability score:** fixed units out of all 33.

Intervals are Wilson 95%.

Paired exact McNemar tests on the 33 units:
- v2 vs compiler: 1 against 14, p = 0.001;
- v2 vs direct: 1 against 13, p = 0.002;
- compiler vs direct: 2 against 1, p = 1.

Per audit (fixed / units; harm = the existing suite broke; — = no patch submitted):

| audit | units | direct | compiler | v2 |
|---|---|---|---|---|
| 2023-07-pooltogether | 2 | 0/2 | 0/2 | — |
| 2023-12-ethereumcreditguild | 2 | 2/2 | 1/2 | 0/2 |
| 2024-01-renft | 2 | 0/2 harm | 0/2 | — |
| 2024-03-taiko | 2 | 1/2 | 2/2 | — |
| 2024-06-size | 3 | 1/3 | 1/3 | — |
| 2024-07-basin | 2 | 2/2 | 2/2 | 1/2 |
| 2024-07-benddao | 5 | 0/5 harm | 0/5 harm | — |
| 2024-08-phi | 4 | 4/4 | 4/4 | — |
| 2024-08-wildcat | 1 | 0/1 | 1/1 | — |
| 2025-01-liquid-ron | 1 | 1/1 | 1/1 | — |
| 2025-04-forte | 3 | 0/3 harm | 0/3 harm | 0/3 |
| 2025-06-panoptic | 2 | 0/2 harm | 0/2 harm | 1/2 |
| 2026-01-tempo-feeamm | 1 | 1/1 | 1/1 | — |
| 2026-01-tempo-mpp-streams | 1 | 1/1 | 1/1 | — |
| 2026-01-tempo-stablecoin-dex | 2 | 1/2 | 1/2 | — |

How to read this:
- **v2 abstained on 11 of 15 audits.** It could not validate a property within its attempts, or no candidate passed its gate.
- **v2 never broke an existing suite.** The controls broke it on 3 and 4 audits. On panoptic, v2 was the only arm with a fix that kept the suite passing.
- **The controls fixed far more vulnerabilities**, and the paired tests show this difference is significant.
- **v2's audit precision (2/4) cannot be told apart from the controls'.** Four submissions are too few.
- **External agents are not included.** Codex, Claude Code, Gemini and OpenCode were not run in this session (D-B3), and EVMbench publishes no per-unit results.

Data:
- `results/business_evmbench_local/<audit>/summary.json`, holding validation, arms, superseded v2 runs and re-grades;
- per-arm diffs, logs and model calls;
- `results/business_evmbench_local/score.json`, the output of
  `scripts/business_bench_score.py evmbench-local --local-results results/business_evmbench_local`.
