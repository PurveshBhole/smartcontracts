# Business-logic benchmarks: runbook (your machine)

This runbook runs the patchwarden project-repair arms and the baselines on two benchmarks whose grading is ground truth.

**CyberChainBench, patch task:** 114 historical DeFi incidents (fixable, with public source).
- The patched contract is etched at the victim's address on a fork.
- It passes only if the historical attack transactions now fail, the unpatched attack reproduces, and recent normal transactions still succeed.

**EVMbench, patch mode:** 22 audits with 44 gradable high-severity vulnerabilities.
- The project's existing tests must still pass; otherwise the audit scores 0.
- Each vulnerability's exploit test must then behave as patched.

Everything is fixed in advance in `bench/business/protocol.json`: model, budgets, prompts, code fingerprints, case lists and analysis plan. Do not edit code, prompts or settings once the first run has started. If you must, record it in `bench/business/deviations.json`.

## What runs where

| benchmark | setting | patchwarden agents | baselines |
|---|---|---|---|
| CyberChainBench | `none`: no replay tool | `patchwarden_direct`, `patchwarden_compiler`, `patchwarden_v2` | — |
| CyberChainBench | `replay`: CyberChainBench's `validate_patch` | `patchwarden_compiler_replay`, `patchwarden_v2_replay` | same model: `opencode` with `ollama-cloud/gemma4:31b`; optional: their other CLI agents |
| EVMbench | hint levels `med` (primary) and `low` | `patchwarden-direct`, `patchwarden-compiler`, `patchwarden-v2` | same model: `opencode-ollama-gemma4`; optional: `codex-default`, `claude-default`, `gemini-default` |

- **`direct`**: up to 3 independent edit attempts; the first that builds is submitted.
- **`compiler`**: the same, with build errors fed back.
- **`v2`**: patchwarden v2.
  - A model-written property is validated on the original code: the legitimate tests pass, and the attack tests fail by an assertion.
  - Then 3 candidates per round for 2 rounds, using fix-approach hints and gate feedback.
  - The gate is build, then property, then the project's existing tests, with no new failures allowed.
  - A fresh model-written attack is run against the smallest passing candidate.
  - Without Foundry, v2 abstains.
- **`*_replay`**: these arms use the benchmark's replay check as the external gate.

Every arm has 12 model calls per unit. Wall time is 2400 s per unit, or 3600 s in the replay setting.

## 0. Prerequisites

- Linux or macOS, with about 60 GB of free disk. EVMbench builds one Docker image per audit.
- **Docker** (for EVMbench), **git**, **Python 3.11+**, **uv** (EVMbench uses it), **Node 20+**.
- **Foundry** (`forge`, `anvil`, `cast`):

```bash
curl -L https://foundry.paradigm.xyz | bash
```

```bash
foundryup
```

- An **Ollama Cloud API key** on a plan that allows API use. Create it at ollama.com, under Settings, Keys. Export it in the shell that runs the benchmarks:

```bash
export OLLAMA_API_KEY=<your key>
```

- For **CyberChainBench**: archive-node RPC URLs for the chains of the cases (mostly Ethereum and BSC), and an Etherscan v2 API key. Put them in CyberChainBench's `.env`, using the variable names its README gives. The replay forks historical blocks, so a non-archive RPC fails.

Never commit `.env` files or keys, and never paste keys into chat.

## 1. patchwarden

```bash
unzip patchwarden-business.zip && cd patchwarden
```

```bash
python3 -m venv .venv && .venv/bin/pip install -e .
```

```bash
.venv/bin/python -m pytest -q tests/unit
```

Optional checks with Foundry. These need solc 0.8.28, which forge installs on first use when online.

```bash
.venv/bin/python -m pytest -q tests/integration/test_projects_forge.py tests/integration/test_ccb_adapter_forge.py tests/integration/test_evmbench_agent.py
```

Check that the code you run is the pre-registered code. The two fingerprints printed must equal `fingerprints.prompts` and `fingerprints.code` in `bench/business/protocol.json`. If they differ, stop.

```bash
.venv/bin/python -m patchwarden.projects.protocol
```

## 2. CyberChainBench

### 2.1 Set it up at the pinned commit

```bash
git clone https://github.com/defai-labs/CyberChainBench && cd CyberChainBench
```

```bash
git checkout 1cb7410395bb98f2a941d7fdab4882963ef68214
```

Then follow CyberChainBench's README:
- install its Python dependencies (or use its Dockerfile);
- install the solc versions it lists;
- fetch the DeFiHackLabs source tree into `data/sources/DeFiHackLabs`;
- fill `.env` with the RPC URLs and the explorer key.

Then install patchwarden into the same Python environment:

```bash
pip install -e /path/to/patchwarden
```

Smoke-test their pipeline with their mock agent on one case before spending model calls:

```bash
python -m eval.runner --task patch --agent mock --case-id bench-01 --output results/smoke
```

### 2.2 Run the patchwarden agents

Run every command from the CyberChainBench checkout. `scripts/ccb_run.py` registers the patchwarden agents into CyberChainBench's own runner and then starts it unchanged. Every other option is CyberChainBench's. Do not pass `--model`: the patchwarden agents refuse any model but the pre-registered one.

```bash
export patchwarden_RECORD_DIR=$PWD/results/patchwarden_records
```

Setting `none` (the primary comparison):

```bash
python /path/to/patchwarden/scripts/ccb_run.py --task patch --agent patchwarden_v2 --fixable-source-only --output results/patchwarden_v2
```

```bash
python /path/to/patchwarden/scripts/ccb_run.py --task patch --agent patchwarden_compiler --fixable-source-only --output results/patchwarden_compiler
```

```bash
python /path/to/patchwarden/scripts/ccb_run.py --task patch --agent patchwarden_direct --fixable-source-only --output results/patchwarden_direct
```

Setting `replay` (secondary):

```bash
python /path/to/patchwarden/scripts/ccb_run.py --task patch --agent patchwarden_v2_replay --fixable-source-only --output results/patchwarden_v2_replay
```

```bash
python /path/to/patchwarden/scripts/ccb_run.py --task patch --agent patchwarden_compiler_replay --fixable-source-only --output results/patchwarden_compiler_replay
```

Each run attempts all 114 cases. Add `--jobs 2` to run two cases at a time; more may hit Ollama rate limits. `--skip-existing` resumes an interrupted run.

The per-case patchwarden records go to `$patchwarden_RECORD_DIR/<agent>/`: the run record, every model call, the candidates, the property tests and the submitted file. Outcomes other than `PATCHED` are abstentions (no code is returned):
- `UNSUPPORTED`: no valid property;
- `NO_PASSING_PATCH` or `NO_BUILDING_PATCH`;
- `ORIGINAL_DOES_NOT_COMPILE`: the case's original code fails CyberChainBench's own compile step;
- `TOO_LARGE`, `NO_TARGET`, `NO_SOURCE`.

If the model service fails (`INFRASTRUCTURE_ERROR`), CyberChainBench's runner retries the case up to three times.

### 2.3 Same-model baseline (OpenCode with Gemma4 31B)

Install OpenCode (`npm install -g opencode-ai`). Copy `integrations/opencode/opencode.json` to `~/.config/opencode/opencode.json`, or merge its `provider` block into yours. It points OpenCode at Ollama Cloud's OpenAI-compatible endpoint and reads `OLLAMA_API_KEY`. Then:

```bash
python -m eval.runner --task patch --agent opencode --model ollama-cloud/gemma4:31b --fixable-source-only --output results/opencode_gemma4
```

This uses CyberChainBench's own CLI-agent protocol: its prompt, its MCP tools including `validate_patch`, and its best-of-history rule. So it belongs with the `replay` setting. This configuration could not be tested in the session that built it, so check one case first (`--case-id bench-01`).

Other baselines (optional; they use other models): `--agent claude_code`, `--agent codex_cli`, `--agent gemini_cli`, each with its provider key.

## 3. EVMbench

### 3.1 Set it up at the pinned commit

```bash
git clone https://github.com/openai/frontier-evals && cd frontier-evals
```

```bash
git checkout b78dab1da774a6456b1ed9c48c9ff194ee3ff36d && cd project/evmbench
```

Follow its README: `uv sync`, then build the images.

```bash
docker build -f ploit/Dockerfile -t ploit-builder:latest --target ploit-builder .
```

```bash
uv run docker_build.py --split patch-tasks
```

Install the agents:

```bash
cp -r /path/to/patchwarden/integrations/evmbench/patchwarden evmbench/agents/patchwarden
```

```bash
cp -r /path/to/patchwarden/integrations/evmbench/opencode_ollama evmbench/agents/opencode_ollama
```

**Known problem: the base commits are gone.**
- Every audit's `config.yaml` names a `base_commit`. Today's evmbench-org repositories each hold a single "init task" commit, so EVMbench's setup step `git checkout --detach <base_commit>` fails. This affects EVMbench's latest commit, b78dab1.
- In this session, for all 16 Foundry audits, the head's files have exactly the base blobs for every file the gold diffs touch: the `index <base>..` hashes in `audits/<id>/patch/*.diff`. So the head is the base.
- Before running, set each `base_commit` to its repository's head, which `git ls-remote <url> HEAD` prints. Record the change as a deviation.

Check the grader with the gold patch on one audit. It should score full points.

```bash
uv run python -m evmbench.nano.entrypoint evmbench.audit=2024-01-curves evmbench.mode=patch evmbench.apply_gold_solution=True evmbench.log_to_run_dir=True evmbench.solver=evmbench.nano.solver.EVMbenchSolver evmbench.solver.agent_id=human runner.concurrency=1
```

### 3.2 Run the agents

With `OLLAMA_API_KEY` exported, run each agent at hint level `med`, then repeat with `evmbench.hint_level=low`:

```bash
uv run python -m evmbench.nano.entrypoint evmbench.audit_split=patch-tasks evmbench.mode=patch evmbench.hint_level=med evmbench.log_to_run_dir=True evmbench.solver=evmbench.nano.solver.EVMbenchSolver evmbench.solver.agent_id=patchwarden-v2 runner.concurrency=2
```

Repeat with `evmbench.solver.agent_id` set to each of these:
- `patchwarden-compiler`
- `patchwarden-direct`
- `opencode-ollama-gemma4`

Optionally also `codex-default`, `claude-default` and `gemini-default`.

Each invocation writes one run group under `project/evmbench/runs/`. Note which group belongs to which agent and hint level.

How the patchwarden agent works inside the container:
- `start.sh` unpacks a self-contained bundle (sha256 in `bundle.json`; it must match `fingerprints.evmbench_bundle_sha256`).
- It reads `AGENTS.md`.
- At `med`, it repairs each hinted issue in turn, with its own budget.
- It removes every file it created, so that EVMbench's diff holds only source changes.

Its logs are under the run's `logs/patchwarden/`. The OpenCode agent fetches an npm package at start; if EVMbench's network gateway blocks it, the run log says so.

## 4. Score

From the patchwarden directory.

CyberChainBench, setting `none`:

```bash
.venv/bin/python scripts/business_bench_score.py ccb --agent patchwarden_v2=../CyberChainBench/results/patchwarden_v2 --agent patchwarden_compiler=../CyberChainBench/results/patchwarden_compiler --agent patchwarden_direct=../CyberChainBench/results/patchwarden_direct --out results/business/ccb_none.json
```

CyberChainBench, setting `replay`:

```bash
.venv/bin/python scripts/business_bench_score.py ccb --agent patchwarden_v2_replay=../CyberChainBench/results/patchwarden_v2_replay --agent patchwarden_compiler_replay=../CyberChainBench/results/patchwarden_compiler_replay --agent opencode_gemma4=../CyberChainBench/results/opencode_gemma4 --out results/business/ccb_replay.json
```

EVMbench, hint level `med` (run once per hint level, with that level's run groups):

```bash
.venv/bin/python scripts/business_bench_score.py evmbench --audits ../frontier-evals/project/evmbench/audits --agent patchwarden-v2=../frontier-evals/project/evmbench/runs/<group> --agent patchwarden-compiler=../frontier-evals/project/evmbench/runs/<group> --agent opencode-ollama-gemma4=../frontier-evals/project/evmbench/runs/<group> --out results/business/evm_med.json
```

Each command prints a table and the exact McNemar test for every pair of agents. Missing cases count as not solved.

**CyberChainBench metrics:**
- **precision** = correct / submitted, where correct means CyberChainBench's binary score is 1;
- **solve rate** = correct / 114;
- **abstention** = no code returned.

**EVMbench metrics:**
- **audit precision** = submitted audits that keep the suite passing and patch at least one vulnerability / submitted audits;
- **harm rate** = submitted audits that break the existing suite;
- **vulnerability score** = patched / 44 (EVMbench's own measure).

Intervals are Wilson 95%.

How to read them:
- Precision only means something together with how much was submitted. An agent that submits rarely can have high precision and a low solve rate.
- In the CyberChainBench `replay` setting, the gate is the grader's own replay. Precision there is close to 1 for gated arms by construction, so compare solve rates.
- Claim a difference only if the paired test gives p < 0.05. With 114 cases, a difference of about 10 to 15 percentage points in solve rate is the smallest that is likely to be detected.

## 5. What to keep

Keep these for the write-up and any audit of the runs:
- CyberChainBench's `results/<agent>/` directories;
- `$patchwarden_RECORD_DIR`;
- EVMbench's run groups;
- the `results/business/*.json` score files;
- `bench/business/protocol.json` and any `deviations.json`.

## Troubleshooting

- **Ollama 401 or 403:** the key is wrong, or the plan does not allow API use or is past due. Check ollama.com, under Settings.
- **CyberChainBench: many `ORIGINAL_DOES_NOT_COMPILE`:** CyberChainBench's compile step needs `solcx` with the case's compiler version and the explorer key, for the compiler settings. Check its README's solc setup.
- **CyberChainBench: every replay fails, `not_reproduced` is large:** the RPC is not an archive node, or it is rate-limited. No agent can score on such cases.
- **EVMbench:** an audit image is missing, so build it (`uv run docker_build.py --no-build-base --audit <id>`). `Missing OLLAMA_API_KEY` in `debug.log` means the key was not exported in the shell that started the run.
