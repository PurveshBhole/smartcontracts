# patchwarden v2 repair pilot: install and run, step by step

This runbook takes a fresh Linux machine to a finished pilot report. Each step ends with a check. Background on
the design is in [`PILOT_V2.md`](PILOT_V2.md).

**What runs and what does not**

| Part | Status |
|---|---|
| Grader (sb-heists evaluator), sGuard+ arm, grader validation | ready (done once already; results ship in `results/pilot_v2/`) |
| `control_direct`, `control_compiler`, `patchwarden_v2` (Gemma4 31B on Ollama Cloud) | ready; need a working Ollama Cloud key |
| `coding_agent` (OpenCode) | **not built**; without it the report says the decision rule is not evaluable |

**Before you start**

* Linux x86-64. Tested on Ubuntu 24.04; Windows WSL2 should behave the same. macOS is untested.
* About 6 GB of free disk: roughly 1.5 GB without the sGuard+ image, which takes 2.3 GB.
* Network access to github.com, pypi.org, registry.npmjs.org, binaries.soliditylang.org, ollama.com and, for
  sGuard+ only, drive.google.com and public.ecr.aws.
* An Ollama Cloud account whose plan can use `gemma4:31b`, with billing in good standing, and an API key from
  <https://ollama.com/settings/keys>.

Commands below assume the code is in `~/patchwarden` and the work files in `~/patchwarden-work`.

---

## Part A: Install

### A1. System packages (Ubuntu)

```bash
sudo apt-get update
```

```bash
sudo apt-get install -y git curl unzip python3 python3-venv python3-pip build-essential
```

Install Node.js 22 (the grader runs on Hardhat). With nvm:

```bash
curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
```

```bash
source ~/.nvm/nvm.sh && nvm install 22
```

**Docker is needed only to re-run sGuard+.** Install it with `sudo apt-get install -y docker.io`, then
`sudo usermod -aG docker $USER`, then log out and back in.

*Check:* `python3 --version` prints 3.11 or newer, and `node --version` prints v22.

### A2. The code

```bash
cd ~ && unzip patchwarden-pilot_v2.zip
```

```bash
cd ~/patchwarden && python3 -m venv .venv && source .venv/bin/activate
```

```bash
pip install --upgrade pip && pip install -e '.[dev]'
```

*Check:* `python -c "import patchwarden, Crypto; print('ok')"` prints `ok`.

### A3. Foundry 1.5.1 (the version the results were produced with)

```bash
mkdir -p ~/.foundry/bin
```

```bash
curl -fsSL https://github.com/foundry-rs/foundry/releases/download/v1.5.1/foundry_v1.5.1_linux_amd64.tar.gz | tar -xz -C ~/.foundry/bin
```

```bash
export PATH="$HOME/.foundry/bin:$PATH" && forge --version
```

*Check:* the output says `1.5.1-stable`.

### A4. Solidity compilers

The pilot runs Foundry offline, so the compilers must be installed beforehand:

* 0.4.24, 0.4.25 and 0.5.0, the grader's compilers, used for the contracts;
* 0.8.28 and 0.8.33, used for the Foundry property tests.

```bash
SVM="$HOME/.local/share/svm"; for b in 0.4.24+commit.e67f0147 0.4.25+commit.59dbf8f1 0.5.0+commit.1d4f565a 0.8.28+commit.7893614a 0.8.33+commit.64118f21; do v=${b%%+*}; mkdir -p "$SVM/$v"; curl -fsSL -o "$SVM/$v/solc-$v" "https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v$b"; chmod +x "$SVM/$v/solc-$v"; done
```

If `~/.svm` exists, Foundry uses that directory instead. Put the compilers there, then run
`export SVM_HOME=~/.svm`. Step A8 verifies each binary's checksum.

### A5. The benchmark: sb-heists at the pinned revision (case inputs)

The arms read the 20 contracts from this clone, inside the repository:

```bash
cd ~/patchwarden && git clone https://github.com/ASSERT-KTH/sb-heists data/datasets/sb-heists
```

```bash
git -C data/datasets/sb-heists checkout ac0fbc21196e98f5f074a646e23b6d159a7451e3
```

The 20 cases and their source hashes are fixed in `bench/pilot_v2/cases.json`. Do **not** re-run
`scripts/pilot_v2_select.py`.

### A6. The grader: a separate clone, hidden from every arm

```bash
mkdir -p ~/patchwarden-work/pilot ~/patchwarden-work/tools/sguardplus
```

```bash
git clone https://github.com/ASSERT-KTH/sb-heists ~/patchwarden-work/pilot/sb-heists
```

```bash
git -C ~/patchwarden-work/pilot/sb-heists checkout ac0fbc21196e98f5f074a646e23b6d159a7451e3
```

```bash
cd ~/patchwarden-work/pilot/sb-heists/smartbugs-curated/0.4.x && npm ci --no-audit --no-fund
```

Do not add `--omit=optional`: Hardhat then fails with `MODULE_NOT_FOUND`.

```bash
python3 -m venv ~/patchwarden-work/pilot/evalenv
```

```bash
~/patchwarden-work/pilot/evalenv/bin/pip install -e ~/patchwarden-work/pilot/sb-heists/evaluator
```

### A7. sGuard+ (optional: only to re-run the sGuard+ arm)

Download its model file:

```bash
curl -fsSL -o ~/patchwarden-work/tools/sguardplus/word2vec.model "https://drive.google.com/uc?id=1P1VrXIMx5Iglm0ek4qcnGuMicxcALaa-&export=download"
```

```bash
sha256sum ~/patchwarden-work/tools/sguardplus/word2vec.model
```

Expected: `3392febd4ba08c993c16631996147156d2104aa62961c83985e4b17e80987c0c`.

Build the image (10–20 minutes, 2.3 GB). The Dockerfile pins sGuard+ at commit `e2311934` and documents its two
build fixes.

```bash
C=$(mktemp -d) && cp ~/patchwarden/bench/phase6/docker/sguardplus/Dockerfile $C/ && cp /etc/ssl/certs/ca-certificates.crt $C/proxy-ca.crt
```

```bash
docker build -t patchwarden/sguardplus:e2311934 $C
```

### A8. Environment variables, then the setup check

Non-secret settings go in a file:

```bash
cat > ~/patchwarden/pilot.env <<'EOF'
export PATH="$HOME/.foundry/bin:$PATH"
export patchwarden_PILOT_SCRATCH="$HOME/patchwarden-work/pilot"
export patchwarden_P6_TOOLS="$HOME/patchwarden-work/tools"
EOF
```

```bash
cd ~/patchwarden && source .venv/bin/activate && source pilot.env
```

The API key goes only into your shell. Never put it in a file inside the repository.

```bash
read -rsp "Ollama API key: " OLLAMA_API_KEY && export OLLAMA_API_KEY
```

The key is sent only in the Authorization header to ollama.com and is never written to any record.

```bash
python scripts/pilot_v2_run.py check-setup
```

*Check:* every line is `OK`, apart from at most these `WARN` lines:

* Docker, if you skipped A7;
* the Foundry version, if it is not 1.5.1;
* disk space.

Each failing line prints its fix. In every new shell, repeat `source .venv/bin/activate && source pilot.env` and
export the key.

---

## Part B: Test before spending model calls

### B1. Unit and integration tests

```bash
python -m pytest -q tests/unit/test_pilot_v2_arms.py tests/unit/test_pilot_v2_report.py
```

```bash
python -m pytest -q tests/integration/test_pilot_v2_tools.py
```

*Check:* 27 passed, then 3 passed. The unit tests use a scripted fake model. The integration tests run the whole
patchwarden v2 path with real solc and Foundry on the etherstore case: property check, compile check, gate and fresh
attack.

### B2. The grader works on the original contracts

```bash
python scripts/pilot_v2_run.py sanity
```

*Check:* `42 passing, 0 failing`. Every exploit works on the unpatched contract and every functional check passes.
The first run downloads Hardhat's compilers.

### B3. The grader agrees with the published results

The archive ships sGuard+'s 20 patches. Re-grade them with your grader:

```bash
python scripts/pilot_v2_run.py grade --arm sguard_plus --force
```

```bash
curl -fsSL -o ~/patchwarden-work/kth_mitigated.csv https://raw.githubusercontent.com/ASSERT-KTH/RepairComp/d5a65157e961851505063745ea5d0677ea1a1255/results/smartbugs/mitigated_exploits_contract_per_tool.csv
```

```bash
python scripts/pilot_v2_run.py validate-grader --kth-csv ~/patchwarden-work/kth_mitigated.csv
```

*Check:* `ours repaired 12/20, KTH 12/20; per-contract agreement 20/20`.

To reproduce sGuard+ itself as well (needs A7), run this before the two grading commands:

```bash
python scripts/pilot_v2_run.py sguard --force
```

### B4. The model answers

```bash
python scripts/pilot_v2_run.py model-check
```

*Check:* `"reachable": true` and `"digest": {..., "same": true}`. The result is saved in
`results/pilot_v2/model_check.json`. The digest shows whether Ollama Cloud still serves the model version listed
when the protocol was fixed. If it is not the same, note that in the write-up.

---

## Part C: Run the pilot

Run it once, as pre-registered. Each arm takes one command and is resumable: running the command again skips
finished cases, and an interrupted case starts over. Use `tmux` or `nohup` so a closed terminal does not stop it.
Run the three arms close together in time, so they all see the same model.

### C1. The three model-based arms

```bash
python scripts/pilot_v2_run.py arm --arm control_direct 2>&1 | tee -a ~/patchwarden-work/arm_control_direct.log
```

```bash
python scripts/pilot_v2_run.py arm --arm control_compiler 2>&1 | tee -a ~/patchwarden-work/arm_control_compiler.log
```

```bash
python scripts/pilot_v2_run.py arm --arm patchwarden_v2 2>&1 | tee -a ~/patchwarden-work/arm_patchwarden_v2.log
```

Each line of output is one finished case: its outcome, model calls and wall time.

**Budget per case and arm:** 12 model calls and 1200 s.

* The controls use 1–3 calls per case.
* patchwarden v2 uses up to 10 calls per case (2 property drafts, 3 candidates and 1 fresh attack per round, 2 rounds),
  plus Foundry runs.
* Worst case: about 7 hours for the v2 arm. It is usually much less, depending on Ollama Cloud's speed.
* Expect a few hundred calls in total. Check your plan's usage limits.

**If the service fails:**

* HTTP 401, 403 or 404 stops the run, and nothing is recorded for that case.
* HTTP 429 or 5xx is retried after 60, 180 and 600 s.
* Either way, the discarded attempt is kept in `results/pilot_v2/discarded/`.
* Fix the cause and re-run the same command.

### C2. Grade every arm with the hidden grader

```bash
for arm in control_direct control_compiler patchwarden_v2; do python scripts/pilot_v2_run.py grade --arm $arm; done
```

An optional exploratory step (declared before any run, not part of the decision rule) grades every v2 candidate
the gate examined. It shows how well the gate predicts the grader, and is slow: up to 6 gradings per case.

```bash
python scripts/pilot_v2_run.py grade-candidates --arm patchwarden_v2
```

### C3. The report

```bash
python scripts/pilot_v2_run.py report
```

This prints a table per arm: repaired out of 20, compiled, not compiled, no patch, median patch size, calls and
time. It also prints the decision rule. It writes `results/pilot_v2/report.json`, which adds:

* the per-case results;
* the contamination check: 8-gram overlap of model-written test code with sb-heists' attacker contracts;
* the gate-vs-grader table.

Without the coding-agent arm, the decision rule shows **not evaluable (missing: coding_agent)**. The per-arm
numbers are still valid.

`python scripts/pilot_v2_run.py status` shows progress at any time.

---

## Where to look

| What | Where |
|---|---|
| One case's run: outcome, attempts, property checks, candidates, gate verdicts, fresh attack | `results/pilot_v2/runs/<arm>/<case>.json` |
| Every model call: prompt, reply, thinking text, tokens, seed, timing | `results/pilot_v2/calls/<arm>/<case>/NN-<purpose>.json` |
| Model-written properties, fresh attacks, all candidates | `results/pilot_v2/candidates/<arm>/<case>/` |
| The submitted patch | `results/pilot_v2/patches/<arm>/<case>.sol` |
| The grader's verdict: exploit tests blocked, functional checks kept | `results/pilot_v2/grades/<arm>/<case>.json` |

## Keep the pilot valid

* Do not edit `src/patchwarden/pilot_v2/prompts.py`: the arm stage refuses to run if the prompts differ from the
  protocol addendum.
* Do not rewrite `bench/pilot_v2/protocol_addendum.json` or `preregistration.json`.
* One run per arm. `--force` on a finished case moves the old run to `results/pilot_v2/superseded/` and records
  why. Report any such re-run.
* Never copy anything from the grader clone (`~/patchwarden-work/pilot/sb-heists`) into the arms' inputs.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `HTTP 403: your subscription payment is past due` | Ollama Cloud billing: <https://ollama.com/settings/billing> |
| `HTTP 401` | `OLLAMA_API_KEY` is not exported in this shell, or is wrong |
| `HTTP 404` / model not found | The plan cannot use `gemma4:31b` |
| `HTTP 429` | Usage limit: the runner waits and retries; if it stops, re-run later |
| check-setup: `solc … FAIL` | Redo A4. Compilers must be where Foundry looks; see `SVM_HOME` |
| Grading prints `GRADER_ERROR` | Check `node_modules` (A6, without `--omit=optional`) and run `sanity` |
| `Cannot connect to the Docker daemon` | Start Docker (only the sGuard+ arm needs it) |
| Disk full | Delete `~/patchwarden-work/pilot/work` and `~/patchwarden-work/pilot/grades` (scratch only; results live in the repository) |

## Running in the Claude cloud session instead

Everything above is already installed in the cloud session where the pilot was built, and there the key is
injected by the session's proxy, so no `OLLAMA_API_KEY` is needed. Once billing is fixed, ask Claude to run Part C
there.
