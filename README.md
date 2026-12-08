# PatchWarden

**PatchWarden** is an evidence-guided neuro-symbolic framework for finding defects in Solidity smart contracts and
repairing them. It reports a defect only when concrete transactions reproduce it on the compiled contract.

| Path | What it is |
|---|---|
| [patchwarden/](patchwarden/) | The project snapshot as of 8 December 2026: the detection pipeline (rules v1 to v6), the repair code, the tests, the pre-registrations and the scored detection results. Start with [patchwarden/README.md](patchwarden/README.md). |
| [patchwarden/docs/DETECTION_PIPELINE.md](patchwarden/docs/DETECTION_PIPELINE.md) | The detection pipeline in full: every change from rules v1 to v6, each component, the benchmarks used and not used, the results, why the calculation is fair, and the comparison with PropertyGPT, Slither and other tools. |
| [patchwarden/PUBLIC_REPOSITORY.md](patchwarden/PUBLIC_REPOSITORY.md) | What this public copy leaves out or redacts, and the checks run before publishing. |
| `patchwarden-business-legacy.zip` | An earlier snapshot of the project, with the results of the repair phases (pilot v2, the business-logic benchmarks, Phase 6.1). Kept as uploaded. |

## Run the detector

You need Linux or macOS with Python 3.11 or later, git, a C toolchain and network access to PyPI, GitHub and
binaries.soliditylang.org.

```bash
git clone https://github.com/PurveshBhole/smartcontracts
```

```bash
cd smartcontracts/patchwarden
```

```bash
./scripts/setup_env.sh
```

```bash
export PATH=$PWD/.venv/bin:$HOME/.foundry/bin:$PATH
```

```bash
.venv/bin/python -I scripts/detect_file.py tests/fixtures/rules_v6/ret-mul.sol --contract Quote --rules v6
```

The last command runs the detector on one of the synthetic test contracts. It should report one finding in about
35 seconds. [patchwarden/README.md](patchwarden/README.md) explains the options and the output, gives the toolchain versions
of the benchmark runs, and shows how to re-score and re-run each benchmark track.
