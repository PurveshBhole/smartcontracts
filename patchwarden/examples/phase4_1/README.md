# Phase 4.1 examples

* `demo_cases.json` — the Phase 4 demonstration cases (authorized local fixtures from `examples/phase2`), validated
  with the Phase 4.1 stages (patch-validation replay, strict regression-test judging, behaviour probes), plus two
  candidates that exercise the new semantics:
  * `unrelated-revert` — `pendingOwner = address(0)`: the violation disappears only because a pre-existing check in
    `acceptOwnership()` fails; reported `UNEXPECTED_REVERT` (UNKNOWN), never as mitigation;
  * `misplaced-guard-no-tests` — the owner check in `acceptOwnership()`: blocks the attack and keeps every function
    live, but breaks the legitimate two-party hand-off; rejected by the behaviour probes.
* `scripts/` — pre-written proposals for those two cases. **They are not model output** and are never used for a
  real-SLM metric.

Run: `python -c "from patchwarden.config import load_config; from patchwarden.repair.demo import run_demo; run_demo(load_config('patchwarden.toml'), 'results/phase4_1/scripted_demo', cases_file='examples/phase4_1/demo_cases.json')"`
(or `scripts/phase41_scripted_demo.py`). Real-model runs: `scripts/phase41_real_ollama.py --model <installed model>`.
