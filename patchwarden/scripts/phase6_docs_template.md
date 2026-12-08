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

<!--GLANCE-->

## Part A — final verification hardening

| issue | change | regression tests |
| --- | --- | --- |
| A public function added by a patch could escape every security check. Properties with a pinned target sequence or a fixed function (e.g. `no_wraparound`, `single_use`) explore only those functions, and the relational check never calls a function the original lacks. | A new blocking obligation, `security.new_entry_points` (`verification/entry_points.py`). Every added state-changing entry point must be (a) explored by every blocking security obligation (each property obligation now records the entry points its bounded exploration enumerated) and (b) explicitly approved by a review bound to that patched source's sha256 (`patchwarden.entry_point_reviews/1`, `--entry-point-reviews`). Not covered → UNKNOWN; covered but unreviewed → UNKNOWN; rejected → FAIL; unmodelled → UNSUPPORTED. | `tests/unit/test_phase6_hardening.py`; real tools: `tests/integration/test_phase6_hardening.py` |
| Repeating an identical verification overwrote the earlier record. | A stable configuration hash (`config_hash`: verifier version, task, original and patched sha256, options, provenance, label, reviews, entry-point reviews, obligation manifest) plus a unique `run_id` per execution. Records go to `<candidate>/cfg-<hash10>/run-<UTC>-<random>/verification.json`, and the directory is created atomically. | same files; the Phase 5 test that asserted the old overwriting behaviour now asserts the new rule |
| The obligations a candidate had to satisfy were implicit, so an obligation missing from a run (a crash, a cap, a skipped alternative) could go unnoticed. | A task-specific obligation manifest (`patchwarden.obligation_manifest/1`, `verification/manifest.py`, `patchwarden repair obligation-manifest`, `--obligation-manifest`) is fixed before any obligation runs, and recorded with every verification. It lists the sanity checks, `security.main`, EVERY independently established alternative violation (never capped), `security.new_entry_points`, the preservation checks, the regression tests when configured, and the regression candidates resolved against the verifier's own diff. A required obligation that the run did not produce becomes an explicit `MISSING_REQUIRED_OBLIGATION` (blocking NOT_RUN), and `classify(..., required=...)` reports `manifest_check`. Required items are never dropped by the alternative or regression limits. A blocking sanity obligation that is not satisfied now also prevents `bounded_verified` (it previously did not, unless it FAILed). | same files |

<!--PARTA-->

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

<!--PARTB-->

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

<!--PARTC-->

## Part D — baseline adapters (`src/patchwarden/bench/phase6/adapters.py`)

Each tool's actual repository and documentation were inspected before its adapter was written: README, install
and requirements files, entry points, and, for the executed tools, their output formats on real runs. A tool
that cannot run here is `NOT_EXECUTED`, with its reason, and is never scored as zero or as failing.

<!--PARTD-->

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

<!--PARTF-->

## Reproducibility

<!--REPRO-->

## Exact next commands for the complete Phase 6 experiment

<!--NEXT-->

## Limitations

<!--LIMITS-->
