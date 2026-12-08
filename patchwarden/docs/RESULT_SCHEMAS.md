# patchwarden result schemas

Every result JSON carries a `schema` field and (for pipeline outputs) a `provenance` block.
All records are produced from real tool output; none are hardcoded.

## Task manifest (`data/tasks/<dataset>/<task_id>/`)

| File | Schema | Who may read it |
|---|---|---|
| `task.json` | `patchwarden.task/1` | detector (any mode) |
| `detector/Target.sol` | — | detector (sanitized source) |
| `guidance.json` | `patchwarden.guidance/1` | detector in **guided** mode only |
| `ground_truth.json` | `patchwarden.ground_truth/1` | **evaluation only** — never a detector input |
| `original.json` + `original/` | `patchwarden.original_sources/1` | replay (original compiled contract) |

`data/tasks/<dataset>/ground_truth_index.json` maps opaque task ids to dataset paths and labels;
it is evaluation-side and is never provided to a blind detector.

## analyze — `patchwarden.analysis/1`

`analysis.status` ∈ {`OK`, `COMPILATION_FAILED`}. On `OK`: `contracts[]` (facts: storage layout,
entry points with selectors, transitive reads/writes, external calls with destination provenance,
authorization predicates, CFG), `call_graph`, `detectors` (Slither warnings), and `hypotheses`
(deterministic, per contract). Hypotheses are **candidate reasons to check**, not findings.

## detect — `patchwarden.detection/1`

`summary` = counts by status, `by_origin`, `by_validation_status`, and (with `--replay`)
`findings` counts.
Each `properties[]` entry has:

* `status` ∈ {`VIOLATED`, `PROVED_BOUNDED`, `UNKNOWN`}, `reason`,
* `requirement` — provenance of the property (revised in Phase 2): `origin` ∈
  {`user_supplied`, `inferred_from_code`, `dataset_label`}; `validation_status` ∈ {`unreviewed`,
  `independently_established`, `rejected`} (alias `requirement_status`); `established`;
  `validation_evidence[]` (kind, reference, statement, reviewer, date); `validation_reason`;
  `requirement_basis` ∈ {`user_specified`, `external_specification`, `inferred_from_code`,
  `dataset_label`} (claimed basis, metadata only); `evidence_source`; `reference`;
  `derived_from_hypotheses`; `justification`,
* `coverage` — `entry_points`, `excluded_entry_points` (with reasons), `restricted_to`,
  `sequences_required`, `sequences_enumerated`, `truncated`,
* `bounds` (adversary model, sequence depth, loop bound, input lengths, solver, timeouts,
  environment schedule), `assumptions` (environment / property / post-sequence, compiled Solidity),
* `sequence_checks[]` — one per ordered entry-point sequence of length 1..depth: `check_id`
  (`<property>__q<k>`), `sequence`, `classification` (status, reason, main exit code, per-cover
  results, `incomplete_signals`, `run_signals`, `modelling_blockers`, path counts), the exact
  `halmos` argv/return, `unmodeled_behaviours`, `environment_dependencies`, and, when `VIOLATED`,
  an embedded replayable `witness` (+ `witness_file`).

Aggregation: a property is `VIOLATED` if any sequence admits a validated counterexample;
`PROVED_BOUNDED` only if **every** required sequence was checked, each is `PROVED_BOUNDED`, and
no coverage blocker exists (excluded entry points, truncated enumeration); otherwise `UNKNOWN`.
A sequence check is `PROVED_BOUNDED` only for a complete exploration: no timeout, no abnormal
exit, no incomplete-execution warning (per-check or global), no Python exception, every required
cover result present and reachable, no unmodeled behaviour, no uncontrolled environment input.

With `--replay`, `replays[]` holds one record per violating sequence check (`foundry_replay`,
`anvil_replay`, `confirmation`) and `findings[]` classifies each one by replay confirmation,
origin and validation: `confirmed_security_finding` (the only class with
`is_security_finding: true`; requires `independently_established` with validation evidence),
`confirmed_violation_unreviewed_user_property`, `confirmed_violation_inferred_hypothesis`,
`confirmed_violation_label_hypothesis`, `confirmed_violation_rejected_property`, or
`unconfirmed_counterexample`.

## witness — `patchwarden.witness/2`

Self-contained, replayable, multi-transaction. `sequence` (signatures in order),
`sequence_depth`, and `steps[]`, each with `index`, `function`, `selector`, `caller`, `value`
(wei, decimal string), decoded `args` (an address argument equal to the deployed target is
recorded as `{"ref": "target"}` so the witness is portable across Halmos, Foundry and Anvil),
concrete `calldata` (or `null` + `calldata_requires_target_address`), `block_number` and
`block_timestamp`. `environment` records the deterministic schedule (chain id, deployment block
and timestamp, block interval — every setup call and every step is mined in its own block —
caller funding, pinned fields, environment dependencies). Also: `deployment` (deployer,
constructor args/calldata, value, initial target balance), `setup_calls`, `leaves` (every
symbolic input), the embedded `property_spec` and `requirement`, `task_id`, `mode`, the raw
Halmos model, `notes` (e.g. unconstrained inputs that were defaulted) and the attacker model.
`replay` rebuilds the exact plan from this file alone and rejects witnesses whose schema,
sequence, steps, inputs or block schedule do not match it. `patchwarden.witness/1` files are rejected.

## replay — `patchwarden.replay/2` (inside `patchwarden.replay_run/2`)

`status` ∈ {`CONFIRMED`, `UNCONFIRMED`}. `checks` lists every confirmation check
(`witness_matches_plan`, `forge_completed`, `forge_exit_ok`, `test_passed`, `evidence_present`,
`evidence_fresh`, `evidence_token_matches`, `steps_match_witness`, `assumptions_hold`,
`post_assumptions_hold`, `violation_reproduced`); `CONFIRMED` requires all of them. Records:
`executed_steps` (caller, value, calldata, success, block number and timestamp of every executed
transaction, read from the fresh evidence), `transaction_sequence` (from the witness),
`pre_state`/`post_state` (observations keyed `"<observation> [<local>@<point>]"`), the
`property_assertion`, `symbolic_constraints`, `observable_behavior`, `execution_logs`
(forge `-vvvv`), `run_token`, `forge` (exit code, timeout, parsed test status), and the test
source and evidence paths.

`anvil_replay` (independent node): `status` ∈ {`reproduced`, `not_reproduced`,
`assumption_violated`, `not_attempted`, `error`}; `deploy_tx`, `setup_txs[]`, `step_txs[]`
(hash, status, block number/timestamp, gas), `pre_state`/`post_state`, `assumptions_hold`,
`post_assumptions_hold`, `property_holds` (the compiled assertion evaluated on the node's state),
`environment_matches`. `confirmation` = {`status` (Foundry), `foundry`, `anvil`,
`independently_reproduced`}; `replay_run` also carries the `finding` classification.

## Phase 2 — `patchwarden.sdg/1`, `patchwarden.candidate/1`, `patchwarden.discovery/1`

* **`sdg.json` (`patchwarden.sdg/1`)**: `nodes[]` (functions, state variables, authorization
  predicates, external interactions, environment inputs), `edges[]` (`calls`, `reads`, `writes`
  with write effects, `guard_compares`, `guarded_by`, `auth_reads`, `interacts`, `reads_env`,
  `enables`, `data_flow`), and `summaries` (per-variable writers/guard readers, per-function
  enablers and `needs_prior_transaction`).
* **`candidates.json`**: every candidate (`patchwarden.candidate/1`): `id`, `family`, `template`,
  `relation`, `status` (`proposed` / `rejected_not_applicable`), `rationale`, `applicability[]`
  (`condition`, `holds`, `detail`), `evidence[]`, `assumptions[]`, `functions`, `variables`,
  `depth`, `property` (an `patchwarden.property/1` spec) and `rejection_reason`.
* **`ranking.json`**: `semantic` and `baseline` rankings (`candidate_id`, `rank`, `score`,
  `features`) and the weights.
* **`discovery.json` (`patchwarden.discovery/1`)**: `records[]`, one per candidate. Each has the
  candidate fields; `rank` per strategy; `verification` (`status`, `verification_status` incl.
  `UNSUPPORTED`, `refined_status`, `refinement_reason`, per-sequence summaries with Halmos
  runtime, coverage, bounds); `witness`/`witness_file`; `replay` (`status`, `attempts`,
  per-attempt Foundry checks and Anvil status); `provenance`; `review`; `conclusion`; `reason`;
  `accepted_as_security_finding`; `runtime`. Plus `summary` (counts by conclusion and family,
  security findings, first confirmed-violation rank per strategy, runtime breakdown) and
  `provenance`.
* **Reviews (`patchwarden.reviews/1`)**: `reviews[]` of `{match: {contract, template, functions,
  variables, …}, validation: {status, evidence[], reason}}` — explicit validation decisions
  applied by `patchwarden discover --reviews` or `patchwarden review` (re-classification only).
* **Evaluation (`patchwarden.discovery_evaluation/1`, Phase 2; superseded)**: per-expectation
  `expect` / `intent` / `observed` / `ok` and `agreed`/`total`. Its `no_violation` expectation
  accepted `inconclusive` (an undecided check counted as a negative), fixed in Phase 2.1.

### Phase 2.1 additions (see [`PHASE2_1.md`](PHASE2_1.md))

* **Candidates**: `status` ∈ `proposed` / `unresolved` / `rejected_not_applicable`;
  `applicability[].holds` ∈ `true` / `false` / `null` (undecided); `applicability_status`
  (`applicable` / `unresolved` / `rejected`) and `applicability_reason`.
* **`ranking.json`**: also `random` (seeded shuffle of the checkable candidates) and `random_seed`.
* **`discovery.json`** (schema id unchanged, fields added): top-level `seed`, `time_limit_s`,
  `rules_hash` (hash of the inference/compilation/verification/classification code);
  `summary.unresolved`; per record `applicability_status`, `applicability_reason`,
  `skipped_reason` (budget/time limit), `verification.refinement` (`original_status`,
  `refined_status`, `rule`, `applied`, `conditions[]` C1–C4 with `holds`/`detail`,
  `requested_depth`, `effective_depth`, `reachability` {`per_function`, `sequences`,
  `effective_depth`, `complete_sequences`, `vacuous_sequences`}, `claim`) and
  `verification.effective_depth`. New conclusion `confirmed_violation_unresolved_hypothesis`.
* **Evaluation (`patchwarden.discovery_evaluation/2`, evaluation-only)**: `cases[]` per annotation
  (`annotation`, `kind` requirement/invalid_property, `defect`, `expressible`, `label_source`,
  `outcome` ∈ flagged / flagged_unresolved / cleared / rejected / not_inferred / unknown /
  unsupported, `cell` ∈ TP/FP/FN/TN/unresolved/unknown/unsupported, `validated_cell`,
  `candidate_id`, `conclusion`, `verification`, `refined`); `confusion`;
  `validated_confusion` (+ `awaiting_validation`); `inference` (counts for precision,
  false-hypothesis rate, recall, validation coverage); `global_checks`.
* **`discovery_demo.json` (`patchwarden.discovery_demo/2`)**: `aggregate` / `aggregate_after_reviews`
  (`confusion`, `detection_ratios`, `validated_confusion`, `inference_counts`,
  `inference_ratios`), `review_checks[]`, `prioritization` (cost replay: per setting, per
  strategy `defects_found`, `false_hypotheses_checked`, `checked`, `verification_cost_s`,
  `mean_time_to_first_valid_finding_s`, `contracts_with_valid_finding`; random as mean/min/max
  over seeds), `consistency` (live budget-k runs vs replay), `examples[]`, `rules_hash`.
* **External validation (`patchwarden.external_validation/1`)**: `rules_hash`, `selection_rule`,
  `previously_used_excluded`, `time_limit_s`, `halmos_timeout_s`, `confusion`, `rows[]` (task id,
  dataset path, benchmark `category`, `vulnerable_lines`, `labeled_functions`, `outcome`, `cell`,
  `reason`, `matched` / `unmatched_confirmed` violations, `labeled_checks` (per-sequence status of
  every check that executed a labeled function), `summary`, `wall_s`, `error`, `discovery`).
  `external_reevaluated.json` adds `original_outcome`/`original_cell` per row,
  `original_confusion` and `reevaluation` {`note`, `changed[]`, `discovery_rerun: false`}.
* **`prioritization_external.json` (`patchwarden.prioritization_external/1`)**: `included[]`,
  `excluded[]` (with reasons) and `comparison` (same structure as the demo's).
* **`external_exhaustive/external_exhaustive.json`** (prioritization supplement, same schema as
  `external.json`): the rows of time-limited contracts are re-run without a time limit, with the
  same frozen rules. They are marked `supplement: true` and keep `protocol_outcome` /
  `protocol_cell`. They are used only for the prioritization comparison; the protocol confusion
  matrix stays in `external(_reevaluated).json`.
* **`discovery_demo_reevaluated.json`**: the demo with only its evaluation re-run on the saved
  discovery results. It adds `original_aggregate`, `original_aggregate_after_reviews`,
  `original_file` and `reevaluation` {`note`, `changed[]`, `discovery_rerun: false`}.

## exploit tests — `patchwarden.exploit_test_reproduction/1`

Known-exploit reproduction via the dataset's own Hardhat tests. Carries a `disclaimer`: this is
**not** blind vulnerability discovery. Records pass/fail counts and the per-test results.

### Phase 3 additions (see [`PHASE3.md`](PHASE3.md))

Benchmark infrastructure (`src/patchwarden/bench/`), all evaluation-side (never read by blind discovery):

* **`manifest.json` (`patchwarden.benchmark_manifest/1`)** — tool-runner input, no labels: `tool_scope`,
  `selection_rule`, `near_duplicate_threshold`, `links` (dedup/revision edges), and `cases[]`
  (`case_id`, `task_id`, `dataset`, `dataset_path`, `category`, `tree`, `revision_key`,
  `normalized_sha256`, `group_id`, `duplicate_of`, `split` ∈ dev/test).
* **`labels.json` (`patchwarden.benchmark_labels/1`)** — read only by the scorer: per case `label`
  (vulnerable/benign), `category`, `lines`, `annotations`, `families` (benign), `exploitability`,
  `label_source`, `justification`, `scope_required`.
* **Findings (`patchwarden.findings/1`)** — one tool-agnostic record per (tool, case): `tool`
  {name, version, config}, `run` {status, wall_s, error}, `findings[]` ({id, claim ∈
  finding/hypothesis/candidate, family, requirement, functions, `sites[]` {line, function, role ∈
  direct/enabling, kind}, evidence}), `checks[]` ({family, functions, status}).
* **Code map (`patchwarden.codemap/1`)** — per contract: function spans/headers, writes, transfers,
  guards, reads, each with a line.
* **Adjudication (`patchwarden.adjudication/1`)** — per (case, framework): `automatic` {cell, reason,
  verdicts[], relevant_checks}, `review_required`, `review_reasons`, `evidence` (labeled source
  lines + findings), `adjudications[]` ({adjudicator, independent, cell, rationale}), `final`
  {cell, basis ∈ automatic/author_adjudication/independent_adjudication/conflict}. Cells:
  TP/FP/FN/TN/UNKNOWN/UNSUPPORTED.
* **`phase3_evaluation.json` (`patchwarden.phase3_evaluation/1`)** — `confusion_new` / `confusion_old`
  (each with `cells`, `decided`, `coverage_decided`, `supported`, `precision_decided`,
  `recall_decided`, `specificity_decided`), `cost_aware` (per budget, per strategy:
  confirmed_defects, false_hypotheses, verification_overhead_s, time_to_first_correct_finding;
  random as mean/min/max), `rows[]` (per-case old-vs-new), `new_rules_hash`, `old_rules_hash`.
* **`patchwarden.prioritization_costaware/1`** — the cost-aware comparison table (see §4).

Post-run files in `results/phase3/`. None of them modifies the frozen primary output
(`phase3_evaluation.json`, `adjudication/`, `new_runs/`, `old_runs/`):

* **`adjudication_decisions.json` (`patchwarden.adjudication_decisions/1`)** — `adjudicator`,
  `independent` (false: author adjudication), `date`, `protocol`, `note`, and `decisions[]`
  ({`case_id`, `framework` ∈ new/old/`*` (both), `cell`, `finding_decisions` {finding id → cell},
  `rationale`}). Cells include `LABEL_INVALID` (the label cannot hold; excluded from the decided set)
  and `UNLABELED_DEFECT`. Independent reviewers add entries with `independent: true`.
* **`adjudication_final/`** — deep copies of the primary adjudication records with the decisions
  applied (`adjudications[]`, `final`). A new-framework record also carries `audit`
  {`recorded_version_at_scoring`, `note`}: `tool.version` holds the rules hash of the code that
  actually ran, and `audit` keeps the value written at scoring time.
* **`phase3_evaluation_corrected.json` (`patchwarden.phase3_evaluation_corrected/1`)** — `source` (the
  primary file), `rules_hash` {`new_ran`, `new_recorded_in_original`, `old`, `post_run`},
  `adjudication` {file, adjudicator, independent, decisions}, and per framework (`new`, `old`):
  `primary` (labels as given), `adjudicated` (LABEL_INVALID excluded), `label_invalid_excluded[]`,
  `grouped_adjudicated` (one cell per revision group), `groups`, `finding_level` {TP, FP,
  UNLABELED_DEFECT, UNKNOWN, precision_decided}. Also `cost_aware` / `cost_contracts` (label-valid
  exhaustive contracts; one defect per case), `cost_aware_all_exhaustive` /
  `cost_contracts_all_exhaustive`, and `rows[]` (per case: automatic and final cells for both
  frameworks, with basis, reason, contract and wall time).
* **`postfix/`** — the supplementary run of the one case affected by the post-hoc deployability fix,
  in the same layout as the primary directory (`adjudication/`, `codemaps/`, `new_runs/`,
  `old_runs/`, `phase3_evaluation.json`). `postfix_attempt1_incorrect_fix/` keeps the failed first
  attempt.
* **`costmodel_dev_fit.json` (`patchwarden.costmodel_dev_fit/1`)** — DEV-only diagnostic:
  `frozen_hand_set` and `fitted_ols` coefficients, `mean_abs_error_s` for each, `mean_measured_cost_s`,
  `dev_runs`, `samples`, `relational_samples`, `runs[]`.
* **`deployability_check.json` (`patchwarden.deployability_check/1`)** — for every TEST case, the target
  selection recorded by the frozen run against the one re-derived with the post-run code
  (`ran_selected`, `now_selected`, per-contract kind/deployable lists, `selection_identical`,
  `candidate_kinds_identical`), and a `summary`.
* **`live_consistency/live_consistency.json` (`patchwarden.live_consistency/1`)** — the live check of
  the cost replay: per (case, strategy), the replay's first candidate, the candidate a live
  budget-1 run verified, both conclusions and `consistent`; `runs/` holds the live runs.

Discovery output gains `target_selection` (chosen contract + code-only candidate ranking); the
ranking artifact gains the `cost_aware` strategy and a `cost_model`; new templates `no_wraparound`
and `transfer_conservation`; `Bounds.dynamic_array_length`.

### Phase 3.1 additions (see [`PHASE3_1.md`](PHASE3_1.md))

* **Discovery (`patchwarden.discovery/1`, extended)** — top level `time_limit_mode` (`hard` | `soft`) and
  `exploration` (strategy record, below). `summary.budget`: `time_limit_s`, `mode`, `wall_s`, `overrun_s`,
  `analysis_s`, `inference_s`, `verification_s`, `replay_s`, `candidates` {checkable, completed, timed_out,
  not_run}, `sequence_checks` {completed, timed_out, not_run}, `subprocesses_cut`, `subprocesses_refused`.
  Each record gains `budget_status` (completed / timed_out / not_run), `sequence_checks_cut_by_budget`
  and, in exploration mode, `exploration` {pool_units, units_checked, pool_kind}; each sequence summary
  gains `budget` ("cut" | "not_run" | null).
* **`exploration.json` (`patchwarden.exploration/1`)** — `strategy`, `depth`, `seed`, `batch`, `weights`,
  `unit_cost`, `pool` (per candidate: units, kind, blockers, truncated), `pool_units`, `units_checked`,
  `first_confirmed_violation_s`, `timeline[]` ({unit, candidate_id, sequence, status, budget, start_s,
  end_s, replay}) and `order_head` (first 200 unit ids in strategy order).
* **Findings (`patchwarden.findings/1`, extended)** — `checks[]` gain `outcome` (held / violated_confirmed /
  violated_unresolved / violated_unconfirmed / inconclusive / timed_out / not_run / unsupported),
  `budget_status`, `reason`; new `applicability_rejections[]` ({family, template, candidate_id, functions,
  reason}).
* **Adjudication (protocol `patchwarden.bench_protocol/2`)** — `automatic` gains `reason_code` and
  `check_breakdown` {by_outcome, counts, applicability_rejections, negative_verifications}; Phase 3.1
  records add `automatic_v1` (the protocol-1 cell, for reference), `runtime`, `contract`, `process_wall_s`.
* **Root-cause annotations (`patchwarden.rootcause_annotation/1`)** — per case under `annotations/`
  (`<case>.json` + `<case>.md` review sheet): `kind` (claimed_finding / missed_defect / negative_evidence),
  `requirement` {property_id, template, family, statement, origin, validation_status, applicability,
  assumptions, accepted_automatically=false}, `affected_statement` {functions, lines, code, sites,
  match_verdict}, `execution_effect` {witness_steps, foundry, anvil, observed_state,
  property_holds_on_replay, transactions}, `ground_truth`, `links`, `decisions` {automatic_cell, author,
  independent[]}, `independent_review` {reviewer, decision, rationale, date, questions} (left empty).
* **`freeze_record.json` (`patchwarden.freeze_record/1`)** — `new` {src_copy, src_tree_sha256, rules_hash,
  config_sha256}, `old` {src, src_tree_sha256, rules_hash}, `benchmark` {manifest_sha256, labels_sha256,
  heldout_sources_sha256}, `datasets` (git revisions), `settings` (limits, strategies, seeds, workers),
  `python`, `pip_freeze`, `tools`.
* **`phase31_evaluation.json` (`patchwarden.phase31_evaluation/1`)** — per framework (`new`, `old`): tier
  matrices (`automatic`, `author_adjudicated`, `independently_validated` with `pending`) for `all`,
  `benign_control`, `seeded_fault`, `natural_out_of_scope`, `in_scope_excluding_dev_shared`; `v1_cells`;
  `reason_codes`; `runtime`; `finding_level_automatic`; `rows[]` per case.
* **`ablation31.json` (`patchwarden.phase31_ablation/1`)** — `budget_s`, `strategies`, `random_seeds`, `cases`,
  `aggregate` per strategy (defects_found, false_hypotheses, benign_tn, mean_time_to_first_correct_s,
  units_checked, verification_s, replay_s, candidates_timed_out/completed, max_overrun_s, errors) and
  `runs[]` (one live run per case, strategy and seed).
* **`bench/heldout31/label_review.json` (`patchwarden.label_review/1`)** and **`natural_sample.json`
  (`patchwarden.natural_sample/1`)** — the pre-run seeded-fault review and the fixed-seed natural sample.

#### Phase 3.1 audit artifacts (`results/phase3_1/`)

* **`completeness.json` (`patchwarden.completeness/1`)** — `evaluation` and `ablation`, each with `expected`,
  `by_status` and `runs[]` ({case_id, framework | strategy+seed, status ∈ completed / timed_out / failed /
  missing, detail, cell}); `complete` is false if any expected run is missing.
* **`phase31_metrics.json` (`patchwarden.phase31_metrics/1`)** — per framework (`new`, `old`) and subset
  (`benign_controls`, `seeded_faults`, `natural_out_of_scope`, `in_scope_combined`, `all`): `automatic`,
  `author_adjudicated` (+ `label_invalid_excluded`), `independently_validated` (+ `validated`, `pending`), each
  a matrix with precision / recall / F1 (decided), `supported`, `unknown_rate`; `runtime_s`,
  `process_runtime_s` (incl. failed runs, `runs_over_nominal_limit`, `failed_runs`),
  `time_to_first_confirmed_finding_s`, `time_to_first_correct_finding_s` (a timed event needs a Foundry-confirmed
  and Anvil-reproduced replay of the same sequence), `foundry_confirmed_without_anvil_reproduction` (events not
  timed for lack of the Anvil reproduction), `confirmed_unresolved_hypotheses`; `in_scope_excluding_dev_shared`;
  `finding_level` (claimed findings, author decisions, finding precision); `matching_cases.transitions` (old → new
  per subset, automatic and author tiers); `ablation_independent_confirmation` (every ablation run's
  Foundry-confirmed events checked for an Anvil reproduction, with discovery outputs found through the run
  markers); `rows[]`.
* **`adjudication_decisions.json` (`patchwarden.adjudication_decisions/1`)** — the author's decisions (not
  independent), each with case, framework (`*` = both), cell, finding decisions and rationale.
* **`environment_manifest.json` (`patchwarden.environment_manifest/1`)** — written after the runs, never replacing
  `freeze_record.json` (referenced by sha256): `hash_verification` of every recorded hash, `rules_hash` (frozen
  copy / repository / recorded / old), Python and installed distributions, Foundry, Halmos, Z3, Slither, solc
  (installed, harness, per-case), dataset and vendor revisions, configuration hashes, host, settings.
* **`post_freeze_changes.json` (`patchwarden.post_freeze_changes/1`)** and **`frozen_vs_repo_diff.txt`** — every
  source file that differs from the frozen copy (sha256 of both, role, `in_rules_hash`, reasons), files that
  exist only in the repository (with sha256), `rules_hash_covers` (the files the rules hash is computed over) and
  `detector_unchanged`. Both files are regenerated by `scripts/phase31_environment_manifest.py`.
* **`disclosures.json`** — post-freeze events, corrections and evidence gaps (strings, rendered in
  `docs/PHASE3_1.md` §7.10).
* **`export/` (`patchwarden.portable_export/1`)** — portable copies of the summary-level artifacts and of every
  adjudication and ablation record, with absolute repository paths made repository-relative;
  `export/export_manifest.json` lists the source and export sha256 of each file. Raw evidence is not
  rewritten: `patchwarden.util.paths.resolve()` re-roots its recorded absolute paths when it is read.
* **References in derived artifacts.** Summaries, metrics and annotation sheets store repository-relative
  references (`freeze_record`, `decisions.file`, `execution_effect.replay_file`). Raw records (`adjudication/`,
  `discovery.json`, witnesses, replays, run markers) keep the absolute paths of the machine that produced them.
  Readers resolve them with `resolve()`. Setting `patchwarden_RESOLVE_ROOT=<checkout>` forces every reference into
  that checkout, even when the original path exists, so that a copy can be verified in isolation.
* **`zip_verification.json` (`patchwarden.zip_verification/1`)** — the verification of the Phase 3.1 archive from
  an extracted copy:
  * `integrity` (CRC of every member);
  * `member_sha256`;
  * `import_location` (tests imported the copy's `src/`);
  * `unit_tests` (command, exit code, summary, skips);
  * `freeze_hashes_from_archive` and `rules_hash_from_archive` (the freeze record's hashes and the rules hash,
    recomputed from the archive alone), and `not_in_archive`;
  * `audit_rerun` (`bench31 audit` re-run inside the copy with `patchwarden_RESOLVE_ROOT`);
  * `portability` (which regenerated derived artifacts are byte-identical to the shipped ones, which files
    changed and why);
  * `export_verification_in_copy`.

### Phase 4 additions (see [`PHASE4.md`](PHASE4.md))

Repair artifacts. Every repair outcome is **provisional**. Compilation, counterexample replay, bounded symbolic
re-checks and tests are evidence, not a proof that a repair is correct.

* **`patchwarden.repair_task/1`** (`patchwarden repair task`): one replay-confirmed violation, made self-contained.
  * Source and compiler:
    * `task_id`, `mode` (always `blind`), `contract`;
    * `source_file`, `source_text`, `source_sha256` (the detector-visible source, line-preserving);
    * `compiler` (`version`, optimizer settings, `evm_version`).
  * The violation:
    * `candidate_id`, `candidate_functions`, `candidate_variables`;
    * `requirement`: `id`, `title`, `template`, `params`, `statements` taken from the validation evidence,
      `requirement_status`, `origin`;
    * `property` (the full `patchwarden.property/1` spec), `conclusion`;
    * `verification` (per-sequence results with non-vacuity covers);
    * `witness` (the complete `patchwarden.witness/2`);
    * `replay`: Foundry status, Anvil status, the observed `pre_state` / `post_state`, `step_txs`.
  * Repair context:
    * `related_properties` (properties that held on the original; regression obligations);
    * `discovery` (`run_id`, portable path, `rules_hash`, `strategy`, `seed`, `reviews_file`);
    * `allowed_files`, `regression_tests`.
  * `eligibility`: `eligible`, `mode` (`established`, `research_unreviewed` or `ineligible`), `provisional`,
    `research_only`, `foundry_confirmed`, `anvil_reproduced`, `reasons`.
  * No labels, ground truth or reference fixes.
* **`patchwarden.fault_localization/1`** (`localization.json`): one per repair run.
  * `mode`, `template`, `family`, `violated_variables`, `relevant_variables`.
  * `slice`: write nodes with line, code, variable, keys, operation, value provenance, witness steps and slice
    distance.
  * `transaction_dependencies` (dependency-graph `enables` / `data_flow` edges between witness steps).
  * `candidates[]`:
    * `id` (`L1`…), `fault_class`, `function`, `rank`, `heuristic: true`;
    * `function_region` (lines, byte range, `sha256`, text), `anchor`, `focus_lines`;
    * `statements`, `guards`, `dependencies`, `cex_steps`, `rationale`;
    * `features` and `score` (hand-set weights), and `rerank` (the model's rank, reason and combined score, in
      `combined_rerank` mode).
  * `allowed_regions`, `notes`, `rerank_records`.
* **`patchwarden.patch_proposal/1`** (`attempts/NN/proposal.json`, the Pydantic `PatchProposal`):
  * `requirement_id`, `summary`;
  * `edits[]` (1–6): `file`, `location_id`, `anchor` (`contract`, `function`, and `start_line` / `end_line`,
    which are hints only), `original` (exact text), optional `original_sha256`, `replacement`, `explanation`.
* **`patchwarden.repair_validation/1`** (`attempts/NN/validation.json`):
  * `candidate_status`: `rejected`, `inconclusive` or `provisionally_validated`;
  * `stages[]` (`name`, `status` (PASS, FAIL, UNKNOWN or SKIPPED), `summary`, `details`, `wall_s`), in order:
    `schema`, `anchors`, `policy`, `compile`, `interface`, `counterexample_replay`, `regression_tests`,
    `symbolic_recheck` (with `claim`: `proved_bounded` or `bounded_no_violation`, plus `effective_depth`),
    `functionality` (disabled functions), `related_properties`;
  * `failed_stage`, `feedback` (the model-facing items), `progress`, `note`.
* **`patchwarden.llm_chat_record/1`** (inside `attempts/NN/generation.json`): one per Ollama chat call.
  * `model`, `model_digest`, `base_url`, `options` (temperature, num_ctx, seed, num_predict, timeout, keep_alive),
    `format` (schema hash), `messages_sha256`;
  * `attempts[]` (transport attempts with outcome), `ok`, `content`, `done_reason`, `server_model`;
  * `usage` (prompt and output tokens; total, load, prompt-evaluation and evaluation durations), `error`.
* **`patchwarden.llm_selection/1`**: the established model.
  * `name`, `digest`, `size`, `details`, `show`, `server_version`, `options`;
  * `selected_by` (`flag`, `saved_default_requested` or `interactive`), `installed_models`.
* **`patchwarden.repair_run/1`** (`repair_result.json`):
  * Setup: `run_id`, `label`, `task` summary, `eligibility`, `generator` (provider, model, digest, options,
    prompt version), `localization_mode`, `localization` summary, `budget`.
  * Attempts: `attempts[]` (`status`: `generation_failed`, `duplicate`, `rejected`, `inconclusive` or
    `provisionally_validated`; `failed_stage`, `stages`, `feedback`, `patch_size`, `edited_functions`, `usage`,
    `inference_s`, `validation_s`).
  * Outcome:
    * `best_candidate` (attempt, status, diff and patched file);
    * `final_status`: `provisionally_repaired`, `inconclusive`, `not_repaired`, `ineligible`, `aborted` or
      `error`;
    * `stop_reason`, `spent`, `inference_usage_total`, `provisional: true`, `research_only`, `statement`,
      `wall_s`.
  * Per attempt, the run directory holds `prompt.json`, `generation.json`, `proposal.json`, `apply.json`,
    `patch.diff`, `patched_<file>`, `validation.json`, `feedback.json` and `attempt.json`.
* **`patchwarden.repair_ablation/1`** (`ablation_report.json`): `generator`, `budget`, `configs`, and `aggregate`
  per configuration.
  * The aggregate holds provisional successes, proposals, compiled count and rate, mean attempts and wall time,
    and top-1 / top-3 function-level localization accuracy when labels are supplied.
  * `runs[]` has one row per task and configuration.
  * Labels are read only to score a finished run.
* **`patchwarden.repair_demo/1`** (`demo_report.json`): per demo case, the selected candidate, its eligibility, the
  outcome and the runs.

### Phase 4.1 additions (see [`PHASE4_1.md`](PHASE4_1.md))

* **`patchwarden.repair_validation/1`**, changed stages (same schema id; Phase 4 records keep their meaning):
  * stage order: `schema`, `anchors`, `policy`, `compile`, `interface`, `counterexample_replay`,
    `regression_tests`, **`behaviour_preservation`** (new), `symbolic_recheck`, `functionality`,
    `related_properties`;
  * `counterexample_replay.details` is an **`patchwarden.patch_replay/1`** record (below), produced by the
    patch-validation harness instead of the confirmation replay;
  * `regression_tests.details` (from `judge_test_run`): `returncode`, `timed_out`, `budget_event`, `expected`
    (test file → `test*`/`invariant*` names), `results[]` (`file`, `suite`, `test`, `status`, `ok`, `reason`),
    `missing`, `unexplained`, `duplicated`, `not_successful`, `output_tail`;
  * `functionality.details.obligation = "function_liveness"`: liveness only, explicitly not behavioural
    preservation.
* **`patchwarden.patch_replay/1`** (the `counterexample_replay` stage):
  * `outcome`: `VIOLATION_PERSISTS` (FAIL), `PREVENTED_BY_CHECK` or `NO_VIOLATION` (PASS), or `UNEXPECTED_REVERT`,
    `HARNESS_FAILURE` or `EVIDENCE_INVALID` (UNKNOWN); `stage_status`, `reason`;
  * `checks`: `witness_matches_plan`, `forge_completed`, `forge_exit_ok`, `harness_passed`, `evidence_valid`,
    `steps_match_witness`, `assumptions_hold`;
  * `steps[]` (`index`, `caller`, `value`, `calldata`, `ok`, `revert`: `{kind: empty|error|panic|custom,
    selector, message|code}`, block number/timestamp);
  * `first_revert`, `attribution` (why a revert is or is not attributed to the patch), `preexisting_reverts`;
  * `assumptions_hold`, `post_assumptions_hold`, `property_holds`, `observations`;
  * `patch_info` (edited functions, messages added/new/touched, check/assert functions, `unchecked` removals,
    custom-error selectors, call reach, message-less checks of the original), `forge`, `test_file`.
* **`patchwarden.behaviour_preservation/1`** (the `behaviour_preservation` stage):
  * `status`, `summary`, `obligations` (`authorized_calls`, `parameter_ranges`, `state_updates`,
    `asset_consistency`, `witness_variants`), each with `status`, `summary`, `unsupported`, `difference`, and
    `narrowed[]` / `differences[]` evidence;
  * `probes[]` (per probe: `kind`, `function`, `description`, per-call success `original` / `patched`,
    `scope_on_original` for witness variants, `result`), `not_run`, `unsupported_notes`, `layout_same`,
    `original_cached`, `probes_built`, `note`.
* **`patchwarden.repair_run/1`**: the new `inference` block:
  * `deadline` (`budget_s`, `started_utc`, `elapsed_s`, `remaining_s`, `expired`, and `events[]`:
    `timeout_capped`, `request_cut`, `request_refused`, `retry_refused`, `structured_attempt_refused`);
  * `model_wall_s`; `rerank`, `generation` and `total` usage: `chat_calls`, `ok_calls`, tokens, `server_total_s`,
    `client_wall_s`, `transport_attempts`, `transport_retries`, `timeouts`, `deadline_cuts`,
    `deadline_refusals`, `backoff_s`, `structured_retries`;
  * the new attempt status `stopped_by_inference_deadline`, and the stop reason `inference deadline reached`.
* **`patchwarden.llm_chat_record/1`**: transport attempts now carry `timeout_s`, `backoff_s` and the outcomes
  `deadline_cut` and `deadline_reached`.
* **`patchwarden.fault_annotations/1`** (`results/phase4_1/localization/fault_annotations.json`): per vulnerable
  fixture, the `pair`, both file hashes, `lines`, and `hunks[]` (`op`, `vulnerable_lines`, `vulnerable_code`,
  `corrected_code`). Evaluation-only.
* **`patchwarden.localization_eval/1`** (`localization_eval.json`): `per_violation` and
  `per_fixture_first_violation` top-1/top-3 (function and statement level) per mode; `fixtures[]` with
  violations, annotated functions and the top-3 candidates; `rows[]`; `combined_rerank: NOT EXECUTED` without a
  model.
* **`patchwarden.real_slm_evaluation/1`** (`results/phase4_1/real_ollama/status.json`, `summary.json`): `status`
  (`NOT EXECUTED` with `reason` and `server_check`, or `EXECUTED`); with a model: `model` (name, digest,
  details, options, server version), `families` (per defect family: final status, attempts, inference costs,
  run directory), `real_slm_repair` counts, and the optional `ablation` aggregate.

### Phase 5 additions (see [`PHASE5.md`](PHASE5.md))

* **`patchwarden.repair_verification/1`** (`<output>/<candidate id>/run-<key>/verification.json`, protocol
  `patchwarden.rvp/1`; one directory per verification run, keyed by the options, provenance, label and reviews file):
  * `record_id` (`<candidate id>/run-<key>`);
  * `candidate`: `id` (content-derived), `provenance` (opaque: `patchwarden:<provider>[:<model>]`, `external:<tool>`,
    `reference`, ...), `patched_sha256`, `patched_file`;
  * `original`: task id, contract, file, `sha256`, `source_file` (copy);
  * `toolchain`: compiler, harness solc, rules hash, tool versions; `options`;
  * `requirement_evidence`: requirement, status, statements, applied review, reviews file, eligibility, witness
    hash, replay evidence, discovery reference;
  * `independence`: the inputs read and the generator artifacts NOT read;
  * `diff` (the verifier's own: hunks, functions changed, variables written, scope changes, unified diff);
  * `property_obligations` (reconstructed items and notes), `permitted_differences`, `relational_model`;
  * `obligations[]`: `id`, `category` (sanity, security, hypothesis, regression, preservation), `description`,
    `status` (PASS, FAIL, UNKNOWN, UNSUPPORTED, SKIPPED, NOT_RUN), `outcome`, `blocking`, `bounds`, `tool`,
    `runtime_s`, `evidence`, `counterexample`, `differences`, `notes`;
  * `classification` (`patchwarden.repair_classification/1`): `label`, `title`, `reason`, `reason_code`, `counts`,
    `notes`, `accepted`, `statement`, and (finalization) the separate fields `technical_outcome`,
    `requirement_validation` (`status`, `independently_established`), `research_only`, `provisional_outcome`,
    `correct_repair_evaluation` (`eligible`, `reason`, `verified_correct_repair`) and `acceptance` (`verified`,
    `provisional_research_only`, `technical_only`, `not_accepted`);
  * `feedback[]` (`patchwarden.verification_feedback/1`); `reviews[]` (one entry per evaluator: `reviewer`, `role`
    (`reviewer` or `adjudicator`), `blinded`, `blinded_id`, `decision`, `rationale`, `form_sha256`,
    `evaluator_slot`); `adjudication` (status `insufficient_reviews`, `unresolved`, `disagreement`, `agreed` or
    `adjudicated`, with `resolved`, `correct`, `category_agreement`, the reviewers and their decisions); `runtime_s`.
* Finalization evidence in the preservation obligations:
  * `preservation.relational_symbolic`: `evidence.enumeration` (`patchwarden.verification.relational.Enumeration`:
    `required`, `modelled`, `explored`, `omitted`, `unsupported`, `discharged`, `open_omissions`,
    `complete_over_modelled`, `complete`, `omitted_sequences`), `verdict_reasons`, `verdict_reason_codes`
    (`enumeration_truncated`, `missing_results`, `result_mismatch`, `unconfirmed_difference`, `no_verdict`,
    `nothing_explored`); the outcome is `EQUIVALENT_WITHIN_BOUNDS`, `EQUIVALENT_ON_MODELLED_SEQUENCES`,
    `DIFFERENCE_ON_LEGITIMATE_EXECUTION` or `INCOMPLETE`;
  * `preservation.model_coverage` (`patchwarden.relational_model_coverage/1` as evidence): `items[]` (`kind`,
    `subject`, `detail`, `relevant`, `why`), `assumptions`, `complete`; the outcome is
    `MODEL_COVERS_RELEVANT_BEHAVIOUR` or `UNMODELLED_BEHAVIOUR`;
  * `preservation.regression_tests`: `evidence.original` (return code, timeout, results, problems),
    `evidence.patched` (return code, timeout, `match_test`, results, judgement, missing, unexplained, duplicated,
    not successful), `baseline`, `excluded` (with the explanation); the outcome is `TESTS_PASS`, `TEST_REGRESSION`,
    `SETUP_REGRESSION`, `TESTS_DO_NOT_COMPILE`, `ORIGINAL_RUN_INVALID`, `NO_BASELINE` or `INCOMPLETE`;
  * `preservation.differential`: `evidence.forge` (`valid`, `judgement`, `summary`, `expected_tests`, `problems`)
    and `not_pass_reason`.
* Property-obligation outcomes: `VERIFIED_COMPLETE_WITHIN_DEPTH`, `VERIFIED_BOUNDED`, `VIOLATED` (fresh,
  replay-confirmed counterexample with `confirmed_on_patched` and `replayed_on_original`), `INCOMPLETE`,
  `UNSUPPORTED`.
* **`patchwarden.verification_feedback/1`**: `obligation`, `category`, `status`, `outcome`, `function`,
  `location_patched`, `location_original`, `counterexample`, `differences`, `bounds`, `tool`, `text`.
* **`patchwarden.blinded_adjudication/1`** (package: `items/<blinded id>/{item.json, original.sol, patched.sol,
  diff.patch}`, `review_forms/evaluator_<n>.json` (at least two, each in its own item order)),
  **`patchwarden.blinded_adjudication_key/1`** (kept outside the package), **`patchwarden.repair_reviews/1`** (`role`
  `reviewer` or `adjudicator`, `reviewer` id, `evaluator_slot`; decisions: `correct`, `incorrect`,
  `over_restrictive`, `ineffective`, `unsure`), **`patchwarden.repair_verification_score/1`**
  (`automated_verification`, `adjudicated_correctness` and `unresolved` per candidate source,
  `research_only_provisional`, `agreement_on_eligible_resolved`).
* **`patchwarden.verification_batch/1`** (`repair verify-batch --manifest`): `candidates[]` with `task`, `patched`,
  `provenance`, `label`; the summary is `<output>/batch_summary.json`.
* **`patchwarden.phase5_reproducibility/1`** (`results/phase5/reproducibility.json`): tool versions, and per record the
  original and patched sha256, compiler, harness solc, rules hash, options, every obligation's status, outcome,
  bounds, tool exits and runtime, the label and the runtime.
* **`patchwarden.repair_run/1`**: each attempt gets `classification` (Phase 5 label) and, with a verifier,
  `verification` (label, accepted, `acceptance`, `verified_correct_repair`, reason, record, failed obligations);
  the run gets `final_classification`.
  `final_status` is unchanged.
* **`patchwarden.phase5_demo/1`** (`results/phase5/demo/demo_report.json`): rows (case, candidate, kind, case
  types, options, expected, label, the separate verdict fields, obligations, tool exits, feedback, record, runtime),
  cases, the loop demonstration (with the failed preservation obligations sent back and whether the feedback and
  the counterexample reached the next prompt) and a summary by case type.

### Phase 6 preparation additions (see [`PHASE6_PREP.md`](PHASE6_PREP.md))

Verification hardening (Part A; verifier version `phase6-prep/1`):

* **`patchwarden.repair_verification/1`**, run identity: records now go to
  `<output>/<candidate id>/cfg-<config hash, 10 hex>/run-<UTC>-<8 hex>/verification.json`. The directory is created
  atomically, so an identical repetition never overwrites an earlier record. New fields:
  * `record_id` (`<candidate id>/cfg-<hash10>/run-...`), `run_id` (unique per execution);
  * `config_hash` (stable: sha256 of `config`), `config`: `verifier_version`, `task_id`, `candidate_id`,
    `original_sha256`, `patched_sha256`, `options`, `provenance`, `label`, `reviews_file`, `reviews_sha256`,
    `entry_point_reviews_sha256`, `obligation_manifest_sha256`;
  * `obligation_manifest`: `source` (`derived` or `explicit`), `path`, `manifest_sha256`, `file` (the copy written
    in the run directory BEFORE any obligation runs), `required_static`, `regression_candidates`;
  * `entry_point_reviews`: `file`, `count`;
  * `manifest_check`: `required` (the static required items plus the regression candidates resolved against the
    verifier's own diff), `present`, `missing`, `complete`. A missing required obligation is added to
    `obligations[]` as `NOT_RUN` with outcome `MISSING_REQUIRED_OBLIGATION` (blocking), and the classification
    output carries the same `manifest_check`.
* New obligation **`security.new_entry_points`** (category `security`, blocking). Outcomes:
  `NO_NEW_STATE_CHANGING_ENTRY_POINTS` (PASS), `NEW_ENTRY_POINTS_COVERED_AND_REVIEWED` (PASS),
  `NEW_ENTRY_POINT_NOT_COVERED` (UNKNOWN: a blocking security obligation's bounded exploration did not enumerate it),
  `NEW_ENTRY_POINT_REVIEW_REQUIRED` (UNKNOWN: covered, but no approving review bound to this patched sha256),
  `NEW_ENTRY_POINT_REJECTED` (FAIL), `NEW_ENTRY_POINT_UNMODELLED` (UNSUPPORTED). `evidence`: `new_entry_points[]`
  (`signature`, `state_changing`, `mutability`, `payable`, `params`, `lines`, `fallback_or_receive`),
  `state_changing` and `view_or_pure` (signatures), `per_entry_point[]` (`signature`, `covered_by`, `not_covered_by`,
  `excluded_in` (the security obligations that did or did not explore it), `review` (`approved`, `rejected` or
  none), `reviewers`).
* Property obligations record their exploration in `evidence.coverage`: `entry_points`, `excluded_entry_points`,
  `restricted_to` (a pinned target sequence or fixed function), `sequences_required`, `sequences_enumerated`,
  `truncated`.
* **`patchwarden.obligation_manifest/1`** (`patchwarden repair obligation-manifest --task T [--reviews R] --output M`; given
  to `repair verify --obligation-manifest M` or per batch entry): `source`, `task` (`task_id`, `candidate_id`,
  `original_sha256`; a manifest for another task or source is refused), `required[]` (`id`, `category`, `why`),
  `optional[]` (unreviewed hypotheses), `regression` (`rule`, `candidates[]` with `id`, `functions`, `variables`,
  `related`), `tests_configured`, `discovery_available`, `manifest_sha256` (content hash, excluding
  `source`/`path`). Required items are never dropped by the alternative or regression limits.
* **`patchwarden.entry_point_reviews/1`** (`--entry-point-reviews FILE`): `reviews[]` with `contract`,
  `patched_sha256` (the review is bound to that exact patched source), `entry_point` (signature), `decision`
  (`approved` or `rejected`), `reviewer`, `signature`, `rationale`.

Benchmark (Part C, `bench/phase6/`):

* **`patchwarden.phase6_benchmark/1`** (`manifest.json`, tool inputs only): `seed`, `selection_rules`, `splits`
  (`development`, `calibration`, `final_heldout`: case ids), `subsets`, `cases[]` (`case_id`, `task_id`, `dataset`,
  `split`, `subset`, `group_id` (revision group), `inputs` (`source_dir`, `entry_file`, `files`, `sources_sha256`,
  `compiler`, `contract_candidates`; or `repository`/`commit`/`framework` for EVMbench, `dataset_root` for
  FORGE-Curated), `compatibility`, `repair_eligible`), `freeze`.
* **`patchwarden.phase6_labels/1`** (`ground_truth/labels.json`; never given to a blind detector): per case `label`
  (`vulnerable` / `benign`), `category`, `families`, `lines`, `functions`, `contract`, `annotations`,
  `label_source`, `exploit_available`, `variant`; FORGE-Curated `findings[]` and EVMbench `vulnerabilities[]`.
* **`patchwarden.phase6_repair_info/1`** (`repair_only/repair_info.json`; the SAME authorized information for every
  compatible repair tool): per case `contract`, `vulnerability_class`, `functions`, `lines`, `statement`,
  `exploit_available`. No reference patch.
* **`patchwarden.phase6_prior_use/1`** (`prior_use.json`): every sb-heists / FORGE-Curated id found in earlier records.
* **`patchwarden.phase6_freeze/1`** (`FREEZE.json`): `frozen_utc`, `files` (canonical-JSON sha256 of each file),
  `evmbench_commit`, `seed`, `amendments[]` (`n`, `amended_utc`, `file`, `previous_sha256`, `new_sha256`,
  `previous_copy`, `reason`, `cases_changed`, `unchanged`, `precondition`).

Baselines, scoring and pilot (Parts B, D, E, F):

* **`patchwarden.findings/1`** is the common detection format for every tool (unchanged); SymGPT findings carry
  `evidence` (`erc`, `type`, `rule`, `fn_interface`, `contract`, `rid`) and the record `erc_contracts`.
* **`patchwarden.phase6_tool_run/1`** (`results/phase6/pilot/{detection,repair}/<tool>/<case>.json`): `tool`,
  `tool_info` (repository, pinned version, license, documented inputs and requirements, declared scope, what was
  inspected, notes), `availability`, `case_id`, `inputs_given` (with the sha256 of every source file), `budget_s`,
  `started_utc`, `finished_utc`, `status` (`EXECUTED` / `NOT_EXECUTED` with `reason`; never scored when not
  executed); detection: `findings_record` (`patchwarden.findings/1` plus `process`: return code, timeout, wall, CPU,
  peak child RSS), `raw` (kept raw outputs); repair: `authorized_info`, `outcome` (`PATCHED`, `NO_CHANGE`,
  `NO_PATCH`, `UNSUPPORTED`, `OUT_OF_SCOPE`, `ERROR`), `process` (with `resource_scope` for Docker tools),
  `patched_file`, `verification_task`, `verification_record`, `verification_label`; SLM arms also `model`,
  `budget`, `slm` (the loop row: arm policies, final status, attempts, inference usage, repair result).
* **`patchwarden.phase6_tools/1`** (`tools.json`) and **`patchwarden.phase6_environment/1`** (`environment.json`: platform,
  CPUs, Python, rules hash, budget, tool versions, binary and image hashes, solc binaries, benchmark hashes).
* **`patchwarden.phase6_pilot_report/1`** (`pilot_report.json`; `heldout_report.json` for the final split): `split`,
  `pilot_cases`, `budget_s`, `detection` (`tools`, `common_supported_subset`, `per_tool.<tool>.{conventional,strict}
  .{complete_eligible,common_supported_subset}` = TP, FP, FN, TN, UNKNOWN, UNSUPPORTED, cases, precision, recall,
  F1, coverage; `runtime`; `root_cause_match_types`), `detection_cells[]` (both cells per tool and case, with the
  reason codes, incl. `outside_applicable_subset`), `detection_not_executed`, `repair.<tool>` (cases, patches,
  tool outcomes, verified, compiles, security fix, verified correct repair, partial preservation, incorrect,
  unresolved, labels, verification time, median patch size, human adjudication), `repair_rows[]`,
  `repair_not_executed`, `notes`.
* **`patchwarden.phase6_slm_experiment/1`** (`results/phase6/ollama/{status,rows,summary}.json`): `status`
  (`NOT EXECUTED` with `reason` and the server check, or `RUNNING` / `EXECUTED`), `model` (name, digest, size,
  details, server version, base URL, options with the seed, selected_by), `budget`, `rows[]` (arm, task, policies,
  final status, stop reason, attempts, inference usage, final label, verified correct repair, verification record).
* **`patchwarden.repair_run/1`** gains `feedback_policy` (`full`, `compiler_tests`, `none`) and `acceptance_policy`
  (`default`, `compile`, `compile_tests`); both default to the Phase 5 behaviour.

### Phase 6.1 additions (see [`PHASE6_1.md`](PHASE6_1.md))

Materialization and blind inputs (`bench/phase6_1/`; the Phase 6 benchmark is only read):

* **`patchwarden.phase61_materialization/1`** (`materialization.v1.json`): `salt`, `frozen_inputs` (the frozen manifest
  hash checked first), `cases.<case id>`: `blind_id` (`in-` + 12 hex; opaque), `status` (`VERIFIED` / `FAILED` with
  `reason`), `kind` (`single_file`, `project`, `remote_repository`), `origin` (`git_revision`: repository, local clone,
  revision, path; `repository_file`: path; `git_commit`: repository, revision, tree), `original` (path, sha256),
  `transformation`, `files` (path, sha256), `entry_file`, `compiler`, `contract_candidates`, `verified_utc`.
* Materialized blind task directory (`data/materialized/phase6_1/<blind id>/`, not shipped; rebuilt by the script):
  `task.json` (`patchwarden.task/1`, dataset name `blind`, no labels or guidance), `src/` (the verified sources) and, for a
  single file, `original.json` pointing at `src/` (the sanitized input is its own original for replay confirmation).
* **`patchwarden.phase61_detector_inputs/1`** (`detector_inputs.v<N>.json`): `version`, `allowed_fields`
  (`blind_id`, `kind`, `files`, `entry_file`, `compiler`, `contract_candidates`), `allowed_compiler_fields`,
  `inputs.<blind id>`. Nothing else: no case ids, provenance, splits, eligibility, labels or annotations
  (`check_blind`).
* **`patchwarden.phase61_evaluation_index/1`** (`evaluation_index.v<N>.json`, evaluation side only): per case `blind_id`,
  `materialized`, `materialization_kind`, `split`, `subset`, `dataset`, `group_id`, `repair_eligible`.
* **`patchwarden.phase61_artifacts/1`** (`ARTIFACTS.json`): the sha256 and creation time of each versioned artifact.

Independent repair oracles (`bench/phase6_1/oracles/<case>/`):

* **`patchwarden.phase61_repair_oracle/1`** (`oracle.json`): `case_id`, `contract`, `vulnerability_class`, `requirement`
  (`id`, `statement`, `formal`, `functions`, `variables`), `justification[]` (`kind`, `ref`, `url`),
  `legitimate_behaviour[]`, `observations[]` (`contract`, `variable`: located by name in every build), `tests`
  (`security`, `preservation`: Foundry test files), `authoring` (`author`, `written_from`, `independent_of`,
  `frozen_before_patch_evaluation`), `review` (`required`, `reviews[]` (`reviewer`, `decision`), `adjudications[]`).
  `controls/` holds the authors' self-check sources (`positive_fix.sol`, `over_restrictive.sol`), never shown to a tool.
* **`patchwarden.phase61_oracle_freeze/1`** (`FREEZE.json`): `frozen_utc`, `oracles.<case>` (content hash: oracle.json
  without the review block, plus both test files), `validation_report`. **`patchwarden.phase61_oracle_changelog/1`**
  (`CHANGELOG.json`): refinements before patch evaluation, with their trigger.
* **`patchwarden.phase61_oracle_validation_report/1`** (`results/phase6_1/oracles/validation.json`): fuzz seed and runs;
  per oracle `oracle_sha256`, `validation` (**`patchwarden.phase61_oracle_validation/1`**: `declared`, `slots_original`,
  `security` (`demonstrating`, `vacuous`, `not_run`), `preservation` (`baseline`, `excluded`), `run`, `reasons`,
  `problems`, `valid`), `controls` (expected and actual label per control), `clean`.
* **`patchwarden.phase61_oracle_verification/1`** (one per patch): `oracle_sha256`, `validation_valid`, `provenance`,
  `patched_sha256`, `slots_patched`, `obligations` (`oracle.compile`, `oracle.interface`, `oracle.security`,
  `oracle.preservation`, `oracle.requirement_review`: `status` PASS/FAIL/UNKNOWN/UNSUPPORTED/NOT_RUN, `outcome`,
  `why`, `failed`, `bounds`), `statuses` (per test), `classification` (`label`: `oracle_verified_repair`,
  `oracle_passed_unreviewed`, `oracle_incorrect_repair`, `oracle_inconclusive`, `oracle_unsupported`,
  `oracle_requirement_rejected`; `security_fixed`, `preservation_kept`, `verified_correct_repair`, `provisional`),
  `runtime_s`.
* **`patchwarden.phase61_oracle_coverage/1`** (`results/phase6_1/oracles/coverage.json`): repair-eligible, materialized and
  oracle-covered cases per split; `heldout_oracle_starting_points` (per held-out repair-eligible case without an
  oracle: `dataset`, `subset`, `starting_point`, the sb-heists exploit test or the documented seeded fault, or null).

Screening, review, pilot:

* **`patchwarden.phase61_screening/1`** (`bench/phase6_1/screening/{forge_curated,evmbench}.v1.json`): per project
  `reconstructible` (sources, imports or commit/tree, submodules, lock files, source level), `compiler`,
  `build_configuration`, `findings[]` (`id`, `title`, `severity`, `cwes`, `category`, `category_basis`,
  `in_patchwarden_scope`, `genuine_in_scope_candidate`, `locations` with `resolvable`, `confirmation`; EVMbench also
  `test`, `test_files`, `test_passes_if_vulnerable`, `exploit_task`, `has_patch`), `affected_contracts_functions`,
  `reproducible_tests`, `legitimate_behaviour`, `unsupported_features`, `evaluable`; `summary.v1.json` aggregates.
* **`patchwarden.phase61_review_package/1`** (`results/phase6_1/adjudication/package/package.json`; `items/<id>.json`
  with `kind`, `question`, `decisions`, `evidence`; tool identity and automated verdicts withheld),
  **`patchwarden.phase61_review_form/1`** (`forms/evaluator_<n>.json`: `evaluator`, `independence_statement`, `items[]`
  with `id`, `decision`, `rationale`; one form per evaluator, each in its own order), **`patchwarden.phase61_review_key/1`**
  (`key.json`, kept away from evaluators), **`patchwarden.phase61_review_status/1`** (`status.json`: per item
  `insufficient_reviews`, `agreed`, `disagreement` or `adjudicated`, with the decision and the reviews).
* **`patchwarden.phase6_tool_run/1`** in `results/phase6_1/pilot/` adds `protocol` (`phase6.1`), `inputs_given` (the blind
  input only), `constraints` (sequential, CPUs, address-space limit, Docker limits, budget), `usage` (wall, CPU, peak
  RSS of the run's process tree); repair records add `patched_sha256`, `oracle_verification`, `oracle_label`.
* **`patchwarden.phase61_pilot_report/1`** (`results/phase6_1/pilot/pilot_report.json`): as `patchwarden.phase6_pilot_report/1`,
  plus `constraints`, per tool `conventional_fp_pending` (apparent false positives held back until adjudicated),
  `apparent_fp_pending_adjudication`, `additional_findings_pending_adjudication`, `peak_rss_kb_max`;
  `additional_findings[]`; repair per tool from the oracle labels (`security_fixed`, `preservation_kept`,
  `verified_correct_repair`, `passed_unreviewed_provisional`, `incorrect`, `inconclusive`, `unsupported_oracle`,
  `unavailable_oracle`).
* **`patchwarden.phase61_readiness/1`** (`results/phase6_1/readiness.json`, written by `scripts/phase61_readiness.py`;
  the held-out run re-checks it): `checked_utc`, `ready`, `unmet`, `obligations[]` (`obligation`, `met`, `evidence`,
  `needed`) for `detector_frozen`, `oracles_unchanged`, `blind_projection`, `heldout_inputs`,
  `heldout_projects_buildable`, `heldout_repair_oracles`, `oracle_requirements_reviewed`, `screening_confirmed`,
  `pilot_review_complete`, `slm_arms`.
  Human decisions it reads (none exists yet): `bench/phase6_1/decisions/exclusions.json` (`decided_by`, `cases`:
  case id -> reason; benchmark maintainers), `bench/phase6_1/decisions/slm_arms.json` (`decided_by`,
  `decision: "exclude_slm_arms"`, `reason`; the researcher), `bench/phase6_1/screening/confirmations.json`
  (`findings."<case>:<finding id>".reviews[]` with `evaluator`, `decision`; optional `adjudication`). An unsigned
  decision, or one without a reason, counts for nothing.
* **`patchwarden.phase61_disclosure/1`** (`results/phase6_1/pilot/codemap_cache_disclosure.json`): `issue`,
  `effect_on_detection`, `read_from_cache`, `cache_identity_check` (per case: identical to a fresh build),
  `files` (name, case, bytes, sha256, write time of every removed file), `resolution`, `fixed_after`.

### patchwarden v2 repair pilot additions (see [`PILOT_V2.md`](PILOT_V2.md))

* **`patchwarden.pilot_v2_preregistration/1`** (`bench/pilot_v2/preregistration.json`, written before any run): cases,
  model and options, information given, arms, budget, grader, secondary measures, decision rule, deferred items.
* **`patchwarden.pilot_v2_cases/1`** (`bench/pilot_v2/cases.json`): `revision`, `selection`, `cases[]` (`path`,
  `category`, `tier`, `benchmark_cases`, `contract_sha256`, `exploit_test`, `exploit_test_sha256`,
  `vulnerable_lines`, `pragma`).
* **`patchwarden.pilot_v2_protocol_addendum/1`** (`bench/pilot_v2/protocol_addendum.json`, written before any model run;
  the arm stage refuses to run if the prompts no longer match): `prompts` (`fingerprint`, system text, fix rules,
  fix-pattern hints), `arm_parameters`, `reply_parsing`, `compile_check`, `property_runs` (tool, isolation,
  assertion-failure rule, property validity), `smallest_patch`, `budget_exhausted`, `infrastructure_errors`,
  `outputs`, `disclosed_simplifications`, `exploratory_analyses`, `coding_agent`.
* **`patchwarden.pilot_v2_run/1`** (`results/pilot_v2/runs/<arm>/<case>.json`): `arm`, `case`, `model`,
  `prompts_fingerprint`, `inputs`, `started_utc`, `finished_utc`, `wall_s`, `model_calls`, `prompt_tokens`,
  `output_tokens`, `model_wall_s`, `truncated_replies`, `budget`, `patch_changed_lines`, `patch`, `outcome`
  (`PATCHED`, `NO_COMPILING_PATCH`, `UNSUPPORTED`, `NO_PASSING_PATCH`, `BUDGET_EXHAUSTED`), `calls[]`; controls add
  `attempts[]` (`label`, `seed`, `compiles`, `solc`, `errors`, `changed_lines`) and `submitted`; `patchwarden_v2` adds
  `property` (`attempts[]` with the forge check, `kept`), `suspicious[]`, `rounds[]` (`candidates[]`: `label`, `hint`,
  `stage`, `passed`, `why`, `changed_lines`, `runs`; `reattack`), `submitted`, `submitted_changed_lines`.
  Every model call: `results/pilot_v2/calls/<arm>/<case>/<NN>-<purpose>.json` (`record`: seed, options, timings,
  token counts, `done_reason`, `thinking_chars`; `messages`; `content`; `thinking`).
* **Grades** (`results/pilot_v2/grades/<arm>/<case>.json`, the sb-heists evaluator): `status` (`GRADED`,
  `NOT_COMPILED`, `GRADER_ERROR`, `NO_PATCH`), `repaired`, `exploit_tests`, `exploits_blocked`, `functional_checks`,
  `functional_kept`, `tests[]`, `failed_functional[]`.
* **`patchwarden.pilot_v2_grader_validation/1`** (`results/pilot_v2/grader_validation.json`, written by
  `pilot_v2_run.py validate-grader`): our sGuard+ grades against KTH's published per-contract results on the same 20
  cases (`agreement_sguard_plus`, `kth_totals_on_pilot_cases`, `kth_csv_sha256`, `rows[]`).
* **Model check** (`results/pilot_v2/model_check.json`): `reachable`, `credential` (which kind, never the key),
  `show`, `digest` (`served`, `preregistered`, `same`), `chat` or `error`.
* **Sanity log** (`results/pilot_v2/sanity_originals.log`): the Hardhat run of the 20 cases' tests on the original
  contracts in the grader clone.
* **`patchwarden.pilot_v2_report/1`** (`results/pilot_v2/report.json`): per arm `repaired`, `compiled`, `not_compiled`,
  `no_patch`, `outcomes`, `patch_changed_lines_median`, model calls/tokens/wall time; `per_case`; `decision`
  (`evaluable`, `action`, margins); `contamination` (8-gram overlap with the case's `*_attack.sol`);
  `gate_vs_grader` (exploratory).
* **`patchwarden.pilot_v2_deviations/1`** (`results/pilot_v2/deviations.json`): `deviations[]` (`id`, `found_utc`, `arm`,
  `kind`, `protocol_text`, `what`, `effect`, `controls`, `fix`, `action`, `superseded_outcomes`). Superseded outputs
  keep their original layout under `results/pilot_v2/superseded/<utc>-<arm>-<reason>/` with a `why.json`.
* **`patchwarden.pilot_v2_protocol_addendum_rev3/1`** (`bench/pilot_v2/protocol_addendum_rev3.json`, written before the
  exploratory `patchwarden_v2_rev3` arm ran): `status` (`EXPLORATORY`), `why_exploratory`, `base` (the pre-registered
  addendum and its prompts fingerprint), `prompts` (`fingerprint` of `prompts_rev3.py`), `changes[]` (`id` R1–R3,
  `what`, `addresses`), `unchanged`, `not_done`. Run records of this arm add `revision: 3` and, per property attempt,
  `revert_tolerance` (`checked`, `results`, `intolerant`); gate verdicts may carry a Foundry call trace in `why`.
* **`patchwarden.pilot_v2_hard_preregistration/1`** (`bench/pilot_v2/hard/preregistration.json`, written before any run on
  the hard cases): `cases`, `model`, `arms`, `category_texts`, `prompts_fingerprints` (per arm, including the
  categories' texts), `categories_extra_fingerprint`, `budget_per_case_per_arm`, `grader`, `not_applicable`,
  `analysis_plan` (`primary`, `secondary`, `criterion`, `caveat`). Hard-case records use the pilot's layout under
  `results/pilot_v2_hard/`; revision-4 runs add `fixture` (`facts`, `attempts[]` with `valid` and `notes`, `file`).
  Reports add per arm `submitted`, `wrong_submitted`, `precision`; the hard-case report's `decision` is the
  pre-registered criterion (`repairs_at_least_control_compiler`,
  `fewer_wrong_than_control_compiler_and_at_least_control_direct`, `adds_value`).

### Business-logic benchmark additions (see [`BUSINESS_BENCH.md`](BUSINESS_BENCH.md))

- `patchwarden.project_run/1` (one arm on one project task; `projects/arms.py`): `arm`, `task`, `model`,
  `prompts_fingerprint`, `started_utc`/`finished_utc`, `wall_s`, `model_calls`, `prompt_tokens`, `output_tokens`,
  `truncated_replies`, `budget`, `files_shown`, `editable`, `notes`, `outcome` (`PATCHED`, `NO_BUILDING_PATCH`,
  `NO_PASSING_PATCH`, `UNSUPPORTED`, `BUDGET_EXHAUSTED`), `submitted`, `submitted_changed_lines`, `calls`.
  Controls add `attempts` (`label`, `seed`, `edit_errors`, `builds`, `build_errors`, `oracle`). v2 adds `fixture`,
  `property` (`attempts` with `check`, `revert_tolerance`, `notes`; `kept`; `from_fixture`), `suite_baseline`,
  `rounds` (`candidates` with `stage` = `edits`|`build`|`property`|`suite`|`oracle`|`reattack`|`passed`, `why`,
  `hint`, `changed_lines`, `suite`; `reattack` with `valid`, `breaking`, `confirmed`, `target`).
- `patchwarden.ccb_case/1` (CyberChainBench adapter; `$patchwarden_RECORD_DIR/<agent>/<case>.json`): `agent`, `arm`,
  `setting` (`none`|`replay`), `case_id`, `hints`, `protocol`, `files_given`, `target`, `calibration`
  (`local_build_ok`, `benchmark_compile_ok`, errors, times), `run` (a `project_run` record), `replay_checks`,
  `outcome` (also `NO_SOURCE`, `NO_TARGET`, `TOO_LARGE`, `ORIGINAL_DOES_NOT_COMPILE`, `INFRASTRUCTURE_ERROR`),
  `submitted`, `submission_sha256`, `wall_s`.
- `patchwarden.evmbench_run/1` (EVMbench agent; `logs/patchwarden/run.json`): `arm`, `model`, `hint_level`, `framework`,
  `tool_dir`, `protocol`, `localize` (hint level none), `tasks` (`task`, `files`, `outcome`, `submitted`,
  `changed_files`, `model_calls`, `wall_s`, `infrastructure_errors`), `removed_untracked`, `wall_s`; one
  `task<i>.json` (`project_run`) per task.
- `patchwarden.business_protocol/1` (`bench/business/protocol.json`): model, budgets, fingerprints (prompts, code,
  EVMbench bundle), benchmarks (commits, case and audit lists, ground truth), agents per setting, metrics, analysis
  plan, known asymmetries, deviation policy.
- Score reports (`scripts/business_bench_score.py --out`): per agent `submitted`, `correct`, `precision`,
  `solve_rate`, `abstention` (CyberChainBench) or `submitted_audits`, `audit_precision`, `harm_rate`,
  `vulnerability_score`, `per_vulnerability` (EVMbench), each rate with `k`, `n`, `rate`, `ci95` (Wilson); `paired`
  exact McNemar tests.
- `patchwarden.evmbench_local/1` (`results/business_evmbench_local/<audit>/summary.json`, written by
  `patchwarden.adapters.evmbench_local`): `audit`, `framework`, `hint_level`, `vulnerabilities`, `foundry` (the pinned release),
  `setup` (each Dockerfile step with status), `base` (`configured`, `used`, `substituted`, `ok`, `blob_checks` or
  `gold_file_checks`), `image_untracked_files`, `validation` (`none`, `gold`: score, zero_reason, invariant counts,
  per-vulnerability scores; `units`: per vulnerability `unit` and the exclusion reason), `arms` (per arm `agent_rc`,
  `agent_s`, `submitted`, `diff_bytes`, `grade`, `tasks`, `model`; after a re-grade also `grade_before_regrade`),
  `superseded` (earlier runs of an arm, moved to `superseded/<arm>-<n>/`), `regraded` (reason, earlier validation),
  `status` (`DONE`, `NO_VALID_UNITS`, `BASE_MISMATCH`, `ERROR`), timestamps. Per arm: `<arm>/grade/agent.diff`,
  `invariant.out`, `exploit_<id>.out`, and the agent's `logs/patchwarden/` (run.json, task records, model calls).
- `results/business_evmbench_local/score.json`: `scripts/business_bench_score.py evmbench-local` output (units,
  exclusions, per arm `submitted_audits`, `audit_precision`, `harm_rate`, `vulnerability_score`, `per_unit`; `paired`
  exact McNemar tests).
- `bench/business/deviations.json` (`patchwarden.deviations/1`): every change after the protocol, with what, why, handling
  and fingerprints (D-B1 to D-B13).

