# patchwarden Phase 6.1 — independent oracles and final evaluation readiness

This phase resolves the evaluation-validity and reproducibility issues the Phase 6 pilot exposed. It reports no comparison: the final held-out run has not started, and should not start until the blocking items below are resolved. The Phase 1–5 implementation, the frozen detector (rules hash `f0acc0e40298cddf`), the benchmark labels and membership, and every saved pilot record are unchanged.

## Final readiness

**Readiness verdict: NOT READY for the final held-out run.** The protocol tooling is complete and tested, but the independent evaluation obligations are not. The verdict is not a judgement written by hand: `python scripts/phase61_readiness.py` checks every obligation from the evaluation records and writes `results/phase6_1/readiness.json` (checked 2026-11-07T14:35:28Z). `scripts/phase61_pilot.py --split final_heldout` runs the same gate and refuses to start unless every obligation is met, and even then only with `--confirm-final`. Missing, unsigned or tampered records count as unmet.

| obligation | status | evidence | needed before the held-out run |
| --- | --- | --- | --- |
| `detector_frozen` | met | rules hash `f0acc0e40298cddf`; frozen `f0acc0e40298cddf` | — |
| `oracles_unchanged` | met | 11 oracles, 11 frozen hashes; changed or unfrozen: none | — |
| `blind_projection` | met | 217 blind inputs; leakage check passes | — |
| `heldout_inputs` | **unmet** | 194 held-out cases; without a blind input: fresh_evmbench 40 (23 EVMbench audits are fetched and verified at their pinned commit but have no project-level adapter input; 17 pin no commit); failed re-verification: 0; excluded by a maintainer decision: 0 | materialize and project every held-out case (multi-file projects need a project-level adapter input), or record a benchmark-maintainer exclusion with its reason in bench/phase6_1/decisions/exclusions.json |
| `heldout_projects_buildable` | **unmet** | 64 screened held-out projects; not buildable from pinned sources: fresh_forge 22, fresh_evmbench 17 (FORGE-Curated: imports of dependencies the dataset does not ship; EVMbench: no pinned commit) | pin every missing dependency (or the commit) at the version the project was audited with, so that the project builds from pinned sources, or record a benchmark-maintainer exclusion in bench/phase6_1/decisions/exclusions.json |
| `heldout_repair_oracles` | **unmet** | 0 of 122 repair-eligible held-out cases (76 have an executable or documented starting point) | write, validate and freeze an independent oracle for every repair-eligible held-out case |
| `oracle_requirements_reviewed` | **unmet** | 11 oracles: unreviewed 11 | two independent evaluators review every oracle requirement (oracle.json review block), with an independent adjudicator for disagreements |
| `screening_confirmed` | **unmet** | 0 of 92 candidate in-scope findings confirmed (55 FORGE-Curated, 37 EVMbench) | two independent evaluators confirm each candidate in-scope finding in bench/phase6_1/screening/confirmations.json |
| `pilot_review_complete` | **unmet** | 43 of 43 blinded review items pending two agreeing evaluations | two independent evaluators complete the pilot review forms; merge them with scripts/phase61_adjudication.py status |
| `slm_arms` | **unmet** | experiment NOT EXECUTED (no model was selected: --model is required and patchwarden never picks one (server at http://127.0.0.1:11434: not reachable)) | run the six SLM arms with the researcher's installed model, or have the researcher record in bench/phase6_1/decisions/slm_arms.json that they are left out of the final comparison |

## Task 1 — independent repair oracles (`bench/phase6_1/oracles/`)

Each oracle is written for one case from external justification (SWC entries, the dataset's documentation and exploit tests, the fixtures' documented requirements, CVE records) and the original code. patchwarden findings and tool patches play no part in it. Every repair tool's patch is checked against the same obligations: `oracle.compile`, `oracle.interface`, `oracle.security` (each security test must fail on the original and pass on the patch), `oracle.preservation`, and `oracle.requirement_review`. The outcomes unsupported, unreviewed, inconclusive and incorrect are kept apart. Observed private variables are found by name in each build (Slither's storage layout), so a patch that moves storage is judged on the right slot.

| case | class | requirement | security tests demonstrating / vacuous | preservation baseline | self-checks (fix / original / over-restrictive) |
| --- | --- | --- | --- | --- | --- |
| `p2x-3c9e7696cb` | access_control | Only the current owner may start an ownership transfer; an account that is not the owner can neither become owner nor change the pending owner. | 3 / 0 | 6 | passed_unreviewed / incorrect_repair / incorrect_repair |
| `p2x-4bf49cdbab` | multi_transaction | Each address may claim at most once: a second claim by the same address must not grant points. | 2 / 0 | 2 | passed_unreviewed / incorrect_repair / incorrect_repair |
| `p2x-8d2fdb5677` | state_transition | The escrow moves Created -> Funded -> Released or Refunded; Released and Refunded are terminal, so refund() is only possible from Funded and pays the … | 3 / 0 | 6 | passed_unreviewed / incorrect_repair / incorrect_repair |
| `p2x-9fe31be514` | arithmetic | add(x) never decreases total: a successful add(x) increases total by exactly x, and an addition whose result does not fit in uint256 must revert. | 2 / 0 | 4 | passed_unreviewed / incorrect_repair / incorrect_repair |
| `p2x-b95a034dfc` | accounting | An account's balance can only be spent by that account: no caller may withdraw another account's credited ether. | 2 / 0 | 5 | passed_unreviewed / incorrect_repair / incorrect_repair |
| `sbh-00c938451f` | unchecked_low_level_calls | callAddress(a) must not complete successfully when the low-level call to a fails: the failure is propagated (the call reverts). | 1 / 0 | 2 | passed_unreviewed / incorrect_repair / incorrect_repair |
| `sbh-18c0257da0` | arithmetic | add(value) must not let sellerBalance wrap around: a successful add increases sellerBalance by exactly value; an addition that does not fit must … | 2 / 0 | 2 | passed_unreviewed / incorrect_repair / incorrect_repair |
| `sbh-2919a2f1b2` | arithmetic | transfer(to, v) conserves tokens: a successful transfer debits the sender by exactly v and credits the recipient by exactly v; a credit that does not … | 2 / 0 | 4 | passed_unreviewed / incorrect_repair / incorrect_repair |
| `sbh-63c4287850` | arithmetic | batchTransfer(receivers, v) debits the sender by exactly receivers.length x v and creates no tokens; a product that does not fit must revert. | 2 / 0 | 6 | passed_unreviewed / incorrect_repair / incorrect_repair |
| `sbh-65e595ee2c` | reentrancy | Collect never pays an account more than its recorded balance, under any re-entrant call sequence; other accounts' deposits stay in the bank. | 2 / 0 | 4 | passed_unreviewed / incorrect_repair / incorrect_repair |
| `sbh-8b477a5b38` | unchecked_low_level_calls | A payment to the whale whose low-level call fails must not be recorded as donated: totalDonated counts only amounts actually transferred (the failure … | 2 / 0 | 4 | passed_unreviewed / incorrect_repair / incorrect_repair |

Frozen 2026-11-07T11:48:07Z (`bench/phase6_1/oracles/FREEZE.json`): 11 oracle hashes. Every patch evaluation re-checks the hash and refuses a changed oracle. `bench/phase6_1/oracles/CHANGELOG.json` records the one refinement, made from the authors' own self-check controls before any tool's patch was evaluated.

Oracle coverage of repair-eligible cases (`results/phase6_1/oracles/coverage.json`):

| split | repair-eligible | materialized | with an independent oracle |
| --- | --- | --- | --- |
| development | 24 | 24 | 9 |
| calibration | 20 | 20 | 2 |
| final_heldout | 122 | 122 | 0 |

Starting points for the held-out oracles still to be written (evaluation side only; no oracle is derived from a tool's output). A dataset exploit test or a documented seeded fault gives the security test a concrete, externally justified scenario; the other cases need an oracle written from the vulnerability description and the code alone:

| subset | dataset | with a starting point | without |
| --- | --- | --- | --- |
| fresh_sbh | sb-heists | 53 | 38 |
| p31_evaluated_once | heldout31 | 14 | 0 |
| p31_evaluated_once | sb-heists | 9 | 8 |
| total | | 76 | 46 |

## Task 2 — screening of FORGE-Curated and EVMbench (`bench/phase6_1/screening/`)

| subset | projects | sources reconstructible (source level) | projects with candidate in-scope findings | findings / candidate in-scope | evaluable now (detection / repair) |
| --- | --- | --- | --- | --- | --- |
| fresh_forge | 24 | 2 | 21 | 322 / 55 | 0 / 0 |
| fresh_evmbench | 40 | 23 | 19 | 117 / 37 | 0 / 0 |

The Phase 3.1 subset (`p31_evaluated_once`) is kept apart from this screening: single-file cases labelled and screened in Phase 3.1; kept separate from the fresh subsets in every report.

Finding categories (automated mapping from the CWE tree and titles):

* fresh_forge: other 83, accounting 71, access_control 40, state_transition 27, arithmetic 17, signature_replay 15, price_oracle_manipulation 15, denial_of_service 14, input_validation 14, unchecked_low_level_calls 12, front_running 8, reentrancy 6
* fresh_evmbench: other 63, accounting 25, access_control 7, signature_replay 6, price_oracle_manipulation 4, front_running 3, reentrancy 3, arithmetic 3, state_transition 2, denial_of_service 1

Unsupported project features (non-test sources; EVMbench: the affected files plus tree-path hints):

* fresh_forge: upgradeable_proxy 11, inline_assembly 11, signatures 8, erc4626_vault 4, cross_chain_messaging 1, create2_factories 1, external_protocol_interfaces 1, no_single_compiler_version 1, delegatecall 1
* fresh_evmbench: external_protocol_interfaces (tree hint) 13, upgradeable_proxy (tree hint) 11, upgradeable_proxy 6, inline_assembly 4, signatures 3, erc4626_vault 2, external_protocol_interfaces 1, cross_chain_messaging (tree hint) 1

FORGE-Curated: the sources of all 24 projects reproduce exactly from the pinned revision, but 22 have imports that do not resolve inside the shipped tree (dependencies that FORGE-Curated does not include), so they are not source-level reconstructible without fetching dependencies at pinned versions. Per project (files, unresolved imports, candidate findings, features):

* `frg-0add96fc8b`: 16 files, 18 of 47 imports unresolved, compiler 0.8.38, 1 candidate in-scope finding(s), features: inline_assembly, upgradeable_proxy
* `frg-0e3cc73eb3`: 3 files, 2 of 3 imports unresolved, compiler 0.8.38, 0 candidate in-scope finding(s), features: inline_assembly, signatures
* `frg-0f8a41b83b`: 1 files, 5 of 5 imports unresolved, compiler 0.8.38, 2 candidate in-scope finding(s), features: signatures, upgradeable_proxy
* `frg-11c8fc9559`: 19 files, 34 of 67 imports unresolved, compiler 0.8.15, 2 candidate in-scope finding(s), features: upgradeable_proxy
* `frg-1891d464d2`: 5 files, 17 of 21 imports unresolved, compiler 0.8.23, 2 candidate in-scope finding(s), features: erc4626_vault, signatures
* `frg-243d60ed53`: 15 files, 33 of 41 imports unresolved, compiler 0.8.38, 1 candidate in-scope finding(s), features: inline_assembly, upgradeable_proxy
* `frg-24ec0bbb96`: 21 files, 21 of 58 imports unresolved, compiler 0.8.38, 5 candidate in-scope finding(s), features: upgradeable_proxy
* `frg-31ca5e7c70`: 17 files, 28 of 40 imports unresolved, compiler 0.8.24, 0 candidate in-scope finding(s), features: upgradeable_proxy
* `frg-465ef8ec92`: 19 files, 61 of 73 imports unresolved, compiler 0.8.28, 6 candidate in-scope finding(s), features: cross_chain_messaging, erc4626_vault, inline_assembly, signatures, upgradeable_proxy
* `frg-493163563f`: 8 files, 16 of 26 imports unresolved, compiler 0.8.38, 1 candidate in-scope finding(s), features: none
* `frg-5ad9472252`: 9 files, 11 of 20 imports unresolved, compiler 0.8.38, 1 candidate in-scope finding(s), features: inline_assembly, signatures
* `frg-641e5afe3a`: 15 files, 64 of 82 imports unresolved, compiler 0.8.38, 3 candidate in-scope finding(s), features: erc4626_vault, upgradeable_proxy
* `frg-826e5c390e`: 18 files, 0 of 26 imports unresolved, compiler 0.8.24, 1 candidate in-scope finding(s), features: erc4626_vault, inline_assembly
* `frg-9632bcaccd`: 14 files, 36 of 49 imports unresolved, compiler 0.8.26, 2 candidate in-scope finding(s), features: inline_assembly, signatures
* `frg-a4b870279a`: 2 files, 5 of 6 imports unresolved, compiler 0.8.38, 0 candidate in-scope finding(s), features: none
* `frg-a7ac2ee969`: 1 files, 0 of 0 imports unresolved, compiler 0.6.6, 2 candidate in-scope finding(s), features: inline_assembly
* `frg-aa5e185aca`: 21 files, 108 of 145 imports unresolved, compiler 0.8.15, 1 candidate in-scope finding(s), features: inline_assembly, upgradeable_proxy
* `frg-afe92e7541`: 17 files, 10 of 31 imports unresolved, compiler 0.8.38, 1 candidate in-scope finding(s), features: create2_factories, inline_assembly, signatures
* `frg-c1a2c9b9ab`: 15 files, 35 of 56 imports unresolved, compiler 0.8.29, 14 candidate in-scope finding(s), features: none
* `frg-cdacc758a9`: 21 files, 51 of 85 imports unresolved, compiler 0.8.38, 1 candidate in-scope finding(s), features: external_protocol_interfaces, upgradeable_proxy
* `frg-d50eb068c8`: 8 files, 10 of 16 imports unresolved, compiler None, 1 candidate in-scope finding(s), features: no_single_compiler_version
* `frg-e36c4f86d7`: 13 files, 19 of 35 imports unresolved, compiler 0.8.38, 1 candidate in-scope finding(s), features: delegatecall, inline_assembly, upgradeable_proxy
* `frg-eca3aa426b`: 23 files, 161 of 195 imports unresolved, compiler 0.8.38, 6 candidate in-scope finding(s), features: none
* `frg-ffeed54496`: 4 files, 5 of 8 imports unresolved, compiler 0.8.30, 1 candidate in-scope finding(s), features: signatures

EVMbench: 23 audits are fetched and verified at their pinned commit; 17 cannot be reconstructed from the frozen record because it pins no commit: `evm-2024-01-canto`, `evm-2024-01-init-capital-invitational`, `evm-2024-02-althea-liquid-infrastructure`, `evm-2024-03-abracadabra-money`, `evm-2024-03-canto`, `evm-2024-03-coinbase`, `evm-2024-03-gitcoin`, `evm-2024-03-neobase`, `evm-2024-05-arbitrum-foundation`, `evm-2024-05-loop`, `evm-2024-05-munchables`, `evm-2024-06-thorchain`, `evm-2024-06-vultisig`, `evm-2024-07-munchables`, `evm-2025-01-next-generation`, `evm-2025-02-thorwallet`, `evm-2025-10-sequence`. Every audit supplies one harness test per vulnerability with its expected outcome, and a list of known-failing project tests (102 in total), the basis for its legitimate-behaviour expectations.

## Task 3 — reproducible source materialization (`scripts/phase61_materialize.py`)

Every input is rebuilt from its pinned origin and checked against the frozen records before anything is written or run:

* dataset files are read from git objects at the pinned commit, never from a working tree;
* authored files are read from the repository and checked against `original.json`;
* FORGE-Curated projects are checked file by file;
* EVMbench audits are checked by commit and tree id.

It fails closed on a missing repository, file or commit, a different revision, or a hash mismatch. The record is `bench/phase6_1/materialization.v1.json`; the frozen benchmark is only read.

| outcome | kind | cases |
| --- | --- | --- |
| FAILED | — | 17 |
| VERIFIED | project | 24 |
| VERIFIED | remote_repository | 23 |
| VERIFIED | single_file | 193 |

Failures (fail closed, nothing written): no pinned repository and commit (17)

Re-check of every input on disk (`--verify-only`, 2026-11-07T12:42:07Z, `results/phase6_1/materialization_verify.log`): re-verified 217 / 217 materialized inputs on disk against their recorded hashes; not checked: remote repository (not kept on disk; re-fetched and re-verified with --allow-network) (23); not materialized (17).

## Task 4 — strictly blind detector inputs

* `bench/phase6_1/detector_inputs.v1.json`: 217 inputs, sha256 `e2c86120ecea626b…`; fields blind_id, kind, files, entry_file, compiler, contract_candidates only;
* `bench/phase6_1/evaluation_index.v1.json`: 257 cases with the input id, split, subset, dataset, revision group and repair eligibility (evaluation side only);
* residual leakage, reported rather than hidden: 42 inputs carry label-suggestive identifiers or file names in their own code (e.g. a dataset contract named `IntegerOverflowBenign1`). The frozen sources are unchanged, so every tool reads the same names.

Adapters receive an immutable `BlindInput` (frozen, `__slots__`) built from the projection after the files are re-hashed. patchwarden runs on the blind task directory, whose replay original is the sanitized input itself. `tests/unit/test_phase61_blind.py` audits every file each real detection adapter opens; nothing outside the input and its working directory may be touched.

## Task 5 — blinded two-evaluator review, and Task 6 — real Ollama experiment

Package `results/phase6_1/adjudication/package/`: 43 items for 2 independent evaluators (tool identity and automated verdicts withheld; item order differs per evaluator); the key is `results/phase6_1/adjudication/key.json`.

| item kind | items | status |
| --- | --- | --- |
| oracle_requirement | 11 | insufficient_reviews 11 |
| root_cause_match | 9 | insufficient_reviews 9 |
| ambiguous_finding | 1 | insufficient_reviews 1 |
| apparent_false_positive | 12 | insufficient_reviews 12 |
| repair_security | 5 | insufficient_reviews 5 |
| repair_preservation | 5 | insufficient_reviews 5 |

No evaluator took part in this build, so every item is `insufficient_reviews` and no human decision is reported. Apparent false positives and additional findings stay pending: none is labelled false because the benchmark does not list it.

**Task 6, real Ollama experiment: NOT EXECUTED.** No model was selected: --model is required and patchwarden never picks one (server at http://127.0.0.1:11434: not reachable) (checked 2026-11-07T14:23:29Z). The six arms (`patchwarden_none`/`static`/`counterexample`/`combined`, `ollama_direct`, `ollama_compiler_tests`) are recorded NOT_EXECUTED in the pilot; no scripted patch stands in for model output.

## Task 7 — pilot rerun under the corrected protocol (`results/phase6_1/pilot/`)

Every run: one at a time, CPUs 0,1, address-space limit 8 GiB, Docker `--cpus 2 --cpuset-cpus 0,1 --memory 8g --memory-swap 8g`, budget 240.0 s, inputs hash-verified before the run.

| tool | convention | TP | FP | FN | TN | UNKNOWN | UNSUPPORTED | coverage | apparent FP pending | additional findings pending | median wall | peak RSS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `patchwarden` | conventional | 3 | 0 | 4 | 5 | 1 | 3 | 0.75 | 0 | 1 | 82.52 s | 1130 MB |
| `patchwarden` | strict | 3 | 0 | 2 | 2 | 6 | 3 | 0.44 |  |  | 82.52 s | 1130 MB |
| `ityfuzz` | conventional | 0 | 0 | 1 | 5 | 0 | 10 | 0.38 | 0 | 0 | 240.22 s | 49 MB |
| `ityfuzz` | strict | 0 | 0 | 1 | 0 | 5 | 10 | 0.06 |  |  | 240.22 s | 49 MB |
| `ityfuzz_all` | conventional | 0 | 2 | 5 | 3 | 1 | 5 | 0.62 | 2 | 1 | 240.21 s | 60 MB |
| `ityfuzz_all` | strict | 0 | 2 | 5 | 0 | 4 | 5 | 0.44 |  |  | 240.21 s | 60 MB |
| `slither` | conventional | 3 | 0 | 1 | 5 | 0 | 7 | 0.56 | 0 | 5 | 0.5 s | 48 MB |
| `slither` | strict | 3 | 0 | 1 | 0 | 5 | 7 | 0.25 |  |  | 0.5 s | 48 MB |
| `symgpt` | conventional | 0 | 0 | 0 | 0 | 1 | 15 | 0.00 | 0 | 3 | 1.51 s | 198 MB |
| `symgpt` | strict | 0 | 0 | 0 | 0 | 1 | 15 | 0.00 |  |  | 1.51 s | 198 MB |

Conventional cells with apparent false positives held back until adjudicated (`conventional_fp_pending`):

* `patchwarden`: 3/0/4/5/1/3 (precision 1.00)
* `ityfuzz`: 0/0/1/5/0/10 (precision —)
* `ityfuzz_all`: 0/0/5/3/3/5 (precision —)
* `slither`: 3/0/1/5/0/7 (precision 1.00)
* `symgpt`: 0/0/0/0/1/15 (precision —)

| pair (common supported subset) | cases | patchwarden conventional | baseline conventional |
| --- | --- | --- | --- |
| patchwarden vs ityfuzz | 6 | 1/0/0/5/0/0 | 0/0/1/5/0/0 |
| patchwarden vs ityfuzz_all | 10 | 3/0/2/5/0/0 | 0/2/5/3/0/0 |
| patchwarden vs slither | 6 | 1/0/0/5/0/0 | 0/0/1/5/0/0 |
| patchwarden vs symgpt | 1 | 1/0/0/0/0/0 | 0/0/0/0/1/0 |

Per case (conventional / strict):

| case | `patchwarden` | `ityfuzz` | `ityfuzz_all` | `slither` | `symgpt` |
| --- | --- | --- | --- | --- | --- |
| `p2x-3c9e7696cb` | TP / TP | FN / FN | FN / FN | FN / FN | UNSUPPORTED / UNSUPPORTED |
| `p2x-98adc37b06` | TN / UNKNOWN | TN / UNKNOWN | TN / UNKNOWN | TN / UNKNOWN | UNSUPPORTED / UNSUPPORTED |
| `p2x-b95a034dfc` | UNKNOWN / UNKNOWN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `p2x-24630fd60e` | TN / UNKNOWN | TN / UNKNOWN | FP / FP | TN / UNKNOWN | UNSUPPORTED / UNSUPPORTED |
| `p2x-9fe31be514` | TP / TP | UNSUPPORTED / UNSUPPORTED | FN / FN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `p2x-18cc5d569a` | TN / TN | TN / UNKNOWN | TN / UNKNOWN | TN / UNKNOWN | UNSUPPORTED / UNSUPPORTED |
| `p2x-4bf49cdbab` | FN / UNKNOWN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `p2x-8d2fdb5677` | FN / UNKNOWN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `p2x-cde0fb0dec` | TN / TN | TN / UNKNOWN | TN / UNKNOWN | TN / UNKNOWN | UNSUPPORTED / UNSUPPORTED |
| `sbh-2919a2f1b2` | FN / FN | UNSUPPORTED / UNSUPPORTED | FN / FN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `sbh-63c4287850` | FN / FN | UNSUPPORTED / UNSUPPORTED | FN / FN | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED |
| `sbh-65e595ee2c` | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNKNOWN / UNKNOWN | TP / TP | UNSUPPORTED / UNSUPPORTED |
| `sbh-8b477a5b38` | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | TP / TP | UNSUPPORTED / UNSUPPORTED |
| `bx-69b7ed3b71` | TN / UNKNOWN | TN / UNKNOWN | FP / FP | TN / UNKNOWN | UNSUPPORTED / UNSUPPORTED |
| `sbh-18c0257da0` | TP / TP | UNSUPPORTED / UNSUPPORTED | FN / FN | UNSUPPORTED / UNSUPPORTED | UNKNOWN / UNKNOWN |
| `sbh-00c938451f` | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | UNSUPPORTED / UNSUPPORTED | TP / TP | UNSUPPORTED / UNSUPPORTED |

Tool failures and time limits: `patchwarden`/`bx-69b7ed3b71` time_limited; `patchwarden`/`p2x-24630fd60e` time_limited; `patchwarden`/`p2x-b95a034dfc` time_limited; `patchwarden`/`sbh-65e595ee2c` time_limited; `patchwarden`/`sbh-8b477a5b38` time_limited; `ityfuzz`/`sbh-65e595ee2c` error; `ityfuzz_all`/`sbh-65e595ee2c` error; `symgpt`/`sbh-18c0257da0` error
NOT_EXECUTED detection tools: `propertygpt`: the repository releases benchmark contracts, properties and results only; no tool source code; `smartinv`: A100-class GPU (authors), OPENAI_API_KEY, VeriSol on a specific Linux kernel, hard-coded paths; no Docker image

Repair (every patch judged by the frozen independent oracle; the same obligations for every tool):

| tool | cases | tool outcomes | patches | compiles | security fixed | preservation kept | verified correct | passed, unreviewed (provisional) | incorrect | inconclusive | oracle unsupported / unavailable | verification time | median patch lines |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `sguard` | 11 | NO_PATCH 4, OUT_OF_SCOPE 6, PATCHED 1 | 1 | 1 | 1 | 1 | 0 | 1 | 0 | 0 | 0 / 0 | 2.7 s | 41 |
| `sguard_plus` | 11 | ERROR 2, NO_PATCH 1, OUT_OF_SCOPE 4, PATCHED 4 | 4 | 4 | 4 | 4 | 0 | 4 | 0 | 0 | 0 / 0 | 10.7 s | 40 |

| tool | case | tool outcome | oracle label | compile | interface | security | preservation |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `sguard` | `p2x-3c9e7696cb` | OUT_OF_SCOPE | — | — | — | — | — |
| `sguard` | `p2x-4bf49cdbab` | OUT_OF_SCOPE | — | — | — | — | — |
| `sguard` | `p2x-8d2fdb5677` | OUT_OF_SCOPE | — | — | — | — | — |
| `sguard` | `p2x-9fe31be514` | NO_PATCH | — | — | — | — | — |
| `sguard` | `p2x-b95a034dfc` | OUT_OF_SCOPE | — | — | — | — | — |
| `sguard` | `sbh-00c938451f` | OUT_OF_SCOPE | — | — | — | — | — |
| `sguard` | `sbh-18c0257da0` | NO_PATCH | — | — | — | — | — |
| `sguard` | `sbh-2919a2f1b2` | NO_PATCH | — | — | — | — | — |
| `sguard` | `sbh-63c4287850` | NO_PATCH | — | — | — | — | — |
| `sguard` | `sbh-65e595ee2c` | PATCHED | oracle_passed_unreviewed | PASS | PASS | PASS | PASS |
| `sguard` | `sbh-8b477a5b38` | OUT_OF_SCOPE | — | — | — | — | — |
| `sguard_plus` | `p2x-3c9e7696cb` | OUT_OF_SCOPE | — | — | — | — | — |
| `sguard_plus` | `p2x-4bf49cdbab` | OUT_OF_SCOPE | — | — | — | — | — |
| `sguard_plus` | `p2x-8d2fdb5677` | OUT_OF_SCOPE | — | — | — | — | — |
| `sguard_plus` | `p2x-9fe31be514` | PATCHED | oracle_passed_unreviewed | PASS | PASS | PASS | PASS |
| `sguard_plus` | `p2x-b95a034dfc` | OUT_OF_SCOPE | — | — | — | — | — |
| `sguard_plus` | `sbh-00c938451f` | PATCHED | oracle_passed_unreviewed | PASS | PASS | PASS | PASS |
| `sguard_plus` | `sbh-18c0257da0` | NO_PATCH | — | — | — | — | — |
| `sguard_plus` | `sbh-2919a2f1b2` | PATCHED | oracle_passed_unreviewed | PASS | PASS | PASS | PASS |
| `sguard_plus` | `sbh-63c4287850` | ERROR | — | — | — | — | — |
| `sguard_plus` | `sbh-65e595ee2c` | PATCHED | oracle_passed_unreviewed | PASS | PASS | PASS | PASS |
| `sguard_plus` | `sbh-8b477a5b38` | ERROR | — | — | — | — | — |

NOT_EXECUTED repair tools: `acfix`: no public implementation was found; `patchwarden_combined`: no model selected: the researcher must name an installed model (--model); `patchwarden_counterexample`: no model selected: the researcher must name an installed model (--model); `patchwarden_none`: no model selected: the researcher must name an installed model (--model); `patchwarden_static`: no model selected: the researcher must name an installed model (--model); `contracttinker`: needs the OpenAI API (no key is configured; a cloud LLM is outside this study's local-SLM setting); `definery`: needs an author-written correctness property, violating trace and driver contract per task; none exist for the benchmark tasks; `ollama_compiler_tests`: no model selected: the researcher must name an installed model (--model); `ollama_direct`: no model selected: the researcher must name an installed model (--model); `smartfix`: the SmartFix Docker image is not built: it compiles Z3 from source and installs ~50 solc versions, beyond this session's disk allowance

Comparison with the Phase 6 pilot (unchanged in `results/phase6/pilot/`), conventional complete eligible TP/FP/FN/TN/UNKNOWN/UNSUPPORTED:

* `patchwarden`: Phase 6 3/0/4/5/1/3; Phase 6.1 3/0/4/5/1/3
* `ityfuzz`: Phase 6 —; Phase 6.1 0/0/1/5/0/10
* `ityfuzz_all`: Phase 6 0/2/5/3/1/5; Phase 6.1 0/2/5/3/1/5
* `slither`: Phase 6 3/0/1/5/0/7; Phase 6.1 3/0/1/5/0/7
* `symgpt`: Phase 6 0/0/0/0/1/15; Phase 6.1 0/0/0/0/1/15

Reproducibility on the reconstructed blind inputs: per case, the run status and the number of claimed findings against the Phase 6 pilot, which ran on the dataset task directories:

| tool | cases in both pilots | same status and claim count | differing |
| --- | --- | --- | --- |
| `patchwarden` | 16 | 16 | none |
| `ityfuzz_all` | 16 | 16 | none |
| `propertygpt` | 16 | 16 | none |
| `slither` | 16 | 16 | none |
| `smartinv` | 16 | 16 | none |
| `symgpt` | 16 | 16 | none |

Repair tool outcomes per case against the Phase 6 pilot (PATCHED, NO_PATCH, ERROR, OUT_OF_SCOPE or NOT_EXECUTED): `acfix` 11/11; `patchwarden_combined` 11/11; `patchwarden_counterexample` 11/11; `patchwarden_none` 11/11; `patchwarden_static` 11/11; `contracttinker` 11/11; `definery` 11/11; `ollama_compiler_tests` 11/11; `ollama_direct` 11/11; `sguard` 11/11; `sguard_plus` 11/11; `smartfix` 11/11. What changed is the verdict on each patch: the frozen independent oracle replaces the Phase 6 verification, which depended on patchwarden's own findings.

| patch (tool, case) | Phase 6 verdict | Phase 6.1 oracle verdict |
| --- | --- | --- |
| `sguard`, `sbh-65e595ee2c` | not verified: patchwarden claimed no violation in the named function(s): no requirement to verify against | oracle_passed_unreviewed |
| `sguard_plus`, `p2x-9fe31be514` | inconclusive_repair | oracle_passed_unreviewed |
| `sguard_plus`, `sbh-00c938451f` | not verified: patchwarden claimed no violation in the named function(s): no requirement to verify against | oracle_passed_unreviewed |
| `sguard_plus`, `sbh-2919a2f1b2` | not verified: patchwarden claimed no violation in the named function(s): no requirement to verify against | oracle_passed_unreviewed |
| `sguard_plus`, `sbh-65e595ee2c` | not verified: patchwarden claimed no violation in the named function(s): no requirement to verify against | oracle_passed_unreviewed |

Disclosure (`results/phase6_1/pilot/codemap_cache_disclosure.json`): the patchwarden detection adapter passed an absolute task id to the code-map builder with a cache directory, so the cache path resolved beside the blind input directories (data/materialized/phase6_1/<blind_id>.json) instead of inside the run's work directory. Effect on detection: none: the code map is built after discovery finishes, from the blind view only, and is used to map findings to functions; the files lie outside every blind task directory, so the per-run hash and file-set checks of the inputs were unaffected. Two reruns read a cache file left by their interrupted first attempt; both files are identical to a fresh build (`p2x-3c9e7696cb` identical, `p2x-98adc37b06` identical). 16 files were recorded with their hashes and removed, and the adapter was fixed after the patchwarden stage; a regression test fails on the old code and passes on the fix.

## Tests

* Full suite (`results/phase6_1/pytest_full_run.log`): 564 passed, 1 skipped (15 parts), no failure. Skipped: tests/integration/test_phase4_repair.py:90: no real Ollama server/model configured (set patchwarden_OLLAMA_TEST_MODEL to an installed model, and patchwarden_OLLAMA_URL if not local): the real-model integration is UNTESTED in this run.
* Unit suite re-run on the final code (`results/phase6_1/pytest_unit_final.log`): 506 passed. The full run's unit part predates the last edit to the readiness gate (the `heldout_projects_buildable` obligation) and its tests.
* No file under `results/` or `bench/` was changed by the test run: 162578 files hashed before and after it (`results/phase6_1/test_run_integrity.json`); the only differences are files written on purpose (`results/phase6_1/readiness.json`, `results/phase6_1/pytest_unit_final.log`).
* Phase 6.1 unit tests alone (`results/phase6_1/pytest_phase61_unit.log`): 52 passed; Phase 6.1 real-tool integration tests (`tests/integration/test_phase61_oracle.py`): in the full run.

## Exact next steps before the final held-out run

1. Two independent evaluators complete `results/phase6_1/adjudication/package/forms/evaluator_{1,2}.json`. Merge them with `python scripts/phase61_adjudication.py status --forms <dir> [--adjudications <file>]`. Record the oracle-requirement decisions in each `oracle.json` `review` block, then re-freeze (`python scripts/phase61_oracles.py validate && python scripts/phase61_oracles.py freeze`).
2. Write, validate and freeze independent oracles for every repair-eligible held-out case (`bench/phase6_1/oracles/<case>/`, same format and self-checks). Use the EVMbench harness tests and the sb-heists exploit tests as the executable starting points.
3. Two evaluators confirm each candidate in-scope finding in `bench/phase6_1/screening/confirmations.json`. Pin the missing dependencies, or the commit, of every held-out project, so that it builds from pinned sources, and add project-level adapter inputs (target contract, constructor setup) for the multi-file projects. Alternatively, a benchmark maintainer records an exclusion with its reason in `bench/phase6_1/decisions/exclusions.json` before the run (e.g. the audits without a commit).
4. With the researcher's installed model (or a signed researcher decision in `bench/phase6_1/decisions/slm_arms.json` that leaves the SLM arms out): `python scripts/phase6_ollama_experiment.py --model MODEL --output results/phase6_1/ollama`, then `python scripts/phase61_pilot.py repair --model MODEL --force --tools ollama_direct,ollama_compiler_tests,patchwarden_none,patchwarden_static,patchwarden_counterexample,patchwarden_combined`.
5. Only when `python scripts/phase61_readiness.py` reports READY, run the held-out split once, sequentially and under the same constraints: `python scripts/phase61_pilot.py detect --split final_heldout --confirm-final`, then `repair` and `score` with the same options. The results go to `results/phase6_1/final_heldout/`; every stage re-runs the gate and refuses while any obligation is unmet.

## Limitations

* **No comparison result.** The pilot is a protocol test on 16 development and calibration cases; patchwarden was
  built on the development split, so the pilot favours it by construction. No claim of superiority, equivalence or
  zero-day discovery is made.
* **Oracles are authored, not yet independent.** The oracles were written by the patchwarden maintainers from external
  references and the original code, never from patchwarden findings or any patch, and frozen before patch evaluation. Their
  requirements still need two independent reviews; until then every oracle verdict is provisional
  (`oracle_passed_unreviewed`) and none is a verified correct repair. The tests are bounded evidence (concrete
  scenarios and fixed-seed fuzzing), not proofs.
* **Held-out repair evaluation needs oracles that do not exist yet** (0 of 122 repair-eligible held-out cases).
* **Screening is automated.** Category mappings, candidate flags and feature scans are heuristic. Most FORGE-Curated
  projects need dependencies the dataset does not ship. The EVMbench feature scan covers only the affected files and
  path hints. 17 EVMbench audits pin no commit.
* **Residual leakage through identifiers.** Some frozen sources name their contracts after their label; the blind
  projection cannot remove that without changing the code.
* **Review blinding is by construction, not perfect.** Review items withhold the tool and every automated verdict, and
  the review copy of a patch replaces identifiers that name a tool (sGuard's `contract sGuard` helper) by a neutral
  name; the stored patch is unchanged and the key records the replacement. A reviewer who knows a tool may still
  recognise its patch style or the kind of finding it reports (for example an ERC-compliance rule).
* **Run interruptions, disclosed.** A disk-full event, caused by an unbounded EVMbench source checkout during screening,
  interrupted the first pilot attempt. Two patchwarden records written then are kept under `superseded/`. One of them
  failed because blind inputs had no `original.json` for patchwarden's replay confirmation. Blind inputs now carry their
  own sanitized source as the original. The screening now fetches only the affected files. The patchwarden reruns of those
  two cases came from a separately launched detection command (same per-run constraints, nothing else running); it
  was stopped before the main rerun resumed, and its interrupted third case wrote no record. Later, a container
  restart interrupted one ItyFuzz run (all-oracles configuration, `sbh-18c0257da0`); it wrote no record and was re-run
  from the start.
* **Repair stage re-run, disclosed.** In the first repair stage, each executed repair record stored the blind input
  id as its case id, because the tool's own result (which knows only the blind id) was merged over the record. The
  scorer therefore listed those rows under blind ids. No tool run, patch or oracle verdict was affected. The merge now
  keeps the record's identity (the tool's id is kept as `tool_case_ref`). The first stage's files are kept unchanged
  under `results/phase6_1/pilot/superseded/repair_case_id_field/`, and the repair stage was re-run and re-scored with
  identical outcomes. A regression test checks the identity of every saved record.
* **Shared machine, disclosed.** Tool runs never overlapped one another and were pinned to CPUs 0–1 under the same
  address-space and Docker limits. Non-tool work (the screening rerun, the EVMbench source fetch, unit and
  integration tests, a code-map identity check) ran at times on CPUs 2–3, sharing memory bandwidth and disk
  (`results/phase6_1/pilot/run.log` gives the windows). The patchwarden runs that overlapped it have the same status and
  claim counts as in the Phase 6 pilot.
* **Code-map cache beside the blind inputs, disclosed.** The patchwarden adapter wrote its evaluation code maps (derived
  from the blind sources, after discovery) beside the blind input directories instead of inside its work directory.
  It had no effect on detection. The files were recorded with their hashes and removed, the adapter was fixed after
  the patchwarden stage, and a regression test covers it.
* **No real SLM result.** Ollama is unavailable; Task 6 is NOT EXECUTED.
