# patchwarden Phase 1.1 — Verification Correctness Hardening

> **Note (Phase 2):** requirement provenance was revised. A user-supplied property is no longer
> established automatically; it needs explicit validation evidence, and the finding classes were
> renamed accordingly. See [`PHASE2.md`](PHASE2.md) §2. The rest of this document describes
> Phase 1.1 as delivered.

Phase 1.1 hardens the Phase 1 pipeline so that it cannot report success labels (`PROVED_BOUNDED`,
`CONFIRMED`, Anvil `reproduced`, security finding) without the evidence that each label claims.
The architecture is unchanged (Slither facts → property → Halmos harness → classification →
Foundry/Anvil replay). Phase 1.1 adds no LLM inference, patch generation or baseline comparison.

Scope of execution: replays run only in a local sandboxed Foundry test EVM and on a local Anvil
node. The adversary model is EOA-only. Issues that depend on `tx.origin` or on contract-mediated
calls (re-entrancy) stay out-of-scope hypotheses and are never reported as safe.

How "Phase 1 behaviour" was established below: the Phase 1 sources were taken from
`patchwarden-phase1.zip`. Its classifier and aggregation were run on the same inputs as the new code,
and its full pipeline was run on the new two-transaction example. Line numbers refer to the
Phase 1 files.

---

## 1. Summary

| # | Issue | Phase 1 behaviour (verified) | Phase 1.1 fix | Regression tests |
|---|---|---|---|---|
| 1 | Multi-transaction witnesses | Witness extraction produced exactly **one** step (`steps=[step]`). Foundry and Anvil replayed `witness["steps"][0]` only. All steps ran in one block (env pinned once in `setUp`). Per-function plans only repeated a single function. At depth 2 on the example, every harness failed to compile (`aArg0` redeclared): UNKNOWN, no witness. | Sequences of 1..d entry points are enumerated, one fixed-sequence harness each. Every step has its own caller/value/argument inputs and its own block. `patchwarden.witness/2` keeps all steps in order. Foundry and Anvil execute every step in its recorded block. Witnesses are checked against the rebuilt plan. | `tests/unit/test_witness.py`, `tests/unit/test_harness_gen.py`, `tests/integration/test_phase11_e2e.py` (depth 1/2, witness, replay, determinism, single-tx negative) |
| 2 | Symbolic classification | `PROVED_BOUNDED` for: timeout after a PASS, abnormal exit codes, global `setUp()` loop-bound, code-less `--width`/`--depth` warnings, internal errors, Python tracebacks, unrecognized warnings, unmodeled external code, uncontrolled environment inputs. Aggregation ignored functions that were skipped or never enumerated. | A sequence check is `PROVED_BOUNDED` only when exploration was complete and every required cover is reachable. Unknown warnings count as incomplete. Aggregation needs a result for **every** required sequence and no coverage blocker. | `tests/unit/test_phase11_classification.py` (22 tests), `test_phase11_e2e.py` (real loop-bound and timeout runs) |
| 3 | Foundry confirmation | `if violation_reproduced: CONFIRMED`, taken from the evidence file **even when `forge test` failed** (Phase 1 `foundry_replay.py` lines 189-195). No freshness check. | 11 named checks must all hold: plan match, forge completed / exit 0 / test `Success` (parsed from `--json`), evidence present / fresh (mtime) / carrying this run's random token, recorded steps equal the witness, assumptions hold, assertion false. | `tests/unit/test_phase11_foundry_confirmation.py`, `test_phase11_e2e.py` (tampered replays, stale evidence, failed build) |
| 4 | Anvil confirmation | Setup calls were only impersonated, **never sent** (Phase 1 `anvil_replay.py` lines 183-187). The verdict was a template approximation: ether outflow "reproduced" if the target balance dropped at all (lines 241-246). | Exact environment. Constructor args encoded. **Every setup transaction is sent** and must succeed. Callers are funded like the harness. Every step is sent in its recorded block. Observations come from exact storage slots. The **compiled assumptions and assertion** are evaluated (Solidity 0.8 checked semantics). | `tests/unit/test_phase11_anvil_evaluation.py`, `test_phase11_e2e.py` (wallet_04 within/beyond entitlement) |
| 5 | Property provenance | `evidence.source` only. A confirmed violation of a property inferred from the code was presented like any other finding. | `requirement_basis` / `requirement_status` per property. Findings are split into established-requirement / inferred-property / label-derived / unconfirmed. Only the first class has `is_security_finding: true`. | `tests/unit/test_phase11_provenance.py`, `test_phase11_e2e.py` |

---

## 2. Issue 1 — multi-transaction witnesses

**Phase 1** (checked in the Phase 1 sources and by running the Phase 1 pipeline):

* The harness set the block environment once in `setUp()` (`harness.py` lines 56-58). Every
  step ran in the same block at the same timestamp.
* For a `"*"` property, Phase 1 built one plan per candidate function and repeated that function
  `depth` times. The mixed sequence `deposit() -> claimOwnership(address)` was never explored.
* `witness.extract` accepted only fixed-function plans and returned `steps=[step]`, a single
  transaction (`witness.py` line 166). Foundry (`foundry_replay.py` line 76) and Anvil
  (`anvil_replay.py` line 140) replayed `witness["steps"][0]` only.
* Running the unmodified Phase 1 pipeline on `examples/local/DepositClaimVault.sol` at depth 2:
  the per-function plans were `deposit()×2`, `claimOwnership(address)×2` and `withdrawAll()×2`.
  The depth-2 harness redeclared its symbolic argument (`Error (2333): Identifier already
  declared`, `address aArg0 = svm.createAddress('arg0')`), so the harness build failed. Property
  status was UNKNOWN, with no witness and no replay.

**Phase 1.1:**

* `enumerate_sequences` lists every ordered sequence of supported entry points (including
  fallback/receive) of length 1..d. Each sequence is compiled to its own fixed-sequence harness
  (check id `<property>__q<k>`), up to `bounds.max_sequences` (default 400). Entry points
  excluded for unsupported ABI types, and truncation, are recorded as coverage blockers
  (property cannot be `PROVED_BOUNDED`).
* Each step gets its own symbolic inputs, named without underscores (Halmos splits model names on
  `_`): `caller` (or `caller<i>` with `callers: per_step`), `val<i>`, `s<i>arg<j>`. Address
  arguments use a role pair `s<i>arg<j>F` / `s<i>arg<j>T` (`x = xT ? target : xF`), so a
  counterexample that uses the target's own address is recorded as `{"ref": "target"}` and stays
  valid where the target is deployed at a different address (Halmos, Foundry, Anvil).
* Deterministic environment (`EnvironmentPlan`): deployment in block `N0 = 7000000` at
  `T0 = 1546300800`. Setup call *k* and step *i* each get their own block:
  `block = N0 + idx`, `timestamp = T0 + 12·idx`, chain id 31337. Every caller is funded with
  `msg_value_max × depth` once, before its first transaction. The same plan code renders the
  symbolic harness and the Foundry replay test, so both execute the same deployment, setup,
  funding and step code.
* `patchwarden.witness/2` records the full sequence: per step, the caller, value, decoded args,
  calldata and block/timestamp. It also records the environment, deployment, setup calls, all
  symbolic leaves, the embedded property spec and the requirement provenance.
* `replay` rebuilds the plan from the witness: the property spec, the sequence signatures and the
  witness's environment, not the current configuration. `check_witness_matches_plan` rejects any
  mismatch in schema, sequence, step count, leaves, block schedule, caller binding, deployer,
  initial balance, constructor args or setup calls.

---

## 3. Issue 2 — symbolic classification

Identical inputs through both classifiers (`classify(main, covers, run, ...)`):

| Scenario | Phase 1 | Phase 1.1 |
|---|---|---|
| clean PASS, covers reachable (positive control) | PROVED_BOUNDED | PROVED_BOUNDED |
| run timed out after main PASS | **PROVED_BOUNDED** | UNKNOWN |
| run exit code 130 / 137 / 143 / -9 / -15 / 2 after main PASS | **PROVED_BOUNDED** | UNKNOWN |
| global `setUp()` loop-bound warning | **PROVED_BOUNDED** | UNKNOWN |
| per-check code-less `--width` limit warning | **PROVED_BOUNDED** | UNKNOWN |
| global code-less `--depth` limit warning | **PROVED_BOUNDED** | UNKNOWN |
| global internal-error warning | **PROVED_BOUNDED** | UNKNOWN |
| Python traceback in Halmos stderr | **PROVED_BOUNDED** | UNKNOWN |
| per-check unrecognized warning code | **PROVED_BOUNDED** | UNKNOWN |
| unmodeled behaviour (delegatecall to a parameter) | **PROVED_BOUNDED** (no such check) | UNKNOWN |
| uncontrolled environment input (`block.coinbase`) | **PROVED_BOUNDED** (no such check) | UNKNOWN |
| per-check unsupported-opcode warning | UNKNOWN | UNKNOWN |
| per-check loop bound (`num_bounded_loops > 0`) | UNKNOWN | UNKNOWN |
| main check without exit code | UNKNOWN | UNKNOWN |
| required cover result missing | UNKNOWN | UNKNOWN |
| benign warning "Failed to generate flamegraph" (positive control) | PROVED_BOUNDED | PROVED_BOUNDED |
| benign warning "unknown deployed bytecode" — contract *naming* for traces only (positive control) | PROVED_BOUNDED | PROVED_BOUNDED |

Property-level aggregation in Phase 1 (`detect.py` lines 120-150, 194-207) skipped functions
whose plan raised `PropertyError`. It never enumerated fallback/receive or unsupported-ABI
functions. It then returned `PROVED_BOUNDED` if all checks that did run were proved.

**Phase 1.1 rules.** A sequence check is `PROVED_BOUNDED` only if all of these hold:

* the main check exited `PASS`;
* the run neither timed out nor exited abnormally (exit codes other than 0/1), and has no run
  error or Python traceback;
* no per-check or global warning signals incompleteness. That covers the eight Halmos error codes,
  code-less "incomplete execution" / "not been fully explored" / "assumed to have empty
  bytecode" texts, and **any warning that is not on a short list of known-benign messages**.
  The list was checked against the Halmos 0.3.3 source. For example, "unknown deployed
  bytecode" only means Halmos could not *name* a deployed contract for traces; it appears in
  real runs on 0.4.x targets and does not affect exploration;
* no bounded loops;
* every required cover has a result and is `REACHABLE`. A cover `PASS` during an incomplete run
  is `UNKNOWN`, not `UNREACHABLE`;
* the sequence does not exercise unmodeled behaviour: delegatecall/callcode to a non-constant
  address, high-level calls to other contracts, gas-forwarding calls to parameter- or
  sender-derived addresses, or selfdestruct;
* the sequence reads no environment field other than `block.number`, `block.timestamp` and
  `block.chainid`.

A validated counterexample stays `VIOLATED` even if the run was later interrupted, and the reason
is annotated. `aggregate()` returns `PROVED_BOUNDED` only if every required sequence produced a
result, all are `PROVED_BOUNDED`, and there is no coverage blocker. Any `VIOLATED` sequence makes
the property `VIOLATED`.

---

## 4. Issue 3 — Foundry confirmation

Phase 1 (`foundry_replay.py` lines 189-198):

```python
if res.violation_reproduced is True and passed:
    res.status = CONFIRMED
elif res.violation_reproduced is True:          # forge failed, evidence file says "reproduced"
    res.status = CONFIRMED
```

Phase 1.1 (`decide_confirmation`, a pure function): `CONFIRMED` only if **all** of these hold.

| check | meaning |
|---|---|
| `witness_matches_plan` | structural match between witness and rebuilt plan |
| `forge_completed` | no timeout, process started |
| `forge_exit_ok` | `forge test` exit code 0 |
| `test_passed` | `test_replay()` status `Success` in `forge test --json` |
| `evidence_present` | `aegis-out/replay.json` exists after the run |
| `evidence_fresh` | evidence mtime ≥ run start (1 s granularity slack) |
| `evidence_token_matches` | evidence carries this run's random 128-bit token (rendered into the test) |
| `steps_match_witness` | recorded caller, value, calldata, block number and timestamp of **every** step equal the witness |
| `assumptions_hold` / `post_assumptions_hold` | witness inputs satisfy the compiled assumptions on replay |
| `violation_reproduced` | the compiled assertion is false after the sequence |

`replay_witness` deletes any previous evidence before running. A failed run, stale evidence, or a
replay that executes different transactions is `UNCONFIRMED`, and every failed check is listed.

A `VIOLATED` sequence check that yields no replayable witness, or whose replay plan cannot be
rebuilt, gets an explicit `UNCONFIRMED` replay record. It becomes an
`unconfirmed_counterexample` finding instead of disappearing from `findings[]`.

---

## 5. Issue 4 — Anvil confirmation

Phase 1 sent no setup transactions, only `anvil_impersonateAccount`. It replayed only the first
step, in whatever block Anvil mined, and judged by template-specific indicators:
`ether_outflow_bounded` was "reproduced" when `pre - post > 0`, and `authority_integrity` when the
slot changed.

Phase 1.1 (`anvil_replay.py`):

1. The node starts at the witness environment: genesis block `N0 - 1`, base fee 0, gas price 0
   (balances stay exact), hardfork `shanghai`, chain id 31337.
2. The deployer deploys the original creation bytecode plus ABI-encoded constructor args, in block
   `N0` at `T0`. The target is credited with the initial balance.
3. **Every setup transaction is sent** in its own block and must succeed.
4. Pre-state observations are read from the exact slots. Mapping keys are hashed with the concrete
   values, and packed values are decoded at their byte offset. The compiled environment and
   property assumptions are then evaluated.
5. Callers are funded exactly as in the harness. **Every step is sent in order** with its recorded
   timestamp, caller, value and calldata.
6. Post-state observations are taken, and the post-sequence assumptions and the **property
   assertion** are evaluated with `patchwarden.properties.evaluator`. This is a safe AST evaluator
   with Solidity 0.8 checked arithmetic, short-circuit `&&`/`||`, casts and units.

Verdicts:

* `reproduced` — assumptions hold and the assertion is false;
* `not_reproduced`;
* `assumption_violated`;
* `error` — includes the case where the node did not mine the transactions in the witness's
  block/timestamp schedule (`environment_matches`);
* `not_attempted`.

---

## 6. Issue 5 — property provenance

`Evidence` gains `requirement_basis` (`user_specified`, `external_specification` (needs a
`reference`), `inferred_from_code`, `dataset_label`), `reference` and `derived_from_hypotheses`.
A validator rejects inconsistent combinations, for example a static-analysis property that claims
to be user-specified.

| source | allowed basis | `requirement_status` |
|---|---|---|
| `user` | `user_specified`, `external_specification` (+ reference) | `established_requirement` |
| `static_analysis` (synthesized) | `inferred_from_code` (+ hypothesis ids) | `inferred_hypothesis` |
| `dataset_guidance` | `dataset_label` | `label_hypothesis` |

Detection results carry `requirement`. Replays produce `findings[]` with `finding_class`:

* `confirmed_violation_of_established_requirement` — `is_security_finding: true`;
* `confirmed_violation_of_inferred_property` — "the code violates a property we inferred from the
  code", not a security finding by itself;
* `confirmed_violation_of_label_derived_property`;
* `unconfirmed_counterexample`.

Synthesized properties say in their justification that they are inferred from code, and link
the hypothesis ids they came from.

---

## 7. The two-transaction example

`examples/local/DepositClaimVault.sol` (authored fixture, Solidity 0.8.28) is ingested as the
`local-examples` dataset. The requirement, "ownership can only be transferred by the current
owner", is stated in `properties/examples/multitx_owner_integrity.json` as a user-specified
requirement with a reference. The seeded defect: `claimOwnership(newOwner)` only requires a
deposit of ≥ 1 ether made in an **earlier block**. No single transaction can change `owner` from
the deployed state.

All numbers below come from the final demo run `results/demo/20261101T174047Z-demo-2fc5da`
(`patchwarden demo`, blind mode).

**Depth 1** (`--depth 1`). Three sequences are checked: `deposit()`, `claimOwnership(address)`
and `withdrawAll()`.

* No violation.
* Every main check is a complete `PASS`: exit code 0, no incompleteness signal.
* `deposit()` and `withdrawAll()` are `PROVED_BOUNDED`.
* `claimOwnership(address)` is `UNKNOWN`: it reverts for every caller from the deployed state,
  so its required `function_reachable` cover is `UNREACHABLE`.
* The property is therefore conservatively `UNKNOWN`, not `PROVED_BOUNDED`.

**Depth 2** (`--depth 2`). 12 of 12 sequences are enumerated (no truncation, no excluded entry
points). The property is `VIOLATED` by exactly one sequence, `deposit() -> claimOwnership(address)`
(check `req-owner-transfer-only-by-owner__q4`). All single-step checks stay non-violated.

Complete symbolic witness (`patchwarden.witness/2`, abridged to the replay-relevant fields):

```json
{
 "schema": "patchwarden.witness/2",
 "sequence": ["deposit()", "claimOwnership(address)"],
 "environment": {"chain_id": 31337, "deploy_block": 7000000, "deploy_timestamp": 1546300800,
                 "block_interval": 12, "caller_balance": 2000000000000000000000},
 "deployment": {"deployer_addr": "0x00000000000000000000000000000000000de910",
                "initial_target_balance": "10000000000000000000"},
 "steps": [
  {"index": 0, "function": "deposit()", "caller": "0x00000000000000000000000000000000000d0000",
   "value": "1002543463535738880", "args": [], "calldata": "0xd0e30db0",
   "block_number": 7000001, "block_timestamp": 1546300812},
  {"index": 1, "function": "claimOwnership(address)", "caller": "0x00000000000000000000000000000000000d0000",
   "value": "0", "args": [{"name": "newOwner", "abi_type": "address",
                           "value": "0x0000000000000000000000000000000000000004"}],
   "calldata": "0xda92d3ae0000000000000000000000000000000000000000000000000000000000000004",
   "block_number": 7000002, "block_timestamp": 1546300824}
 ],
 "notes": [],
 "requirement": {"requirement_basis": "user_specified", "evidence_source": "user",
                 "reference": "examples/local/DepositClaimVault.sol header: ..."}
}
```

The solver chose a deposit of 1.0025… ether, which satisfies the ≥ 1 ether check, then a claim in
the next block that installs `0x…04` as owner.

* **Foundry replay: CONFIRMED.** All 11 checks hold. The recorded evidence shows both steps
  executed with the witness's caller, value and calldata:
  * step 0 (deposit), `ok = true`, block 7000001, timestamp 1546300812;
  * step 1 (claim), `ok = true`, block 7000002, timestamp 1546300824;
  * `owner` goes from `0x…de910` (the deployer) to `0x…04`.
* **Anvil replay: reproduced**, with `environment_matches = true`:
  * deployment mined in block 7000000 at 1546300800;
  * `deposit()` mined in 7000001 at 1546300812 and `claimOwnership` in 7000002 at 1546300824,
    both status 1;
  * the compiled assertion `(o1) == (o0)` evaluates to `false` on the node.
* **Finding:** `confirmed_violation_of_established_requirement` (`is_security_finding: true`).
  The same violation found from the *synthesized* property is classified
  `confirmed_violation_of_inferred_property`.
* **Single-transaction negative** (`test_neg_single_transaction_witness_is_not_confirmed`). A
  well-formed one-step witness `claimOwnership(0x…04)` from the same caller is `UNCONFIRMED` on
  Foundry (the call reverts) and `not_reproduced` on Anvil (receipt status 0).

**Deterministic replay.** The witness file was replayed twice with
`patchwarden replay --witness <file>` (outputs in `results/phase1_1_replays/`). Both runs:

* are `CONFIRMED`, Anvil `reproduced`, `independently_reproduced: true`;
* used fresh run tokens (`3b897f03…`, `ae6bf237…`);
* produced identical Foundry executed steps and pre/post state;
* produced identical Anvil transactions: block, timestamp, status, calldata and value for both
  steps, the same target address, and the same pre/post state.

**Phase 1 on the same example** (unmodified Phase 1 pipeline, same requirement, depth 2):
property `UNKNOWN`, no witness, no replay. Phase 1 checked only `deposit()×2`,
`claimOwnership(address)×2` and `withdrawAll()×2`, and the build failed with
`Error (2333): Identifier already declared` (see §2).


---

## 8. Other defects fixed during the review

* **Accounting assertion overflow.** Phase 1 asserted `post + entitlement >= pre`
  (`templates.py` line 301), which reverts instead of failing for huge (e.g. underflowed 0.4.x)
  entitlements. It is now `(post >= pre) || (pre - post <= entitlement)`.
* **`pre_post` success assumption placed before the call.** Phase 1 put `ok0` in the pre-call
  assumptions (`templates.py` line 384). It is now a post-sequence assumption.
* **Packed `bytesN` observations** were decoded from the wrong end of the word. They are now
  `bytesN(bytes32(raw << (256 - 8N)))`.
* **Missing constructor arguments** were silently omitted. They now raise `PropertyError`, so the
  property is UNKNOWN with the reason stated.
* **Anvil receipts**: `eth_getTransactionReceipt` can lag the transaction hash. Receipts are now
  polled, and any Anvil exception becomes status `error` instead of aborting the run.
* **Demo**: `symbolic_property_test_ran` was hard-coded to `true`. It is now computed from the
  recorded Halmos results.
* **Replay test stack depth (a Phase 1.1 regression, found by the demo run and fixed).** The first
  Phase 1.1 replay generator declared every input, observation and verdict flag as a stack local,
  on top of the harness logic. For sb-heists `multiowned_vulnerable`, the symbolic harness
  compiled and found the violation, but the replay test failed with solc "Stack too deep". The
  strict rules therefore reported it UNCONFIRMED, where Phase 1 had confirmed it. The replay now
  keeps these values in contract storage. Regression tests:
  `test_replay_keeps_its_scalars_off_the_stack` (unit) and `test_multiowned_violation_confirmed`
  (integration).
* **Build-failure cascade.** A harness that failed to compile stayed in the shared workspace, so
  every later property's build failed too. It is now moved to `failed_harnesses/`; only the
  affected property is UNKNOWN.

---

## 9. Tests, commands and results

Commands (Foundry on `PATH`, e.g. `export PATH=$HOME/.foundry/bin:$PATH`):

```bash
pytest tests/unit                                   # no external tools needed
pytest tests/integration                            # slither, halmos+z3, forge, anvil; datasets for sb-heists cases
pytest tests/integration/test_phase11_e2e.py -v     # Phase 1.1 end-to-end regressions only
pytest                                              # everything
patchwarden demo --output results/demo                  # end-to-end demonstration
patchwarden replay --witness <witness.json>             # replay any recorded witness
```

**Final recorded run** (2026-11-01, after the last code change):

* `pytest tests -v`: **143 passed, 0 failed, 0 skipped in 202.6 s** — 119 unit and 24 integration.
  After that run, one unused import was removed from `anvil_replay.py`. `pytest tests/unit
  tests/integration/test_phase11_e2e.py` was re-run on the final code: **133 passed in 84.5 s**.
* Unit tests per file: `test_phase11_classification` 22, `test_phase11_foundry_confirmation` 11,
  `test_phase11_provenance` 8, `test_phase11_anvil_evaluation` 7, `test_witness` 9,
  `test_harness_gen` 7, and the unchanged Phase 1 suites 55.
* Integration tests: `test_phase11_e2e` 14, `test_end_to_end` 6 (including the new
  `test_multiowned_violation_confirmed`), `test_analysis_integration` 4.
* `patchwarden demo` (`results/demo/20261101T174047Z-demo-2fc5da`): **`ok: true`, 9/9 checks**,
  `symbolic_property_test_ran: true`, known-exploit reproduction 2/2 passed. Wall time 3 min 21 s.

| Case | Properties (source) | Detection | Foundry replay | Anvil replay | Finding class |
|---|---|---|---|---|---|
| sb-heists `unprotected0.sol` | 1 (inferred) | 1 VIOLATED | CONFIRMED | reproduced | inferred property |
| sb-heists `wallet_04_confused_sign.sol` | 3 (inferred) | 1 VIOLATED, 2 PROVED_BOUNDED | CONFIRMED | reproduced | inferred property |
| sb-heists `multiowned_vulnerable.sol` | 3 (inferred) | 1 VIOLATED, 2 PROVED_BOUNDED | CONFIRMED | reproduced | inferred property |
| control `unprotected-fixed` | 1 (inferred) | 1 PROVED_BOUNDED | — | — | — |
| control `wallet-fixed` | 3 (inferred) | 3 PROVED_BOUNDED | — | — | — |
| control `missing-fixed` | 2 (inferred) | 2 PROVED_BOUNDED | — | — | — |
| 2-tx example, user requirement, depth 1 | 1 (established) | 1 UNKNOWN (no violation; see §7) | — | — | — |
| 2-tx example, user requirement, depth 2 | 1 (established) | 1 VIOLATED | CONFIRMED | reproduced | **established requirement** |
| 2-tx example, synthesized, depth 2 | 1 (inferred) | 1 VIOLATED | CONFIRMED | reproduced | inferred property |

**Earlier runs**, kept for transparency:

* `results/demo/20261101T172917Z-demo-8a7a91` (`ok: false`, 8/9 checks) is the run that exposed
  the replay stack-depth regression in §8. `multiowned_vulnerable` was VIOLATED but UNCONFIRMED
  there, because its replay test did not compile.
* A partial demo run stopped before that one used an over-broad warning policy. It treated
  Halmos's "unknown deployed bytecode" naming warning as incompleteness, which turned a control's
  proof into UNKNOWN. It was corrected before the runs above, and its output was discarded.
* An earlier full run passed 138/138. It came before the warning allowlist, the replay storage
  mode, the build-failure cleanup and the unreplayable-violation records. The final run above
  supersedes it.

**Phase 1 vs Phase 1.1 evidence** was produced by running the Phase 1 code from
`patchwarden-phase1.zip` on the same inputs (§3 table, §2 example run), plus the Phase 1 decision
code quoted in §4 and §5.


---

## 10. Tool versions (this environment)

| Tool | Version |
|---|---|
| forge / anvil / cast | 1.5.1-stable |
| Halmos | 0.3.3 (`--solver z3`) |
| Z3 | 4.12.6 |
| Slither | 0.11.6 |
| solc | 0.4.25, 0.8.28, 0.8.33 (Foundry svm, used by forge); 0.4.25, 0.8.28, 0.8.30 (solc-select, used by Slither) |
| Python | 3.12.3 |
| pytest | 9.2.0 |
| eth-abi / pydantic | 6.0.0 / 2.14.2 |
| Node / npm | 22.23.4 / 10.9.9 (known-exploit reproduction only) |
| OS | Linux 6.18.44 |

---

## 11. Known limitations

* **Bounded results only.** `PROVED_BOUNDED` covers sequences of at most `sequence_depth` (≤ 4)
  transactions from the deployed state (plus declared setup calls), the loop bound, the input
  length bounds and the EOA model. It is not a soundness or completeness claim.
* **Sequence enumeration grows as n^d.** It is capped at `bounds.max_sequences` (400 by default).
  Truncation makes the property UNKNOWN. Each sequence costs one Halmos run.
* **Conservative non-vacuity.** A function that always reverts from the explored states fails its
  required `function_reachable` cover, so its check is UNKNOWN rather than PROVED_BOUNDED. For
  example, at depth 1 on the two-transaction example the property is UNKNOWN even though every
  main check is a complete PASS. The per-check records show why. For a multi-step sequence, the
  cover only requires that *some* step can execute for some caller. Per-function reachability is
  enforced by the single-step sequences, which are always enumerated. So a sequence such as
  `claimOwnership -> deposit`, whose first step can never succeed, can be PROVED_BOUNDED, while
  the property as a whole stays UNKNOWN unless a violation is found.
* **Symbolic harness size.** The replay keeps its values in storage, but the symbolic harness still
  uses stack locals. A very large sequence or property can fail to compile ("Stack too deep"),
  which makes that property UNKNOWN ("harness build failed").
* **Adversary model.** EOA only: one caller (or independent callers with `callers: per_step`) and
  no attacker contracts. Re-entrancy, `tx.origin` phishing and callbacks are out of scope. A
  sequence that reaches such behaviour is UNKNOWN, never safe.
* **Unsupported inputs.** Entry points with array, tuple or struct parameters are excluded and
  recorded as coverage blockers, so the property is UNKNOWN. Unconstrained inputs are defaulted
  and listed in the witness `notes`.
* **Environment.** Only `block.number`, `block.timestamp` and `block.chainid` are pinned across
  Halmos, Foundry and Anvil. A sequence that reads `block.coinbase`, `prevrandao`, `basefee`,
  `gasprice`, `blockhash` or `gasleft` is UNKNOWN when it passes. Its counterexamples are still
  replayed but may not reproduce. Anvil runs legacy transactions at gas price 0 with base fee 0.
* **Unmodeled-behaviour detection is static.** It relies on Slither's call facts for the
  sequence's entry points. Dynamic dispatch that Slither does not report is not flagged.
* **Warning classification** is written against Halmos 0.3.3 warning codes and texts. Other
  versions' new warnings are treated as incompleteness (conservative), which can turn genuine
  proofs into UNKNOWN until they are reviewed.
* **Freshness.** The run token is the primary freshness guarantee. The mtime check allows 1 s of
  filesystem-timestamp slack.
* **Findings on synthesized properties** are violations of inferred hypotheses. They need an
  independently established requirement before they count as security findings.
* **The example is authored.** `DepositClaimVault` is a locally controlled fixture, not a dataset
  contract. It demonstrates mechanics and is not evidence of detection rates.
* **Dataset scope.** As in Phase 1, FORGE-Curated detection usually needs upstream build context.
