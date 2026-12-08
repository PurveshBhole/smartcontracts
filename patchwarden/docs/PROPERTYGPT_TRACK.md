# PropertyGPT track: patchwarden detection on PropertyGPT's benchmark

PropertyGPT: Y. Liu et al., "PropertyGPT: LLM-driven Formal Verification of Smart Contracts through
Retrieval-Augmented Property Generation", NDSS 2025 (arXiv 2405.02580v2). Benchmark and results:
https://github.com/Pr0pertyGPT/PropertyGPT at commit `24a80982a6d3d69ad70a114490847d4cccc0609e`.

## What can be compared

* **PropertyGPT itself cannot be run.** Its repository releases benchmark contracts, generated properties and result
  spreadsheets, but no tool code (no generator, no prover). The comparison is patchwarden run on PropertyGPT's released
  inputs against the numbers the paper publishes, taken as published.
* **RQ2 (vulnerability detection) is the comparable part.** RQ1 measures whether generated properties match
  human-written Certora specifications, judged by human reviewers; patchwarden does not produce Certora-style
  specifications, so RQ1 was not attempted. RQ3/RQ4 measure PropertyGPT's own generation process.
* **Only detection (Steps 1-3 of PatchWarden) is compared.** PropertyGPT does not repair.
* **The detection criteria differ.** PropertyGPT counts a unit when one of its generated properties is violated by its
  prover (function-level verification over fully symbolic state, bounded model checking to depth 3) and the authors
  manually confirmed it. patchwarden counts a unit only when it reports a violation it replayed as a concrete transaction
  sequence from deployment, located where the benchmark says the vulnerability is (below). The patchwarden side is
  automatic; the PropertyGPT side is the authors' own judgement.

## Inputs (pre-registered in `bench/propertygpt/protocol.json`)

| track | units | what the input is |
|---|---|---|
| A | 13 | the 13 CVEs of the paper's Table IV, as PropertyGPT verified them: for 10 CVEs the "simplified + modified" Solidity 0.6.12 version recorded in `RQ2 cve/CVEs_comparision.xlsx`; for the other 3 the released file |
| B | 13 | the same 13 CVEs as released in `RQ2 cve/CVEs/` (the original contracts; 10 extra inputs, 3 shared with A) |
| C | 24 | the 24 attack incidents of Table V, as released in `RQ2 smartInv/smartInv_RQ1/` (14 of them simplified re-creations written by the PropertyGPT authors) |

Each input went through the Phase 6.1 blind path: comments blanked (line numbers kept), renamed `Target.sol`, an
opaque id, hash-verified before every run. Compiler: 0.6.12 for the ports (the authors' version), the version the
incident file name gives (`08` = 0.8.0, `084` = 0.8.4, ...), 0.8.0 or 0.4.25 for released CVE files. All 47 compile.
No unit overlaps the frozen held-out split. No benchmark unit was run before pre-registration (the pipeline smoke
test used a synthetic contract).

## Ground truth: the benchmark's own labels (deviation D1)

The ground truth is what PropertyGPT itself labels, and nothing else (`bench/propertygpt/native_labels.json`, built
by `scripts/pgpt_native.py labels` straight from PropertyGPT's spreadsheets):

| units | what the benchmark labels | used as |
|---|---|---|
| 13 CVEs (tracks A and B) | the vulnerability type (paper Table IV) and the CVE description in `RQ2 cve/CVEs_comparision.xlsx`, which names or quotes the vulnerable function | type + the named function; for CVE-2018-14087, whose description puts the overflow in "the fallback function" and quotes `msg.value * buyPrice`, the function of the input that contains that statement (`test` in PropertyGPT's files); CVE-2021-3004 and CVE-2023-26488 name no function, so the type alone |
| 24 incidents (track C) | the `vul function` column of `RQ2 smartInv/assets/SmartInvRQ1 -3-.xlsx` | the named function(s); the benchmark gives no type |

Every unit is vulnerable; nothing is excluded. A tool **detects** a unit when one of its claimed findings (patchwarden:
replay-confirmed violations; Slither: High/Medium results) lies in a labeled function and, where the benchmark gives
a type, belongs to a compatible requirement family (the frozen `CATEGORY_FAMILIES` with the pre-registered mapping:
access control and delegatecall to access control, overflow to arithmetic, logic error to accounting, bad
randomness to randomness; the accounting entry is the additive Phase 6 one the scorer loads: accounting, asset
conservation, account isolation, asset outflow, authorization). The **lenient** count drops the type condition.

Some labeled functions do not exist in the released inputs: `flash` (dfxFinance), `batchTransfer` (BeautyChain),
`_transfer` (BGLD), `_removeLiquidityHelper` (monoSwap), `_withdraw` (Umbrella), `authQuotaOf` (ChainSwap), and
`EAI_TokenERC20` in PropertyGPT's port of CVE-2019-15079. Where no labeled function exists, no finding can match.

This replaces the pre-registered ground truth, which was written by the evaluator (line-level root causes, an
incident category, and a reading of whether each input contains the defect, which made 7 inputs NOT_GRADABLE). The
switch was decided by the researcher after the pre-registered results were seen, under the rule that evaluations use
the benchmark's labels and add none of our own; it is recorded as D1 in `bench/propertygpt/deviations.json`. The
detection runs are unchanged. The pre-registered scoring stays in `results/propertygpt/score.json`; under it patchwarden
also detected 3/13, 1/13 and 0/24, so the switch changes no patchwarden count (Slither goes from 1/13, 1/13, 1/24 to
the counts below).

## Results (2026-12-03)

94 runs (47 inputs x patchwarden and Slither), one run each, 240 s per patchwarden run on 2 CPUs with an 8 GiB memory cap.
Scored by `scripts/pgpt_native.py score`; rows in `results/propertygpt/native/score.json`.

| tool | Track A: 13 CVEs (Table IV) | Track C: 24 incidents (Table V) |
|---|---|---|
| PropertyGPT (published) | **9/13** | **17/24** (9/24 without the knowledge the authors added for 8 incidents) |
| GPTScan+ (published) | 5/13 | not reported |
| Mythril (published) | 3/13 | not reported |
| Slither (published) | 1/13 | not reported |
| Manticore (published) | 0/13 | not reported |
| Slither 0.11.6 (our run) | 2/13 (lenient 3) | 5/24 |
| **patchwarden (frozen, blind)** | **3/13** (lenient 4) | **0/24** |

Track B (the released originals; the paper publishes no results on these): patchwarden 1/13, Slither 2/13.

* patchwarden detects CVE-2021-34273 and CVE-2021-34272 (anyone can call `owned()` and take ownership) and
  CVE-2021-34270 (`mintToken` wraps `balanceOf` and `totalSupply`; also on the original). Its lenient extra is
  CVE-2018-18425: a finding in the labeled `doAirdrop`, but about a different requirement ("succeeds at most once")
  than the CVE's missing supply-cap check.
* Unit by unit against PropertyGPT: Track A, both 3, PropertyGPT only 6, patchwarden only 0, neither 4. Track C,
  PropertyGPT only 17, neither 7.
* Slither's matches show the limit of function-level labels. Its CVE-2018-14085 (`controlled-delegatecall` in
  `sweep`), AnySwap (`arbitrary-send-erc20-permit`) and sushiSwap (`delegatecall-loop` in `batch`) findings name the
  defect the benchmark describes. Its CVE-2021-3004 match is a reentrancy warning counted by type alone (no function
  is labeled), and its Dodo (`weak-prng` in `init`), nimBus (`reentrancy-balance` in `swap`) and VTF
  (`reentrancy-no-eth`) matches are other warnings that happen to sit in the labeled function. The criterion counts
  them; it cannot tell them apart.
* Precision cannot be measured: every unit is vulnerable, so there is nothing to raise a false alarm on.

### Findings away from the labeled functions (commentary, not scored)

| input | patchwarden finding (replay-confirmed) | note |
|---|---|---|
| CVE-2021-33403, port (A) | `addToken` wraps `balances[invest]` and `totalTokens` | the port drops the original's `master` check, so any account can do it; not the labeled `transfer` |
| CVE-2021-33403, original (B) | the same at lines 225-226 | only `master` can call `addToken` there |
| CVE-2018-14087, original (B) | any account can call `SimplifiedEncryptToken(...)` and become `owner` | the "constructor" is misnamed, so it is a public function; not the labeled overflow |
| CVE-2018-18425, port (A) | "`doAirdrop` succeeds at most once" | in the labeled function (lenient match); the function is meant to run repeatedly |
| CVE-2018-17987, port and original | "`cancelContract` succeeds at most once" | owner-only; a second call refunds nothing |

### Why patchwarden detects so little here

From the discovery records under `results/propertygpt/detection/patchwarden/raw/`:

1. **It only reports what it can replay from deployment.** CVE-2021-33403's overflow (`balances[_to] += _value` in
   `transfer`) needs three transactions (mint to the sender, mint to the recipient, transfer); patchwarden checked that
   requirement at its frozen depth of 2 and it held within that bound. PropertyGPT verifies `transfer` from an
   arbitrary symbolic state, so it needs no setup and no reachability.
2. **Its rule templates do not state most of these defects.** On the 23 incidents that ran, the rules produced 261
   candidate properties: 178 rejected as not applicable before any check, 32 checked (16 held within bounds, 13
   inconclusive, 2 unsupported by the prover, 1 BGLD violation left as an unresolved hypothesis, which is not
   counted), 51 not reached before the time limit. ChainSwap produced none.
   * The overflow rule needs unchecked arithmetic (32 incident candidates rejected: Solidity >= 0.8) and only covers
     `+=`, `-=`, `*=` on balance-like entries, so `msg.value * buyPrice` (CVE-2018-14087) gets no candidate.
   * The authorization rule protects variables the code already uses in an access check (such as `owner`); it does
     not infer that an unguarded function should have been guarded (Dodo `init`, Melo `mint`, GYMNetwork
     `depositFromOtherContract`, Fortress Loan `submit`, BabySwap, the CVE-2019-15079 misnamed constructor).
   * Account isolation ("other accounts cannot reduce my balance") was switched off where it would fit (monoSwap
     `removeLiquidity`, templeDao `migrateStake`): it only funds a test victim through a payable function with no
     arguments, and monoSwap's ledger is keyed by token and account, which the rule does not handle.
   * Transfer conservation only adds up sender and recipient, so value created for a third account is not seen.
   * Business-logic defects (flash-loan repayment, liquidity issued without payment, overwriting an existing record,
     `msg.value` counted twice in a batch) have no template; bad randomness is out of scope.
3. **Time.** 6 of the 13 originals and 3 incidents hit the 240 s limit. On the CVE-2021-34273 original the symbolic
   check found the `owned()` violation, but the time ran out before the replay, so it is not reported; on the
   CVE-2021-34272 original about half of 421 transaction sequences were checked.
4. **Environment.** patchwarden deploys the input alone. Incidents that need routers, tokens or other contracts cannot be
   exercised, and nimBus could not be deployed at all (no deployable contract in the file).

## Possible upgrades (as listed after the v1 run)

Kept as written after the v1 results. Rules v2 (below) then implemented upgrades 1-3, a deeper wraparound check, pruning and the single-use fix; rules v3 implemented the rest, as far as the next sections say, including the two optional items as separately reported parts.

Template upgrades (Step 2), with the benchmark units each one targets by the benchmark's own labels:

| upgrade | what it adds | targets |
|---|---|---|
| 1. No free credit (new) | an entry point that raises a balance, deposit or total supply by a caller-chosen amount without payment or caller check; violated if an unprivileged account ends up richer without paying | Melo `mint`, GYMNetwork `depositFromOtherContract`, elasticSwap `addLiquidity`, CVE-2018-18425 `doAirdrop`, CVE-2019-15079 original |
| 2. Account isolation, widened | fund the test victim through any crediting function or the constructor's allocation; per-token ledgers `m[token][account]`; burns and transfers of another account's balance | monoSwap `removeLiquidity`, templeDao `migrateStake`, ShadowFinance `burn`, Cartel `transferFrom` |
| 3. One-time setup (new) | `init`/`initialize`-style functions and misnamed constructors that write owner, supply or configuration must not succeed again or for another caller, even with no "initialized" flag | Dodo `init`, Nomad `initialize`, CVE-2019-15079 original |
| 4. Overflow, widened | solc < 0.8: any sum or product of caller-controlled values reaching storage or a transfer amount; solc >= 0.8: `unchecked` blocks and narrowing casts | CVE-2018-14087, CVE-2018-14089 |
| 5. Whole-ledger conservation | a transfer does not change the sum of all balances it touches (fee receivers included); minting and burning change `totalSupply` by the same amount | CVE-2018-14089, CVE-2023-26488, elasticSwap |
| 6. Checks made elsewhere hold everywhere (new) | a bound or health check the contract applies after some writers of a variable must hold after every writer | CVE-2018-18425 original, EulerFinance `donateToReserves` |
| 7. Records keep their owner (new) | a record keyed by an id, created by one account, cannot be overwritten by another | Revest `handleMultipleDeposits`, Nomad `process` |
| 8. Ether counted once (new) | in batch/multicall functions `msg.value` is credited at most once; the checker must follow self-delegatecalls | sushiSwap `batch` |
| 9. Predictable randomness (scope extension) | outcomes computed only from block data that a contract in the same block can predict | CVE-2018-17987 `determineWinner` |
| 10. Anyone-settable configuration (new) | variables read in pricing or accounting that any caller can set | Fortress Loan `submit` |

Other fixes:

| fix | what it changes | targets |
|---|---|---|
| Dependency-guided setup, depth 3 | choose setup transactions from the functions that write what the property reads (the dependency graph already lists them); allow 3 steps for multi-transaction candidates | CVE-2021-33403 `transfer` |
| Replay first, prune, parallelize | replay a symbolic counterexample as soon as it appears; check only sequences containing writers of the checked variable; spread checks over the CPUs | CVE-2021-34273 and CVE-2021-34272 originals; VTF, ShadowFinance, Ragnarok |
| Attacker contracts | an adversary that is a contract: callbacks (flash loans, token hooks) and fake tokens, factories or oracles passed as parameters | dfxFinance, BabySwap, AnySwap, templeDao, Bancor |
| Environment stubs | mock tokens, routers and pairs at hard-coded addresses; deploy an inherited contract when no leaf contract is deployable | VTF, ShadowFinance, Ragnarok, nimBus |
| Fewer false alarms | single-use rule: skip owner-only functions; require the marker to be set on every successful call | the 3 single-use findings above |
| LLM-proposed properties (optional) | the researcher's model (Gemma4 31B) proposes contract-specific properties in Step 2, which are verified and replayed like rule-made ones | defects no template states (e.g. CVE-2021-3004) |
| Separate tier for unreplayed violations (optional) | report violations from any symbolic state in a separate, lower-confidence tier (PropertyGPT's criterion); replayed findings stay the headline | defects reachable only from unreachable states |

Any of these would be designed from this benchmark, so re-running it afterwards is a development result, not a test.
A fair test needs a benchmark not used for the design, with its own labels, pre-registered; the frozen rules
(`f0acc0e40298cddf`) stay available to reproduce the results above.

## Rules v2 on the issue-free subset (development result)

**This is a development result, not a held-out evaluation.** The v2 rules were written after reading why the frozen
v1 rules missed defects on this benchmark (the section above). They read no label, use no function or variable name
as evidence, and were tested only on synthetic contracts written for them, but their design was informed by this
benchmark, so the numbers below say what v2 does on these units, not how it would do on new contracts.

Pre-registered in `bench/propertygpt/protocol_v2.json` (sha256 `9583c455…`, written 2026-12-03 18:35 UTC, before any
v2 run on a benchmark input). The frozen v1 rules (`f0acc0e40298cddf`) are unchanged on disk and every v1 result
above stays reproducible; v2 is an overlay installed in each child process (`src/patchwarden/rules_v2`, recorded rules
hash `f0acc0e40298cddf+v2.b71272265959`).

### The subset: units whose benchmark data has no issue

Ground truth is still the benchmark's own labels (`native_labels.json`, unchanged). A unit was left out only when
the benchmark data itself makes the label unusable or unfair to score against (`bench/propertygpt/subset_v2.json`,
written before any v2 run, with the quoted evidence for every exclusion):

| rule | meaning |
|---|---|
| I1 | the benchmark labels one or more functions and none of them exists in the released input |
| I2 | the benchmark names no vulnerable function (type only), so a finding cannot be located |
| I3 | PropertyGPT's own spreadsheet says the defect is not exploitable in this contract, or that only part of the vulnerable code is provided |
| I4 | the input contains the check whose absence the benchmark's own description names as the defect |

| unit | left out of | rule | evidence |
|---|---|---|---|
| CVE-2018-18425 port | A | I4 | the description says `doAirdrop` does not check the airdrop amount against the total supply (translated); the port has `require(totalDistributed.add(amount) <= totalSupply, ...)` at line 88. The original stays in B |
| CVE-2018-14089 port | A | I4 | the description quotes `allowance <= _value` as the defect; the port has `allowance >= _value` (line 25). The original stays in B |
| CVE-2019-15079 port | A | I1 | the labeled `EAI_TokenERC20` is not in the port. The original stays in B |
| CVE-2018-17111 | A, B | I3 | the CVE description the benchmark quotes: "This bug is not exploitable, because the code does not use this modifier." |
| CVE-2021-3004, CVE-2023-26488 | A, B | I2 | type "logic error", no function named |
| Bancor | C | I4 | the analysis says anyone can call `safeTransferFrom` to move other people's tokens (translated); in the input it calls `transferFrom`, which requires `allowance[from][msg.sender] >= value` |
| BeautyChain, BGLD, Umbrella, ChainSwap | C | I1 | `batchTransfer`, `_transfer`, `_withdraw`, `authQuotaOf` are not in the inputs |
| EulerFinance | C | I3 | the benchmark's note: "Only part of the vulnerability core code can be provided" |

Not treated as issues (the units stay in): defects that need a privileged caller or contracts the input does not
contain (a limitation of a deploy-and-replay detector, not of the data), a labeled function missing when another
labeled function exists (dfxFinance `flash`, monoSwap `_removeLiquidityHelper`), and the authors' simplified
re-creations. This leaves 35 inputs: A 7 ports, B 10 originals, C 18 incidents.

### What v2 changes

| change | what it does |
|---|---|
| T1 no free credit (new template) | a non-payable call with no external calls, by an unauthorized caller, that credits exactly one entry of a balance ledger by a caller-chosen amount must not raise the total of the entries it writes (aliases handled) |
| T2 account isolation, widened | the victim can be funded by the constructor (victim = deployer) or by an unguarded crediting call made before the checked sequence; ledgers keyed by token and account; only proposed where a cross-account decrease has no recognised authorization |
| T3 configuration integrity (new template) | an unauthorized caller cannot change a configuration variable that another function consumes (in conditions, payments or ledger writes); a one-time initialiser is first run by the deployer |
| T4 deep wraparound | the v1 wraparound property also after two calls of a function that credits the same entry (`[g, g, f]`), checked last |
| T6 pruning and early stop | sequences whose last call cannot change what the property observes (static write set) are skipped, since their prefix is checked; shortest sequences first; stop at the first violation with a witness |
| T7 single use | no longer proposed for functions guarded by an authorization check (the v1 false alarms on `cancelContract`) |

Not implemented (deferred): overflow in arbitrary expressions such as `msg.value * buyPrice` (CVE-2018-14087),
deploying an inherited contract when no leaf contract is deployable (nimBus), allowance-grant integrity (Cartel),
attacker contracts and environment stubs. What counts as a finding is unchanged: a replay-confirmed violation of an
applicable inferred requirement. The scoring code and the family table are unchanged; the new templates score as
accounting (T1), authorization (T3) and arithmetic (T4).

Development tests: 17 unit tests and 6 Halmos-backed integration tests on 5 synthetic contracts
(`tests/fixtures/rules_v2/`), including a correct token on which v2 must report nothing.

### Results (rules v2, 2026-12-03)

35 runs (one per subset input), 240 s per run on 2 CPUs with an 8 GiB memory cap, sequential, the v1 constraints.
Scored by `scripts/pgpt_v2.py score`; rows in `results/propertygpt_v2/score.json`, tables in
`results/propertygpt_v2/tables.md`.

| tool | Track A: 7 CVE ports | Track B: 10 CVE originals | Track C: 18 incidents |
|---|---|---|---|
| PropertyGPT (published) | 5/7 | not reported | 14/18 (6/18 without the knowledge the authors added) |
| patchwarden v1 (frozen) | 3/7 | 1/10 | 0/18 |
| **patchwarden v2 (development)** | **4/7** | **3/10** | **5/18** |
| Slither 0.11.6 (our run) | 1/7 | 1/10 | 5/18 |

Lenient counts equal the primary ones for v2 (4, 3, 5) and v1 (3, 1, 0). Runs cut by the 240 s limit: Track B 4,
Track C 2.

* v2 gains over v1, by the benchmark's labels: CVE-2021-33403 port (`transfer` wraps the recipient's balance after
  two setup calls), CVE-2021-34273 original (`owned()`, reached within the limit after v2's pruning), CVE-2019-15079 original (anyone
  can call the misnamed constructor `EAI_TokenERC20` and credit balances without payment), and five incidents: Dodo `init`, GYMNetwork
  `depositFromOtherContract`, elasticSwap `addLiquidity`/`removeLiquidity`, monoSwap `removeLiquidity`, templeDao
  `migrateStake`. It loses nothing v1 detected.
* Against PropertyGPT, unit by unit: Track A, both 4, PropertyGPT only 1 (CVE-2018-14087), v2 only 0, neither 2;
  Track C, both 5, PropertyGPT only 9, v2 only 0, neither 4.
* Still missed (examples): the `msg.value * buyPrice` overflow (no template), Nomad, Revest, Cartel, BabySwap,
  sushiSwap (no template states them), VTF, ShadowFinance and Ragnarok (time limit; they need environment contracts),
  nimBus (no deployable contract), the CVE-2018-14089 and CVE-2018-18425 originals (no v2 finding in the labeled
  function; the CVE-2018-18425 run hit the time limit). An earlier version of this bullet blamed the type mapping;
  that was wrong (erratum D5).
* Replay-confirmed v2 findings away from the labeled functions (not scored): 11, listed in
  `results/propertygpt_v2/tables.md` (e.g. `addToken` crediting without payment in the CVE-2021-33403 port, the
  owner-settable `buyPrice` in the CVE-2018-14087 port, `simulateOldStake` in templeDao).

## Rules v3 and the model-proposed-properties arm on the issue-free subset (development result)

**This is a development result, not a held-out evaluation.** The v3 rules were written after reading why v1 and v2
missed defects on this benchmark (the sections above, and a per-unit reading of the v2 runs), and two benchmark
inputs (Revest, SushiSwap) were read to calibrate two inference rules. The rules read no label, use no function or
variable name as evidence, and were tested only on synthetic contracts written for them
(`tests/fixtures/rules_v3/`), but their design was informed by this benchmark. The numbers say what v3 does on these
35 units, not how it would do on new contracts.

Pre-registered in `bench/propertygpt/protocol_v3.json` (sha256 `ffebbbc6f9c79cfe…`, written 2026-12-04 05:58 UTC,
before any v3 run on a benchmark input). Same subset (`subset_v2.json`), same ground truth (the benchmark's own
labels), same scoring code. v1 (`f0acc0e40298cddf`) and v2 (`f0acc0e40298cddf+v2.b71272265959`) are unchanged on disk and stay
reproducible; v3 is a further overlay installed in each child process (`src/patchwarden/rules_v3`, rules hash
`f0acc0e40298cddf+v2.b71272265959+v3.79b778d7621b`).

### What v3 changes

| change | what it does |
|---|---|
| U1 no free credit, refined | measured around the last call of a sequence (so setup calls can create the state); allowance tables and caller-first nested entries written by assignment are not balances |
| U1b single use, refined | not proposed when the "used" marker is not written on every successful path |
| U2 account isolation, widened | a payable or calling function may fund the victim; deployments that fund no account go to tier 2 (below) |
| U3 configuration integrity, widened | constant-key mapping entries; initialisers that take no caller input; a function that gates itself on a value its caller sets |
| U4 overflow in expressions (new) | unchecked `+` and `*` of caller-influenced operands that are written to storage, sent, or passed on must not wrap (e.g. `msg.value * buyPrice`) |
| U5 supply consistency (new) | the change in the ledger entries a call writes equals the change in the supply variable(s) updated together with that ledger elsewhere |
| U6 a check made in one place holds everywhere (new) | a bound one function enforces on a value holds after every call that updates it |
| U7 records keep their owner (new) | a record created by one account under an id of its choice is not changed by another account's call |
| U8 ether counted once (new) | `msg.value` is counted once across a self-`delegatecall` batch; pinned batch payloads are replayed |
| U9 ether to an address the caller cannot set | false-alarm fix: ether paid to a stored address only the constructor or a guarded function sets is not "taken" by the caller; predictable randomness goes to the static tier |
| U10 stored addresses | the unauthorized caller differs from every stored address |
| scheduling | exploration engine on (frozen semantic order, then shortest sequences first), depth 3, setup prefixes chosen by read/write dependency, last calls that cannot change what the property observes are pruned, two Halmos workers |
| environment | neutral stubs at hard-coded addresses and at one attacker address; a contract inheriting an interface function implemented by a public getter is deployable; a fallback target when no contract is deployable |

What counts as a finding is unchanged: a replay-confirmed violation of an applicable inferred requirement. The new
templates score as arithmetic (U4), asset conservation (U5), state transition (U6), account isolation (U7) and
accounting (U8); the category table is unchanged.

**Separate tiers (reported, never counted as detected).** *Tier 2*: isolation candidates that no deployed state can
fund are checked from symbolic storage for at most 60 s; such a violation is never replayed (it may need a state the
contract cannot reach). *Static*: block data hashed or reduced into a branch, an index or a payment.

**The model-proposed-properties arm (exploratory).** The researcher's model (Gemma4 31B on Ollama Cloud, as in the
earlier arms; options as pre-registered for the pilot, except a 64k context) reads the input's source and the
analysed contract's entry points and state variables, and proposes up to 8 properties in a small expression language (an invariant over
the state after the calls, or a contract for one function: require/ensure over the state before and after, the
arguments and the caller). One repair call gets the validation errors. patchwarden then checks only those properties,
with the same machinery and limits (a function property is pinned as the last call, after up to two setup calls;
an invariant is checked over sequences of one to three calls; multi-call sequences are kept only when every call
writes state a later call reads), and replays any violation. A contract whose constructor takes parameters is
deployed with the same synthesized typed arguments as in the main arm (deviation D4). A violated model property is not an established
requirement (the property can be wrong), and the benchmark's contracts and incidents are public and may be in the
model's training data.

### Results (rules v3 and the model arm, 2026-12-04)

Scored by `scripts/pgpt_v3.py score` with the same criteria as v1 and v2 (`results/propertygpt_v3/score.json`; the
per-unit table and every finding away from the labels are in `results/propertygpt_v3/tables.md`). Detected units,
primary / corrected (D2) / lenient:

| tool | Track A: CVE ports (7) | Track B: CVE originals (10) | Track C: incidents (18) |
|---|---|---|---|
| PropertyGPT (published) | 5 | not reported | 14 (6 without added knowledge) |
| patchwarden v1 (frozen) | 3 / 3 / 3 | 1 / 1 / 1 | 0 / 0 / 0 |
| patchwarden v2 (development) | 4 / 4 / 4 | 3 / 3 / 3 | 5 / 5 / 5 |
| **patchwarden v3 (development)** | **3 / 3 / 3** | **5 / 6 / 6** | **9 / 9 / 9** |
| model-proposed-properties arm (exploratory) | 3 / 3 / 3 | 5 / 6 / 6 | 8 / 8 / 8 |
| v3 or the arm | 3 / 3 / 3 | 7 / 7 / 7 | 12 / 12 / 12 |
| Slither 0.11.6 (our run) | 1 / 1 / 2 | 1 / 1 / 1 | 5 / 5 / 5 |
| GPTScan+ / Slither / Mythril / Manticore (published) | 4 / 1 / 3 / 0 | not reported | not reported |

As for every tool, a unit counts when a confirmed finding lies in a labeled function with a compatible family; that
is evidence at the labeled location, not proof that the finding is the labeled root cause.

* **v3 against v2.** Track C 5 → 9: gained Melo (`mint`), FortressLoan (`submit`), Revest
  (`handleMultipleDeposits`), Cartel (`transferFrom`) and SushiSwap (`batch`); lost DODO (`init`). Track B 3 → 5:
  gained the CVE-2018-14089 (`transferFrom`) and CVE-2021-34272 (`owned`) originals; the corrected column adds the
  CVE-2018-18425 original (`doAirdrop`, an idempotency finding). Track A 4 → 3: lost the CVE-2021-33403 port
  (`transfer`).
* **Two of the Track C gains are not evidence that the rules generalise.** Revest and SushiSwap are the two inputs
  that were read to calibrate the record-integrity (U7) and ether-counted-once (U8) rules, and v3 detects them with
  exactly those rules. Without them v3 detects 7 of the 18 incidents.
* **Why v3 lost two units.** CVE-2021-33403 port: v2 found the `transfer` overflow with a three-call check
  (`addToken`, `addToken`, `transfer`); in v3 the new and widened candidates on the same contract used the 240 s first
  and that check never ran (the run is time-limited). DODO: the symbolic run found the same violation of `init` as v2,
  but the concrete replay did not reproduce it (the replayed `init` left every observed variable unchanged), so it is
  not a confirmed finding. v2's witness passed the contract itself as the quote token; v3's passes a fixed address from
  the symbolic run (`0x…aaaa0002`). The cause is not established; the likeliest is a mismatch between v3's symbolic
  deployment, which creates an environment stub first, and the replay.
* **Against PropertyGPT, unit by unit.** Track A: both 3, PropertyGPT only 2 (CVE-2021-33403, CVE-2018-14087), v3
  only 0, neither 2. Track C: both 8, PropertyGPT only 6 (dfxFinance, DODO, nimBus, Nomad, ShadowFinance, Ragnarok),
  v3 only 1 (SushiSwap, one of the calibration inputs), neither 3 (AnySwap, VTF, BabySwap). Of the 6 incidents
  PropertyGPT detects without added knowledge, v3 detects 3 (elasticSwap, Revest, Cartel), and v3 or the arm 5 (adding
  dfxFinance and Nomad); neither detects nimBus.
* **The model-proposed-properties arm.** After D4 the model proposed 250 properties for the 35 inputs and 236 were
  usable (none for AnySwap). The arm confirmed 45 violations of them by replay, in 22 units; 3 of 7 ports, 5 of 10
  originals (6 corrected) and 8 of 18 incidents have one in a labeled function with a compatible family (the family the
  model declared). It detects 5 units v3 misses (the CVE-2018-18425 and CVE-2018-14087 originals, dfxFinance, Nomad,
  Ragnarok) and misses 6 that v3 detects. A violated model property is not an established requirement, the model may
  have seen these public contracts and incidents in training, and the proposals are one sample.
* **Separate tiers (never counted).** The static tier reports predictable randomness in the labeled `determineWinner`
  of both CVE-2018-17987 inputs (type bad randomness; PropertyGPT also misses this CVE); no confirmed finding of any arm
  is there. Tier 2 (symbolic storage, never replayed) reports one violation, in a labeled function of Cartel, which
  the main criterion detects anyway.
* **Time.** 9 of the 35 v3 runs were cut at 240 s (A 1, B 4, C 4), and 1 arm run (ShadowFinance); median wall time
  105 s for v3 and 241 s for the arm, 1.3 h and 1.7 h in total on 4 CPUs. One v3 "time-limited" run is mislabelled:
  AnySwap ended after 1.3 s because no harness could be generated (its state variable `wNATIVE` cannot be observed);
  v2 recorded the same as unsupported.
* **Findings away from the labeled functions (not scored).** v3: 13, the arm: 9, listed in
  `results/propertygpt_v3/tables.md` (for example `addToken` crediting without payment in the CVE-2021-33403 port,
  `setPrices` changing `buyPrice` in the CVE-2018-14087 port, `withdrawTokens` against the commitments total in
  SushiSwap). Each is a replay-confirmed violation of an inferred or model-proposed property and needs review before
  it is called a defect.

**What these numbers say.** On the same 35 inputs and with the same scorer, v3 detects more labeled units than v2 on
Tracks B and C and one fewer on Track A; with the model arm, 12 of the 18 incidents. v3 was designed after reading
this benchmark's misses and two of its inputs, so this shows that the rules can express these defects, not how they
would do on new contracts. PropertyGPT's counts are published results of its own setup, not a re-run, and the
comparison says nothing about which tool is better in general. A held-out evaluation needs a benchmark not used for the
design.

### Deviations from the v3 protocol

All are recorded in `bench/propertygpt/deviations.json` against `protocol_v3.json`. Nothing was deleted: every
set-aside record is kept and reported next to its re-run.

* **D2, a corrected column (recorded before any v3 run).** No family restriction for the benchmark type "logic
  error" (location alone). It changes one Track B unit for v3 and one for the arm. The reason D2 gave (that no finding
  could match that type under the primary criterion) was wrong; see D5. The primary column is the headline.
* **D3, two main-arm units re-run (my error).** A development test (Halmos, two workers) ran on the same CPUs for 54 s
  while the main arm was running, against the pre-registered one-unit-at-a-time condition. It overlapped the last
  ~33 s of the CVE-2021-34273 original and the first ~21 s of the CVE-2021-33403 port. Both were re-run alone after
  the main arm and the re-runs are scored; the overlapped runs are kept in
  `results/propertygpt_v3/detection/patchwarden_v3/superseded/D3/`. The verdicts are the same either way (the
  CVE-2021-34273 original detected, the CVE-2021-33403 port not).
* **D4, constructor arguments in the model arm (a bug, found before any arm check).** The arm's translation gave the
  model-proposed properties no constructor arguments, so for the 8 inputs whose analysed contract's constructor takes
  parameters no proposed property could be used, after the proposal call or the repair call. The fix gives those
  properties the same synthesized, typed constructor arguments as the main arm's properties (recorded as an
  assumption on each). The proposal step was re-run for exactly those 8 units (the first proposals are kept in
  `results/propertygpt_v3/llm/proposals/superseded/D4/`); the other 27 proposals are unchanged. The locked-file check
  accepts the new hashes D4 lists, and `scripts/pgpt_v3.py` gained the `supersede` command and reports set-aside
  records. After the re-proposal 7 of the 8 units have usable properties; AnySwap still has none, because every one
  of its properties uses `block.timestamp`, which the property language does not offer.
* **D5, an erratum to D2 (recorded after the scoring).** The scorer loads the Phase 6 addition to the category table,
  which gives "accounting" (the category of "logic error") the families accounting, asset conservation, account
  isolation, asset outflow and authorization; the v1, v2 and v3 scorings all used it. No score changes; the statements
  in this document that no finding could match "logic error" are corrected.

**Development tests.** `tests/unit/test_rules_v3.py`: 19 passed (after D4). `tests/integration/test_rules_v3_synthetic.py`:
12 passed (before the pre-registration). `tests/integration/test_llmprops_synthetic.py`: 6 passed with the D4 change
(the run that overlapped the main arm, D3). The whole unit suite: 644 passed, 4 skipped, 2 failed; both failures need
the sb-heists dataset tasks, which are not in this container, and neither touches v3 code.

## Rules v4 and the retrieval model arms on the issue-free subset (development result)

**This is a development result, not a held-out evaluation.** Rules v4 fixes defects found by reading the v3 runs on
this benchmark (a DODO witness that did not replay, the missed CVE-2018-14087 operand, time spent on one-call units
on ShadowFinance, Ragnarok and CVE-2021-33403); the v4 inference was run on the CVE-2018-14087 inputs while it was
written (inference only, no checking). The model arms adopt PropertyGPT's published ingredients (retrieval of
reference properties, a revision budget, about 16 properties per contract) after reading v3's results. No label,
no name used as evidence and no benchmark input is used by the code or its tests, but the design was informed by
this benchmark, so the numbers say what v4 does on these 35 units, not how it would do on new contracts.

Pre-registered in `bench/propertygpt/protocol_v4.json` (sha256 `0415f6fdc6950f79…`, written 2026-12-04 11:30 UTC, before any v4
proposal or check on a benchmark input). Same subset (`subset_v2.json`), same ground truth (the benchmark's own labels), same
scoring code. v1, v2 and v3 are unchanged on disk and stay reproducible; v4 is a further overlay installed in each
child process (`src/patchwarden/rules_v4`, rules hash `f0acc0e40298cddf+v2.b71272265959+v3.79b778d7621b+v4.8c0491167d99`).

### What v4 changes (rules)

| change | what it does |
|---|---|
| F1 environment stub | the neutral stub's runtime code is etched at the stubbed addresses; no instance is created, so the symbolic run has no address the concrete replay lacks (v3's DODO witness passed the instance's address) |
| F2 operand order | writes are ordered by where the measured function calls the internal function that makes them, so `setPrices(p); msg.value * buyPrice` sees `buyPrice = p` |
| F3 multiplication probe | a second candidate per unchecked multiplication with one operand pinned to `2**(bits-1)` (the product becomes a shift the solver decides quickly); a probe narrows, never widens |
| S1 one-call pruning | an enumerated one-call unit whose call cannot change what the property observes is not checked |
| S2 short first pass | every unit first runs with a 20 s cap; units stopped by it run again with v3's cap after every unit had its first pass |
| modular tier | after the main run, under its own 60 s: every candidate the main run did not confirm, one call at a time from an arbitrary storage state (PropertyGPT's checking order); never replayed, never counted |

### The model arms (exploratory)

The v4 model arm (`src/patchwarden/llmprops_v4`) changes three things relative to v3's arm, each taken from PropertyGPT:

1. **Retrieval.** PropertyGPT's knowledge base (622 Certora properties from 21 audited projects, with the authors'
   two natural-language descriptions of each; commit `24a80982`, kept outside this repository) is indexed with
   BM25 over identifier words. The analysed contract's names (contract, functions, parameters, state variables)
   select 40 candidates; the model picks at most 6 as references; their CVL and descriptions are shown in the
   generation prompt. No knowledge-base project is the codebase of a subset unit (checked and recorded:
   `sushi_benttobox` is BentoBox, not the MISO auction of the SushiSwap incident, and no entry pairs a batch with
   `msg.value` or `delegatecall`).
2. **Revision budget and size.** Up to 16 properties and up to 9 repair rounds (PropertyGPT's budget), each round
   returning the validation and compilation errors of the rejected properties; accepted properties are kept.
3. **A wider property language.** Besides invariants and function contracts, a *transition* (Certora's parametric
   rule: a requirement over every successful call of any entry point), and view calls (`pre.balanceOf(a)`,
   `post.totalSupply()`) evaluated by `staticcall` inside the harness and the replay.

Three arms separate the effect of retrieval from the effect of the model:

| arm | model | retrieval | role |
|---|---|---|---|
| `patchwarden_v4_rag_glm` | glm-5.3-flash (researcher's choice) | yes | the v4 model arm |
| `patchwarden_v4_rag_gemma` | gemma4:31b (the model of the earlier arms) | yes | model ablation |
| `patchwarden_v4_norag_glm` | glm-5.3-flash | no | retrieval ablation |

Both models run on Ollama Cloud with identical options (temperature 0.2, 131072-token context, 65536-token
output limit, thinking at each model's default, seed = call index). Checking uses the v4 machinery and limits;
only replay-confirmed violations count, and a violated model property is not an established requirement (the
property can be wrong). The benchmark's contracts and incidents are public and may be in either model's training
data, and the knowledge base was built by the authors who also built this benchmark.

A property may call only the contract's view functions and type conversions; anything else (for example a call on
an argument, `arg.owner()`) is a validation error returned to the model. This rule was added before the
pre-registration, after the runner's plumbing test on a synthetic layout showed such a property passing validation
and then failing to build.

### Results (rules v4 and the model arms, 2026-12-04)

Scored by `scripts/pgpt_v4.py score` with the same criteria as v1 to v3 (`results/propertygpt_v4/score.json`; the
per-unit table, the paired lists and every finding away from the labels are in `results/propertygpt_v4/tables.md`).
Detected units, primary / corrected (D2) / lenient; the last column is the primary count over all 35 units:

| tool | Track A: CVE ports (7) | Track B: CVE originals (10) | Track C: incidents (18) | all (35) |
|---|---|---|---|---|
| PropertyGPT (published) | 5 | not reported | 14 (6 without added knowledge) | – |
| patchwarden v1 (frozen) | 3 / 3 / 3 | 1 / 1 / 1 | 0 / 0 / 0 | 4 |
| patchwarden v2 (development) | 4 / 4 / 4 | 3 / 3 / 3 | 5 / 5 / 5 | 12 |
| patchwarden v3 (development) | 3 / 3 / 3 | 5 / 6 / 6 | 9 / 9 / 9 | 17 |
| v3 model arm (gemma4:31b, no retrieval) | 3 / 3 / 3 | 5 / 6 / 6 | 8 / 8 / 8 | 16 |
| **patchwarden v4 (development)** | **4 / 4 / 4** | **6 / 6 / 6** | **9 / 9 / 9** | **19** |
| **v4 model arm: retrieval + glm-5.3-flash** | **4 / 4 / 4** | **5 / 5 / 5** | **9 / 9 / 9** | **18** |
| retrieval + gemma4:31b (model ablation) | 2 / 2 / 2 | 4 / 4 / 4 | 5 / 5 / 5 | 11 |
| glm-5.3-flash, no retrieval (retrieval ablation) | 4 / 4 / 4 | 5 / 5 / 5 | 8 / 8 / 8 | 17 |
| v4 or the v4 model arm | 4 / 4 / 4 | 7 / 7 / 7 | 11 / 11 / 11 | 22 |
| v3 or the v3 arm | 3 / 3 / 3 | 7 / 7 / 7 | 12 / 12 / 12 | 22 |
| Slither 0.11.6 (our run) | 1 / 1 / 2 | 1 / 1 / 1 | 5 / 5 / 5 | 7 |

The glm arms' numbers include the re-proposals of deviation V4-D2. As pre-registered (the re-proposed units counted
as not detected) they are the same, 18 and 17, because no re-proposed unit was detected. The paired comparisons
below are exact two-sided McNemar tests over the 35 units; with 35 units only large differences can reach
significance.

* **v4 against v3 (rules): 17 → 19, p = 0.63.** Gained the CVE-2018-14087 port (`fallback`, ported as `test`: the
  overflow of `msg.value * buyPrice` once `setPrices` has set the price, found with F2's operand order and F3's
  multiplication probe), the CVE-2018-18425 original
  (`doAirdrop`: a `no_free_credit` violation, an accounting family the primary criterion accepts for "logic error",
  where v3 had only the idempotency finding of the corrected column) and Ragnarok (`transferOwnership`: three
  replay-confirmed violations, the first after 98 s; v3's run reached one `transferOwnership` sequence in its 240 s,
  without a violation). Lost Cartel.
* **Why v4 lost Cartel.** v3 confirmed the `approve` → `transferFrom` violation of `no_free_credit` with a 28 s check.
  v4's short first pass (S2) stopped the same check at its 20 s cap, as it stopped 21 of the run's 25 checks (2 more
  were cut by the end of the budget), and the 240 s ran out before any second pass. This is the cost of S2 on an input where most checks need more than 20 s; the
  exploratory budget check below looks at it. Tier 2 reports a violation in Cartel's labeled function, not counted.
* **The v4 model arm against v3's arm: 16 → 18, p = 0.69.** Gained the CVE-2018-14087 port, ElasticSwap, FortressLoan
  and Revest; lost MonoSwap and Cartel, both in runs that used the whole budget (the modular tier reports a violation
  in a labeled function of each, not counted).
* **Combined, and since v1.** v4 or its model arm detects 22 of 35, as v3 or its arm did (gained the CVE-2018-14087
  port, lost Cartel; p = 1). The rules went from 4 (v1) to 12 (v2, p = 0.008), 17 (v3, p = 0.18) and 19 (v4,
  p = 0.63); v1 to v4 is p = 6.1 × 10⁻⁵. The gain over the frozen v1 is clear; the step from v3 to v4 cannot be told
  apart from chance on 35 units.
* **Model ablation (both with retrieval): glm 18, gemma 11, p = 0.065.** Only glm: the CVE-2021-34273 port, the
  CVE-2021-34272 port and original, the CVE-2018-14087 port, GymNetwork, Nomad, FortressLoan, Revest and TempleDAO;
  only gemma: the CVE-2021-33403 port and MonoSwap.
* **Retrieval ablation (both glm): with 18, without 17, p = 1.** The one difference is ElasticSwap (with retrieval
  only). On these units the choice of model made a larger difference than retrieval.
* **Against PropertyGPT, unit by unit (v4 or its model arm).** Track A: both 4, PropertyGPT only 1 (CVE-2021-33403),
  v4 only 0, neither 2 (CVE-2018-14085, CVE-2018-17987). Track C: both 10, PropertyGPT only 4 (DODO, nimBus,
  ShadowFinance, Cartel), v4 only 1 (SushiSwap, one of v3's calibration inputs), neither 3 (AnySwap, VTF, BabySwap).
  Of the 6 incidents PropertyGPT detects without added knowledge, v4 or its arm detects 4 (dfxFinance, elasticSwap,
  Nomad, Revest; not nimBus or Cartel).
* **Separate tiers (never counted).** Static: predictable randomness in the labeled `determineWinner` of both
  CVE-2018-17987 inputs, as in v3. Tier 2: one violation, in a labeled function of Cartel. Modular tier (one call
  from an arbitrary storage state, 60 s, never replayed): violations in labeled functions of the CVE-2021-33403 port,
  the CVE-2021-34273 port and original, the CVE-2018-14089 original, MonoSwap, Nomad and Cartel (per arm in
  `tables.md`). Where the counted result misses the unit (Cartel in every v4 arm, the CVE-2021-33403 port in the
  rules arm) these are leads that a replay of modular counterexamples might confirm; as they stand they may need a
  storage state the contract cannot reach.
* **Time.** Runs cut by the 240 s budget: v4 14 of 35, the glm arm 18, gemma 21, glm without retrieval 22 (v3 9,
  v3's arm 1). Median wall time 110 s for v4 and 271 to 301 s for the model arms; 1.5 h in total for v4 and 2.1 to
  2.3 h per model arm on 4 CPUs, one unit at a time.
* **Proposals.** glm with retrieval: 466 properties accepted, none rejected, 81 model calls (11 repair calls),
  11,303 s of model time, 0.83 M prompt and 1.55 M output tokens, 1 reply cut at the output limit. gemma with
  retrieval: 417 accepted, 15 rejected after repairs, 115 calls (45 repair calls), 231 s, 1.40 M and 0.07 M tokens.
  glm without retrieval: 469 accepted, 51 calls (16 repair calls), 12,975 s, 0.22 M and 1.62 M tokens, 4 replies cut.
  Every unit has a proposal in every arm (after V4-D1 and V4-D2), but AnySwap's has no usable property in any arm, as
  in v3. With retrieval both models chose 6 reference properties per unit (median), most often from the knowledge
  base's rocket_joe, aave_v3, openzepplin and aave_vault projects; no selection fell back to the lexical ranking. The
  model listing matched the pre-registered digest throughout.
* **Findings away from the labeled functions (not scored).** v4: 14 in 9 units; the glm arm: 36 in 12; gemma: 6 in
  4; glm without retrieval: 38 in 13, listed in `tables.md`. Each is a replay-confirmed violation of an inferred or
  model-proposed property and needs review before it is called a defect: some concern a defect other than the
  labeled one (for example the `distributeToken` underflow in the CVE-2021-34273 original, whose label is the access
  defect in `owned`), and a model property can simply be wrong.

**What these numbers say.** On the same 35 inputs, with the same labels and scorer, v4 detects two more units than
v3, and its model arm two more than v3's arm, but together they detect the same 22, and no change from v3 can be
told apart from chance at this size. Replacing gemma4:31b with glm-5.3-flash is the largest effect measured in the
model arms (18 against 11, p = 0.065); retrieval from PropertyGPT's knowledge base changed one unit. PropertyGPT's
published results stay ahead on both tracks where they are reported (Track A 5 against 4, Track C 14 against 11), and
four incidents are detected only by PropertyGPT. v4 and its arms were designed after reading this benchmark's
results, so these are development results: they say nothing about new contracts or about which tool is better in
general.

### Deviations from the v4 protocol

Recorded in `bench/propertygpt/deviations.json` against `protocol_v4.json`; every set-aside record is kept and the
scorer lists it next to its re-run.

* **V4-D1 (13:47 UTC).** The no-retrieval glm proposal for the CVE-2018-17987 original got "HTTP 502: upstream
  request failed" on all three pre-registered attempts. As pre-registered for an infrastructure error, the proposal
  was made again (three more attempts), which failed the same way. V4-D1 read this as a transient service error;
  V4-D2 records that the reading was wrong.
* **V4-D2 (14:44 UTC), streamed model requests.** Recorded from the model-call records only (times and HTTP
  statuses), while the glm arms' propose steps were running and before any check or scoring of a glm arm. Every
  failed request had ended after 300.1 to 300.4 s, and every reply that arrived had taken less than 300 s: the
  connection between this machine and the model service cuts a non-streamed request whose reply is not complete
  within about 300 s, queue wait included. The pre-registered per-call timeout is 1200 s; the 300 s cut was not known
  at pre-registration. A glm-5.3-flash reply that needs more than 300 s therefore never arrives, and a proposal fails
  when every attempt needs that long. The change: `scripts/pgpt_v4.py propose --transport stream` sends each call
  with `"stream": true` (same model, messages, options and seed) and joins the streamed pieces into the reply; each
  glm-arm unit whose proposal ended with no reply after the pre-registered attempts was proposed once more this way,
  after both glm propose steps had finished. Units whose proposals got a reply keep them. The re-proposed units were
  DODO and VTF (glm arm) and the CVE-2018-17987 original, DODO and VTF (no-retrieval arm); a dated revision (18:26 UTC)
  added the three that failed after the record was written, before any of them was re-proposed. To diagnose the
  cut, five short requests outside the benchmark were sent to the same service between 14:22 and 14:42 UTC while the
  glm arms ran; they may have added queue time to the arms' requests in that window.

  Outcome: each of the five re-proposals got its replies on the first attempt. 6 of their 13 calls took 306 to 371 s,
  longer than the cut; the single call for the CVE-2018-17987 original took 195 s, so it would have arrived without
  streaming this time. The checks of the re-proposed units confirmed no finding (DODO and VTF in both glm arms, the
  CVE-2018-17987 original in the no-retrieval arm), so the numbers with the re-proposals and as pre-registered are
  the same. The error records are kept under `results/propertygpt_v4/llm/<arm>/proposals/superseded/` (V4-D1, V4-D2),
  the pre-registered `scripts/pgpt_v4.py` under `bench/propertygpt/code_before_deviation/V4-D2/`, and the transport
  has a development test, `tests/unit/test_pgpt_v4_transport.py` (8 passed).
* **Solver memory kills (disclosed; not a recorded deviation).** The pre-registered limit (8 GiB of address space)
  applies to each process separately; all the processes in the container share its 14.3 GB of memory. The kernel
  killed 9 z3 processes when that was exhausted: 4 in the rules arm's ElasticSwap check (12:31 to 12:33 UTC, 4.6 to
  5.9 GB each), 1 in the gemma arm's ElasticSwap check (14:30) and 4 in the glm arm's Ragnarok check (17:16 to 17:20,
  2.2 to 3.0 GB each). A killed solver leaves its symbolic check undecided, so a kill can hide a finding but cannot
  create one. All three checks still detected their unit; no count depends on the kills.

**Development tests (v4).** `tests/unit/test_rules_v4.py` and `tests/unit/test_llmprops_v4.py`: 34 passed;
`tests/integration/test_rules_v4_synthetic.py` and `tests/integration/test_llmprops_v4_synthetic.py`: 9 passed,
1 skipped (before the pre-registration); the whole unit suite: 678 passed, 4 skipped, 2 failed (the two tests that
need the sb-heists dataset tasks, as for v3); `tests/unit/test_pgpt_v4_transport.py` (V4-D2): 8 passed.

### Exploratory budget check (not pre-registered)

**Not pre-registered and not part of the v4 result.** Designed after the v4 results showed that on large inputs most
checks postponed by the 20 s first pass never got their second pass (Cartel above). It asks whether the misses of
runs that used their whole budget come from the size of the 240 s budget or from how v4 splits it, and re-checks
units with v4's own code and v4's proposals (no model calls), changing one setting
(`scripts/pgpt_v4_explore_budget.py`; the plan, `results/propertygpt_v4_explore/plan.json`, was written before the
first run and selects the units from v4's final records; every record carries an `exploratory` field):

* **A, more time:** a 960 s budget with v4's caps (20 s first pass, 60 s second pass), on the units an arm missed
  after using its whole 240 s (rules arm 8, glm arm 13).
* **B, reserved second pass:** v4's 240 s, but once a third of the budget is left, postponed checks run before any
  first-pass check that has not started; on every unit whose run used its whole 240 s, detected or not (rules arm 16,
  glm arm 21), because this can lose detections as well as gain them.

Amendment 1 (`results/propertygpt_v4_explore/plan_amendment_1.json`, 20:01 UTC): the first version of B changed only
which check a worker takes next. A worker takes six checks at a time (v4's build batching), so a batch taken just
before the reserve point kept running first-pass checks to the end of the budget; the first B run showed it (its only
second-pass check started at 237 s). Since the amendment a worker hands back the first-pass checks of its batch that
have not started. That first run is set aside, unscored, under `results/propertygpt_v4_explore/superseded/`, and B
runs again from its first unit. The results are exploratory: they can inform the design of a later pre-registered
version and do not change any v4 number.

**Setting B results** (20:01 to 22:58 UTC; v4's scorer and the benchmark's labels;
`results/propertygpt_v4_explore/B/score.json`). Detected units, with B's result in place of v4's for the re-run units.
Every unit B did not re-run keeps v4's result. Their v4 runs stopped because no checks were left, not because
time ran out: each check had run or belonged to a property already confirmed. So the reserve could at most have
reordered their last checks.

| Detected units, v4 → B | Track A (7) | Track B (10) | Track C (18) |
|---|---|---|---|
| Rules v4 | 4 → 4 | 6 → 6 | 9 → 10 |
| glm arm | 4 → 4 | 5 → 5 | 9 → 10 |
| Either (union) | 4 → 4 | 7 → 7 | 11 → 12 |

Primary, corrected and lenient give the same counts.

* **One unit gained, none lost.** Both arms gained DODO, each from a second-pass check of `init`, the labeled
  function. v4's first pass had stopped that check at 20 s and never retried it. The rules arm's check is
  `config_integrity` on `init` (167 to 215 s; the same finding v2 confirmed), and the glm arm's is the property
  `llm4.pgpt-inc-dodo.9b6cbedd.0` (164 to 197 s). Both were confirmed by replay. No other unit changed.
* **Not recovered:** the CVE-2021-33403 port, Cartel, nimBus and ShadowFinance. In the rules arm, all 15 of Cartel's
  postponed checks are sequences of the property v3 confirmed. B retried 5 of them, but not `approve` then
  `transferFrom`, the sequence v3 confirmed (in 28 s).
* **Scheduling.** Second-pass checks:
  * Run: 6 → 53 (rules) and 2 → 58 (glm).
  * Finished within the 60 s cap: 11 (rules) and 16 (glm). The rest reached the cap or the end of the budget.
  * Postponed checks never retried: 133 → 48 (rules) and 177 → 64 (glm).

  The cost is first-pass checks, which fell from 771 to 648 (rules) and from 1,672 to 1,449 (glm), about 15% fewer.
  None of the dropped checks changed a result on these units.
* **Findings.** Claimed findings went from 23 to 24 in the rules arm (DODO) and stayed at 48 in the glm arm. Findings
  away from the label were unchanged (8 and 24).
* **Memory.** 19 solver processes were killed for lack of memory:
  * Rules arm: ElasticSwap 7, Ragnarok 1.
  * glm arm: ElasticSwap 3, Ragnarok 8.

  v4's runs of the same two arms had 8 such kills. Both units were still detected in both arms. Longer second-pass
  checks use more solver memory.

On this subset, 240 s was enough for DODO once postponed checks got their turn, so v4's DODO miss came from how it
splits its budget.

**Setting A results** (22:58 UTC on 4 December to 05:35 UTC on 5 December, with the interruption described below;
`results/propertygpt_v4_explore/A/score.json`). A re-ran only units an arm had missed, so it can show gains but not
losses; every other unit keeps v4's result. Each record's `constraints` field repeats v4's protocol (240 s); its
`exploratory` field gives the setting the run used (960 s).

| Detected units, v4 → A | Track A (7) | Track B (10) | Track C (18) |
|---|---|---|---|
| Rules v4 | 4 → 5 | 6 → 6 | 9 → 11 |
| glm arm | 4 → 5 | 5 → 5 | 9 → 10 |
| Either (union) | 4 → 5 | 7 → 7 | 11 → 13 |

Primary, corrected and lenient give the same counts.

* **Three units gained.** Each came from a finding in the labeled function, confirmed by replay.
  * **The CVE-2021-33403 port (Track A), both arms.** Both findings are on `transfer` after two `addToken` calls, a
    three-call sequence that v4's runs never reached in 240 s. Rules arm: `no_wraparound_deep`, the overflow of
    `balances[_to]` (first-pass check, 369 to 386 s). glm arm: the property
    `llm4.pgpt-cve-2021-33403.2708ea88.6`, "a transfer never leaves the recipient with a smaller balance" (first-pass
    check, 687 to 701 s).
  * **Cartel, both arms, on `approve` then `transferFrom`.** Rules arm: `no_free_credit`, the sequence v3
    confirmed, in a second-pass check (407 to 450 s). Its first-pass attempts had stopped at the 20 s cap, as in v4.
    glm arm: the property `llm4.pgpt-inc-cartel.b28b8299.8`, "a zero-amount `transferFrom` leaves every allowance
    unchanged", in a first-pass check that started at 258 s, just past v4's 240 s.
  * **DODO, rules arm only.** `config_integrity` on `init`, in a second-pass check (556 to 599 s): the finding B also
    confirmed. In the glm arm, all 22 checks whose sequence starts with `init` were postponed and never retried, because
    its second pass never started. Among them was `llm4.pgpt-inc-dodo.9b6cbedd.0`, the property B confirmed.
* **Not recovered:**
  * both arms: nimBus, VTF and ShadowFinance;
  * glm arm: DODO, MonoSwap, SushiSwap, BabySwap and the CVE-2018-17987 port;
  * every Track B original in the plan: the CVE-2021-33403 original (both arms), the CVE-2018-14087 original (rules
    arm), and the CVE-2018-14089 and CVE-2018-17987 originals (glm arm).
* **More time mostly ran more first-pass checks.** 5 of the rules arm's 8 runs and 10 of the glm arm's 13 still
  ended at the 960 s limit.
  * First-pass checks: 417 → 1,213 (rules) and 1,154 → 2,428 (glm).
  * Runs that reached a second pass: 1 → 4 of 8 (rules) and 1 → 2 of 13 (glm).
  * Second-pass checks: 2 → 20 (rules) and 1 → 27 (glm).
  * Postponed checks never retried: 66 → 288 (rules) and 94 → 484 (glm).
* **Findings.** On the re-run units:
  * claimed findings went from 5 to 11 (rules) and from 12 to 18 (glm);
  * findings away from the label went from 5 to 7 (rules) and from 12 to 15 (glm).
* **Cost.** 1.9 h for the rules arm's 8 units and 3.2 h for the glm arm's 13, against 0.6 h and 1.1 h in v4. This
  does not count VTF's interrupted attempt.
* **Memory.** No solver process was killed for lack of memory while the kernel log was being recorded (see the gap
  below). ElasticSwap and Ragnarok, the units with kills in v4 and B, were detected in v4 and so were not in A.
* **Interruption (operational; `results/propertygpt_v4_explore/A/run_note_restart.json`).**
  * What happened: the container stopped some time after 02:52 UTC and restarted at 04:18 UTC. This ended the glm
    arm's VTF run, which had started at 02:44 and left no record. The probable cause is unconfirmed: the session's
    idle container was reclaimed, since no process tracked by the session was running after 02:51.
  * How it resumed: every unit with a record was kept. At 04:20 the same command resumed. It ran VTF again from the
    start, since the runner empties a unit's work folder before each run, and then the four units not yet started.
  * Machine: after the restart it had the same number of CPUs, memory limit (14.3 GB) and tool versions.
  * Kill-log gap: the restart cleared the kernel log, last saved at 02:42. Any kills in the last minutes of the glm
    arm's nimBus run, or in VTF's discarded first attempt, are unknown. A kill can hide a finding but cannot create
    one, so the gap could at most have hidden a detection of nimBus.

**The two settings together (both exploratory).**

| Detected units (either arm), v4 → setting | Track A (7) | Track B (10) | Track C (18) |
|---|---|---|---|
| B: 240 s, reserved second pass | 4 → 4 | 7 → 7 | 11 → 12 |
| A: 960 s, v4's split | 4 → 5 | 7 → 7 | 11 → 13 |

* **DODO's miss came from the split.** B found it in both arms within 240 s; A found it only in the rules arm, at
  599 s.
* **The CVE-2021-33403 port and Cartel came only with more time.** Their labeled findings came between 279 and 701 s.
  B's reordering within 240 s did not reach them.
* **Neither setting recovered nimBus, VTF or ShadowFinance.**
* **Design input for a later pre-registered version:** combine a reserve for postponed checks (B) with a larger
  budget (A). Both changes were chosen on this benchmark, so testing them needs other inputs.

**Against PropertyGPT's published counts (exploratory).** With setting A's results, either arm detects 5 units on
Track A and 13 on Track C; PropertyGPT reports 5 and 14. Unit by unit:

* Track A: the same 5 units.
* Track C: both detect 12. Only PropertyGPT detects nimBus and ShadowFinance, only patchwarden detects SushiSwap, and
  neither detects AnySwap, VTF or BabySwap.
* Of the 6 incidents PropertyGPT detects without added knowledge, either arm detects 5 (all but nimBus).

These counts come from four times v4's budget and the union of two arms. The check was designed after seeing this
benchmark's results. They are development results under different conditions, not a pre-registered comparison, and do
not show that the two tools are equivalent.

## Limitations

* PropertyGPT was not run; its numbers are the paper's, judged by its authors. patchwarden and Slither were judged
  automatically against the benchmark's labels. The table compares published claims with measured results.
* The benchmark labels a function, not a statement or root cause. A finding in the labeled function counts even if it
  reports something else, and a finding about the right defect counts for nothing when the labeled function is
  missing from the input (7 such labels above).
* The type mapping (e.g. "logic error" to the accounting families) is ours; it is the pre-registered one, and the
  lenient count shows what it changes. The corrected column of the v3 scoring (deviation D2) places no family
  restriction on "logic error"; D2's stated reason (that no finding could match that type) was wrong, as erratum D5
  records, so the column differs from the primary one only for findings outside the accounting families.
* 14 of the 24 incident files are short re-creations written by the PropertyGPT authors.
* One run per unit, a 240 s budget and 2 CPUs (v1, v2) or 4 CPUs with two Halmos workers (v3, v4); runtimes are not
  comparable with PropertyGPT's. Many v4 runs used the whole budget (14 of 35 for the rules, 18 to 22 for the model
  arms), and in v4 the solvers shared the container's 14.3 GB of memory (9 solver processes killed, in two units).
* The exploratory budget check was designed after the v4 results and is not pre-registered. It ran each selected unit
  once, and setting A re-ran only missed units, so it could not show losses. Its numbers are design input, not
  results.
* Rules v2, v3 and v4 were designed after reading this benchmark's earlier results; their numbers are development
  results on the same inputs, not evidence of how they would do on new contracts. A held-out test needs a benchmark
  not used for the design, with its own labels, pre-registered.
* The model-proposed-properties arms depend on one sampled set of proposals per input and arm from models whose
  training data may contain these public contracts and incidents; a violated model property is not an established
  requirement. The ablations compare one sample per arm on 35 units, so a difference of a unit or two between arms
  can come from sampling alone.
* The v4 arms retrieve from PropertyGPT's knowledge base, which the authors of this benchmark built; retrieval can
  carry their view of what to check into the proposals.
* One benchmark. These results do not show that either tool is better or equivalent in general.

## Reproduce

```bash
.venv/bin/python -I scripts/pgpt_build.py --pgpt-repo <PropertyGPT clone at 24a80982> --materialize <mat dir>
.venv/bin/python -I scripts/pgpt_compare.py detect --mat <mat dir> --work <work dir>
.venv/bin/python -I scripts/pgpt_native.py labels --pgpt-repo <PropertyGPT clone at 24a80982>
.venv/bin/python -I scripts/pgpt_native.py score --mat <mat dir>
```

`slither`, `solc-select` and `forge` must be on `PATH` (`export PATH=$PWD/.venv/bin:$HOME/.foundry/bin:$PATH`).
`detect` refuses to run if any pre-registered code or data file has changed since `protocol.json` was written. The
superseded pre-registered scoring is `scripts/pgpt_compare.py score --mat <mat dir>`.

Rules v2 (the subset and its protocol are already written; `subset` and `prereg` refuse to overwrite them):

```bash
.venv/bin/python -I scripts/pgpt_v2.py detect --mat <mat dir> --work <work dir>
.venv/bin/python -I scripts/pgpt_v2.py score --mat <mat dir>
```

Rules v3 and the model-proposed-properties arm (`propose` calls the model on Ollama Cloud; its sampling is not
reproducible, so a new run gives other proposals):

```bash
.venv/bin/python -I scripts/pgpt_v3.py propose --mat <mat dir> --work <work dir>
.venv/bin/python -I scripts/pgpt_v3.py detect --mat <mat dir> --work <work dir>
.venv/bin/python -I scripts/pgpt_v3.py check --mat <mat dir> --work <work dir>
.venv/bin/python -I scripts/pgpt_v3.py score --mat <mat dir>
```

Each command refuses to run if a locked file differs from `protocol_v3.json` and from the new hashes a recorded
deviation lists. `scripts/pgpt_v3.py supersede --deviation ID --step {patchwarden_v3,patchwarden_v3_llm,proposals}` sets aside
(never deletes) the records a recorded deviation re-runs, so that the normal command runs them again. Development tests: `tests/unit/test_rules_v3.py`, `tests/integration/test_rules_v3_synthetic.py`
and `tests/integration/test_llmprops_synthetic.py` (Halmos, Foundry and z3 required).

Rules v4 and the three model arms (`propose` calls the models on Ollama Cloud; sampling is not reproducible, so a
new run gives other proposals; `--kb` is a PropertyGPT clone at commit `24a80982`, read as data):

```bash
.venv/bin/python -I scripts/pgpt_v4.py detect --mat <mat dir> --work <work dir>
.venv/bin/python -I scripts/pgpt_v4.py propose --mat <mat dir> --kb <PropertyGPT clone> --arm patchwarden_v4_rag_glm --work <work dir>
.venv/bin/python -I scripts/pgpt_v4.py check --mat <mat dir> --work <work dir> --arm patchwarden_v4_rag_glm
.venv/bin/python -I scripts/pgpt_v4.py score --mat <mat dir>
```

The same `propose` and `check` commands take `--arm patchwarden_v4_rag_gemma` and `--arm patchwarden_v4_norag_glm` (no
`--kb` needed). `propose` refuses a knowledge base whose files differ from the pre-registered hashes. Development
tests: `tests/unit/test_rules_v4.py`, `tests/unit/test_llmprops_v4.py`, `tests/integration/test_rules_v4_synthetic.py`
and `tests/integration/test_llmprops_v4_synthetic.py`.

Deviation V4-D2's re-proposals used `--transport stream`: each model call is streamed and the pieces are joined into
the reply, for a connection that cuts non-streamed requests at about 300 s, as the one these runs used did. They ran
after `scripts/pgpt_v4.py supersede --deviation V4-D2 --step <arm>.proposals` had set the failed records aside, for
example:

```bash
.venv/bin/python -I scripts/pgpt_v4.py propose --mat <mat dir> --kb <PropertyGPT clone> --arm patchwarden_v4_rag_glm --work <work dir> --only pgpt-inc-dodo,pgpt-inc-vtf --transport stream
.venv/bin/python -I scripts/pgpt_v4.py check --mat <mat dir> --work <work dir> --arm patchwarden_v4_rag_glm --only pgpt-inc-dodo,pgpt-inc-vtf
```

The exploratory budget check (not pre-registered; `plan` selects the units from v4's final records and refuses to
write a second plan; setting B runs only with its recorded amendment):

```bash
.venv/bin/python -I scripts/pgpt_v4_explore_budget.py plan
.venv/bin/python -I scripts/pgpt_v4_explore_budget.py detect --setting B --mat <mat dir> --work <work dir> --only <units>
.venv/bin/python -I scripts/pgpt_v4_explore_budget.py check --setting B --mat <mat dir> --work <work dir> --arm patchwarden_v4_rag_glm --only <units>
.venv/bin/python -I scripts/pgpt_v4_explore_budget.py score --setting B --mat <mat dir>
```

Setting A uses the same `detect`, `check` and `score` commands with `--setting A`. `<units>` are the plan's units for
each setting and arm (`units` in `plan.json`). The runner skips a unit that already has a record, so after an
interruption the same command runs only the units still missing (as for setting A's restart).

## Per-unit results (benchmark's labels)

### Track A: the 13 CVEs as PropertyGPT verified them (paper Table IV)

| CVE | type | vulnerable function (benchmark) | PropertyGPT | GPTScan+ | Slither (paper) | Manticore | Mythril | Slither (ours) | patchwarden |
|---|---|---|---|---|---|---|---|---|---|
| CVE-2021-34273 | access control | owned | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ |
| CVE-2021-33403 | overflow | transfer | ✓ | ✗ | ✗ | ✗ | ✓ | ✗ | ✗ |
| CVE-2018-18425 | logic error | doAirdrop | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ | (✓) |
| CVE-2021-3004 | logic error | (none named) | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ |
| CVE-2018-14085 | delegatecall | sweep | ✗ | ✗ | ✓ | ✗ | ✗ | ✓ | ✗ |
| CVE-2018-14089 | logic error | transferFrom | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| CVE-2018-17111 | access control | onlyOwner | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| CVE-2018-17987 | bad randomness | determineWinner | ✗ | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| CVE-2019-15079 | access control | EAI_TokenERC20 (not in this input) | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| CVE-2023-26488 | logic error | (none named) | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| CVE-2021-34272 | access control | owned | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ |
| CVE-2021-34270 | overflow | mintToken | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ |
| CVE-2018-14087 | overflow | fallback | ✓ | ✗ | ✗ | ✗ | ✓ | (✓) | ✗ |
| **detected** | | | **9/13** | 5/13 | 1/13 | 0/13 | 3/13 | 2/13 (lenient 3) | **3/13** (lenient 4) |

### Track B: the 13 CVEs as released (original contracts; no published results)

| CVE | type | vulnerable function (benchmark) | Slither (ours) | patchwarden |
|---|---|---|---|---|
| CVE-2021-34273 | access control | owned | ✗ | ✗ |
| CVE-2021-33403 | overflow | transfer | ✗ | ✗ |
| CVE-2018-18425 | logic error | doAirdrop | ✗ | ✗ |
| CVE-2021-3004 | logic error | (none named) | ✓ | ✗ |
| CVE-2018-14085 | delegatecall | sweep | ✓ | ✗ |
| CVE-2018-14089 | logic error | transferFrom | ✗ | ✗ |
| CVE-2018-17111 | access control | onlyOwner | ✗ | ✗ |
| CVE-2018-17987 | bad randomness | determineWinner | ✗ | ✗ |
| CVE-2019-15079 | access control | EAI_TokenERC20 | ✗ | ✗ |
| CVE-2023-26488 | logic error | (none named) | ✗ | ✗ |
| CVE-2021-34272 | access control | owned | ✗ | ✗ |
| CVE-2021-34270 | overflow | mintToken | ✗ | ✓ |
| CVE-2018-14087 | overflow | fallback | ✗ | ✗ |
| **detected** | | | 2/13 (lenient 2) | **1/13** (lenient 1) |

### Track C: the 24 attack incidents (paper Table V)

| project | vulnerable function (benchmark) | PropertyGPT (paper) | Slither (ours) | patchwarden |
|---|---|---|---|---|
| dfxFinance | flash, deposit (flash not in this input) | ✓ | ✗ | ✗ |
| AnySwap | anySwapOutUnderlyingWithPermit | ✗ | ✓ | ✗ |
| Dodo | init | ✓ (after added knowledge) | ✓ | ✗ |
| Bancor | safeTransferFrom | ✓ | ✗ | ✗ |
| BeautyChain | batchTransfer (batchTransfer not in this input) | ✓ | ✗ | ✗ |
| Melo | mint | ✓ (after added knowledge) | ✗ | ✗ |
| BGLD | _transfer (_transfer not in this input) | ✗ | ✗ | ✗ |
| GYMNetwork | depositFromOtherContract | ✓ (after added knowledge) | ✗ | ✗ |
| elasticSwap | addLiquidity, removeLiquidity | ✓ | ✗ | ✗ |
| EulerFinance | donateToReserves | ✗ | ✗ | ✗ |
| monoSwap | removeLiquidity, _removeLiquidityHelper (_removeLiquidityHelper not in this input) | ✓ (after added knowledge) | ✗ | ✗ |
| nimBus | swap | ✓ | ✓ | ✗ |
| VTF | updateUserBalance | ✗ | ✓ | ✗ |
| Nomad | initialize, process | ✓ | ✗ | ✗ |
| Umbrella | _withdraw (_withdraw not in this input) | ✓ | ✗ | ✗ |
| Fortress Loan | submit | ✓ (after added knowledge) | ✗ | ✗ |
| ShadowFinance | burn | ✓ (after added knowledge) | ✗ | ✗ |
| Revest | handleMultipleDeposits | ✓ | ✗ | ✗ |
| Cartel | transferFrom, _approve | ✓ | ✗ | ✗ |
| sushiSwap | batch | ✗ | ✓ | ✗ |
| ChainSwap | authQuotaOf (authQuotaOf not in this input) | ✗ | ✗ | ✗ |
| Ragnarok | transferOwnership | ✓ (after added knowledge) | ✗ | ✗ |
| templeDao | migrateStake | ✓ (after added knowledge) | ✗ | ✗ |
| BabySwap | swapExactTokensForTokens | ✗ | ✗ | ✗ |
| **detected** | | **17/24** (9/24 without added knowledge) | 5/24 | **0/24** |
