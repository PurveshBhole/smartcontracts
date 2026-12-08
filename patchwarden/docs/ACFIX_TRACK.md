# ACFix track: access-control repair with executable ground truth

ACFix (Zhang et al., *IEEE TSE* 2025; [repository](https://github.com/zly123987/Repair-Access-Control-C) at
`869bc83`) is a 2024–25 LLM-based repair tool for access-control vulnerabilities. Its benchmark has 118 cases; 28
of them come with a DeFiHackLabs exploit test. This track runs our arms on those cases and grades every patch, ours
and ACFix's own published ones, against the same executable ground truth.

Pre-registration: [`bench/acfix/protocol.json`](../bench/acfix/protocol.json) (written before any model run or
grading). Deviations: [`bench/acfix/deviations.json`](../bench/acfix/deviations.json). Results:
[`results/acfix/`](../results/acfix/) (`score.json`, per-patch grades, run records, model call logs).

## Units

| step | cases |
|---|---|
| ACFix cases with a DeFiHackLabs exploit test | 28 (CSV rows 0–14, 97–109) |
| excluded: no verified source (the deployed contract was never verified; ACFix's input is decompiled pseudo-code that does not compile) | MEV bot (3), DAO Maker (10) |
| excluded: no fix possible inside the editable file (the exploited check belongs to the router) | SwapMining (99) |
| candidates | 25 |
| valid units (validation below) | 17 |

A unit is valid when, all four on a fork of its own chain at the exploit test's block:

1. the exploit test (RPC alias and fork hook only; two recorded test fixes, rows 13 and 107) meets the case's exploit
   predicate on the deployed code;
2. the verified source, recompiled with the deployed contract's exact compiler and settings and swapped in at the
   implementation address, meets the predicate too (code hash verified);
3. at least one legitimate check passes on that recompiled original;
4. a reference fix written before any run (never shown to a model) blocks the exploit and passes every remaining
   legitimate check with identical logs and return data.

## Ground truth

* **Sources.** Sourcify's verified standard-JSON input for 24 implementations (exact compiler, optimizer, EVM
  version, remappings); Parity's library from ACFix's own file with the compiler Blockscout records (0.4.10,
  optimizer 200); Reaper's vault from the FTMScan-verified source kept by smart-contract-sanctuary-fantom. Every
  original recompiles to the deployed runtime bytecode apart from the metadata hash (immutables and library
  addresses copied from the deployed code). Behind proxies (EIP-1967, EIP-1167 clones, Compound's delegator, Nomad's
  beacon) the code replaced is the implementation's.
* **Exploit predicate.** Most DeFiHackLabs tests only log balances, so each case has an explicit predicate on chain
  state, measured before and after the test body: the attacker's balance of the stolen token rises (beyond the
  capital it put in, for ShadowFi), the victim's balance falls (Sandbox, Compound), the attacker becomes owner
  (88mph, Parity) or receives the NFT (TreasureDAO), or the bridge records a deposit nobody paid for (Qubit).
  NOT_FIXED when the test body completes and a predicate holds.
* **Legitimate behaviour.** Up to 10 recent successful transactions that emitted a log from the victim before the
  attack (one per distinct target and selector first), replayed on a fork at the end of the block before each, as the
  same sender with the same input and value. A check counts only if it succeeds on the recompiled original; with the
  patch it must still succeed and (strict, primary) emit the same logs and return the same data.
* **Verdicts.** BUILD_FAIL (does not compile with the deployed contract's compiler), NOT_FIXED, HARMFUL (exploit
  blocked, a legitimate check fails or changes), FIXED.
* **Chain access.** Free public archive endpoints only, behind a local relay
  ([`rpc_relay.py`](../src/patchwarden/adapters/rpc_relay.py)) that rotates them, retries on rate limits and caches
  every historical answer; read-only (it refuses anything that sends a transaction). No exploit touches a live chain:
  everything runs on local forks.

## What each approach gets

| | input | output |
|---|---|---|
| ACFix (GPT-4), published | the vulnerable function, ACFix's description of the vulnerability, mined role-permission pairs (its pipeline analyses the whole contract) | a code fragment |
| vanilla GPT-4, published (ACFix's baseline) | the vulnerable function and the description | a code fragment |
| our arms (Gemma4 31B on Ollama Cloud) | the verified file holding the vulnerable function (editable) and the files it imports, the function's name, the same description, "access-control", and the deployment note (code replaced in place, storage kept, constructor not re-run) | edits to the file |

ACFix's fragments are integrated into the same verified file by the pre-registered mechanical rule
([`acfix_baseline.py`](../src/patchwarden/adapters/acfix_baseline.py)); a fragment that cannot be integrated or does not
compile is BUILD_FAIL. Neither side sees the exploit test, the predicate, the legitimate transactions or the
reference fix.

## Results (2026-12-01)

Valid units: 17 of 25 candidates (rows 1, 2, 4, 5, 6, 9, 11, 13, 97, 98, 100, 101, 103, 105, 106, 108, 109).

Excluded by validation:

* row 0 HPAY: no legitimate check passes on the recompiled original and runs the code under repair (every selected transaction was an upgrade of the proxy or ran an older implementation (all vacuous under the stub filter))
* row 7 GYMNetwork: the reference fix is HARMFUL (the selected 'legitimate' transactions are copycat exploits of the same bug (traced))
* row 8 Rikkei Finance: no legitimate check passes on the recompiled original and runs the code under repair (no transaction emitted a log from the oracle in the searched window)
* row 12 88mph: no legitimate check passes on the recompiled original and runs the code under repair (no transaction emitted a log from the NFT contract in the searched window)
* row 14 Parity: no legitimate check passes on the recompiled original and runs the code under repair (the library emits no logs of its own (wallets call it by delegatecall))
* row 102 Replica: the reference fix is HARMFUL (the relayer's process() calls before the attack succeeded only through the zero root the bug accepts)
* row 104 Quixotic: no legitimate check passes on the recompiled original and runs the code under repair (no historical logs retrievable from the free endpoints for this pre-Bedrock Optimism block range)
* row 107 TreasureDAO: no legitimate check passes on the recompiled original and runs the code under repair (no historical logs retrievable from the free endpoints for this pre-Nitro Arbitrum block range)

Grades (strict = identical logs and return data on every legitimate check; Wilson 95% intervals):

| approach | submitted | FIXED | HARMFUL | NOT_FIXED | BUILD_FAIL | precision (strict) | precision (lenient) | fix rate |
|---|---|---|---|---|---|---|---|---|
| patchwarden v2 | 2/17 | 2 | 0 | 0 | 0 | 2/2 = 100.0% [34.2–100.0] | 2/2 = 100.0% [34.2–100.0] | 2/17 = 11.8% [3.3–34.3] |
| compiler control | 16/17 | 11 | 2 | 3 | 0 | 11/16 = 68.8% [44.4–85.8] | 11/16 = 68.8% [44.4–85.8] | 11/17 = 64.7% [41.3–82.7] |
| direct control | 16/17 | 13 | 0 | 3 | 0 | 13/16 = 81.2% [57.0–93.4] | 13/16 = 81.2% [57.0–93.4] | 13/17 = 76.5% [52.7–90.4] |
| ACFix (GPT-4, published) | 17/17 | 8 | 2 | 0 | 7 | 8/17 = 47.1% [26.2–69.0] | 8/17 = 47.1% [26.2–69.0] | 8/17 = 47.1% [26.2–69.0] |
| vanilla GPT-4 (published) | 17/17 | 4 | 2 | 1 | 10 | 4/17 = 23.5% [9.6–47.3] | 4/17 = 23.5% [9.6–47.3] | 4/17 = 23.5% [9.6–47.3] |
| ACFix with GPT-3.5 (exploratory) | 17/17 | 2 | 1 | 0 | 14 | 2/17 = 11.8% [3.3–34.3] | 2/17 = 11.8% [3.3–34.3] | 2/17 = 11.8% [3.3–34.3] |
| ACFix with Llama 3 (exploratory) | 16/17 | 0 | 1 | 0 | 15 | 0/16 = 0.0% [0.0–19.4] | 0/16 = 0.0% [0.0–19.4] | 0/17 = 0.0% [0.0–18.4] |
| ACFix with Mistral (exploratory) | 16/17 | 0 | 0 | 0 | 16 | 0/16 = 0.0% [0.0–19.4] | 0/16 = 0.0% [0.0–19.4] | 0/17 = 0.0% [0.0–18.4] |

| pair | units | only first fixed | only second fixed | exact McNemar p |
|---|---|---|---|---|
| patchwarden v2 vs compiler control | 17 | 2 | 11 | 0.0225 |
| patchwarden v2 vs direct control | 17 | 0 | 11 | 0.000977 |
| patchwarden v2 vs ACFix (GPT-4, published) | 17 | 2 | 8 | 0.109 |
| patchwarden v2 vs vanilla GPT-4 (published) | 17 | 2 | 4 | 0.688 |
| compiler control vs direct control | 17 | 0 | 2 | 0.5 |
| compiler control vs ACFix (GPT-4, published) | 17 | 4 | 1 | 0.375 |
| compiler control vs vanilla GPT-4 (published) | 17 | 7 | 0 | 0.0156 |
| direct control vs ACFix (GPT-4, published) | 17 | 6 | 1 | 0.125 |
| direct control vs vanilla GPT-4 (published) | 17 | 9 | 0 | 0.00391 |
| ACFix (GPT-4, published) vs vanilla GPT-4 (published) | 17 | 4 | 0 | 0.125 |

Notes:

* ACFix's precision and fix rate coincide because it published a fragment for every unit; 7 of its 17 fragments do not compile in the verified contract (they reference roles, modifiers or helpers the contract does not have).
* Replay cannot see over-restriction of a function no recent transaction used. Inspecting the FIXED patches finds such cases on both sides: ACFix's QBridge patch makes user deposits relayer-only, and the direct and compiler controls' Templedao patch restricts migration to the configured migrator.
* v2 did not submit on 15 units: on 14 it produced no valid property test within its attempts (in 12 at least one draft did not compile; others failed on the original code or tried to use RPC), and on 1 (SpaceGodzilla) no candidate passed its gate.

## Limitations

* The functional check covers the behaviour that recent transactions exercised. A patch that disables a
  privileged function nobody called recently (for example a setter restricted to an account that holds no role)
  can pass it; such patches are reported as FIXED here, for every approach alike.
* The code swap keeps storage and does not re-run constructors or initializers, as an in-place upgrade would; a
  patch that relies on a new state variable being initialised sees it at zero.
* ACFix's fragments need integration; the mechanical rule may integrate a fragment differently from how its
  authors would have by hand. The reported numbers for ACFix are those of the rule, not of ACFix's manual judgement
  (ACFix reports 112 of 118 correct by manual inspection).
* Exploit tests are third-party code; two needed a recorded fix to reproduce at their block (DODO's fake tokens,
  TreasureDAO's existing listing).
