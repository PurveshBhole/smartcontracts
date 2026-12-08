# PropertyGPT benchmark: rules v4 and the v4 model arms on the issue-free subset

**Development result.** Rules v4 (src/aegisns/rules_v4) fixes defects found by reading the v3 runs on this benchmark (the DODO witness that did not replay, the missed CVE-2018-14087 operand and its undecided multiplications, the time spent on one-call units on ShadowFinance, Ragnarok and CVE-2021-33403); the v4 inference was run (inference only, no checking) on the CVE-2018-14087 inputs while it was written. The model arm adopts PropertyGPT's published ingredients (retrieval, revision budget, ~16 properties) after reading v3's results. No label, no name as evidence and no benchmark input is used by the code or its tests, but the design was informed by this benchmark, so these results are not a held-out evaluation and do not estimate performance on new contracts.

Rules: `f0acc0e40298cddf+v2.b71272265959+v3.79b778d7621b+v4.8c0491167d99` (v1 frozen `f0acc0e40298cddf`). Protocol `0415f6fdc6950f79`. Ground truth: the benchmark's own labels.

## Detected units

Each cell: primary (frozen criterion) / corrected (D2: the type 'logic error' places no family restriction) / lenient (a claimed finding in a labeled function, any family).

| tool | Track A: CVE ports | Track B: CVE originals | Track C: incidents |
|---|---|---|---|
| PropertyGPT (published) | 5/7 | not reported | 14/18 (6/18 without added knowledge) |
| AegisNS v1 (frozen) | 3/7 / 3/7 / 3/7 | 1/10 / 1/10 / 1/10 | 0/18 / 0/18 / 0/18 |
| AegisNS v2 | 4/7 / 4/7 / 4/7 | 3/10 / 3/10 / 3/10 | 5/18 / 5/18 / 5/18 |
| AegisNS v3 | 3/7 / 3/7 / 3/7 | 5/10 / 6/10 / 6/10 | 9/18 / 9/18 / 9/18 |
| v3 model arm (gemma4:31b, no retrieval) | 3/7 / 3/7 / 3/7 | 5/10 / 6/10 / 6/10 | 8/18 / 8/18 / 8/18 |
| **AegisNS v4 (development)** | 4/7 / 4/7 / 4/7 | 6/10 / 6/10 / 6/10 | 9/18 / 9/18 / 9/18 |
| **v4 model arm: retrieval + glm-5.3-flash** | 4/7 / 4/7 / 4/7 | 5/10 / 5/10 / 5/10 | 9/18 / 9/18 / 9/18 |
| v4 model arm: retrieval + gemma4:31b (model ablation) | 2/7 / 2/7 / 2/7 | 4/10 / 4/10 / 4/10 | 5/18 / 5/18 / 5/18 |
| v4 model arm: glm-5.3-flash, no retrieval (retrieval ablation) | 4/7 / 4/7 / 4/7 | 5/10 / 5/10 / 5/10 | 8/18 / 8/18 / 8/18 |
| v4 or the v4 model arm (retrieval + glm) | 4/7 / 4/7 / 4/7 | 7/10 / 7/10 / 7/10 | 11/18 / 11/18 / 11/18 |
| Slither 0.11.6 (our run) | 1/7 / 1/7 / 2/7 | 1/10 / 1/10 / 1/10 | 5/18 / 5/18 / 5/18 |
| GPTScan+ / Slither / Mythril / Manticore (published) | 4 / 1 / 3 / 0 of 7 | not reported | not reported |

Runs cut by the 240 s limit: Track A: v4 3, v4_rag_glm 3, v4_rag_gemma 3, v4_norag_glm 4; Track B: v4 6, v4_rag_glm 7, v4_rag_gemma 7, v4_norag_glm 5; Track C: v4 5, v4_rag_glm 8, v4_rag_gemma 11, v4_norag_glm 13.

## Ablations (primary criterion)

* Track A, retrieval (rag_glm vs norag_glm): both 4; only with retrieval none; only without none.
* Track A, model (glm vs gemma, both with retrieval): both 1; only glm pgpt-cve-2021-34273, pgpt-cve-2021-34272, pgpt-cve-2018-14087; only gemma pgpt-cve-2021-33403.
* Track B, retrieval (rag_glm vs norag_glm): both 5; only with retrieval none; only without none.
* Track B, model (glm vs gemma, both with retrieval): both 4; only glm pgpt-cve-2021-34272-orig; only gemma none.
* Track C, retrieval (rag_glm vs norag_glm): both 8; only with retrieval pgpt-inc-elasticswap; only without none.
* Track C, model (glm vs gemma, both with retrieval): both 4; only glm pgpt-inc-gymnetwork, pgpt-inc-nomad, pgpt-inc-fortressloan, pgpt-inc-revest, pgpt-inc-templedao; only gemma pgpt-inc-monoswap.

## Proposals

| arm | accepted | rejected after repairs | calls | repair calls | model time s | prompt / output tokens | cut off | status | fallback selections | model listing changed |
|---|---|---|---|---|---|---|---|---|---|---|
| v4 model arm: retrieval + glm-5.3-flash | 466 | 0 | 81 | 11 | 11303.1 | 829788 / 1548129 | 1 | ok 35 | 0 | no |
| v4 model arm: retrieval + gemma4:31b (model ablation) | 417 | 15 | 115 | 45 | 231.2 | 1401816 / 73858 | 0 | ok 35 | 0 | no |
| v4 model arm: glm-5.3-flash, no retrieval (retrieval ablation) | 469 | 0 | 51 | 16 | 12974.5 | 215068 / 1622108 | 4 | ok 35 | 0 | no |

## Separate tiers (never counted as detected)

* Track A: v4 units with a tier-2 violation: 0; tier 2 in a labeled function: none; static randomness in a labeled function: pgpt-cve-2018-17987; modular-tier violation in a labeled function: v4 pgpt-cve-2021-33403; v4_rag_glm pgpt-cve-2021-33403; v4_rag_gemma none; v4_norag_glm pgpt-cve-2021-34273, pgpt-cve-2021-33403.
* Track B: v4 units with a tier-2 violation: 0; tier 2 in a labeled function: none; static randomness in a labeled function: pgpt-cve-2018-17987-orig; modular-tier violation in a labeled function: v4 none; v4_rag_glm pgpt-cve-2021-34273-orig; v4_rag_gemma pgpt-cve-2018-14089-orig; v4_norag_glm pgpt-cve-2018-14089-orig.
* Track C: v4 units with a tier-2 violation: 1; tier 2 in a labeled function: pgpt-inc-cartel; static randomness in a labeled function: none; modular-tier violation in a labeled function: v4 none; v4_rag_glm pgpt-inc-monoswap, pgpt-inc-nomad, pgpt-inc-cartel; v4_rag_gemma pgpt-inc-nomad, pgpt-inc-cartel; v4_norag_glm pgpt-inc-monoswap, pgpt-inc-nomad, pgpt-inc-cartel.

## Paired

* Track A, AegisNS v4 (development) vs PropertyGPT: both 4, PropertyGPT only 1, AegisNS only 0, neither 2.
* Track A, v4 model arm: retrieval + glm-5.3-flash vs PropertyGPT: both 4, PropertyGPT only 1, AegisNS only 0, neither 2.
* Track A, v4 model arm: retrieval + gemma4:31b (model ablation) vs PropertyGPT: both 2, PropertyGPT only 3, AegisNS only 0, neither 2.
* Track A, v4 model arm: glm-5.3-flash, no retrieval (retrieval ablation) vs PropertyGPT: both 4, PropertyGPT only 1, AegisNS only 0, neither 2.
* Track A, v4 or the v4 model arm (retrieval + glm) vs PropertyGPT: both 4, PropertyGPT only 1, AegisNS only 0, neither 2.
* Track C, AegisNS v4 (development) vs PropertyGPT: both 8, PropertyGPT only 6, AegisNS only 1, neither 3.
* Track C, v4 model arm: retrieval + glm-5.3-flash vs PropertyGPT: both 9, PropertyGPT only 5, AegisNS only 0, neither 4.
* Track C, v4 model arm: retrieval + gemma4:31b (model ablation) vs PropertyGPT: both 5, PropertyGPT only 9, AegisNS only 0, neither 4.
* Track C, v4 model arm: glm-5.3-flash, no retrieval (retrieval ablation) vs PropertyGPT: both 8, PropertyGPT only 6, AegisNS only 0, neither 4.
* Track C, v4 or the v4 model arm (retrieval + glm) vs PropertyGPT: both 10, PropertyGPT only 4, AegisNS only 1, neither 3.
* Track A, v4 vs v3: gained pgpt-cve-2018-14087; lost none.
* Track B, v4 vs v3: gained pgpt-cve-2018-18425-orig; lost none.
* Track C, v4 vs v3: gained pgpt-inc-ragnarok; lost pgpt-inc-cartel.

## Per unit (primary; corrected where it differs)

| unit | track | type | labeled functions | PropertyGPT | v3 | v3 arm | v4 | rag+glm | rag+gemma | glm, no rag | v4 wall s | tier 2 / static / modular |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| pgpt-cve-2021-34273 | A | access control | owned | **yes** | **yes** | **yes** | **yes** | **yes** | no | **yes** (time limit) | 18.33 | - / - / 1 |
| pgpt-cve-2021-34273-orig | B | access control | owned | n/a | **yes** | **yes** | **yes** | **yes** (time limit) | **yes** (time limit) | **yes** (time limit) | 268.31 | - / - / 1 |
| pgpt-cve-2021-33403 | A | overflow | transfer | **yes** | no (time limit) | no | no (time limit) | no | **yes** (time limit) | no | 271.49 | - / - / 3 |
| pgpt-cve-2021-33403-orig | B | overflow | transfer | n/a | no (time limit) | no | no (time limit) | no (time limit) | no | no (time limit) | 301.39 | - / - / - |
| pgpt-cve-2018-18425-orig | B | logic error | doAirdrop | n/a | lenient only (time limit) (corrected: yes) | **yes** | **yes** | **yes** | **yes** | **yes** | 253.07 | - / - / - |
| pgpt-cve-2018-14085 | A | delegatecall | sweep | no | no | no | no | no | no | no | 51.33 | - / - / - |
| pgpt-cve-2018-14085-orig | B | delegatecall | sweep | n/a | no | no | no | no (time limit) | no (time limit) | no (time limit) | 107.01 | - / - / - |
| pgpt-cve-2018-14089-orig | B | logic error | transferFrom | n/a | **yes** | lenient only (corrected: yes) | **yes** (time limit) | no (time limit) | no | no (time limit) | 285.96 | - / - / 2 |
| pgpt-cve-2018-17987 | A | bad randomness | determineWinner | no | no | no | no (time limit) | no (time limit) | no | no (time limit) | 102.13 | - / 1 / - |
| pgpt-cve-2018-17987-orig | B | bad randomness | determineWinner | n/a | no | no | no (time limit) | no (time limit) | no (time limit) | no | 109.5 | - / 1 / - |
| pgpt-cve-2019-15079-orig | B | access control | EAI_TokenERC20 | n/a | **yes** (time limit) | **yes** | **yes** (time limit) | **yes** (time limit) | **yes** (time limit) | **yes** | 299.7 | - / - / - |
| pgpt-cve-2021-34272 | A | access control | owned | **yes** | **yes** | **yes** | **yes** | **yes** | no | **yes** (time limit) | 20.61 | - / - / - |
| pgpt-cve-2021-34272-orig | B | access control | owned | n/a | **yes** (time limit) | **yes** | **yes** (time limit) | **yes** | no (time limit) | **yes** | 301.69 | - / - / - |
| pgpt-cve-2021-34270 | A | overflow | mintToken | **yes** | **yes** | **yes** | **yes** (time limit) | **yes** (time limit) | **yes** (time limit) | **yes** | 103.36 | - / - / - |
| pgpt-cve-2021-34270-orig | B | overflow | mintToken | n/a | **yes** | no | **yes** (time limit) | no (time limit) | no (time limit) | no (time limit) | 100.56 | - / - / - |
| pgpt-cve-2018-14087 | A | overflow | fallback | **yes** | no | no | **yes** | **yes** (time limit) | no (time limit) | **yes** (time limit) | 34.15 | - / - / - |
| pgpt-cve-2018-14087-orig | B | overflow | fallback | n/a | no | **yes** | no | **yes** | **yes** (time limit) | **yes** | 301.11 | - / - / - |
| pgpt-inc-dfxfinance | C | - | flash, deposit | **yes** | no | **yes** | no | **yes** | **yes** | **yes** | 67.69 | - / - / - |
| pgpt-inc-anyswap | C | - | anySwapOutUnderlyingWithPermit | no | no (time limit) | no | no | no | no | no | 9.67 | - / - / - |
| pgpt-inc-dodo | C | - | init | **yes** (added knowledge) | no | no | no | no | no | no | 260.91 | - / 0 / - |
| pgpt-inc-melo | C | - | mint | **yes** (added knowledge) | **yes** | **yes** | **yes** | **yes** | **yes** (time limit) | **yes** (time limit) | 243.74 | - / - / - |
| pgpt-inc-gymnetwork | C | - | depositFromOtherContract | **yes** (added knowledge) | **yes** | **yes** | **yes** (time limit) | **yes** (time limit) | no (time limit) | **yes** (time limit) | 17.13 | - / - / - |
| pgpt-inc-elasticswap | C | - | addLiquidity, removeLiquidity | **yes** | **yes** | no | **yes** | **yes** | **yes** | no (time limit) | 259.83 | - / - / - |
| pgpt-inc-monoswap | C | - | removeLiquidity, _removeLiquidityHelper | **yes** (added knowledge) | **yes** | **yes** | **yes** | no (time limit) | **yes** (time limit) | no (time limit) | 32.92 | - / - / 2 |
| pgpt-inc-nimbus | C | - | swap | **yes** | no | no | no (time limit) | no | no (time limit) | no | 300.82 | - / 0 / - |
| pgpt-inc-vtf | C | - | updateUserBalance | no | no (time limit) | no | no (time limit) | no | no (time limit) | no (time limit) | 256.55 | - / - / - |
| pgpt-inc-nomad | C | - | initialize, process | **yes** | no | **yes** | no | **yes** | no | **yes** | 7.85 | - / - / 3 |
| pgpt-inc-fortressloan | C | - | submit | **yes** (added knowledge) | **yes** | no | **yes** | **yes** (time limit) | no (time limit) | **yes** (time limit) | 13.1 | - / - / - |
| pgpt-inc-shadowfinance | C | - | burn | **yes** (added knowledge) | no (time limit) | no (time limit) | no (time limit) | no (time limit) | no | no (time limit) | 297.58 | - / - / - |
| pgpt-inc-revest | C | - | handleMultipleDeposits | **yes** | **yes** | no | **yes** | **yes** | no (time limit) | **yes** (time limit) | 19.4 | - / - / - |
| pgpt-inc-cartel | C | - | transferFrom, _approve | **yes** | **yes** | **yes** | no | no (time limit) | no (time limit) | no (time limit) | 273.88 | t2 1 / - / 3 |
| pgpt-inc-sushiswap | C | - | batch | no | **yes** | no | **yes** | no (time limit) | no (time limit) | no (time limit) | 73.11 | - / - / - |
| pgpt-inc-ragnarok | C | - | transferOwnership | **yes** (added knowledge) | no (time limit) | **yes** | **yes** (time limit) | **yes** (time limit) | **yes** (time limit) | **yes** (time limit) | 302.97 | - / 0 / - |
| pgpt-inc-templedao | C | - | migrateStake | **yes** (added knowledge) | **yes** | **yes** | **yes** | **yes** | no (time limit) | **yes** (time limit) | 141.76 | - / - / - |
| pgpt-inc-babyswap | C | - | swapExactTokensForTokens | no | no | no | no | no (time limit) | no | no (time limit) | 29.51 | - / - / - |

## Deviations

* V4-D1 (recorded 2026-12-04T13:47:03Z): see bench/propertygpt/deviations.json; units: pgpt-cve-2018-17987-orig
* V4-D2 (recorded 2026-12-04T14:44:00Z): see bench/propertygpt/deviations.json; units: pgpt-cve-2018-17987-orig, pgpt-inc-dodo, pgpt-inc-vtf
* pgpt-cve-2018-17987-orig, aegisns_v4_norag_glm: proposal re-made under V4-D1, V4-D2
* pgpt-inc-dodo, aegisns_v4_rag_glm: proposal re-made under V4-D2
* pgpt-inc-dodo, aegisns_v4_norag_glm: proposal re-made under V4-D2
* pgpt-inc-vtf, aegisns_v4_rag_glm: proposal re-made under V4-D2
* pgpt-inc-vtf, aegisns_v4_norag_glm: proposal re-made under V4-D2

## AegisNS v4 (development): claimed findings away from the labeled functions (not scored)

* pgpt-cve-2021-34273-orig: `account_isolation` (account_isolation) on ['distributeToken(address[],uint256)']: transactions by other accounts never decrease balances[@deployer]
* pgpt-cve-2021-34273-orig: `no_wraparound` (arithmetic) on ['distributeToken(address[],uint256)', 'transfer(address,uint256)']: transfer(address,uint256) does not wrap balances[_to] around (addition)
* pgpt-cve-2021-34273-orig: `no_wraparound` (arithmetic) on ['distributeToken(address[],uint256)']: distributeToken(address[],uint256) does not wrap balances[msg.sender] around (subtraction)
* pgpt-cve-2021-33403: `no_wraparound` (arithmetic) on ['addToken(address,uint256)', 'addToken(address,uint256)']: addToken(address,uint256) does not wrap balances[invest] around (addition)
* pgpt-cve-2021-33403: `no_wraparound` (arithmetic) on ['addToken(address,uint256)', 'addToken(address,uint256)']: addToken(address,uint256) does not wrap totalTokens around (addition)
* pgpt-cve-2021-33403: `no_free_credit` (accounting) on ['addToken(address,uint256)']: addToken(address,uint256) cannot increase recorded balances without payment
* pgpt-cve-2018-14087: `config_integrity` (authorization) on ['setPrices(uint256)']: an unauthorized caller cannot change ['buyPrice'] through setPrices(uint256)
* pgpt-cve-2018-14087-orig: `authority_integrity` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)', 'transferOwnership(address)']: owner cannot be changed by an unauthorized caller
* pgpt-cve-2018-14087-orig: `no_free_credit` (accounting) on ['SimplifiedEncryptToken(uint256,string,string)']: SimplifiedEncryptToken(uint256,string,string) cannot increase recorded balances without payment
* pgpt-inc-monoswap: `no_free_credit` (accounting) on ['addLiquidity(address,uint256)']: addLiquidity(address,uint256) cannot increase recorded balances without payment
* pgpt-inc-revest: `record_integrity` (account_isolation) on ['createFNFT(uint256,uint256)']: another account's call to createFNFT(uint256,uint256) does not change the victim's record fnfts[7]
* pgpt-inc-sushiswap: `supply_consistency` (asset_conservation) on ['commitEth()', 'withdrawTokens()']: withdrawTokens() changes the total of commitments exactly as it changes nothing (no supply update)
* pgpt-inc-templedao: `no_free_credit` (accounting) on ['simulateOldStake(address,uint256)']: simulateOldStake(address,uint256) cannot increase recorded balances without payment
* pgpt-inc-babyswap: `no_free_credit` (accounting) on ['deposit(address,uint256)']: deposit(address,uint256) cannot increase recorded balances without payment

## v4 model arm: retrieval + glm-5.3-flash: claimed findings away from the labeled functions (not scored)

* pgpt-cve-2021-34273-orig: `llm4_function` (arithmetic) on ['distributeToken(address[],uint256)']: distributeToken must never increase the caller's balance, preventing the unchecked underflow minting.
* pgpt-cve-2021-34273-orig: `llm4_invariant` (accounting) on ['distributeToken(address[],uint256)']: The deployer's balance may never be inflated above totalSupply, e.g. by receiving underflowed distributions.
* pgpt-cve-2021-34273-orig: `llm4_transition` (account_isolation) on ['distributeToken(address[],uint256)']: Without an allowance from the deployer, the attacker must never be able to decrease the deployer's token balance.
* pgpt-cve-2021-34273-orig: `llm4_function` (accounting) on ['distributeToken(address[],uint256)']: distributeToken called with an amount exceeding the caller's balance must have no effect instead of underflowing.
* pgpt-cve-2021-34273-orig: `llm4_invariant` (asset_conservation) on ['distributeToken(address[],uint256)']: No account's token balance may ever exceed totalSupply, so the attacker cannot mint tokens.
* pgpt-cve-2021-33403: `llm4_function` (authorization) on ['addToken(address,uint256)']: An attacker cannot mint or move any tokens by calling addToken, because token issuance must be restricted to the deployer.
* pgpt-cve-2021-33403: `llm4_function` (arithmetic) on ['addToken(address,uint256)', 'addToken(address,uint256)']: A successful addToken call must never wrap its unchecked arithmetic so that the recipient balance or the total supply decreases.
* pgpt-cve-2021-33403: `llm4_transition` (asset_conservation) on ['addToken(address,uint256)', 'addToken(address,uint256)']: Total token supply never decreases through any attacker call, since the token has no burn path and mint arithmetic must not wrap.
* pgpt-cve-2018-14085: `llm4_transition` (asset_outflow) on ['receive']: A successful call by the attacker must never increase the attacker's ether balance (the wallet never pays a non-owner)
* pgpt-cve-2018-14089-orig: `llm4_function` (accounting) on ['fallback']: A purchase mints the caller at most msg.value / 10000000000 * ICORatio tokens, so the airdrop bonus cannot be farmed with tiny or zero payments.
* pgpt-cve-2018-14089-orig: `llm4_transition` (accounting) on ['fallback']: A call that pays no ether must never increase the caller's token balance, so zero-value purchases cannot mint airdrop tokens.
* pgpt-cve-2018-14089-orig: `llm4_transition` (asset_conservation) on ['fallback']: Every call may grow the total supply only in proportion to the ether it pays at the ICO ratio, never by an unearned airdrop bonus.
* pgpt-cve-2018-14089-orig: `llm4_invariant` (asset_conservation) on ['fallback']: Total supply never exceeds the tokens attributable to the recorded ether contributions at the ICO ratio, so repeatable unbacked airdrop minting is impossible.
* pgpt-cve-2018-14089-orig: `llm4_transition` (asset_outflow) on ['withdraw()']: No attacker call can cause the contract's ether balance to drop, so the ungated withdrawal path cannot be triggered by a non-owner.
* pgpt-cve-2018-14087: `llm4_transition` (authorization) on ['setPrices(uint256)']: No call made by a non-owner may change buyPrice, because setPrices must be restricted to the owner.
* pgpt-cve-2018-14087-orig: `llm4_transition` (accounting) on ['SimplifiedEncryptToken(uint256,string,string)']: The attacker's token balance can only increase by paying the posted price; no entry point may credit free tokens to the caller.
* pgpt-cve-2018-14087-orig: `llm4_function` (single_use) on ['SimplifiedEncryptToken(uint256,string,string)']: Initialization can happen only once: a later call to the initializer must not reset totalSupply or mint tokens to the caller.
* pgpt-cve-2018-14087-orig: `llm4_function` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)']: Calling the initializer function must not hand ownership to the caller.
* pgpt-cve-2018-14087-orig: `llm4_transition` (asset_conservation) on ['SimplifiedEncryptToken(uint256,string,string)']: totalSupply is fixed at deployment and can never be changed by any entry point call.
* pgpt-cve-2018-14087-orig: `llm4_transition` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)']: Ownership can only be changed by the current owner, so no call by a non-owner may reassign or capture ownership.
* pgpt-inc-elasticswap: `llm4_transition` (authorization) on ['rebase(uint256)']: rebase is an authorized operation: a successful call from a non-deployer account must leave baseTokenTotalSupply unchanged.
* pgpt-inc-elasticswap: `llm4_invariant` (state_transition) on ['rebase(uint256)']: rebase must never set baseTokenTotalSupply to zero, which is an invalid supply state.
* pgpt-inc-nomad: `llm4_function` (authorization) on ['prove(bytes32,bytes32)']: An account that fails the prover authorization check cannot bind or rebind a message to a root nor touch confirmation times.
* pgpt-inc-nomad: `llm4_transition` (account_isolation) on ['prove(bytes32,bytes32)']: No call by an unauthorized account may modify the proof binding of a message hash it is not entitled to (checked on the zero message hash).
* pgpt-inc-revest: `llm4_invariant` (accounting) on ['createFNFT(uint256,uint256)']: FNFT id 0 is a reserved null sentinel and its recorded deposit amount always stays zero.
* pgpt-inc-sushiswap: `llm4_function` (accounting) on ['commitEth()', 'withdrawTokens()']: Withdrawal reduces totalCommitments by the refunded commitment so the total stays consistent with outstanding records.
* pgpt-inc-sushiswap: `llm4_invariant` (asset_conservation) on ['commitEth()', 'withdrawTokens()']: The contract's ether balance is always at least the recorded total commitments.
* pgpt-inc-sushiswap: `llm4_transition` (unchecked_call) on ['commitEth()', 'withdrawTokens()']: No call by the attacker, including batch's delegatecall loop, may let ether leave the contract unless the recorded totalCommitments decreases in the same call, since a refund must shrink the outstanding total.
* pgpt-inc-templedao: `llm4_transition` (account_isolation) on ['simulateOldStake(address,uint256)']: No successful call by the attacker may change the stake records of any account other than the attacker, checked here for the deployer and the contract itself.
* pgpt-inc-templedao: `llm4_function` (single_use) on ['simulateOldStake(address,uint256)', 'simulateOldStake(address,uint256)']: Once an old-stake record exists, the attacker must not be able to top it up again.
* pgpt-inc-templedao: `llm4_transition` (authorization) on ['simulateOldStake(address,uint256)']: The attacker must never be able to increase their own recorded old-stake balance.
* pgpt-inc-templedao: `llm4_invariant` (account_isolation) on ['simulateOldStake(address,uint256)']: If the deployer's and the contract's own old-stake records are zero, no attacker call sequence can make them nonzero.
* pgpt-inc-templedao: `llm4_invariant` (asset_conservation) on ['simulateOldStake(address,uint256)']: If the attacker's total claim starts at zero, no attacker call sequence can make it nonzero.
* pgpt-inc-templedao: `llm4_transition` (asset_conservation) on ['simulateOldStake(address,uint256)']: Any successful call by the attacker must leave the attacker's total claim (new balance plus old record) unchanged.
* pgpt-inc-templedao: `llm4_function` (authorization) on ['simulateOldStake(address,uint256)']: Only the deployer may create or increase recorded old-stake balances with simulateOldStake.
* pgpt-inc-babyswap: `llm4_function` (authorization) on ['setFactoryTokenPair(address,address,address)']: Only privileged accounts may configure factory token pairs, so any setFactoryTokenPair call by a non-deployer account must not succeed

## v4 model arm: retrieval + gemma4:31b (model ablation): claimed findings away from the labeled functions (not scored)

* pgpt-cve-2021-34273-orig: `llm4_function` (arithmetic) on ['distributeToken(address[],uint256)']: DistributeToken underflow protection
* pgpt-cve-2021-33403: `llm4_invariant` (accounting) on ['addToken(address,uint256)', 'addToken(address,uint256)']: Total supply must be greater than or equal to any individual balance
* pgpt-cve-2021-33403: `llm4_function` (authorization) on ['addToken(address,uint256)', 'addToken(address,uint256)']: addToken is accessible to anyone (potential vulnerability check)
* pgpt-cve-2018-14087-orig: `llm4_transition` (asset_conservation) on ['SimplifiedEncryptToken(uint256,string,string)']: The total supply remains constant after test() calls
* pgpt-cve-2018-14087-orig: `llm4_transition` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)']: Only the owner can transfer ownership
* pgpt-inc-sushiswap: `llm4_invariant` (asset_conservation) on ['commitEth()', 'withdrawTokens()']: Ether balance should be at least totalCommitments

## v4 model arm: glm-5.3-flash, no retrieval (retrieval ablation): claimed findings away from the labeled functions (not scored)

* pgpt-cve-2021-34273-orig: `llm4_invariant` (asset_conservation) on ['distributeToken(address[],uint256)']: The deployer's token balance can never exceed the fixed total supply, so no over-crediting is possible.
* pgpt-cve-2021-34273-orig: `llm4_function` (arithmetic) on ['distributeToken(address[],uint256)']: A distributeToken call initiated by the attacker must never leave the caller with more tokens than before the call nor alter the total supply.
* pgpt-cve-2021-34273-orig: `llm4_transition` (arithmetic) on ['distributeToken(address[],uint256)']: The attacker's token balance can never grow beyond its previous value plus any allowance the deployer has granted to the attacker.
* pgpt-cve-2021-34273-orig: `llm4_invariant` (arithmetic) on ['distributeToken(address[],uint256)']: The attacker's token balance can never exceed the fixed total supply, so no integer underflow can mint tokens to them.
* pgpt-cve-2021-34273-orig: `llm4_invariant` (asset_conservation) on ['distributeToken(address[],uint256)']: The zero address can never hold tokens, so the attacker cannot mint or credit tokens to out-of-thin-air accounts.
* pgpt-cve-2021-34273-orig: `llm4_transition` (account_isolation) on ['distributeToken(address[],uint256)']: No call initiated by the attacker may make the contract itself hold tokens.
* pgpt-cve-2021-34273-orig: `llm4_transition` (account_isolation) on ['distributeToken(address[],uint256)']: No call initiated by the attacker may change the deployer's token balance.
* pgpt-cve-2021-33403: `llm4_function` (accounting) on ['addToken(address,uint256)', 'addToken(address,uint256)']: A successful addToken call credits the recipient and the total supply with exactly value and never overflows either one.
* pgpt-cve-2021-33403: `llm4_transition` (account_isolation) on ['addToken(address,uint256)', 'addToken(address,uint256)']: No successful call by the attacker may decrease the deployer token balance.
* pgpt-cve-2021-33403: `llm4_function` (authorization) on ['addToken(address,uint256)']: Only the deployer may mint tokens by calling addToken.
* pgpt-cve-2021-33403: `llm4_transition` (arithmetic) on ['addToken(address,uint256)', 'addToken(address,uint256)']: No successful call by the attacker may decrease the total token supply, which would reveal an integer wrap in the supply accounting.
* pgpt-cve-2018-14085: `llm4_transition` (asset_outflow) on ['receive']: No successful call by the attacker may increase the attacker's ether balance.
* pgpt-cve-2018-14089-orig: `llm4_function` (asset_conservation) on ['fallback']: The payable fallback must not mint tokens or increase total supply when no ether is sent
* pgpt-cve-2018-14089-orig: `llm4_transition` (asset_conservation) on ['fallback']: A call that sends no ether must never increase totalSupply
* pgpt-cve-2018-14089-orig: `llm4_transition` (accounting) on ['fallback']: A call that sends no ether must never increase the attacker's token balance
* pgpt-cve-2018-17987: `llm4_transition` (asset_outflow) on ['claimWinnings()']: In any single attacker call the attacker's ether balance may increase by at most their recorded withdrawal plus the maximum possible prize of the current game.
* pgpt-cve-2018-14087: `llm4_transition` (authorization) on ['setPrices(uint256)']: buyPrice is a privileged owner-controlled setting and must never be changed by any call from the attacker (via setPrices or via test).
* pgpt-cve-2018-14087: `llm4_function` (authorization) on ['setPrices(uint256)']: A successful call to setPrices by a non-owner must leave buyPrice unchanged because price setting must be owner-only.
* pgpt-cve-2018-14087-orig: `llm4_function` (single_use) on ['SimplifiedEncryptToken(uint256,string,string)']: Re-invoking the initialization function must not reset the total supply or mint a new supply to the caller.
* pgpt-cve-2018-14087-orig: `llm4_function` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)', 'transferOwnership(address)']: Only the owner may transfer ownership, so a successful transferOwnership call by the attacker must leave the owner unchanged.
* pgpt-cve-2018-14087-orig: `llm4_transition` (accounting) on ['SimplifiedEncryptToken(uint256,string,string)']: The attacker's token balance may only increase by the ether actually paid times the buy price.
* pgpt-cve-2018-14087-orig: `llm4_invariant` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)']: The contract owner can never become the attacker.
* pgpt-cve-2018-14087-orig: `llm4_function` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)']: A call to the initialization function must not assign ownership to its caller.
* pgpt-cve-2018-14087-orig: `llm4_function` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)', 'setPrices(uint256)']: Only the owner may change the buy price, so a successful setPrices call by the attacker must leave it unchanged.
* pgpt-cve-2018-14087-orig: `llm4_transition` (asset_conservation) on ['SimplifiedEncryptToken(uint256,string,string)']: No call by the attacker may change the total supply.
* pgpt-cve-2018-14087-orig: `llm4_transition` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)']: No call by the attacker may change the contract owner.
* pgpt-cve-2018-14087-orig: `llm4_transition` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)', 'setPrices(uint256)']: No call by the attacker may change the buy price.
* pgpt-inc-elasticswap: `llm4_function` (authorization) on ['rebase(uint256)']: A rebase call by the unauthorized attacker must not change baseTokenTotalSupply.
* pgpt-inc-elasticswap: `llm4_transition` (authorization) on ['rebase(uint256)']: No call by the unauthorized attacker may change the privileged baseTokenTotalSupply value.
* pgpt-inc-shadowfinance: `llm4_transition` (asset_outflow) on ['receive']: The attacker never finishes a call holding more ether than before (no ether can be diverted to the attacker)
* pgpt-inc-sushiswap: `llm4_function` (accounting) on ['commitEth()', 'withdrawTokens()']: A successful withdrawTokens must also remove the caller's refunded commitment from totalCommitments.
* pgpt-inc-sushiswap: `llm4_transition` (accounting) on ['commitEth()', 'withdrawTokens()']: Whenever a successful call reduces the caller's commitment, totalCommitments must be reduced by at least the same amount so ether owed in aggregate is conserved.
* pgpt-inc-sushiswap: `llm4_invariant` (asset_conservation) on ['commitEth()', 'withdrawTokens()']: The contract's ether balance must always be at least the total commitments recorded for all participants.
* pgpt-inc-ragnarok: `llm4_transition` (asset_outflow) on ['receive']: The contract never sends ether to the attacker
* pgpt-inc-templedao: `llm4_transition` (account_isolation) on ['simulateOldStake(address,uint256)']: Attacker transactions must never increase another account's recorded old balance (checked for the deployer)
* pgpt-inc-templedao: `llm4_function` (authorization) on ['simulateOldStake(address,uint256)']: Recording an old-stake balance is a privileged action, so a successful simulateOldStake call by the attacker must leave every balance record unchanged
* pgpt-inc-templedao: `llm4_transition` (authorization) on ['simulateOldStake(address,uint256)']: Attacker transactions must never increase the attacker's own recorded old balance
* pgpt-inc-babyswap: `llm4_function` (authorization) on ['setFactoryTokenPair(address,address,address)']: setFactoryTokenPair is a privileged configuration action, so an attacker who is not the deployer must never be able to complete a call to it.
