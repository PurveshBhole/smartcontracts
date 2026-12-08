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
| **AegisNS v4 (development)** | 0/7 / 0/7 / 0/7 | 5/10 / 5/10 / 5/10 | 4/18 / 4/18 / 4/18 |
| **v4 model arm: retrieval + glm-5.3-flash** | 0/7 / 0/7 / 0/7 | 5/10 / 5/10 / 5/10 | 4/18 / 4/18 / 4/18 |
| v4 model arm: retrieval + gemma4:31b (model ablation) | 0/7 / 0/7 / 0/7 | 0/10 / 0/10 / 0/10 | 0/18 / 0/18 / 0/18 |
| v4 model arm: glm-5.3-flash, no retrieval (retrieval ablation) | 0/7 / 0/7 / 0/7 | 0/10 / 0/10 / 0/10 | 0/18 / 0/18 / 0/18 |
| v4 or the v4 model arm (retrieval + glm) | 0/7 / 0/7 / 0/7 | 6/10 / 6/10 / 6/10 | 4/18 / 4/18 / 4/18 |
| Slither 0.11.6 (our run) | 1/7 / 1/7 / 2/7 | 1/10 / 1/10 / 1/10 | 5/18 / 5/18 / 5/18 |
| GPTScan+ / Slither / Mythril / Manticore (published) | 4 / 1 / 3 / 0 of 7 | not reported | not reported |

Runs cut by the 240 s limit: Track A: v4 1, v4_rag_glm 1, v4_rag_gemma 0, v4_norag_glm 0; Track B: v4 4, v4_rag_glm 5, v4_rag_gemma 0, v4_norag_glm 0; Track C: v4 4, v4_rag_glm 7, v4_rag_gemma 0, v4_norag_glm 0.

## Ablations (primary criterion)

* Track A, retrieval (rag_glm vs norag_glm): both 0; only with retrieval none; only without none.
* Track A, model (glm vs gemma, both with retrieval): both 0; only glm none; only gemma none.
* Track B, retrieval (rag_glm vs norag_glm): both 0; only with retrieval pgpt-cve-2021-34273-orig, pgpt-cve-2018-18425-orig, pgpt-cve-2019-15079-orig, pgpt-cve-2021-34272-orig, pgpt-cve-2018-14087-orig; only without none.
* Track B, model (glm vs gemma, both with retrieval): both 0; only glm pgpt-cve-2021-34273-orig, pgpt-cve-2018-18425-orig, pgpt-cve-2019-15079-orig, pgpt-cve-2021-34272-orig, pgpt-cve-2018-14087-orig; only gemma none.
* Track C, retrieval (rag_glm vs norag_glm): both 0; only with retrieval pgpt-inc-dodo, pgpt-inc-melo, pgpt-inc-elasticswap, pgpt-inc-ragnarok; only without none.
* Track C, model (glm vs gemma, both with retrieval): both 0; only glm pgpt-inc-dodo, pgpt-inc-melo, pgpt-inc-elasticswap, pgpt-inc-ragnarok; only gemma none.

## Proposals

| arm | accepted | rejected after repairs | calls | repair calls | model time s | prompt / output tokens | cut off | status | fallback selections | model listing changed |
|---|---|---|---|---|---|---|---|---|---|---|
| v4 model arm: retrieval + glm-5.3-flash | 466 | 0 | 81 | 11 | 11303.1 | 829788 / 1548129 | 1 | ok 35 | 0 | no |
| v4 model arm: retrieval + gemma4:31b (model ablation) | 417 | 15 | 115 | 45 | 231.2 | 1401816 / 73858 | 0 | ok 35 | 0 | no |
| v4 model arm: glm-5.3-flash, no retrieval (retrieval ablation) | 469 | 0 | 51 | 16 | 12974.5 | 215068 / 1622108 | 4 | ok 35 | 0 | no |

## Separate tiers (never counted as detected)

* Track A: v4 units with a tier-2 violation: 0; tier 2 in a labeled function: none; static randomness in a labeled function: none; modular-tier violation in a labeled function: v4 pgpt-cve-2021-33403; v4_rag_glm pgpt-cve-2021-33403; v4_rag_gemma none; v4_norag_glm none.
* Track B: v4 units with a tier-2 violation: 0; tier 2 in a labeled function: none; static randomness in a labeled function: none; modular-tier violation in a labeled function: v4 none; v4_rag_glm pgpt-cve-2021-34273-orig; v4_rag_gemma none; v4_norag_glm none.
* Track C: v4 units with a tier-2 violation: 1; tier 2 in a labeled function: pgpt-inc-cartel; static randomness in a labeled function: none; modular-tier violation in a labeled function: v4 none; v4_rag_glm pgpt-inc-monoswap, pgpt-inc-cartel; v4_rag_gemma none; v4_norag_glm none.

## Paired

* Track A, AegisNS v4 (development) vs PropertyGPT: both 0, PropertyGPT only 5, AegisNS only 0, neither 2.
* Track A, v4 model arm: retrieval + glm-5.3-flash vs PropertyGPT: both 0, PropertyGPT only 5, AegisNS only 0, neither 2.
* Track A, v4 model arm: retrieval + gemma4:31b (model ablation) vs PropertyGPT: both 0, PropertyGPT only 5, AegisNS only 0, neither 2.
* Track A, v4 model arm: glm-5.3-flash, no retrieval (retrieval ablation) vs PropertyGPT: both 0, PropertyGPT only 5, AegisNS only 0, neither 2.
* Track A, v4 or the v4 model arm (retrieval + glm) vs PropertyGPT: both 0, PropertyGPT only 5, AegisNS only 0, neither 2.
* Track C, AegisNS v4 (development) vs PropertyGPT: both 4, PropertyGPT only 10, AegisNS only 0, neither 4.
* Track C, v4 model arm: retrieval + glm-5.3-flash vs PropertyGPT: both 4, PropertyGPT only 10, AegisNS only 0, neither 4.
* Track C, v4 model arm: retrieval + gemma4:31b (model ablation) vs PropertyGPT: both 0, PropertyGPT only 14, AegisNS only 0, neither 4.
* Track C, v4 model arm: glm-5.3-flash, no retrieval (retrieval ablation) vs PropertyGPT: both 0, PropertyGPT only 14, AegisNS only 0, neither 4.
* Track C, v4 or the v4 model arm (retrieval + glm) vs PropertyGPT: both 4, PropertyGPT only 10, AegisNS only 0, neither 4.
* Track A, v4 vs v3: gained none; lost pgpt-cve-2021-34273, pgpt-cve-2021-34272, pgpt-cve-2021-34270.
* Track B, v4 vs v3: gained pgpt-cve-2018-18425-orig; lost pgpt-cve-2021-34270-orig.
* Track C, v4 vs v3: gained pgpt-inc-dodo, pgpt-inc-ragnarok; lost pgpt-inc-gymnetwork, pgpt-inc-monoswap, pgpt-inc-fortressloan, pgpt-inc-revest, pgpt-inc-cartel, pgpt-inc-sushiswap, pgpt-inc-templedao.

## Per unit (primary; corrected where it differs)

| unit | track | type | labeled functions | PropertyGPT | v3 | v3 arm | v4 | rag+glm | rag+gemma | glm, no rag | v4 wall s | tier 2 / static / modular |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| pgpt-cve-2021-34273 | A | access control | owned | **yes** | **yes** | **yes** | not run | not run | not run | not run | None | - / - / - |
| pgpt-cve-2021-34273-orig | B | access control | owned | n/a | **yes** | **yes** | **yes** | **yes** (time limit) | not run | not run | 268.16 | - / - / 1 |
| pgpt-cve-2021-33403 | A | overflow | transfer | **yes** | no (time limit) | no | no (time limit) | no | not run | not run | 268.05 | - / - / 2 |
| pgpt-cve-2021-33403-orig | B | overflow | transfer | n/a | no (time limit) | no | no (time limit) | no (time limit) | not run | not run | 301.46 | - / - / - |
| pgpt-cve-2018-18425-orig | B | logic error | doAirdrop | n/a | lenient only (time limit) (corrected: yes) | **yes** | **yes** | **yes** | not run | not run | 251.75 | - / - / - |
| pgpt-cve-2018-14085 | A | delegatecall | sweep | no | no | no | not run | not run | not run | not run | None | - / - / - |
| pgpt-cve-2018-14085-orig | B | delegatecall | sweep | n/a | no | no | not run | not run | not run | not run | None | - / - / - |
| pgpt-cve-2018-14089-orig | B | logic error | transferFrom | n/a | **yes** | lenient only (corrected: yes) | **yes** (time limit) | no (time limit) | not run | not run | 286.56 | - / - / - |
| pgpt-cve-2018-17987 | A | bad randomness | determineWinner | no | no | no | not run | no (time limit) | not run | not run | None | - / - / - |
| pgpt-cve-2018-17987-orig | B | bad randomness | determineWinner | n/a | no | no | not run | no (time limit) | not run | not run | None | - / - / - |
| pgpt-cve-2019-15079-orig | B | access control | EAI_TokenERC20 | n/a | **yes** (time limit) | **yes** | **yes** (time limit) | **yes** (time limit) | not run | not run | 287.03 | - / - / - |
| pgpt-cve-2021-34272 | A | access control | owned | **yes** | **yes** | **yes** | not run | not run | not run | not run | None | - / - / - |
| pgpt-cve-2021-34272-orig | B | access control | owned | n/a | **yes** (time limit) | **yes** | **yes** (time limit) | **yes** | not run | not run | 301.84 | - / - / - |
| pgpt-cve-2021-34270 | A | overflow | mintToken | **yes** | **yes** | **yes** | not run | not run | not run | not run | None | - / - / - |
| pgpt-cve-2021-34270-orig | B | overflow | mintToken | n/a | **yes** | no | not run | not run | not run | not run | None | - / - / - |
| pgpt-cve-2018-14087 | A | overflow | fallback | **yes** | no | no | not run | not run | not run | not run | None | - / - / - |
| pgpt-cve-2018-14087-orig | B | overflow | fallback | n/a | no | **yes** | no | **yes** | not run | not run | 300.99 | - / - / - |
| pgpt-inc-dfxfinance | C | - | flash, deposit | **yes** | no | **yes** | not run | not run | not run | not run | None | - / - / - |
| pgpt-inc-anyswap | C | - | anySwapOutUnderlyingWithPermit | no | no (time limit) | no | not run | not run | not run | not run | None | - / - / - |
| pgpt-inc-dodo | C | - | init | **yes** (added knowledge) | no | no | **yes** | **yes** | not run | not run | 259.48 | - / 0 / - |
| pgpt-inc-melo | C | - | mint | **yes** (added knowledge) | **yes** | **yes** | **yes** | **yes** | not run | not run | 243.75 | - / - / - |
| pgpt-inc-gymnetwork | C | - | depositFromOtherContract | **yes** (added knowledge) | **yes** | **yes** | not run | not run | not run | not run | None | - / - / - |
| pgpt-inc-elasticswap | C | - | addLiquidity, removeLiquidity | **yes** | **yes** | no | **yes** | **yes** | not run | not run | 260.57 | - / - / - |
| pgpt-inc-monoswap | C | - | removeLiquidity, _removeLiquidityHelper | **yes** (added knowledge) | **yes** | **yes** | not run | no (time limit) | not run | not run | None | - / - / 1 |
| pgpt-inc-nimbus | C | - | swap | **yes** | no | no | no (time limit) | no | not run | not run | 304.16 | - / 0 / - |
| pgpt-inc-vtf | C | - | updateUserBalance | no | no (time limit) | no | no (time limit) | no (time limit) | not run | not run | 253.47 | - / - / - |
| pgpt-inc-nomad | C | - | initialize, process | **yes** | no | **yes** | not run | not run | not run | not run | None | - / - / - |
| pgpt-inc-fortressloan | C | - | submit | **yes** (added knowledge) | **yes** | no | not run | not run | not run | not run | None | - / - / - |
| pgpt-inc-shadowfinance | C | - | burn | **yes** (added knowledge) | no (time limit) | no (time limit) | no (time limit) | no (time limit) | not run | not run | 289.56 | - / - / - |
| pgpt-inc-revest | C | - | handleMultipleDeposits | **yes** | **yes** | no | not run | not run | not run | not run | None | - / - / - |
| pgpt-inc-cartel | C | - | transferFrom, _approve | **yes** | **yes** | **yes** | no | no (time limit) | not run | not run | 264.3 | t2 1 / - / 1 |
| pgpt-inc-sushiswap | C | - | batch | no | **yes** | no | not run | no (time limit) | not run | not run | None | - / - / - |
| pgpt-inc-ragnarok | C | - | transferOwnership | **yes** (added knowledge) | no (time limit) | **yes** | **yes** (time limit) | **yes** (time limit) | not run | not run | 302.5 | - / 0 / - |
| pgpt-inc-templedao | C | - | migrateStake | **yes** (added knowledge) | **yes** | **yes** | not run | not run | not run | not run | None | - / - / - |
| pgpt-inc-babyswap | C | - | swapExactTokensForTokens | no | no | no | not run | no (time limit) | not run | not run | None | - / - / - |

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
* pgpt-cve-2018-14087-orig: `authority_integrity` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)', 'transferOwnership(address)']: owner cannot be changed by an unauthorized caller
* pgpt-cve-2018-14087-orig: `no_free_credit` (accounting) on ['SimplifiedEncryptToken(uint256,string,string)']: SimplifiedEncryptToken(uint256,string,string) cannot increase recorded balances without payment

## v4 model arm: retrieval + glm-5.3-flash: claimed findings away from the labeled functions (not scored)

* pgpt-cve-2021-34273-orig: `llm4_function` (arithmetic) on ['distributeToken(address[],uint256)']: distributeToken must never increase the caller's balance, preventing the unchecked underflow minting.
* pgpt-cve-2021-34273-orig: `llm4_invariant` (accounting) on ['distributeToken(address[],uint256)']: The deployer's balance may never be inflated above totalSupply, e.g. by receiving underflowed distributions.
* pgpt-cve-2021-34273-orig: `llm4_transition` (account_isolation) on ['distributeToken(address[],uint256)']: Without an allowance from the deployer, the attacker must never be able to decrease the deployer's token balance.
* pgpt-cve-2021-34273-orig: `llm4_function` (accounting) on ['distributeToken(address[],uint256)']: distributeToken called with an amount exceeding the caller's balance must have no effect instead of underflowing.
* pgpt-cve-2021-34273-orig: `llm4_invariant` (asset_conservation) on ['distributeToken(address[],uint256)']: No account's token balance may ever exceed totalSupply, so the attacker cannot mint tokens.
* pgpt-cve-2021-33403: `llm4_function` (authorization) on ['addToken(address,uint256)']: An attacker cannot mint or move any tokens by calling addToken, because token issuance must be restricted to the deployer.
* pgpt-cve-2021-33403: `llm4_function` (arithmetic) on ['addToken(address,uint256)', 'addToken(address,uint256)']: A successful addToken call must never wrap its unchecked arithmetic so that the recipient balance or the total supply decreases.
* pgpt-cve-2021-33403: `llm4_transition` (asset_conservation) on ['addToken(address,uint256)', 'addToken(address,uint256)']: Total token supply never decreases through any attacker call, since the token has no burn path and mint arithmetic must not wrap.
* pgpt-cve-2018-14089-orig: `llm4_function` (accounting) on ['fallback']: A purchase mints the caller at most msg.value / 10000000000 * ICORatio tokens, so the airdrop bonus cannot be farmed with tiny or zero payments.
* pgpt-cve-2018-14089-orig: `llm4_transition` (accounting) on ['fallback']: A call that pays no ether must never increase the caller's token balance, so zero-value purchases cannot mint airdrop tokens.
* pgpt-cve-2018-14089-orig: `llm4_transition` (asset_conservation) on ['fallback']: Every call may grow the total supply only in proportion to the ether it pays at the ICO ratio, never by an unearned airdrop bonus.
* pgpt-cve-2018-14089-orig: `llm4_invariant` (asset_conservation) on ['fallback']: Total supply never exceeds the tokens attributable to the recorded ether contributions at the ICO ratio, so repeatable unbacked airdrop minting is impossible.
* pgpt-cve-2018-14089-orig: `llm4_transition` (asset_outflow) on ['withdraw()']: No attacker call can cause the contract's ether balance to drop, so the ungated withdrawal path cannot be triggered by a non-owner.
* pgpt-cve-2018-14087-orig: `llm4_transition` (accounting) on ['SimplifiedEncryptToken(uint256,string,string)']: The attacker's token balance can only increase by paying the posted price; no entry point may credit free tokens to the caller.
* pgpt-cve-2018-14087-orig: `llm4_function` (single_use) on ['SimplifiedEncryptToken(uint256,string,string)']: Initialization can happen only once: a later call to the initializer must not reset totalSupply or mint tokens to the caller.
* pgpt-cve-2018-14087-orig: `llm4_function` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)']: Calling the initializer function must not hand ownership to the caller.
* pgpt-cve-2018-14087-orig: `llm4_transition` (asset_conservation) on ['SimplifiedEncryptToken(uint256,string,string)']: totalSupply is fixed at deployment and can never be changed by any entry point call.
* pgpt-cve-2018-14087-orig: `llm4_transition` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)']: Ownership can only be changed by the current owner, so no call by a non-owner may reassign or capture ownership.
* pgpt-inc-elasticswap: `llm4_transition` (authorization) on ['rebase(uint256)']: rebase is an authorized operation: a successful call from a non-deployer account must leave baseTokenTotalSupply unchanged.
* pgpt-inc-elasticswap: `llm4_invariant` (state_transition) on ['rebase(uint256)']: rebase must never set baseTokenTotalSupply to zero, which is an invalid supply state.
* pgpt-inc-sushiswap: `llm4_function` (accounting) on ['commitEth()', 'withdrawTokens()']: Withdrawal reduces totalCommitments by the refunded commitment so the total stays consistent with outstanding records.
* pgpt-inc-sushiswap: `llm4_invariant` (asset_conservation) on ['commitEth()', 'withdrawTokens()']: The contract's ether balance is always at least the recorded total commitments.
* pgpt-inc-sushiswap: `llm4_transition` (unchecked_call) on ['commitEth()', 'withdrawTokens()']: No call by the attacker, including batch's delegatecall loop, may let ether leave the contract unless the recorded totalCommitments decreases in the same call, since a refund must shrink the outstanding total.
* pgpt-inc-babyswap: `llm4_function` (authorization) on ['setFactoryTokenPair(address,address,address)']: Only privileged accounts may configure factory token pairs, so any setFactoryTokenPair call by a non-deployer account must not succeed

## v4 model arm: retrieval + gemma4:31b (model ablation): claimed findings away from the labeled functions (not scored)

None.

## v4 model arm: glm-5.3-flash, no retrieval (retrieval ablation): claimed findings away from the labeled functions (not scored)

None.
