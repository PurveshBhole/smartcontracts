# PropertyGPT benchmark: rules v3 on the issue-free subset

**Development result.** The v3 rules (src/aegisns/rules_v3) were written after reading why rules v1 and v2 missed defects on this benchmark (docs/PROPERTYGPT_TRACK.md; per-unit reading of the v2 runs, and reading two benchmark inputs, Revest and SushiSwap, to calibrate the inference rules, as disclosed). They use no label, no name as evidence and no benchmark input in their tests, but their design was informed by this benchmark, so these results are not a held-out evaluation and do not estimate performance on new contracts.

Rules: `f0acc0e40298cddf+v2.b71272265959+v3.79b778d7621b` (v1 frozen `f0acc0e40298cddf`). Protocol `ffebbbc6f9c79cfe`. Ground truth: the benchmark's own labels.

## Detected units

Primary criterion (frozen), then the corrected column (D2: the benchmark type 'logic error' places no family restriction), then lenient (a claimed finding in a labeled function, any family).

| tool | Track A: CVE ports | Track B: CVE originals | Track C: incidents |
|---|---|---|---|
| PropertyGPT (published) | 5/7 | not reported | 14/18 (6/18 without added knowledge) |
| AegisNS v1 (frozen) | 3/7 / 3/7 / 3/7 | 1/10 / 1/10 / 1/10 | 0/18 / 0/18 / 0/18 |
| AegisNS v2 (development) | 4/7 / 4/7 / 4/7 | 3/10 / 3/10 / 3/10 | 5/18 / 5/18 / 5/18 |
| **AegisNS v3 (development)** | 3/7 / 3/7 / 3/7 | 5/10 / 6/10 / 6/10 | 9/18 / 9/18 / 9/18 |
| AegisNS v3 model-proposed arm (exploratory) | 3/7 / 3/7 / 3/7 | 5/10 / 6/10 / 6/10 | 8/18 / 8/18 / 8/18 |
| v3 or the model arm | 3/7 / 3/7 / 3/7 | 7/10 / 7/10 / 7/10 | 12/18 / 12/18 / 12/18 |
| Slither 0.11.6 (our run) | 1/7 / 1/7 / 2/7 | 1/10 / 1/10 / 1/10 | 5/18 / 5/18 / 5/18 |
| GPTScan+ / Slither / Mythril / Manticore (published) | 4 / 1 / 3 / 0 of 7 | not reported | not reported |

Runs cut by the 240 s limit: Track A: v3 1, model arm 0; Track B: v3 4, model arm 0; Track C: v3 4, model arm 1.

## Separate tiers (never counted as detected)

* Track A: units with a tier-2 (symbolic storage) violation: 0; tier-2 violation in a labeled function: none; static randomness site in a labeled function: ['pgpt-cve-2018-17987'].
* Track B: units with a tier-2 (symbolic storage) violation: 0; tier-2 violation in a labeled function: none; static randomness site in a labeled function: ['pgpt-cve-2018-17987-orig'].
* Track C: units with a tier-2 (symbolic storage) violation: 1; tier-2 violation in a labeled function: ['pgpt-inc-cartel']; static randomness site in a labeled function: none.

## Paired

* Track A, AegisNS v3 (development) vs PropertyGPT: both 3, PropertyGPT only 2, AegisNS only 0, neither 2.
* Track A, AegisNS v3 model-proposed arm (exploratory) vs PropertyGPT: both 3, PropertyGPT only 2, AegisNS only 0, neither 2.
* Track A, v3 or the model arm vs PropertyGPT: both 3, PropertyGPT only 2, AegisNS only 0, neither 2.
* Track C, AegisNS v3 (development) vs PropertyGPT: both 8, PropertyGPT only 6, AegisNS only 1, neither 3.
* Track C, AegisNS v3 model-proposed arm (exploratory) vs PropertyGPT: both 8, PropertyGPT only 6, AegisNS only 0, neither 4.
* Track C, v3 or the model arm vs PropertyGPT: both 11, PropertyGPT only 3, AegisNS only 1, neither 3.
* Track A, v3 vs v2: gained none; lost ['pgpt-cve-2021-33403'].
* Track B, v3 vs v2: gained ['pgpt-cve-2018-14089-orig', 'pgpt-cve-2021-34272-orig']; lost none.
* Track C, v3 vs v2: gained ['pgpt-inc-melo', 'pgpt-inc-fortressloan', 'pgpt-inc-revest', 'pgpt-inc-cartel', 'pgpt-inc-sushiswap']; lost ['pgpt-inc-dodo'].

## Per unit (primary; corrected where it differs)

| unit | track | type | labeled functions | PropertyGPT | v1 | v2 | v3 | model arm | v3 wall s | tier 2 / static |
|---|---|---|---|---|---|---|---|---|---|---|
| pgpt-cve-2021-34273 | A | access control | owned | **yes** | **yes** | **yes** | **yes** | **yes** | 20.81 | - / - |
| pgpt-cve-2021-34273-orig | B | access control | owned | n/a | no (time limit) | **yes** (time limit) | **yes** | **yes** | 242.03 | - / - |
| pgpt-cve-2021-33403 | A | overflow | transfer | **yes** | no | **yes** | no (time limit) | no | 241.37 | - / - |
| pgpt-cve-2021-33403-orig | B | overflow | transfer | n/a | no (time limit) | no (time limit) | no (time limit) | no | 241.52 | - / - |
| pgpt-cve-2018-18425-orig | B | logic error | doAirdrop | n/a | no (time limit) | no (time limit) | lenient only (time limit) (corrected: yes) | **yes** | 240.99 | - / - |
| pgpt-cve-2018-14085 | A | delegatecall | sweep | no | no | no | no | no | 37.86 | - / - |
| pgpt-cve-2018-14085-orig | B | delegatecall | sweep | n/a | no | no | no | no | 97.6 | - / - |
| pgpt-cve-2018-14089-orig | B | logic error | transferFrom | n/a | no (time limit) | no | **yes** | lenient only (corrected: yes) | 241.69 | - / - |
| pgpt-cve-2018-17987 | A | bad randomness | determineWinner | no | no | no | no | no | 84.56 | - / 1 |
| pgpt-cve-2018-17987-orig | B | bad randomness | determineWinner | n/a | no | no | no | no | 101.23 | - / 1 |
| pgpt-cve-2019-15079-orig | B | access control | EAI_TokenERC20 | n/a | no | **yes** | **yes** (time limit) | **yes** | 241.44 | - / - |
| pgpt-cve-2021-34272 | A | access control | owned | **yes** | **yes** | **yes** | **yes** | **yes** | 19.03 | - / - |
| pgpt-cve-2021-34272-orig | B | access control | owned | n/a | no (time limit) | no (time limit) | **yes** (time limit) | **yes** | 241.63 | - / - |
| pgpt-cve-2021-34270 | A | overflow | mintToken | **yes** | **yes** | **yes** | **yes** | **yes** | 71.72 | - / - |
| pgpt-cve-2021-34270-orig | B | overflow | mintToken | n/a | **yes** | **yes** | **yes** | no | 60.61 | - / - |
| pgpt-cve-2018-14087 | A | overflow | fallback | **yes** | no | no | no | no | 20.86 | - / - |
| pgpt-cve-2018-14087-orig | B | overflow | fallback | n/a | no (time limit) | no | no | **yes** | 178.04 | - / - |
| pgpt-inc-dfxfinance | C | - | flash, deposit | **yes** | no | no | no | **yes** | 67.87 | - / - |
| pgpt-inc-anyswap | C | - | anySwapOutUnderlyingWithPermit | no | no | no | no (time limit) | no | 2.57 | - / - |
| pgpt-inc-dodo | C | - | init | **yes** (added knowledge) | no | **yes** | no | no | 242.94 | - / 0 |
| pgpt-inc-melo | C | - | mint | **yes** (added knowledge) | no | no | **yes** | **yes** | 241.25 | - / - |
| pgpt-inc-gymnetwork | C | - | depositFromOtherContract | **yes** (added knowledge) | no | **yes** | **yes** | **yes** | 25.06 | - / - |
| pgpt-inc-elasticswap | C | - | addLiquidity, removeLiquidity | **yes** | no | **yes** | **yes** | no | 216.16 | - / - |
| pgpt-inc-monoswap | C | - | removeLiquidity, _removeLiquidityHelper | **yes** (added knowledge) | no | **yes** | **yes** | **yes** | 30.01 | - / - |
| pgpt-inc-nimbus | C | - | swap | **yes** | no (error) | no (error) | no | no | 242.09 | - / 0 |
| pgpt-inc-vtf | C | - | updateUserBalance | no | no (time limit) | no | no (time limit) | no | 241.64 | - / - |
| pgpt-inc-nomad | C | - | initialize, process | **yes** | no | no | no | **yes** | 6.46 | - / - |
| pgpt-inc-fortressloan | C | - | submit | **yes** (added knowledge) | no | no | **yes** | no | 10.72 | - / - |
| pgpt-inc-shadowfinance | C | - | burn | **yes** (added knowledge) | no (time limit) | no (time limit) | no (time limit) | no (time limit) | 242.08 | - / - |
| pgpt-inc-revest | C | - | handleMultipleDeposits | **yes** | no | no | **yes** | no | 17.23 | - / - |
| pgpt-inc-cartel | C | - | transferFrom, _approve | **yes** | no | no | **yes** | **yes** | 168.89 | t2 1 / - |
| pgpt-inc-sushiswap | C | - | batch | no | no | no | **yes** | no | 105.36 | - / - |
| pgpt-inc-ragnarok | C | - | transferOwnership | **yes** (added knowledge) | no (time limit) | no (time limit) | no (time limit) | **yes** | 242.27 | - / 0 |
| pgpt-inc-templedao | C | - | migrateStake | **yes** (added knowledge) | no | **yes** | **yes** | **yes** | 116.42 | - / - |
| pgpt-inc-babyswap | C | - | swapExactTokensForTokens | no | no | no | no | no | 69.38 | - / - |

## Deviations

* D2 (recorded 2026-12-04T05:58:49Z): see bench/propertygpt/deviations.json
* D3 (recorded 2026-12-04T06:04:27Z): see bench/propertygpt/deviations.json; units: pgpt-cve-2021-34273-orig, pgpt-cve-2021-33403
* D4 (recorded 2026-12-04T07:18:12Z): see bench/propertygpt/deviations.json; units: pgpt-cve-2018-14087, pgpt-cve-2021-34272-orig, pgpt-inc-anyswap, pgpt-inc-cartel, pgpt-inc-melo, pgpt-inc-shadowfinance, pgpt-inc-sushiswap, pgpt-inc-vtf
* D5 (recorded 2026-12-04T09:11:28Z): see bench/propertygpt/deviations.json
* pgpt-cve-2021-34273-orig, AegisNS v3 (development): re-run under D3 (the re-run is scored); the set-aside run: primary yes, lenient yes, completed, 242.1 s
* pgpt-cve-2021-33403, AegisNS v3 (development): re-run under D3 (the re-run is scored); the set-aside run: primary no, lenient no, time_limited, 241.26 s
* pgpt-cve-2021-34272-orig: proposal re-made under D4: accepted 8, rejected 0
* pgpt-cve-2018-14087: proposal re-made under D4: accepted 8, rejected 0
* pgpt-inc-anyswap: proposal re-made under D4: accepted 0, rejected 8
* pgpt-inc-melo: proposal re-made under D4: accepted 8, rejected 0
* pgpt-inc-vtf: proposal re-made under D4: accepted 3, rejected 5
* pgpt-inc-shadowfinance: proposal re-made under D4: accepted 8, rejected 0
* pgpt-inc-cartel: proposal re-made under D4: accepted 8, rejected 0
* pgpt-inc-sushiswap: proposal re-made under D4: accepted 7, rejected 1

## AegisNS v3 (development): claimed findings away from the labeled functions (not scored)

* pgpt-cve-2021-34273-orig: `account_isolation` (account_isolation) on ['distributeToken(address[],uint256)']: transactions by other accounts never decrease balances[@deployer]
* pgpt-cve-2021-34273-orig: `no_wraparound` (arithmetic) on ['distributeToken(address[],uint256)']: distributeToken(address[],uint256) does not wrap balances[msg.sender] around (subtraction)
* pgpt-cve-2021-33403: `no_wraparound` (arithmetic) on ['addToken(address,uint256)', 'addToken(address,uint256)']: addToken(address,uint256) does not wrap balances[invest] around (addition)
* pgpt-cve-2021-33403: `no_wraparound` (arithmetic) on ['addToken(address,uint256)', 'addToken(address,uint256)']: addToken(address,uint256) does not wrap totalTokens around (addition)
* pgpt-cve-2021-33403: `no_free_credit` (accounting) on ['addToken(address,uint256)']: addToken(address,uint256) cannot increase recorded balances without payment
* pgpt-cve-2018-14087: `config_integrity` (authorization) on ['setPrices(uint256)']: an unauthorized caller cannot change ['buyPrice'] through setPrices(uint256)
* pgpt-cve-2018-14087-orig: `authority_integrity` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)']: owner cannot be changed by an unauthorized caller
* pgpt-cve-2018-14087-orig: `no_free_credit` (accounting) on ['SimplifiedEncryptToken(uint256,string,string)']: SimplifiedEncryptToken(uint256,string,string) cannot increase recorded balances without payment
* pgpt-inc-monoswap: `no_free_credit` (accounting) on ['addLiquidity(address,uint256)']: addLiquidity(address,uint256) cannot increase recorded balances without payment
* pgpt-inc-revest: `record_integrity` (account_isolation) on ['createFNFT(uint256,uint256)']: another account's call to createFNFT(uint256,uint256) does not change the victim's record fnfts[7]
* pgpt-inc-sushiswap: `supply_consistency` (asset_conservation) on ['commitEth()', 'withdrawTokens()']: withdrawTokens() changes the total of commitments exactly as it changes nothing (no supply update)
* pgpt-inc-templedao: `no_free_credit` (accounting) on ['simulateOldStake(address,uint256)']: simulateOldStake(address,uint256) cannot increase recorded balances without payment
* pgpt-inc-babyswap: `no_free_credit` (accounting) on ['deposit(address,uint256)']: deposit(address,uint256) cannot increase recorded balances without payment

## AegisNS v3 model-proposed arm (exploratory): claimed findings away from the labeled functions (not scored)

* pgpt-cve-2021-34273-orig: `llm_function` (arithmetic) on ['distributeToken(address[],uint256)']: distributeToken must not allow the sender to spend more than their balance
* pgpt-cve-2021-34273-orig: `llm_function` (accounting) on ['distributeToken(address[],uint256)', 'distributeToken(address[],uint256)']: distributeToken must deduct the correct total amount from the sender
* pgpt-cve-2021-33403: `llm_function` (authorization) on ['addToken(address,uint256)']: Only authorized accounts can mint tokens
* pgpt-cve-2018-14089-orig: `llm_function` (asset_outflow) on ['withdraw()']: Unauthorized users cannot withdraw ether from the contract
* pgpt-cve-2018-17987: `llm_function` (asset_outflow) on ['claimWinnings()']: Users cannot claim winnings they are not entitled to
* pgpt-cve-2018-17987-orig: `llm_function` (asset_outflow) on ['claimWinnings()']: Winnings claim does not exceed pending balance
* pgpt-inc-elasticswap: `llm_function` (authorization) on ['rebase(uint256)']: Only authorized accounts should be able to rebase the token supply
* pgpt-inc-sushiswap: `llm_invariant` (asset_conservation) on ['commitEth()', 'withdrawTokens()']: The contract balance must be at least equal to the totalCommitments
* pgpt-inc-templedao: `llm_function` (authorization) on ['simulateOldStake(address,uint256)']: simulateOldStake should be restricted to the deployer
