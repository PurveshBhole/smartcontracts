# PropertyGPT benchmark: rules v2 on the issue-free subset

**Development result.** The v2 rules (src/aegisns/rules_v2) were written after reading why the frozen v1 rules missed defects on this benchmark (docs/PROPERTYGPT_TRACK.md). They use no label, no name as evidence and no benchmark input in their tests, but their design was informed by this benchmark, so these results are not a held-out evaluation and do not estimate performance on new contracts.

Rules: `f0acc0e40298cddf+v2.b71272265959` (v1 frozen `f0acc0e40298cddf`). Protocol `9583c455a83bb5ad`. Ground truth: the benchmark's own labels.

## Detected units (primary criterion)

| tool | Track A: CVE ports | Track B: CVE originals | Track C: incidents |
|---|---|---|---|
| PropertyGPT (published) | 5/7 | not reported | 14/18 (6/18 without added knowledge) |
| AegisNS v1 (frozen) | 3/7 | 1/10 | 0/18 |
| **AegisNS v2 (development)** | **4/7** | **3/10** | **5/18** |
| Slither 0.11.6 (our run) | 1/7 | 1/10 | 5/18 |
| GPTScan+ / Slither / Mythril / Manticore (published) | 4 / 1 / 3 / 0 of 7 | not reported | not reported |

Lenient (a claimed finding in a labeled function, any family): Track A: v2 4/7, v1 3/7; Track B: v2 3/10, v1 1/10; Track C: v2 5/18, v1 0/18.

Runs cut by the 240 s limit (v2): Track A 0, Track B 4, Track C 2.

## Paired

* Track A, v2 vs PropertyGPT: both 4, PropertyGPT only 1, v2 only 0, neither 2.
* Track C, v2 vs PropertyGPT: both 5, PropertyGPT only 9, v2 only 0, neither 4. Without added knowledge: both 1, PropertyGPT only 5, v2 only 4, neither 8.
* Track A, v2 vs v1: gained ['pgpt-cve-2021-33403']; lost none.
* Track B, v2 vs v1: gained ['pgpt-cve-2021-34273-orig', 'pgpt-cve-2019-15079-orig']; lost none.
* Track C, v2 vs v1: gained ['pgpt-inc-dodo', 'pgpt-inc-gymnetwork', 'pgpt-inc-elasticswap', 'pgpt-inc-monoswap', 'pgpt-inc-templedao']; lost none.

## Per unit

| unit | track | type | labeled functions | PropertyGPT | v1 | v2 | v2 wall s | Slither |
|---|---|---|---|---|---|---|---|---|
| pgpt-cve-2021-34273 | A | access control | owned | **yes** | **yes** | **yes** | 17.03 | no |
| pgpt-cve-2021-34273-orig | B | access control | owned | n/a | no (time limit) | **yes** (time limit) | 241.08 | no |
| pgpt-cve-2021-33403 | A | overflow | transfer | **yes** | no | **yes** | 135.88 | no |
| pgpt-cve-2021-33403-orig | B | overflow | transfer | n/a | no (time limit) | no (time limit) | 241.17 | no |
| pgpt-cve-2018-18425-orig | B | logic error | doAirdrop | n/a | no (time limit) | no (time limit) | 240.74 | no |
| pgpt-cve-2018-14085 | A | delegatecall | sweep | no | no | no | 25.65 | **yes** |
| pgpt-cve-2018-14085-orig | B | delegatecall | sweep | n/a | no | no | 39.16 | **yes** |
| pgpt-cve-2018-14089-orig | B | logic error | transferFrom | n/a | no (time limit) | no | 131.41 | no |
| pgpt-cve-2018-17987 | A | bad randomness | determineWinner | no | no | no | 71.02 | no |
| pgpt-cve-2018-17987-orig | B | bad randomness | determineWinner | n/a | no | no | 91.98 | no |
| pgpt-cve-2019-15079-orig | B | access control | EAI_TokenERC20 | n/a | no | **yes** | 178.97 | no |
| pgpt-cve-2021-34272 | A | access control | owned | **yes** | **yes** | **yes** | 16.17 | no |
| pgpt-cve-2021-34272-orig | B | access control | owned | n/a | no (time limit) | no (time limit) | 241.01 | no |
| pgpt-cve-2021-34270 | A | overflow | mintToken | **yes** | **yes** | **yes** | 30.39 | no |
| pgpt-cve-2021-34270-orig | B | overflow | mintToken | n/a | **yes** | **yes** | 24.47 | no |
| pgpt-cve-2018-14087 | A | overflow | fallback | **yes** | no | no | 21.47 | lenient only |
| pgpt-cve-2018-14087-orig | B | overflow | fallback | n/a | no (time limit) | no | 177.28 | no |
| pgpt-inc-dfxfinance | C | - | flash, deposit | **yes** | no | no | 6.35 | no |
| pgpt-inc-anyswap | C | - | anySwapOutUnderlyingWithPermit | no | no | no | 7.69 | **yes** |
| pgpt-inc-dodo | C | - | init | **yes** (added knowledge) | no | **yes** | 52.64 | **yes** |
| pgpt-inc-melo | C | - | mint | **yes** (added knowledge) | no | no | 1.16 | no |
| pgpt-inc-gymnetwork | C | - | depositFromOtherContract | **yes** (added knowledge) | no | **yes** | 11.34 | no |
| pgpt-inc-elasticswap | C | - | addLiquidity, removeLiquidity | **yes** | no | **yes** | 12.64 | no |
| pgpt-inc-monoswap | C | - | removeLiquidity, _removeLiquidityHelper | **yes** (added knowledge) | no | **yes** | 24.65 | no |
| pgpt-inc-nimbus | C | - | swap | **yes** | no (error) | no (error) | 1.75 | **yes** |
| pgpt-inc-vtf | C | - | updateUserBalance | no | no (time limit) | no | 221.7 | **yes** |
| pgpt-inc-nomad | C | - | initialize, process | **yes** | no | no | 6.25 | no |
| pgpt-inc-fortressloan | C | - | submit | **yes** (added knowledge) | no | no | 1.01 | no |
| pgpt-inc-shadowfinance | C | - | burn | **yes** (added knowledge) | no (time limit) | no (time limit) | 241.42 | no |
| pgpt-inc-revest | C | - | handleMultipleDeposits | **yes** | no | no | 0.99 | no |
| pgpt-inc-cartel | C | - | transferFrom, _approve | **yes** | no | no | 14.86 | no |
| pgpt-inc-sushiswap | C | - | batch | no | no | no | 9.67 | **yes** |
| pgpt-inc-ragnarok | C | - | transferOwnership | **yes** (added knowledge) | no (time limit) | no (time limit) | 241.77 | no |
| pgpt-inc-templedao | C | - | migrateStake | **yes** (added knowledge) | no | **yes** | 21.37 | no |
| pgpt-inc-babyswap | C | - | swapExactTokensForTokens | no | no | no | 1.08 | no |

## v2 findings away from the labeled functions (not scored)

* pgpt-cve-2021-34273-orig: `account_isolation` (account_isolation) on ['transferFrom(address,address,uint256)', 'distributeToken(address[],uint256)']: transactions by other accounts never decrease balances[@deployer]
* pgpt-cve-2021-34273-orig: `no_wraparound` (arithmetic) on ['distributeToken(address[],uint256)', 'distributeToken(address[],uint256)']: distributeToken(address[],uint256) does not wrap balances[msg.sender] around (subtraction)
* pgpt-cve-2021-33403: `no_wraparound` (arithmetic) on ['addToken(address,uint256)', 'addToken(address,uint256)']: addToken(address,uint256) does not wrap balances[invest] around (addition)
* pgpt-cve-2021-33403: `no_wraparound` (arithmetic) on ['addToken(address,uint256)', 'addToken(address,uint256)']: addToken(address,uint256) does not wrap totalTokens around (addition)
* pgpt-cve-2021-33403: `no_free_credit` (accounting) on ['addToken(address,uint256)']: addToken(address,uint256) cannot increase recorded balances without payment
* pgpt-cve-2018-14089-orig: `ether_outflow_bounded` (asset_outflow) on ['withdraw()']: an unauthorized caller cannot withdraw more ether than its ledger entitlement
* pgpt-cve-2018-14087: `config_integrity` (authorization) on ['setPrices(uint256)']: an unauthorized caller cannot change ['buyPrice'] through setPrices(uint256)
* pgpt-cve-2018-14087-orig: `authority_integrity` (authorization) on ['SimplifiedEncryptToken(uint256,string,string)']: owner cannot be changed by an unauthorized caller
* pgpt-cve-2018-14087-orig: `no_free_credit` (accounting) on ['SimplifiedEncryptToken(uint256,string,string)']: SimplifiedEncryptToken(uint256,string,string) cannot increase recorded balances without payment
* pgpt-inc-monoswap: `no_free_credit` (accounting) on ['addLiquidity(address,uint256)']: addLiquidity(address,uint256) cannot increase recorded balances without payment
* pgpt-inc-templedao: `no_free_credit` (accounting) on ['simulateOldStake(address,uint256)']: simulateOldStake(address,uint256) cannot increase recorded balances without payment
