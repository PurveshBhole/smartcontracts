# CGT test set: rules v6 (wrap probes and a possible-wrap tier)

This continues [the CGT track](CGT_TRACK.md) (sample 1) and [CGT sample 2](CGT_SAMPLE2.md). On both samples, patchwarden
claimed few of the contracts CGT judges vulnerable to integer overflow or underflow (SWC-101): recall was 19.3% on
sample 1 and 15.7% on sample 2, at a precision of 96.7% and 100%. Rules v6 targets that recall in two ways, kept
apart in the results:

* **Proven (Part A).** New checks whose findings follow the same claim rule as before: a violation that Halmos finds
  and a concrete transaction sequence reproduces. Only these count in the proven rows.
* **Possible (Part B).** A separate tier that asks whether a function wraps from *some* stored starting value. It
  shows a starting value that makes a call wrap, not that a reachable state has that value. It is reported in its
  own row, and in a union row, and never merged into the proven rows.

Rules v6 was written after studying rules v4's and v5's misses on the development contracts (samples 1 and 2), so it
is measured on a test set:

* **Recall:** the 267 eligible contracts judged vulnerable that no arm has run (every eligible vulnerable contract of
  the frozen pool outside samples 1 and 2 and the plumbing contracts). None was read or run while v6 was written.
* **Precision:** the 239 contracts judged not vulnerable of samples 1 and 2. No unseen not-vulnerable contract is
  left in the pool, so these are reused. They were **seen**: rules v4's and Slither's results on them (and rules
  v5's on sample 2's) were read in the earlier tracks, and one aggregate fact was known before v6 was written (19 of
  sample 1's 150 have unchecked state updates). Their sources were not read for v6, and no not-vulnerable contract
  was run with v6 before the pre-registration (except one plumbing contract, never scored).

**Results in brief.** The run is complete: every arm has a record for every contract, and nothing changed after the
pre-registration. Primary analysis (a claimed finding of the arithmetic family), with 95% Wilson intervals:

| Row | Vulnerable flagged (of 267) | Not vulnerable flagged (of 239) | Precision | Recall | F1 |
|---|---|---|---|---|---|
| **Rules v6, proven** | 63 | 0 | 100% [94.2, 100] | 23.6% [18.9, 29.0] | 0.382 [0.316, 0.448] |
| Rules v6, possible tier alone | 76 | 5 | 93.8% [86.4, 97.3] | 28.5% [23.4, 34.2] | 0.437 [0.370, 0.501] |
| Rules v6, proven or possible | 90 | 5 | 94.7% [88.3, 97.7] | 33.7% [28.3, 39.6] | 0.497 [0.432, 0.560] |
| Rules v4 | 42 | 1 | 97.7% [87.9, 99.6] | 15.7% [11.8, 20.6] | 0.271 [0.207, 0.335] |
| Slither 0.11.6 | 56 | 5 | 91.8% [82.2, 96.5] | 21.0% [16.5, 26.2] | 0.342 [0.274, 0.408] |

* **Proven tier.** v6 flagged every vulnerable contract v4 flagged (42) and 21 that v4 missed. Twenty of the 21 have
  a probe finding; one comes from v5's checks alone. v6 flagged none of the 239 contracts judged not vulnerable.
* **Possible tier.** It adds 27 vulnerable contracts that the proven tier missed, and flags 5 contracts judged not
  vulnerable. One of the five is an SWC-registry example written to show an overflow that no reachable state allows:
  the case this tier cannot rule out.
* **Read with care.**
  * 23 of the 63 proven hits are SolidiFI contracts, whose bugs were injected; every patchwarden arm finds 23 of those
    24. On the other 243 vulnerable contracts, recall is 16.5% proven (40) and 27.6% proven or possible (67),
    against 7.8% for v4 (19) and 14.0% for Slither (34).
  * The 0 false alarms include NinjaToken, which v4 flagged in track 1 and CGT judges not vulnerable. v6 ran the same
    check but explored only 1 of its 47 call sequences before the time limit, because phase P had used its full
    120 s. The check ended UNKNOWN: no v6 rule rejects that finding.
  * Precision comes from contracts the earlier arms had been run on (see above). Most vulnerable contracts are still
    missed: 204 of 267 by the proven tier, 177 by proven or possible.

## What rules v6 changes

Rules v6 (`src/patchwarden/rules_v6`) is an overlay on rules v5, in the same way v2 to v5 are overlays on the frozen v1
rules (`f0acc0e40298cddf`). Nothing in v1 to v5 is edited, so they stay reproducible. Rules hash: `f0acc0e40298cddf+v2.b71272265959+v3.79b778d7621b+v4.8c0491167d99+v5.de0314c034bd+v6.455e7f70fbe3`.

### Part A: wrap probes (proven tier)

The earlier arithmetic checks look at a stored value after a call: did it grow when it should have shrunk? On the
development misses, many wraps never reach a stored value in that form: a product that is returned, a loop counter,
a library function, a modifier, a local value used in a condition. Rules v6 checks the operation itself.

* **Sites.** Every unchecked `+`, `-` and `*` on unsigned integers (solc below 0.8, or inside `unchecked`) in code an
  entry point can execute: its functions and modifiers (inherited ones included) and the internal and library
  functions they call. Constructors are not sites; neither are operations on two literals. Some operations stay as
  written, uncounted, because rewriting them could change what the copy computes: a postfix `x++` whose value is
  used, and a compound assignment or `++`/`--` whose location contains a call, an assignment or an increment
  (`a[n++] += v`, `a[next()]++`; the rewrite would evaluate the location twice).
* **Instrumented copy.** A copy of the source in which each site calls a helper that returns exactly the same value
  and, without branching, adds 1 to a counter in a storage slot the contract never uses when the operation wrapped.
  A wrap followed by a revert leaves no trace, so a wrap the contract rejects (SafeMath, `require(c >= a)`) is never
  counted. Additions and subtractions are counted exactly. For a multiplication wider than 64 bits, an exact test
  made the solver time out even on a one-line function, so the copy counts a product only when the wrap is certain
  from the operands' sizes (floor(log2 a) + floor(log2 b) >= the type's bits). It can miss a product just above the
  maximum; it never counts a wrap that did not happen.
* **When the copy does not compile.** The helper calls can need more stack slots than the operations they replace
  ("Stack too deep"). The copy is then rebuilt without the sites of the function or modifier that holds the
  compiler error (at most three times), and that function's probe is recorded as not checked.
* **Check (P1, arithmetic family).** For each state-changing entry point that can execute a site: a successful call
  (any caller, including the deployer, as in v1's arithmetic check; up to two set-up calls before it) wraps nothing.
  It runs on the copy.
* **Claim.** A violation is a finding only if two replays pass: the witness replayed on the copy (the counter
  changes), then the same transactions replayed on the **original** contract, where every transaction must succeed
  or fail exactly as on the copy.
* **Time.** Phase P runs the probe checks first, shortest sequences first, for at most 120 s of the 240 s budget,
  and ends at its first confirmed probe finding. Then v5's checks run (v4's, then v5's) until the hard limit, as in
  v5. The cap was chosen on development contracts only (see below).

### Part B: possible-wrap tier (reported separately)

After the main run (in the slot of v4's modular tier, which v6 does not run): one call to each entry point with
counted sites, starting from the deployed state with the stored unsigned values the call reads (scalars, and mapping
entries under the caller, a parameter or a literal) set to symbolic values. A violation is replayed on the copy and
on the original from the solver's values. Excluded: additions of a literal below 2^(bits-40) to a stored value of at
least 64 bits, and of `msg.value` to a stored value of at least 128 bits, unless some function assigns that variable
from a parameter (a counter that only grows by 1 cannot reach 2^256). Budget: 60 s of checks (15 s per call) and
30 s of replays; it stops at its first confirmed possible wrap.

## Development (development contracts judged vulnerable only)

Rules v6 was run only on development contracts that CGT judges vulnerable (samples 1 and 2), never on a contract
judged not vulnerable. The record is `results/cgt3/development_v6.json`.

* **Runs.** 43 of the 239 development positives, each with the same 240 s budget as the test runs. Batch b1 (8
  contracts) was picked by hand to find defects. Batch b2 (33 contracts) was listed before it ran, together with the
  rule for choosing the phase-P cap: 9 earlier hits chosen by hand (including TST and StableBalancer, whose earlier
  hits came late in the run and were at risk from a probe phase) and 24 earlier misses drawn at random (seed 6)
  within strata. Batch b3 reran the two contracts whose code the last two fixes changed.
* **Proven tier.** Every earlier hit that was rerun was kept (12 of 12). v6 gained 2 of the 31 earlier misses it
  ran (RNG and Simple, both from the hand-picked runs), and none of the 24 random misses.
* **Possible tier.** It confirmed a possible wrap on 7 of the 29 contracts the proven tier missed (5 of the 24
  random misses).
* **Estimate (recall only, not a result).** Weighting b2's random misses by stratum: about 18% proven recall on the
  development positives (the earlier arms: 43 of 239, 18.0%) and about 36% for proven or possible.
* **Phase cap.** Caps of 60, 90 and 120 s gave the same simulated hits, so by the rule written before b2 the designed
  120 s was kept.
* **Coverage.** Over all 239 development positives: of the 196 earlier misses, 41 have no probe site (no unchecked
  unsigned `+`, `-`, `*` that an entry point can execute), 13 have sites only in view or pure functions, and 142 can
  execute a site from a state-changing entry point.
* **View and pure functions** are not probed. A wrap there is driven by the caller's own arguments and changes no
  state, and the false alarms that probing them could add cannot be measured before the pre-registration.
* **Fixes after runs.** (1) A compound assignment or `++`/`--` whose location contains a call, an assignment or an
  increment is left as written (found by reading the code; the old rewrite could have evaluated the location twice).
  The same change admits one level of nested index (`b[owners[i]]++`). No development contract had a rewritten
  location with a side effect; six gained sites, one of them already run (tickingBomb, rerun in b3). (2) The compile
  fallback above: POWHClone's copy failed with "Stack too deep" in one function and phase P had been skipped for the
  whole contract; rerun in b3, the copy built without that function's 15 sites. Both reruns stayed misses.

## Tests before the pre-registration

All on synthetic contracts written for these tests (`tests/fixtures/rules_v6`), not on benchmark code. The last runs
before the pre-registration, with the final code:

* **Unit tests** (`tests/unit/test_rules_v6.py`): 21 passed. They cover installing v6 on top of v5 and restoring
  the frozen state; the sites an entry point can execute (in modifiers, inherited internal functions and library
  functions; each operator form and width; a postfix whose value is used left as written; solc 0.8 checked
  arithmetic excluded, `unchecked` blocks included); locations with a side effect never rewritten; the compile fallback; the copy compiling with the same source offsets and counting every site; the
  multiplication rule (it never multiplies two unknowns, and it counts only certain wraps); the possible tier's
  exclusions; and a seeded starting value that leaves the variables packed next to it unchanged.
* **End-to-end tests** (`tests/integration/test_rules_v6_synthetic.py`, real Slither, Halmos, Z3, Foundry and
  Anvil): 23 passed, 20 skipped. The skips are by design: each per-contract test applies to one group of contracts
  and skips the others. They check that:
  * four reachable wraps are confirmed on the copy and on the original: a returned product, an unchecked library
    addition after a set-up call, a debit in a modifier, and a debit in a contract whose copy hits "Stack too deep";
  * the copy that fails to compile is rebuilt without the rejected function, whose probe is recorded as not checked;
  * the possible tier confirms a wrap seeded in an 8-bit counter (which three calls cannot reach) and never reports
    it as a finding;
  * two negative controls have no probe finding and no possible wrap: SafeMath-style checks, `require` bounds and
    additions the tier excludes; and a bounded `unchecked` loop increment under solc 0.8;
  * phase P runs first and the v6 record is complete;
  * v5's checks are unchanged under v6, which only adds to them;
  * the copy behaves like the original: the same outcome, return data and storage for each call, with the counter
    counting wraps.
* **Plumbing test.** The three arms ran once on track 1's two plumbing contracts before the protocol was written,
  to check the runner end to end. These runs are never scored, and nothing was changed after them. On MainstreetToken
  (judged vulnerable), v6 claimed a probe finding and the possible tier confirmed a possible wrap. On Remittances
  (judged not vulnerable), v6 claimed nothing, but the possible tier confirmed a possible wrap. That is an example of
  why the possible tier is never counted as proven.

## Test set (pre-registered in `bench/cgt3/protocol.json`)

* **Pre-registration.** Written at 10:02:37 UTC on 6 December 2026, before any run on the set (protocol_sha256
  `084439e1aa87bee9...`). It records the SHA-256 of 205 files and of the development record. The files are the
  rules overlays, the runner, the tests and fixtures, the set's files and the earlier protocols. Every run checks
  these hashes and refuses to start if any file differs, and each contract's input is hash-checked before its run.
* **Contracts.** 506: the 267 unseen contracts judged vulnerable and the 239 seen contracts judged not vulnerable
  (150 from sample 1, 89 from sample 2). By CGT source dataset (vulnerable / not vulnerable): Zeus 235 / 227,
  SolidiFI 24 / 0, EverEvolvingG 6 / 0, JiuZhou 2 / 4, SWCregistry 0 / 7, NotSoSmartC 0 / 1.
* **Ground truth.** CGT's own SWC-101 judgments at commit `f8cd72cf`: a contract is vulnerable if any of its SWC-101
  judgments says so, and not vulnerable if all are negative. No label is added or changed.
* **Arms.**
  * **patchwarden with rules v6:** runs on every contract.
  * **patchwarden with rules v4:** runs on the 267 unseen contracts. For the 239 seen ones, the pre-registered records
    of tracks 1 and 2 are reused: same rules, same constraints, byte-identical inputs (checked).
  * **Slither 0.11.6:** default detectors, every contract. It has no integer-overflow detector for this code and is
    kept as the common baseline.
* **Constraints.** As in tracks 1 and 2: one contract at a time on CPUs 0 to 3, two Halmos workers, an 8 GiB
  address-space limit and a 240 s budget with a hard time limit. Inputs are blind: no rule uses a contract,
  function or variable name or a label as evidence.
* **Run order.** Slither on every contract first. Then, contract by contract in the listed order, v4 runs first on
  even positions and v6 first on odd positions. A contract is run again only if its run left no record (an
  interruption), and that is logged as a run note. Any other rerun is a deviation (`bench/cgt3/deviations.json`).
* **Rows.**
  * **v6 proven:** the primary result.
  * **v6 possible:** the possible tier on its own.
  * **v6 union:** proven or possible.
  * **v4** and **Slither.**
* **What counts as flagged.** Primary analysis: a claimed finding of the arithmetic family. Secondary analyses: the
  frozen arithmetic category set, and any claimed finding.
* **Metrics.** Precision, recall, F1, specificity, accuracy, balanced accuracy and MCC, with 95% Wilson intervals
  and a stratified bootstrap for F1 (10,000 replicates). Precision and F1 are also given at the pool's prevalence:
  507 of 747 eligible contracts are vulnerable (67.9%), against 52.8% in the test set. A paired table compares v6
  with v4 on the same contracts, with an exact McNemar p-value. It is descriptive only: no claim rests on it.

## Results

From `results/cgt3/score.json` (tables in `results/cgt3/tables.md`), scored at 09:17:42 UTC on 7 December 2026.
Every arm ran on every contract, so the scorer's "units on which all arms ran" tables equal these.

### Primary analysis (a claimed finding of the arithmetic family)

| Row | TP | FP | FN | TN | Precision | Recall | F1 | Specificity | MCC |
|---|---|---|---|---|---|---|---|---|---|
| Rules v6, proven | 63 | 0 | 204 | 239 | 100.0% [94.2, 100.0] | 23.6% [18.9, 29.0] | 0.382 [0.316, 0.448] | 100.0% [98.4, 100.0] | 0.357 |
| Rules v6, possible tier | 76 | 5 | 191 | 234 | 93.8% [86.4, 97.3] | 28.5% [23.4, 34.2] | 0.437 [0.370, 0.501] | 97.9% [95.2, 99.1] | 0.359 |
| Rules v6, proven or possible | 90 | 5 | 177 | 234 | 94.7% [88.3, 97.7] | 33.7% [28.3, 39.6] | 0.497 [0.432, 0.560] | 97.9% [95.2, 99.1] | 0.404 |
| Rules v4 | 42 | 1 | 225 | 238 | 97.7% [87.9, 99.6] | 15.7% [11.8, 20.6] | 0.271 [0.207, 0.335] | 99.6% [97.7, 99.9] | 0.274 |
| Slither 0.11.6 | 56 | 5 | 211 | 234 | 91.8% [82.2, 96.5] | 21.0% [16.5, 26.2] | 0.342 [0.274, 0.408] | 97.9% [95.2, 99.1] | 0.289 |

* **At the pool's prevalence** (67.9% vulnerable, against 52.8% in the test set): precision 96.6% [93.5, 99.3] for
  the possible tier, 97.2% [94.5, 99.4] for proven or possible, 98.8% [95.9, 100.0] for v4 and 95.5% [91.1, 99.1]
  for Slither. The proven tier has no false alarm, so reweighting leaves it at 100%; its uncertainty is the Wilson
  interval above. F1 at that prevalence: 0.382, 0.440, 0.500, 0.271 and 0.344.
* **Slither** has no integer-overflow detector for this code. As in tracks 1 and 2, its arithmetic family is a
  different weakness: here `tautology`, `divide-before-multiply` and `incorrect-exp`. Its five flagged contracts
  judged not vulnerable carry `divide-before-multiply` (three), `incorrect-exp` (one) and `tautology` (one).

### Secondary analyses

| Row | Analysis | TP | FP | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Rules v6 | arithmetic category set | 112 | 7 | 94.1% [88.3, 97.1] | 41.9% [36.2, 47.9] | 0.580 [0.520, 0.637] |
| Rules v6 | any claimed finding | 118 | 16 | 88.1% [81.5, 92.5] | 44.2% [38.4, 50.2] | 0.589 [0.530, 0.644] |
| Rules v4 | arithmetic category set | 95 | 8 | 92.2% [85.4, 96.0] | 35.6% [30.1, 41.5] | 0.513 [0.449, 0.574] |
| Rules v4 | any claimed finding | 103 | 17 | 85.8% [78.5, 91.0] | 38.6% [32.9, 44.5] | 0.532 [0.470, 0.592] |
| Slither 0.11.6 | arithmetic category set | 86 | 21 | 80.4% [71.9, 86.8] | 32.2% [26.9, 38.0] | 0.460 [0.397, 0.522] |
| Slither 0.11.6 | any claimed finding | 201 | 75 | 72.8% [67.3, 77.7] | 75.3% [69.8, 80.1] | 0.740 [0.701, 0.777] |

"Any claimed finding" is not an overflow signal: Slither reports something on most contracts, including 75 of the
239 judged not vulnerable.

### Paired comparison (descriptive only)

| Pair | Label | Only the first | Only the second | Both | Neither | McNemar exact p |
|---|---|---|---|---|---|---|
| v6 proven vs v4 | vulnerable | 21 | 0 | 42 | 204 | 9.5e-07 |
| v6 proven vs v4 | not vulnerable | 0 | 1 | 0 | 238 | 1.0 |
| v6 proven vs Slither | vulnerable | 36 | 29 | 27 | 175 | 0.457 |
| v6 proven vs Slither | not vulnerable | 0 | 5 | 0 | 234 | 0.0625 |
| v4 vs Slither | vulnerable | 18 | 32 | 24 | 193 | 0.0649 |
| v4 vs Slither | not vulnerable | 1 | 5 | 0 | 233 | 0.219 |

As pre-registered, no claim rests on these p-values.

### Per CGT source dataset (primary analysis)

| Dataset | Vulnerable | v6 proven | v6 possible | Proven or possible | v4 | Slither | Not vulnerable | v6 proven | v6 possible | Proven or possible | v4 | Slither |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Zeus | 235 | 35 | 48 | 62 | 16 | 30 | 227 | 0 | 4 | 4 | 1 | 5 |
| SolidiFI | 24 | 23 | 23 | 23 | 23 | 22 | 0 | | | | | |
| EverEvolvingG | 6 | 3 | 3 | 3 | 1 | 3 | 0 | | | | | |
| JiuZhou | 2 | 2 | 2 | 2 | 2 | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| SWCregistry | 0 | | | | | | 7 | 0 | 1 | 1 | 0 | 0 |
| NotSoSmartC | 0 | | | | | | 1 | 0 | 0 | 0 | 0 | 0 |

### Where the proven flags came from

* Of the 63 vulnerable contracts v6 flagged, 42 have both a probe finding and a finding from v4's or v5's checks,
  19 have only a probe finding, and 2 have only v4's or v5's.
* Of the 21 that v4 missed (19 Zeus, 2 EverEvolvingG), 19 have only a probe finding, 1 has both, and 1 comes from
  v5's checks alone.

### Phase P

* **Copies.** 282 contracts had probe candidates (a state-changing entry point that can execute a site). The copy
  was built for 278. For the other 4 (three DiceRoll contracts and DFS, all judged vulnerable), solc 0.4.11 crashed
  on the copy (segmentation fault, no message). The fallback needs the location of a compiler error, so it could not
  act, and no probe ran. These are the only test contracts that use solc 0.4.11, and both tiers missed all four.
* **Time.** Phase P reached its 120 s cap on 106 contracts and ended at its first confirmed probe finding on 61. The
  median phase time was 63 s, and 4,645 probe call sequences were checked in all. There were no rule errors.

### Possible tier

* **Eligible** (an entry point with counted sites) on 200 of the 267 vulnerable contracts and 63 of the 239 judged
  not vulnerable. A possible wrap was confirmed on 76 and 5 of them.
* **Added recall.** Of the 76 vulnerable contracts, 27 (all Zeus) were not flagged by the proven tier.
* **False alarms.** The 5 contracts judged not vulnerable have no proven flag:
  * two IconomiTokenTest contracts (Zeus);
  * two Remittances contracts (Zeus), close copies of the plumbing contract on which the tier also confirmed a
    possible wrap;
  * the SWC registry's IntegerOverflowMultiTxOneFuncInfeasible, an example written to show an overflow that no
    reachable state allows.

### Compared with the development estimate

On the development positives, the estimate (recall only) was about 18% proven and about 36% proven or possible. On
the test set, the results are 23.6% proven and 33.7% proven or possible, with v4 at 15.7%. The 24 random development
misses gave no proven gain; on the test set v6 gained 21 of v4's 225 misses (9.3%).

### The run

* **When.**
  * Slither ran on all 506 contracts first, from 10:02:49 to 10:08:58 UTC on 6 December.
  * The patchwarden arms ran from 10:08:58 UTC on 6 December to 09:17:32 UTC on 7 December.
* **Run status.**
  * v6: 307 completed, 199 time-limited.
  * v4's 267 runs: 190 completed, 77 time-limited. With the reused records, v4's 506 rows are 355 completed and
    151 time-limited.
  * Slither: 506 completed.
  * No compile failure, no child error, and no out-of-memory or kill line in the kernel log (280 captures).
  * 19 of v6's time-limited runs and 11 of v4's ended in under 5 s with nothing to check (`pool_units` 0; see
    Limitations).
* **Wall time.**
  * v6: 14.65 h over 506 runs (median 50 s, max 347 s).
  * v4: 8.44 h over 267 runs (median 51 s, max 354 s).
  * A run can exceed 240 s: the budget covers the checks, not compiling and deploying the contract, and v6's
    possible tier or v4's modular tier runs after it.
* **One interruption.**
  * The container restarted at 09:00:33 UTC on 7 December. This was a platform event; the new boot had a newer kernel
    build on the same hardware type.
  * v4's run on cgt-6fbb7a5c0c11-self_store had started 11 s earlier and left no record. As the protocol allows, it
    ran again from the start after the relaunch at 09:03:05 UTC.
  * Before the relaunch, the 205 pre-registered files and the development record were checked and found unchanged.
  * 14 v6 runs and 7 v4 runs, this one included, ran after the restart.
  * The restart is recorded in `results/cgt3/run_note.json`.
* **Other activity.** The save archive was built and checked during the run (about 10:49 to 10:54 UTC on 6
  December, at the lowest priority on one core).

## Limitations

* **Precision is measured on seen contracts.** No unseen contract judged not vulnerable is left in the pool. The
  sources of the 239 reused contracts were not read for v6, and none was run with v6 before the protocol except the
  plumbing contract. But the earlier arms' results on them had been read, and one aggregate fact was known. So the
  precision is less clean than the recall, which comes from contracts no one had run.
* **The possible tier is not evidence of a reachable wrap.** It shows a stored starting value that makes a call wrap.
  Its precision row measures how often such values exist on contracts CGT judges not vulnerable.
* **Not probed:**
  * **View and pure entry points.** Of the 196 earlier misses on the development set, 13 have sites only there.
  * **Sites left as written:** a postfix `++`/`--` whose value is used, and a location with a side effect.
  * **Products just above the maximum.** A multiplication wider than 64 bits is counted only when the operand sizes
    make the wrap certain, so a product just above the maximum is missed.
* **Misleading status and reason text in records.** The frozen runner (`discovery/run.py`, part of the v1 hash)
  gives every candidate it did not check the same reason: "no sequence of this candidate was checked before the
  hard time limit". It then labels the run time-limited, even when no time limit was involved:
  * **Copy failed to compile.** The probe of the function holding the compiler error is not checked. The true reason
    is in `exploration.json` (`rules_v6_not_checked`) and in `tiers.json` (`candidates_left_out`).
  * **Nothing left to check.** Every call sequence of every candidate was pruned because the last call cannot change
    the checked value. These runs end in under 5 s as time-limited, with nothing checked (`exploration.json`:
    `pool_units` 0). The same happened in tracks 1 and 2 (19 of 300 and 11 of 178 v4 records). Like any run without a
    claimed finding, they count as not flagged.
* **Phase P takes time from the earlier checks.** When phase P runs to its 120 s cap (106 contracts here), v4's and
  v5's checks have the rest of the budget instead of all of it. On this set v6 lost no vulnerable contract that v4
  flagged, but on NinjaToken (judged not vulnerable) the check behind v4's flag in track 1 did not finish. So part of
  the gap between v4's one false alarm and v6's none is time, not a rule.
* **solc 0.4.11.** The compiler crashed on the instrumented copies of all four solc 0.4.11 contracts, so no probe and
  no possible-tier check ran on them.
* **One run per contract and arm, within 240 s.** A time-limited run can end differently on another machine or run.
  v4's records for the 239 seen contracts come from the earlier tracks' runs (same constraints and hardware type),
  not from runs made for this test. The last 21 runs (14 v6, 7 v4) ran after a container restart, on a newer kernel
  build of the same hardware type.
* **SolidiFI.** Its 24 contracts carry injected bugs that every patchwarden arm finds (23 of 24). They make up 23 of v6's
  63 proven hits; the recall on the other 243 vulnerable contracts is given above.
* **What the scores measure.** They measure agreement with CGT's judgments, not exploitability. Most of the set
  comes from one source dataset (Zeus: 462 of 506).
* **No comparative claim.** One benchmark and one weakness class. No claim of superiority over, or equivalence to,
  other tools is made.

## Deviations

None. No contract, input, code, constraint or scoring rule changed after the pre-registration (`bench/cgt3/protocol.json`,
protocol_sha256 `084439e1aa87bee9...`). `score.json` records no code deviation, and there is no
`bench/cgt3/deviations.json`. The one rerun (the v4 run cut by the restart, which left no record) is the case the
protocol allows, and it is recorded in the run note.

## Reproduce

Put the virtualenv and Foundry first on PATH, as in track 1 (deviation CGT-D1):

```bash
export PATH=$PWD/.venv/bin:$HOME/.foundry/bin:$PATH
```

```bash
S=/path/to/scratch
git clone --filter=blob:none https://github.com/gsalzer/cgt $S/cgt && git -C $S/cgt checkout f8cd72cf7fbbfebc809c454667eee271706a4b2b
.venv/bin/python -I scripts/cgt3_track.py build --cgt $S/cgt --mat $S/cgt3_inputs
.venv/bin/python -I scripts/cgt3_track.py plumbing --mat $S/cgt3_inputs --work $S/work3_plumbing
.venv/bin/python -I scripts/cgt3_track.py prereg --mat $S/cgt3_inputs
.venv/bin/python -I scripts/cgt3_track.py detect --mat $S/cgt3_inputs --work $S/work3
.venv/bin/python -I scripts/cgt3_track.py score
```

* **`build`** refuses to overwrite `bench/cgt3/`. To rebuild the inputs elsewhere, run it on a copy without
  `bench/cgt3/{units,labels,detector_inputs}.json` and compare the hashes with `bench/cgt3/protocol.json`.
* **`prereg`** refuses to run twice or after a result exists.
* **`detect`** checks the 205 hashes before it starts. It skips any contract and arm that already has a record, so
  an interrupted run resumes.
* **CGT sources** stay outside the repository. The results keep only identifiers, hashes, labels and our records.
