# CGT sample 2: rules v5 (wider arithmetic checks) on contracts no arm had run

This continues [the CGT track](CGT_TRACK.md) (sample 1). On sample 1, patchwarden rules v4 missed 121 of the 150
contracts that CGT judges vulnerable to integer overflow or underflow (SWC-101). In 51 of those misses, the contract
updates its state with `+=`, `-=` or `*=`, but outside the pattern of the frozen v1 arithmetic rule. Rules v5 widens
that rule. Sample 1 shaped rules v5, so v5 is measured on a second sample from the same CGT pool, drawn and
pre-registered before any arm ran on it: 178 contracts, 89 judged vulnerable and 89 judged not vulnerable. The
benchmark, the ground truth (CGT's own judgments), the detector limits and the scoring are track 1's.

## Results in brief

Scored on 6 December 2026 at 00:53 UTC. Every arm ran once on all 178 contracts, and the plan needed no deviation.

* **Rules v5 flagged exactly the contracts that rules v4 flagged.** Of the 89 contracts judged vulnerable, both
  flagged the same 14. Of the 89 judged not vulnerable, neither flagged any. No contract was flagged by one arm only,
  so the pre-registered paired comparison has no discordant pair and its McNemar test is undefined. The wider
  arithmetic checks did not raise recall on contracts no arm had seen.
* **Primary analysis** (a claimed arithmetic finding), with 95% intervals:

  | arm | TP | FP | FN | TN | precision | recall | F1 |
  |---|---|---|---|---|---|---|---|
  | patchwarden rules v5 | 14 | 0 | 75 | 89 | 100.0% [78.5, 100.0] | 15.7% [9.6, 24.7] | 0.27 [0.16, 0.38] |
  | patchwarden rules v4 | 14 | 0 | 75 | 89 | 100.0% [78.5, 100.0] | 15.7% [9.6, 24.7] | 0.27 [0.16, 0.38] |
  | Slither 0.11.6 | 15 | 2 | 74 | 87 | 88.2% [65.7, 96.7] | 16.9% [10.5, 26.0] | 0.28 [0.16, 0.39] |

* **v4 behaved as it did on sample 1.** Precision was 100.0% here and 96.7% there. Recall was 15.7% and 19.3%, and
  F1 0.27 and 0.32. The intervals overlap. Slither's precision was 88.2% and 91.7%, and its recall 16.9% and 22.0%.
* **v5's new checks found one replayed violation.** It was on a contract judged vulnerable, under rules A1 and A3, and
  v4's own checks had flagged the same contract. New checks were proposed on 37 contracts, all judged vulnerable, and
  ran on 19 of them before the 240 s budget ran out.
* **Why v5 added nothing** (exploratory, computed after scoring; see the end of the results):
  * Budget: of v5's 158 new checks, 90 never ran, because v4's checks used the whole budget, and 38 hit the time
    limit.
  * Reach: 68 of the new checks are on updates that add a small constant (`count++`, `+= 1`) or `msg.value`. Such
    an update wraps only from a stored value near 2^256. patchwarden starts from the deployed contract, checks
    sequences of up to three transactions and sends at most 1,000 ether per call, so it cannot reach that state. The
    42 of these checks that ran found no violation.
  * The labels count more than a replay can show: CGT's judgments, here mostly Zeus's, count arithmetic that can wrap
    at all, while patchwarden claims only a wrap it can reproduce.

## What rules v5 changes

Rules v5 (`src/patchwarden/rules_v5`) is an overlay on rules v4, in the same way v2, v3 and v4 are overlays on the frozen
v1 rules (`f0acc0e40298cddf`). Nothing in v1 to v4 is edited, so they stay reproducible. Rules hash:
`f0acc0e40298cddf+v2.b71272265959+v3.79b778d7621b+v4.8c0491167d99+v5.de0314c034bd`.

| rule | v5 checks | before v5 |
|---|---|---|
| A1 | v1's wraparound check (`no_wraparound`) on a `+=` or `-=` update with **any** operand: `msg.value`, a constant, a stored or a computed value. Also `*=` by a literal constant of at least 1 | only an operand the caller passes as a parameter |
| A2 | the same check in functions that **send ether or call out** | such functions skipped |
| A3 | the expression check (`no_overflow_expr`) for **`a - b`** whose result is stored, paid or passed to an internal call, with at least one operand the caller controls: a successful last call has `a >= b` | `+` and `*` only (v3, v4) |

What stays as in v4:

* v1's other conditions for proposing the check: the function updates the entry once, and the arithmetic can wrap
  (solc below 0.8, or an `unchecked` block). A function that can self-destruct is still skipped.
* The threat model. In A2, the callees are externally owned accounts or the neutral stub of rules v3, which never
  call back, so re-entrancy is outside the model, as in every other check. A call that reverts makes the run
  unsuccessful, which is never a violation.
* The claim rule: a finding is a violation that Halmos finds and a concrete transaction sequence reproduces.
* No contract, function or variable name and no label is used as evidence.

**v4 runs first.** v5 computes v4's candidates, rankings and unit order exactly as v4 does. v5's candidates come
after them, are ranked on their own, and are checked only after every v4 unit has run (both of v4's passes), under
the same 240 s hard budget. So the new checks use only time that v4 leaves unused, and a v5 run differs from a v4 run
on v4's own checks only by timing. The modular tier (never counted) covers v4's candidates only.

**Tests before the pre-registration**, on synthetic contracts only (`tests/fixtures/rules_v5`, not benchmark code):

* three positives, each found only by its new rule and confirmed by replay:
  `balances[msg.sender] -= amount; msg.sender.transfer(amount)` (A2), `remaining -= 1` (A1), and
  `net = msg.value - fee` stored for the caller (A3);
* two negative controls with no arithmetic finding: the same code behind `require` guards and a SafeMath-style
  library, and the unguarded code compiled with solc 0.8;
* v4's candidates are unchanged under v5 on seven contracts (v5 only appends), and no new unit starts before every v4
  unit has ended;
* 10 unit tests (`tests/unit/test_rules_v5.py`) and the end-to-end tests
  (`tests/integration/test_rules_v5_synthetic.py`) pass.

**Out of reach for v5.** 44 of sample 1's 121 misses have no `+=`, `-=` or `*=` update of contract state outside the
constructor. Such a contract can still wrap in local values, loop counters, conditions, time arithmetic, array
lengths or values a view function returns, which a check on stored state does not see. Another 26 misses had checks
that never concluded, most at the time limit. v5 changes neither.

## Sample 2 (pre-registered in `bench/cgt2/protocol.json`)

* **Pool.** Track 1's frozen SWC-101 pool (`bench/cgt/pool.json`, unchanged; its hash is checked against track 1's
  protocol). It has 507 eligible contracts judged vulnerable and 240 judged not vulnerable; track 1 used 151 of each
  (its sample and plumbing units).
* **Draw.** Every remaining eligible not-vulnerable contract (89), and 89 of the 356 remaining vulnerable ones,
  drawn with a fixed seed (from sha256 of `patchwarden-cgt-swc101-sample-2`) as sample 1 was drawn
  (`scripts/cgt2_track.py build`).
* **Inputs.** Rebuilt as track 1's build does: the source's hash is checked against the pool, comments are blanked,
  and the file gets an opaque id, the pool's compiler and the pool's target contract. Track 1's two plumbing
  contracts, rebuilt the same way, are byte-identical to track 1's inputs.
* **No reuse of seen code.** No sample-2 contract has the source file of a track-1 contract, or the same source with
  comments, pragma lines and white space removed (checked by hash before the pre-registration). Near-duplicates (the
  same template with small changes) may occur and were not looked for, because that would mean reading sample 2.
* **Composition.** Zeus 164 contracts (78 vulnerable, 86 not vulnerable), SolidiFI 8 (vulnerable), EverEvolvingG 3
  (vulnerable), SWCregistry 2 and JiuZhou 1 (not vulnerable). 169 contracts compile with solc 0.4, 8 with 0.5 and 1
  with 0.6, so all arithmetic is unchecked. Identifiers with label-suggestive words: 17 vulnerable and 10 not
  vulnerable contracts (identifiers are code and are not changed).
* **Pool prevalence.** 67.9% of the eligible pool is vulnerable (507 of 747); precision and F1 are also given at
  that prevalence.

## Arms, constraints and order

| arm | what runs | claimed finding |
|---|---|---|
| patchwarden rules v5 | v4's child process with the v5 overlay installed instead of v4 (`scripts/cgt2_track.py`, `_run_one_v5`), blind input only | a violation replayed as a concrete transaction sequence |
| patchwarden rules v4 | as in track 1 (`scripts/pgpt_v4.py cmd_run_one`, unchanged) | the same |
| Slither 0.11.6 | as in track 1 (Phase 6 adapter, default detectors) | a High or Medium impact result |

Limits are track 1's: 240 s hard budget, two Halmos workers, CPUs 0-3, 8 GiB address space, one run at a time
(Slither: 240 s timeout). Slither ran on every contract first. Then each contract got both patchwarden arms, with v4
first on even positions and v5 first on odd positions, so that neither arm always ran first.

## Scoring (pre-registered)

As in track 1. A contract is flagged when the arm claims a finding of the arithmetic family (primary analysis), or of
the frozen arithmetic category set, or any finding (secondary analyses). A run without a claimed finding counts as not
flagged, whatever its status. Metrics: TP, FP, FN, TN, precision, recall, F1, specificity, MCC. 95% intervals: Wilson
for precision, recall and specificity; a stratified bootstrap (10,000 replicates, fixed seed) for F1 and the values
at pool prevalence.

Added for v5:

* **Primary comparison: v5 against v4 on the same contracts.** Contracts flagged by one arm only, per label, with the
  exact McNemar p-value. The p-value is descriptive: no claim rests on it.
* Which of v5's flags come from its new checks, by rule (A1, A2, A3) and label.
* How often the new checks ran before the budget ran out.
* Run to run: contracts where v5's findings from v4's own checks differ from the v4 run's. Both use the same checks
  in the same order, so such a difference is timing.

## Plumbing test (before the pre-registration)

All three arms ran on track 1's two plumbing contracts (never scored). The check went beyond run status, because in
track 1 a plumbing run had "passed" while Halmos never started (deviation CGT-D1):

* Halmos ran every check: each check records its solver time, and no missing-`forge` error appears.
* Slither's and v4's results equal track 1's plumbing results: no claimed finding on either contract; v4 hit the time
  limit on MainstreetToken (298 s) and finished on Remittances (26 s).
* In the v5 runs, v4's ranking is an exact prefix of v5's for every strategy, and every unit v4 checked was also
  checked in v5's first phase (41 against 38 units in the same time on MainstreetToken; the difference is timing).
* MainstreetToken got one new A1 candidate (14 units). Its phase started when the budget was spent, so none of them
  ran. Remittances got no new candidate.
* No copy of an input file is left in the results.

## Results

Scores: `results/cgt2/score.json` and `results/cgt2/tables.md` (`scripts/cgt2_track.py score`). The run note
(`results/cgt2/run_note.json`) records how the run went.

### Primary analysis: all 178 contracts

| arm | TP | FP | FN | TN | precision | recall | F1 | specificity | MCC |
|---|---|---|---|---|---|---|---|---|---|
| patchwarden rules v5 | 14 | 0 | 75 | 89 | 100.0% [78.5, 100.0] | 15.7% [9.6, 24.7] | 0.272 [0.165, 0.382] | 100.0% [95.9, 100.0] | 0.29 |
| patchwarden rules v4 | 14 | 0 | 75 | 89 | 100.0% [78.5, 100.0] | 15.7% [9.6, 24.7] | 0.272 [0.165, 0.382] | 100.0% [95.9, 100.0] | 0.29 |
| Slither 0.11.6 | 15 | 2 | 74 | 87 | 88.2% [65.7, 96.7] | 16.9% [10.5, 26.0] | 0.283 [0.163, 0.393] | 97.8% [92.2, 99.4] | 0.25 |

Every arm ran on every contract, so the pre-registered table for contracts on which all arms ran is the same table.

**At pool prevalence (67.9% vulnerable):**

* Precision is 100% for v5 and v4, and 94.1% [84.1, 100.0] for Slither. With no false flag, the bootstrap interval
  for v5 and v4 collapses to 100%; the Wilson interval for precision (78.5% to 100%) is the honest bound.
* F1 is 0.27 [0.16, 0.38] for v5 and v4, and 0.29 [0.16, 0.39] for Slither.

### Paired comparisons (primary analysis)

| pair | label | first only | second only | both | neither | exact McNemar p |
|---|---|---|---|---|---|---|
| v5 vs v4 | vulnerable | 0 | 0 | 14 | 75 | undefined (no discordant pair) |
| v5 vs v4 | not vulnerable | 0 | 0 | 0 | 89 | undefined |
| v5 vs Slither | vulnerable | 6 | 7 | 8 | 68 | 1.0 |
| v5 vs Slither | not vulnerable | 0 | 2 | 0 | 87 | 0.5 |
| v4 vs Slither | vulnerable | 6 | 7 | 8 | 68 | 1.0 |
| v4 vs Slither | not vulnerable | 0 | 2 | 0 | 87 | 0.5 |

patchwarden and Slither found partly different contracts. Of the 21 judged vulnerable that either one flagged, 8 were
flagged by both, 6 by patchwarden only and 7 by Slither only. Slither's two false flags are on Zeus contracts.

### Secondary analyses

| arm | analysis | TP | FP | precision | recall | F1 |
|---|---|---|---|---|---|---|
| v5 | arithmetic categories | 38 | 2 | 95.0% [83.5, 98.6] | 42.7% [32.9, 53.1] | 0.589 [0.483, 0.686] |
| v4 | arithmetic categories | 39 | 2 | 95.1% [83.9, 98.7] | 43.8% [34.0, 54.2] | 0.600 [0.496, 0.695] |
| Slither | arithmetic categories | 29 | 6 | 82.9% [67.3, 91.9] | 32.6% [23.7, 42.9] | 0.468 [0.353, 0.571] |
| v5 | any finding | 40 | 7 | 85.1% [72.3, 92.6] | 44.9% [35.0, 55.3] | 0.588 [0.484, 0.681] |
| v4 | any finding | 41 | 7 | 85.4% [72.8, 92.8] | 46.1% [36.1, 56.4] | 0.599 [0.496, 0.690] |
| Slither | any finding | 72 | 35 | 67.3% [57.9, 75.4] | 80.9% [71.5, 87.7] | 0.735 [0.676, 0.792] |

v5 and v4 differ here on one contract, DiceRoll, which CGT judges vulnerable.

* v4's run completed with a replayed violation of an ether-outflow property, which is not an arithmetic finding.
* In v5's run, the same check ended inconclusive. The run hit the time limit before v5's new checks started.
* Both runs make the same checks in the same order, so the difference is timing.

### v5's new checks (pre-registered descriptions)

* **Flags from new checks.** One v5 flag includes a finding from a new check: a contract judged vulnerable, with
  replayed violations under A1 (a computed operand) and A3 (`a - b`). v4's checks also found an arithmetic violation
  on it, so the flag is not new.
* **Reach.**
  * New checks were proposed on 37 contracts. On 6 more, v5's candidates were rejected as not applicable.
  * They ran on 19 of the 37 contracts. On the other 18, v4's checks used the whole budget.
  * 401 sequence checks from new checks ran in all, and the new rules raised no error.
* **Run to run.** On all 178 contracts, the arithmetic flag from v4's own checks in the v5 run equals the v4 run's
  flag: 14 flagged, 164 not.

### Per dataset (primary analysis)

| dataset | judged vulnerable | v5 found | v4 found | Slither found | judged not vulnerable | v5 flagged | v4 flagged | Slither flagged |
|---|---|---|---|---|---|---|---|---|
| Zeus | 78 | 6 | 6 | 4 | 86 | 0 | 0 | 2 |
| SolidiFI | 8 | 8 | 8 | 8 | 0 | | | |
| EverEvolvingG | 3 | 0 | 0 | 3 | 0 | | | |
| SWCregistry | 0 | | | | 2 | 0 | 0 | 0 |
| JiuZhou | 0 | | | | 1 | 0 | 0 | 0 |

* On Zeus's 78 contracts judged vulnerable, recall is 7.7% for both patchwarden arms and 5.1% for Slither.
* All three arms found all 8 SolidiFI contracts, whose bugs were injected.

### Runs

| arm | completed | time-limited | compile failures | total hours | median s | max s |
|---|---|---|---|---|---|---|
| Slither 0.11.6 | 178 | 0 | 0 | 0.03 | 0.61 | 11.48 |
| patchwarden rules v4 | 115 | 63 | 0 | 3.79 | 17.5 | 330.7 |
| patchwarden rules v5 | 110 | 68 | 0 | 4.28 | 19.38 | 330.82 |

* The run took 8 h 6 min, from 16:46:57 to 00:53:26 UTC.
* Each contract ran once per arm, and the driver was never relaunched.
* The container's boot time was unchanged at all 98 checks.
* No child process failed, and the kernel log shows no out-of-memory or kill line (98 captures, one every 5 minutes).
* As in track 1, the 240 s budget covers the main run, and the modular and symbolic-state tiers each have their own
  60 s afterwards, so some runs took longer than 240 s.

### Exploratory: why v5 added nothing

This section was computed after scoring, with `scripts/cgt2_new_checks.py`; its output is
`results/cgt2/exploratory_new_checks.json`. It is not pre-registered. It describes the run and changes no number
above.

**The 75 contracts judged vulnerable that v5 missed:**

* 44 got no new check, because v5's rules did not apply.
* 13 got new checks that never ran before the budget was spent.
* 18 got new checks that ran without a replayed violation.

**The 158 new checks**, all on contracts judged vulnerable:

* 90 never ran.
* 38 hit the time limit.
* 23 were inconclusive.
* 3 held within the bounds.
* 4 found replayed violations, all on the one contract described above.

**The 401 sequence checks from new checks that ran:**

| result | sequence checks |
|---|---|
| no violation within the bounds | 136 |
| no successful execution of the sequence (vacuous) | 123 |
| held on the explored paths, but a bounded claim not justified (environment, unmodeled behaviour, loop unrolling) | 77 |
| solver time limit | 46 |
| Halmos exception | 13 |
| violation found | 5 |
| test harness did not compile ("stack too deep") | 1 |

**By the update the check is about** (from the write effect v5 recorded):

| update | new checks | ran | violation |
|---|---|---|---|
| adds a constant (`x++`, `x += 1`, `+= 2` to `+= 100`) | 46 | 36 | 0 |
| adds `msg.value` | 22 | 6 | 0 |
| another operand, source not classified | 42 | 5 | 0 |
| a parameter the caller passes | 14 | 0 | 0 |
| a computed value | 10 | 4 | 2 |
| a local variable that v5 recorded as the constant 0 | 10 | 10 | 0 |
| a stored value | 7 | 3 | 0 |
| `a - b` (A3) | 5 | 2 | 2 |
| subtracts a constant (`x--`) | 2 | 2 | 0 |

**What this shows.**

* **Unreachable wraps.** An update that adds a small constant or `msg.value` wraps only from a stored value near
  2^256. A counter that adds 1 needs about 2^256 calls from zero. patchwarden checks sequences of up to three
  transactions from the deployed contract, with at most 1,000 ether per call (`patchwarden.toml`), so for these 68
  checks it cannot reach a wrap that a replay could confirm, whatever the budget.
* **A different notion of "vulnerable".** CGT's judgments, here mostly Zeus's, count arithmetic that can wrap at all.
* **A labelling defect.** In 10 checks, v5's operand classifier recorded a local variable that starts at 0 and is
  assigned later (`total += amount`) as the constant 0. A1 accepts any operand, so the checks were still proposed;
  only the recorded description is wrong.
* **The budget.** v5 runs its checks only in time v4 leaves unused. With 68 of 178 v5 runs time-limited, that time
  was often zero: 90 of the 158 new checks never ran. The checks most likely to reach a wrap were the ones on
  parameters the caller passes (14) and on computed values (10), and most of those never ran.

**What would have to change** (suggestions, not tested):

* Skip, or rank last, the checks whose update cannot reach the limit from the deployed state.
* Give the remaining new checks a reserved share of the budget.
* Report a wrap from an arbitrary starting state (which is what the benchmark labels) as a separate, non-replayed
  tier, never as a finding.

The pool has no unseen contract judged not vulnerable left: all 240 were used in samples 1 and 2. So a third sample
could measure recall only.

These suggestions were later built as rules v6 and measured on a pre-registered test set. Recall was measured on the
267 unseen contracts judged vulnerable, and precision on the 239 seen contracts judged not vulnerable: see
[CGT test set: rules v6](CGT_V6.md).

### Limitations

* Sample 2 comes from the same pool as sample 1, mostly Zeus contracts (164 of 178). Near-duplicate templates were
  not looked for.
* A positive judgment is a dataset author's classification, for Zeus arithmetic that can wrap, not a demonstrated
  exploit. A replayed wrap on a contract judged not vulnerable would have counted as a false flag; there was none.
* Each arm ran once under a time budget, so timing alone can change a result (DiceRoll, above).
* v5's checks run only in leftover time. This test therefore measures v5 as designed, a no-cost addition to v4,
  not the new checks given their own time.
* With no false flag, the precision intervals at pool prevalence are degenerate; use the Wilson intervals.
* The exploratory breakdown was written after the results were seen. Its suggestions would need a new pre-registered
  test.
* One benchmark and one weakness class. No claim of superiority over, or equivalence to, other tools is made.

### Deviations

None. No unit, input, code, constraint or scoring rule changed after the pre-registration
(`bench/cgt2/protocol.json`, sha256 `b599052261617baf…`); `score.json` records no code deviation.

## Reproduce

Put the virtualenv and Foundry first on PATH, as in track 1 (deviation CGT-D1):

```bash
export PATH=$PWD/.venv/bin:$HOME/.foundry/bin:$PATH
```

```bash
S=/path/to/scratch
git clone --filter=blob:none https://github.com/gsalzer/cgt $S/cgt && git -C $S/cgt checkout f8cd72cf7fbbfebc809c454667eee271706a4b2b
.venv/bin/python -I scripts/cgt2_track.py build --cgt $S/cgt --mat $S/cgt2_mat
.venv/bin/python -I scripts/cgt2_track.py plumbing --mat $S/cgt2_mat --work $S/work2_plumbing
.venv/bin/python -I scripts/cgt2_track.py prereg --mat $S/cgt2_mat
.venv/bin/python -I scripts/cgt2_track.py detect --mat $S/cgt2_mat --work $S/work2
.venv/bin/python -I scripts/cgt2_track.py score
```

`build` refuses to overwrite `bench/cgt2/`. To rebuild the inputs elsewhere, run it with an empty `bench/cgt2/` and
compare the hashes with `bench/cgt2/protocol.json`. `prereg` refuses to run twice or after a result exists. `detect`
skips contracts that already have a record, so an interrupted run resumes. The CGT sources stay outside the
repository; results keep only identifiers, hashes, labels and our records.
