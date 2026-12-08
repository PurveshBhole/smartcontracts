# CGT track: precision, recall and F1 on integer overflow (SWC-101)

CGT, the Consolidated Ground Truth: M. di Angelo and G. Salzer, "Consolidation of Ground Truth Sets for Weakness
Detection in Smart Contracts", FC 2023 Workshops, LNCS 13953 (arXiv 2304.11624). Data:
https://github.com/gsalzer/cgt at commit `f8cd72cf7fbbfebc809c454667eee271706a4b2b` (`consolidated.csv` sha256
`306f91a45c783494cbc9b6010c3e044ffcfcd9a67e80165f6d896528fa1d94ba`).

## Why this benchmark

The earlier tracks measure recall only: PropertyGPT's benchmark lists vulnerable contracts and nothing else, and
Phase 6's held-out set is small. CGT merges 13 published benchmark sets whose authors classified each contract by
hand, and keeps the **negative** judgments too (a property does not hold for a contract). With negatives, false flags
can be counted, so precision, recall and F1 can be measured. SWC-101 (integer overflow and underflow) is the weakness
with the most judgments of both kinds in CGT, and the one patchwarden's templates target directly (`no_wraparound`,
`no_overflow_expr`).

## What is measured, and what is not

* **Agreement with CGT's judgments at contract level.** A contract is flagged when a tool claims a finding of the
  arithmetic family on it (primary analysis); it is compared with CGT's judgment of the contract. No line or function
  is matched, because the judgments are per contract.
* **Not exploitability.** A positive judgment means the dataset's authors classified the contract as having an
  integer overflow or underflow, under their own definition. Zeus (Kalra et al., NDSS 2018), the source of 90% of the
  sample, judged arithmetic that can wrap, whether or not the wrap can be exploited.
* **Slither has no integer-overflow detector** for this code. Its arithmetic family (divide-before-multiply,
  tautology, incorrect-shift, incorrect-exp) is a different weakness, so its expected recall on SWC-101 is near
  zero. It is the common baseline requested for this track; its result mainly shows its false-flag rate and how many
  contracts it runs on.
* **Ground truth is CGT's own.** No label is added or changed. A unit is vulnerable if any of its SWC-101 judgments
  holds and not vulnerable if all are negative; no CGT unit has both.

## Inputs (pre-registered in `bench/cgt/protocol.json`)

Built once by `scripts/cgt_build.py` (its docstring has every rule), before any detection run:

* **Unit:** one assessed contract, a (source file, CGT contract name) pair with at least one SWC-101 judgment. CGT has
  1,125 SWC-101 judgments, 1,005 with a source file in CGT, forming 998 units (712 judged vulnerable, 286 not).
* **Exclusions** (first reason per unit):

| reason | vulnerable | not vulnerable |
|---|---|---|
| eligible | 507 | 240 |
| judged in SmartBugs-curated (the source of sb-heists, patchwarden's development cases) | 15 | 0 |
| source seen before (identical once comments, white space and pragma lines are removed, to a file in this repository, the earlier benchmark inputs or SmartBugs-curated) | 4 | 0 |
| deployed address seen before (in this repository or the earlier benchmark inputs) | 3 | 0 |
| no released compiler satisfies the pragma (`^0.3.5`) | 2 | 0 |
| only compilers older than 0.4.11 satisfy the pragma (Foundry, which patchwarden builds with, needs solc's standard-JSON interface, first in 0.4.11) | 14 | 11 |
| does not compile with the chosen compiler or its fallbacks | 167 | 35 |

  Of the 202 contracts that do not compile, 162 are pre-0.4 code (a modifier body `_` without `;`, rejected by every
  0.4 compiler), 19 declare a mapping inside a function (accepted only up to solc 0.4.9), 3 have no deployable
  contract and 18 have another compile error. All but 27 of them have no pragma.
* **Compiler:** the highest released solc version satisfying every pragma, read with the white space inside versions
  removed (some sources write `^ 0.4 .6`); 0.4.25 when the file has no pragma. When that version does not compile the
  target, two fallbacks among the versions satisfying the pragma and not older than 0.4.11: the highest version of
  the lowest minor release, then the lowest version. Optimizer off.
* **Target:** CGT's contract name when the file declares it (all 300 sample units).
* **Input:** comments blanked with line numbers kept (`sanitize_for_blind`, as in Phase 6.1 and the PropertyGPT
  track), saved as `Target.sol` under an opaque id with only the compiler settings and the contract candidate. CGT's
  sources stay outside the repository; the repository keeps ids, hashes, labels and our records.
* **Sample:** seeded and stratified, `random.Random(sha256("patchwarden-cgt-swc101-sample-1"))` over the eligible units
  sorted by id: 150 vulnerable and 150 not vulnerable, plus one unit of each label for plumbing tests (never scored).
  The sample is balanced; the eligible pool is 67.9% vulnerable (507 of 747), and precision and F1 are also given at
  that prevalence.

| CGT dataset | vulnerable in sample (eligible) | not vulnerable in sample (eligible) |
|---|---|---|
| Zeus | 128 (442) | 141 (228) |
| SolidiFI | 17 (49) | 0 (0) |
| EverEvolvingG | 5 (14) | 0 (0) |
| SWCregistry | 0 (0) | 5 (7) |
| JiuZhou | 0 (2) | 3 (4) |
| NotSoSmartC | 0 (0) | 1 (1) |

  Solidity versions in the sample: 0.4.26 (188 units), 0.4.25 (89, no pragma), 0.5.17 (17), 0.4.11 (3), 0.6.2 (3).
  Median 78 lines, at most 1,008.

**Residual hints in identifiers.** Identifiers are code and are not changed. SolidiFI's injected integer-overflow code
keeps its generated names (`bug_intouN`, `transfer_intouN`, `lockTime_intouN`, ...) in all 17 SolidiFI units of the
sample, all vulnerable; a few SWC-registry-style contract names (`IntegerOverflowMultiTxOneFuncFeasible`) also
describe their case. Neither arm reads names as evidence, and SolidiFI is reported separately. 69 sample units (43
vulnerable, 26 not) have an identifier containing a label-suggestive word; most are `SafeMath`-style names.

## Arms and constraints

| arm | what runs | claimed finding | limits |
|---|---|---|---|
| patchwarden rules v4 | the v4 detector (frozen v1 rules `f0acc0e40298cddf` with the v2, v3 and v4 overlays; `scripts/pgpt_v4.py cmd_run_one`, unchanged), blind input only | a violation replayed as a concrete transaction sequence (as in v4); tier 2, static and modular tiers are reported, never counted | 240 s hard budget, two Halmos workers, CPUs 0-3, 8 GiB address space, one unit at a time (v4's constraints) |
| Slither 0.11.6 | the Phase 6 adapter (unchanged), default detectors, same input and compiler | a High or Medium impact result | 240 s timeout, CPUs 0-3, 8 GiB, one unit at a time |

The v4 model arm is not part of this track (it needs model calls).

## Scoring (pre-registered)

* **Primary:** a contract is flagged when the tool claims a finding of the arithmetic family. **Secondary:** a
  claimed finding of any family in the frozen arithmetic category set used in Phases 3 to 6 (arithmetic, accounting,
  asset conservation, asset outflow, account isolation), and any claimed finding.
* **No finding = not flagged**, whatever the reason: checks that ended inconclusive or at the time limit, errors
  (compile failures included) and missing records. A time-limited run with a claimed finding is flagged. Run status
  and compile failures are reported per arm, and the metrics are repeated on the units on which both arms ran.
* **Metrics:** TP, FP, FN, TN; precision, recall, F1, specificity, MCC. 95% intervals: Wilson for precision, recall
  and specificity; a stratified bootstrap (10,000 replicates, fixed seed) for F1 and the prevalence-weighted values.
* **Also reported:** per CGT dataset; units flagged by one arm only, per label, with the exact McNemar p-value
  (descriptive); claimed findings by family; patchwarden's arithmetic tier evidence; wall time; out-of-memory kills.

## Plumbing test (before the pre-registration)

Both arms ran on the two plumbing units. In the first attempt Slither did not start: the child process's PATH did not
include the virtualenv where `slither` is installed. The records are kept in
`results/cgt/plumbing/attempt1_slither_not_on_path/`. The Slither child now puts the virtualenv's `bin` folder first
on its PATH. patchwarden already looks there for its own tools, so its children are unchanged. In the second attempt
Slither ran in under a second per contract. The patchwarden plumbing runs also ended without error (13 s and 98 s), but
Halmos had not started on any check; that was found after the pre-registration (deviation CGT-D1 below), and the
corrected patchwarden plumbing runs took 27 s and 303 s.

## Deviation from the protocol

**CGT-D1 (Foundry not on PATH for the first six patchwarden runs; recorded in `bench/cgt/deviations.json`).** The CGT
driver script did not put `~/.foundry/bin` on PATH. patchwarden finds `forge` itself (configured name, PATH, the
virtualenv, then `~/.foundry/bin`), but Halmos 0.3.3 starts `forge build` from PATH. So every Halmos call in the
first six patchwarden runs (08:16 to 08:17 UTC) failed at startup with `FileNotFoundError: 'forge'`, and every check was
recorded UNKNOWN. The PropertyGPT v4 runs, whose detector and constraints this track reuses, were started by drivers
that export `PATH=$PWD/.venv/bin:$HOME/.foundry/bin:$PATH`. The patchwarden plumbing runs had the same problem, which the
plumbing check (run status only) did not catch.

The run was stopped at 08:17:36 UTC, the driver now exports the same PATH as the v4 drivers, and the six units were run
again first, in the same order. Nothing else changed: no code, rule, input, constraint or scoring rule. The six records
are kept under `results/cgt/superseded/CGT-D1/`, and the first patchwarden plumbing records under
`results/cgt/plumbing/attempt1_patchwarden_halmos_without_forge/`. With the corrected PATH, Halmos ran every check on the
two plumbing units (MainstreetToken 303 s, time-limited; Remittances 27 s). The Slither records stand: the adapter
compiles the single input file with the given solc binary and never calls Foundry. The decision was taken from the
Halmos error fields of the six records, before any scoring; Slither's progress log (status and number of claimed
findings per opaque unit) had been seen.

## Results

Scored at 15:24:47 UTC on 5 December 2026 by `cgt_track.py score` (`results/cgt/score.json`,
`results/cgt/tables.md`). Every record carries the protocol hash `a5b13e0e9f1ddd18…`, both arms have a record for
all 300 sample units, no record is an error, and the scorer found no code deviation. The run note
(`results/cgt/run_note.json`) lists the driver events, the six CGT-D1 re-runs and no other, no container restart and
no out-of-memory kill.

**Primary analysis: a claimed finding of the arithmetic family (300 units, 150 vulnerable).** 95% intervals in
brackets (Wilson; bootstrap for F1).

| arm | TP | FP | FN | TN | precision | recall | F1 | specificity | MCC |
|---|---|---|---|---|---|---|---|---|---|
| patchwarden rules v4 | 29 | 1 | 121 | 149 | 96.7% [83.3, 99.4] | 19.3% [13.8, 26.4] | 0.322 [0.233, 0.410] | 99.3% [96.3, 99.9] | 0.311 |
| Slither 0.11.6 | 33 | 3 | 117 | 147 | 91.7% [78.2, 97.1] | 22.0% [16.1, 29.3] | 0.355 [0.264, 0.441] | 98.0% [94.3, 99.3] | 0.308 |

At the eligible pool's prevalence (67.9% vulnerable), precision is 98.4% [94.4, 100.0] for patchwarden and 95.9% [90.5,
100.0] for Slither, and F1 is 0.323 [0.234, 0.412] and 0.358 [0.265, 0.443]. Recall does not depend on prevalence.

**Secondary analyses.** *Category*: a claimed finding of a family in the frozen arithmetic category set. *Any*: any
claimed finding.

| arm | analysis | TP | FP | FN | TN | precision | recall | F1 | specificity | MCC |
|---|---|---|---|---|---|---|---|---|---|---|
| patchwarden rules v4 | category | 53 | 6 | 97 | 144 | 89.8% [79.5, 95.3] | 35.3% [28.1, 43.3] | 0.507 [0.418, 0.586] | 96.0% [91.5, 98.2] | 0.394 |
| patchwarden rules v4 | any | 62 | 10 | 88 | 140 | 86.1% [76.3, 92.3] | 41.3% [33.8, 49.3] | 0.559 [0.478, 0.632] | 93.3% [88.2, 96.3] | 0.406 |
| Slither 0.11.6 | category | 55 | 15 | 95 | 135 | 78.6% [67.6, 86.6] | 36.7% [29.4, 44.6] | 0.500 [0.415, 0.577] | 90.0% [84.2, 93.8] | 0.315 |
| Slither 0.11.6 | any | 110 | 40 | 40 | 110 | 73.3% [65.7, 79.8] | 73.3% [65.7, 79.8] | 0.733 [0.681, 0.784] | 73.3% [65.7, 79.8] | 0.467 |

At pool prevalence, precision is 94.9% [90.4, 98.4] (category) and 92.9% [88.4, 96.8] (any) for patchwarden, 88.6%
[82.8, 93.5] and 85.3% [81.8, 88.8] for Slither; F1 is 0.515 [0.426, 0.593] and 0.572 [0.491, 0.644] for patchwarden,
0.519 [0.432, 0.595] and 0.789 [0.739, 0.835] for Slither. The secondary analyses also count findings of other
weaknesses (ether outflow, accounting, unchecked calls and others), while CGT's labels here concern SWC-101 only. A
true positive there means only that a contract CGT judged vulnerable to overflow got a flag of that kind, not that the
overflow was found.

**Units on which both arms ran.** Both arms ran on all 300 units, so this subset is the whole sample and its tables
(in `tables.md`) equal the ones above.

**Paired comparison** (descriptive, exact McNemar, not adjusted for the six tests).

| analysis | label | patchwarden only | Slither only | both | neither | p |
|---|---|---|---|---|---|---|
| primary | vulnerable | 10 | 14 | 19 | 107 | 0.541 |
| primary | not vulnerable | 1 | 3 | 0 | 146 | 0.625 |
| category | vulnerable | 25 | 27 | 28 | 70 | 0.89 |
| category | not vulnerable | 4 | 13 | 2 | 131 | 0.049 |
| any | vulnerable | 8 | 56 | 54 | 32 | 5.6e-10 |
| any | not vulnerable | 6 | 36 | 4 | 104 | 2.8e-6 |

On the primary analysis the discordant counts are close, and the test shows no difference. As pre-registered, no
claim of superiority or equivalence is made. Under *any*, Slither flags many more contracts of both labels.

**Per CGT dataset (primary analysis).**

| dataset | vulnerable | patchwarden detected | Slither detected | not vulnerable | patchwarden flagged | Slither flagged |
|---|---|---|---|---|---|---|
| Zeus | 128 | 12 | 13 | 141 | 1 | 3 |
| SolidiFI | 17 | 17 | 17 | 0 | – | – |
| EverEvolvingG | 5 | 0 | 3 | 0 | – | – |
| SWCregistry | 0 | – | – | 5 | 0 | 0 |
| JiuZhou | 0 | – | – | 3 | 0 | 0 |
| NotSoSmartC | 0 | – | – | 1 | 0 | 0 |

SolidiFI supplies 17 of patchwarden's 29 true positives and 17 of Slither's 33. Without SolidiFI (derived from this
table, not a pre-registered analysis; 283 units, 133 vulnerable), patchwarden has precision 92.3% [66.7, 98.6], recall
9.0% [5.2, 15.1] and F1 0.164; Slither has precision 84.2% [62.4, 94.5], recall 12.0% [7.5, 18.6] and F1 0.211. On
Zeus alone, recall is 9.4% [5.4, 15.7] for patchwarden and 10.2% [6.0, 16.6] for Slither.

**Run status, compile failures, time and memory.**

| arm | completed | time-limited | error | compile failures | wall time total | median | max | peak memory |
|---|---|---|---|---|---|---|---|---|
| patchwarden rules v4 | 202 | 98 (51 vulnerable, 47 not) | 0 | 0 | 6.87 h | 20.3 s | 361.6 s | 3.0 GB |
| Slither 0.11.6 | 300 | 0 | 0 | 0 | 0.06 h | 0.68 s | 1.55 s | 71 MB |

patchwarden's 240 s budget covers the main run. The modular and symbolic-state tiers each have their own 60 s afterwards,
so 63 runs took longer than 240 s and 13 longer than 300 s. Peak memory is the largest resident memory of a unit's
run (patchwarden median 343 MB). No record or log mentions a failed memory allocation. 19 of patchwarden's 29 true positives come from
time-limited runs: the violation was replayed, and the time limit stopped other checks. As pre-registered, a
time-limited run with a claimed finding counts as flagged. **Out-of-memory kills: none.** The kernel log, which
is readable in this container, was captured every 5 minutes from 08:12:43 to 15:27:43 UTC (88 captures, the last
after the run ended) and has no out-of-memory or kill line.

**Claimed findings by family** (units with at least one claimed finding of the family).

| patchwarden family | vulnerable | not vulnerable | | Slither family | vulnerable | not vulnerable |
|---|---|---|---|---|---|---|
| arithmetic | 29 | 1 | | arithmetic | 33 | 3 |
| asset outflow | 37 | 4 | | asset outflow | 25 | 12 |
| accounting | 22 | 1 | | unchecked call | 29 | 11 |
| asset conservation | 21 | 0 | | other | 54 | 27 |
| authorization | 13 | 4 | | liveness | 4 | 5 |
| account isolation | 1 | 0 | | randomness | 3 | 1 |
| idempotency | 1 | 0 | | authorization | 1 | 1 |

**What the arithmetic flags rest on.**

* *patchwarden:* each flag is a replayed transaction sequence that violates an inferred arithmetic requirement (308
  claimed findings on 30 units). On SolidiFI, `no_wraparound` (275 findings) fires on the injected functions,
  for example `transfer_intou30` wrapping `balances_intou30[_to]`. On Zeus, 11 true positives rest on `no_wraparound`
  (29 findings) and 1 on `no_overflow_expr`. The one false flag, NinjaToken (Zeus, not vulnerable), is a v4
  multiplication probe on `buy`, which computes `msg.value * price`. In the replayed sequence the founder, the only
  account allowed to call `setPrice`, sets `price` to 2^255, and `buy` then overflows the product past its guard
  (`msg.value > msg.value * price` misses some wraps). CGT judges the contract not vulnerable, so it counts as a
  false flag. In 9 of the 12 Zeus true positives, every replayed sequence includes a call from the deploying account.
  In many tokens that account holds the initial supply; whether those calls need privileges was not examined.
* *Slither:* the pre-registered expectation ("recall near zero", in the protocol and in *What is measured* above) did
  not hold, because its arithmetic detectors fire on patterns that occur alongside the judged overflows:
  * On SolidiFI, 16 of the 17 flags are `tautology` on the injected `require(balances_intouN[msg.sender] - _value >= 0)`
    (one of these contracts also has `tautology` on its own `require(newfee >= 0)`). The comparison is unsigned and
    always holds, so it is exactly the check the injected underflow defeats. The 17th flag is `divide-before-multiply`.
  * On Zeus and EverEvolvingG, the 16 true flags are `divide-before-multiply` (10), `tautology` (3), `incorrect-exp`
    (2), and both of the first two (1). The 3 false flags are one of each.
  * None of these detectors reports an integer overflow.

**Tier evidence (pre-registered, never counted).** No patchwarden unit without a primary flag has arithmetic evidence in
an unreplayed tier (`patchwarden_tier_evidence_units_without_flag`: 0). The symbolic-state and static tiers recorded no
arithmetic entry. The modular tier recorded 256 arithmetic entries and violated none:

* 220 had no single-call sequence to check.
* 26 were checked and inconclusive.
* 7 were stopped by the tier's budget.
* 3 held within bounds.

### Where patchwarden did not flag (exploratory, after scoring)

`scripts/cgt_coverage.py` reads our records only and writes `results/cgt/exploratory_coverage.json`. Nothing in it
changes or replaces a number above.

| patchwarden outcome on the units it did not flag | vulnerable (121) | not vulnerable (149) |
|---|---|---|
| **no arithmetic check was made** | **95** | **129** |
| ... no `+=`, `-=` or `*=` update of contract state outside the constructor | 44 | 129 |
| ... updates exist, but only with an operand that is not a parameter | 20 | 0 |
| ... updates exist, but only in functions that send ether or call out | 14 | 0 |
| ... updates exist, but only outside the pattern in both ways | 17 | 0 |
| **arithmetic checks made, none confirmed** | **26** | **20** |
| ... every check timed out | 13 | 14 |
| ... inconclusive (timed out, inconclusive or not run) | 11 | 3 |
| ... some or all checks held within bounds | 2 | 3 |

* **Rule coverage is the main gap.** The frozen v1 arithmetic rule (`discovery/infer.py`) proposes `no_wraparound`
  only when all of these hold:
  * the update is a read-modify-write (`+=`, `-=`, `*=`) of an observable unsigned state entry;
  * the entry is keyed by the caller or a parameter;
  * the operand is a parameter the caller supplies;
  * the function neither sends ether nor calls out.

  v3's `no_overflow_expr` and v4's multiplication probes add some expressions. The operands outside the pattern
  are constants (67 updates, for example counters), local and other values (35), `msg.value` (19), expressions (5)
  and state variables (2). A contract with no state update can still wrap in local values, loop counters,
  conditions or time arithmetic, which these templates do not model. Where CGT's judgment places the overflow was
  not examined, because CGT judges contracts, not lines.
* **Time is the second gap.** 26 vulnerable contracts had arithmetic checks that never concluded, most at the time
  limit. A larger budget was not tried here; any such run would be exploratory and would not replace these numbers.
* **The not-vulnerable side has little arithmetic.** 105 of the 150 vulnerable contracts update contract state with
  `+=`, `-=` or `*=` outside the constructor (unchecked, since every unit compiles with solc below 0.8). Only 19 of
  the 150 not-vulnerable contracts do. So both arms' high specificity mostly reflects contracts with nothing
  arithmetic in scope. It is weak evidence about false flags on arithmetic-heavy code: only 3 not-vulnerable contracts
  had an arithmetic check that held.

**Unused eligible units.** The sample, with its plumbing units, used 151 of the 507 eligible vulnerable units and 151
of the 240 eligible not-vulnerable units. The other 356 and 89 have never been run. The 300 sample units are no longer
unseen, so a rule change prompted by this analysis (for example, widening the arithmetic rule to non-parameter
operands or to functions that send ether) would have to be tested on those units or on another benchmark, under a
new pre-registration.

That test was run as [CGT sample 2](CGT_SAMPLE2.md): rules v5 widens the arithmetic rule in exactly these two ways,
and ran with v4 and Slither on all 89 remaining not-vulnerable units and 89 of the remaining vulnerable ones,
pre-registered before any arm ran. v5 flagged the same contracts as v4: recall 15.7% [9.6, 24.7] and precision
100.0% [78.5, 100.0] for both.

## Limitations

* **Zeus dominates.** Zeus supplies 269 of the 300 units, so the results mostly measure agreement with Zeus's
  judgments, which mark arithmetic that can wrap whether or not the wrap can be exploited. A replayed wrap is
  evidence of the wrap only: patchwarden's flags were not checked for exploitability, and neither were CGT's judgments.
* **SolidiFI is easy for both arms.** SolidiFI's 17 units carry generated names (`intou`) and an injected pattern.
  Both arms flag all 17, and they account for over half of each arm's true positives. Results without SolidiFI are
  given above.
* **The sample is balanced; the pool is not.** The pool is 67.9% vulnerable, so precision and F1 are also given at
  that prevalence.
* **Eligibility.** Of CGT's 998 SWC-101 units, 251 were excluded before sampling: 202 do not compile, 25 need a
  compiler older than 0.4.11, 2 have no released compiler, and 22 were seen before. The results apply to contracts
  that compile with solc 0.4.11 or later.
* **One run per unit, with time limits.** patchwarden's results depend on its 240 s budget and this machine; 98 of its
  300 runs were time-limited. Neither arm was repeated.
* **Not tested here:** the v4 model arm, and any other overflow tool. Slither has no overflow detector.
* **Descriptive p-values.** The McNemar p-values are descriptive and not adjusted for multiple tests.

## Reproduce

Halmos starts `forge build` from PATH, so put the virtualenv and Foundry first on PATH, as the v4 drivers do
(deviation CGT-D1):

```bash
export PATH=$PWD/.venv/bin:$HOME/.foundry/bin:$PATH
```

```bash
S=/path/to/scratch
git clone --filter=blob:none https://github.com/gsalzer/cgt $S/cgt && git -C $S/cgt checkout f8cd72cf7fbbfebc809c454667eee271706a4b2b
git clone https://github.com/smartbugs/smartbugs-curated $S/sbc && git -C $S/sbc checkout 230e649123477eff332742a59a1c7cc6dc286cab
.venv/bin/python -I scripts/cgt_build.py --cgt $S/cgt --materialize $S/cgt_mat --refs $S/sbc PGPT_MAT PGPT_SRC ACFIX
.venv/bin/python -I scripts/cgt_track.py plumbing --mat $S/cgt_mat --work $S/work_plumbing
.venv/bin/python -I scripts/cgt_track.py prereg --mat $S/cgt_mat
.venv/bin/python -I scripts/cgt_track.py detect --arm slither --mat $S/cgt_mat --work $S/work
.venv/bin/python -I scripts/cgt_track.py detect --arm patchwarden_v4 --mat $S/cgt_mat --work $S/work
.venv/bin/python -I scripts/cgt_track.py score
.venv/bin/python -I scripts/cgt_coverage.py --write
```

`cgt_coverage.py` is the exploratory analysis written after scoring: it reads only `results/cgt/`, and it refuses to
overwrite its output. `results/cgt/run_note.json` is a record of this run, not an output to reproduce. It was written
from the driver log, the kernel-log captures and the records.

`cgt_build.py` refuses to overwrite `bench/cgt/`, and `prereg` refuses to run twice or after a result exists. To
rebuild the inputs elsewhere, run `cgt_build.py` into an empty `bench/cgt/` and compare the hashes with
`bench/cgt/protocol.json`. `PGPT_MAT`, `PGPT_SRC` and `ACFIX` are the earlier benchmark inputs (used only for the
seen-source and seen-address checks). `detect` skips units that already have a record, so an interrupted run resumes.
