# Phase 3.1 held-out set: provenance and label basis

Built by `scripts/phase31_build_heldout.py` **before any AegisNS run on these contracts**. Nothing in
this directory was used for development or tuning.

## Benign controls (`sources/<Control>.sol`)

Each control is a small wrapper (constructor wiring and, where the library is abstract, one entry
point) written by the author around audited third-party OpenZeppelin code. The wrappers are flattened
with `forge flatten` from the OpenZeppelin trees vendored in FORGE-Curated (`c2829d4`):

* OpenZeppelin v5.x: `dataset-curated/contracts/OIF Broadcaster Audit.md-source/.../openzeppelin-contracts`
  (Ownable2Step v5.1, AccessControl v5.4, Pausable v5.3, VestingWallet v5.3);
* OpenZeppelin v4.x: `dataset-curated/contracts/CapyFi Audit.md-source/capyfi-sc/lib/openzeppelin-contracts`
  (Escrow v4.7, RefundEscrow v4.4, PaymentSplitter v4.8, ERC20/ERC20Burnable v4.9).

| control | OpenZeppelin basis | families it is benign for | shares code with DEV |
|---|---|---|---|
| `TwoStepRegistry` | Ownable2Step v5.1 | authorization, state transition, accounting, arithmetic | Ownable v5 (Phase 3 vault) |
| `RoleRegistry` | AccessControl v5.4 (role delegation) | authorization, arithmetic | — |
| `PausableCounter` | Pausable v5.3 + Ownable v5 | authorization, state transition, arithmetic, accounting | Ownable v5 |
| `Vesting` | VestingWallet v5.3 | authorization, asset outflow, accounting, arithmetic | Ownable v5 |
| `PaymentEscrow` | Escrow v4.7 (+ Ownable v4.9) | authorization, asset outflow, accounting, arithmetic | — |
| `Refunds` | RefundEscrow v4.4 (state machine) | authorization, asset outflow, accounting, state transition, arithmetic | — |
| `Splitter` | PaymentSplitter v4.8 (repeated release) | asset outflow, accounting, arithmetic | — |
| `BurnToken` | ERC20 + ERC20Burnable v4.9 | authorization, accounting, arithmetic, asset conservation | ERC20 design (Phase 3 token, v5) |

**Label basis (benign):** the absence of a defect in the listed families rests on OpenZeppelin's design
and audits for these versions, on Solidity ≥ 0.8 checked arithmetic, and on the wrappers' stated intent.
No OpenZeppelin security advisory known to the author affects these modules' authorization, accounting or
state-transition logic. The wrappers are author-written and are not independent; the justification is
therefore *independent for the library logic, author-made for the wiring*.

**DEV-shared code:** `TwoStepRegistry`, `PausableCounter` and `Vesting` inherit OpenZeppelin `Ownable` v5,
whose `onlyOwner`/`_checkOwner()` pattern was used during Phase 3.1 development (Phase 3 vault, now DEV).
`BurnToken` shares the ERC20 design of the Phase 3 benign token. Results are also reported excluding these
cases (`in_scope_excluding_dev_shared`).

## Seeded faults (`sources/<Control>__<operator>_<function>.sol`)

Produced by the fixed operators in `src/aegisns/bench/seeded.py` (seed 31, at most two sites per
operator and control). Every chosen site was reviewed by the author **before any run**
(`label_review.json`): 14 are genuine defects against the control's intended requirement and are kept; 2
(`PaymentEscrow`/`Refunds` `deposit` without `onlyOwner`) only let third parties add funds and were
excluded as harmless. Labels point at the mutant's own lines (edits preserve line numbers): the function
header for a removed guard, the subtraction statement for a removed balance check. The review is the
author's and is not independent.

## Natural out-of-scope sample (`natural_sample.json`)

17 SmartBugs-curated (sb-heists `ac0fbc2`) contracts drawn with seed 31 from categories never used in
Phases 1–3 and outside the declared tool scope (reentrancy 3, unchecked low-level calls 3, denial of
service 2, time manipulation 2, bad randomness 2, front running 2, short addresses 1, other 2). Every
development contract and every Phase 3 benchmark case is excluded. They are expected to be UNSUPPORTED
by scope; any finding the tool claims on them is adjudicated for finding-level precision.
