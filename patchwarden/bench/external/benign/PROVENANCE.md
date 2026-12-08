# Benign controls (independent of AegisNS)

These two contracts are negative controls for the Phase 3 external benchmark: they contain no
access-control, accounting, arithmetic or asset-conservation defect of the kinds AegisNS tests, and
their trust basis is independent of AegisNS.

* `BenignOwnedVault.sol` — a minimal owner-guarded vault built on **OpenZeppelin `Ownable`
  (v5.0.0)**, flattened with `forge flatten`. The owner guard comes from audited OpenZeppelin code;
  `deposit`/`withdraw` keep a per-account ledger with Solidity ≥0.8 checked arithmetic; `setFee` is
  `onlyOwner`. Source of the OpenZeppelin tree: the vendored copy in FORGE-Curated
  (`dataset-curated/contracts/OIF Broadcaster Audit.md-source/.../openzeppelin-contracts`, v5.0.0).
* `BenignToken.sol` — a minimal ERC20 built on **OpenZeppelin `ERC20` (v5.x)**, flattened. Transfers
  conserve the total supply and arithmetic is checked (≥0.8). `faucet` mints to the caller only.

Independence: the guard and token logic are third-party audited OpenZeppelin code, not written for
this evaluation. The thin wrapper only wires a constructor and two entry points. The expected label
(no defect in the tested families) follows from OpenZeppelin's design and the 0.8 checked-arithmetic
semantics, established before any AegisNS run.
