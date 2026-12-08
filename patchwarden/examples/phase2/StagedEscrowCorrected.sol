// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden Phase 2 controlled example (authored fixture, not a dataset contract).
 * Family: state transition. Variant: CORRECTED (settle requires Locked).
 * Intended requirement: the escrow moves Open -> Locked -> Settled, one stage at a time.
 */
contract StagedEscrow {
    enum Stage { Open, Locked, Settled }

    Stage public stage;

    function lock() external {
        require(stage == Stage.Open, "not open");
        stage = Stage.Locked;
    }

    function settle() external {
        require(stage == Stage.Locked, "not locked");
        stage = Stage.Settled;
    }
}
