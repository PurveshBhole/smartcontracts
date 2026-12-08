// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden Phase 2 controlled example (authored fixture, not a dataset contract).
 * Family: state transition. Variant: VULNERABLE.
 * Intended requirement: the escrow moves Open -> Locked -> Settled, one stage at a time.
 * Seeded defect: settle() lacks its stage check, so it can jump from Open to Settled.
 */
contract StagedEscrow {
    enum Stage { Open, Locked, Settled }

    Stage public stage;

    function lock() external {
        require(stage == Stage.Open, "not open");
        stage = Stage.Locked;
    }

    function settle() external {
        stage = Stage.Settled;
    }
}
