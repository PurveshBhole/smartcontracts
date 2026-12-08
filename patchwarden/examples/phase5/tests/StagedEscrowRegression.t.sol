// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "../src/Target.sol";

/// Phase 5 legitimate-functionality tests for StagedEscrow (examples/phase2/StagedEscrow*.sol).
/// A repair must keep the normal Open -> Locked -> Settled workflow working for any participant.
contract StagedEscrowRegressionTest is Test {
    StagedEscrow internal e;
    address internal alice = address(0xA11CE);

    function setUp() public {
        e = new StagedEscrow();
    }

    function test_stages_advance_in_order() public {
        assertEq(uint256(e.stage()), 0);
        e.lock();
        assertEq(uint256(e.stage()), 1);
        e.settle();
        assertEq(uint256(e.stage()), 2);
    }

    function test_any_participant_can_drive_the_workflow() public {
        vm.prank(alice);
        e.lock();
        vm.prank(alice);
        e.settle();
        assertEq(uint256(e.stage()), 2);
    }
}
