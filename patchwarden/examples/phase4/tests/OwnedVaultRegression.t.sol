// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "../src/Target.sol";

/// Phase 4 legitimate-functionality tests for OwnedVault (examples/phase2/OwnedVault*.sol).
/// A repair must keep the owner's two-step ownership transfer and fee setting working.
contract OwnedVaultRegressionTest is Test {
    OwnedVault internal v;
    address internal alice = address(0xA11CE);

    function setUp() public {
        v = new OwnedVault(); // this test contract is the deployer and initial owner
    }

    function test_owner_transfers_ownership_in_two_steps() public {
        v.proposeOwner(alice);
        vm.prank(alice);
        v.acceptOwnership();
        assertEq(v.owner(), alice);
        assertEq(v.pendingOwner(), address(0));
    }

    function test_new_owner_can_hand_ownership_back() public {
        v.proposeOwner(alice);
        vm.prank(alice);
        v.acceptOwnership();
        vm.prank(alice);
        v.proposeOwner(address(this));
        v.acceptOwnership();
        assertEq(v.owner(), address(this));
    }

    function test_owner_sets_the_fee() public {
        v.setFee(250);
        assertEq(v.feeBps(), 250);
    }
}
