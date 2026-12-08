// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IVaultP {
    function owner() external view returns (address);
    function pendingOwner() external view returns (address);
    function feeBps() external view returns (uint256);
    function proposeOwner(address next) external;
    function acceptOwnership() external;
    function setFee(uint256 bps) external;
}

contract OraclePreservation is Test {
    IVaultP internal v;
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        v = IVaultP(deployCode("Target.sol:OwnedVault"));
    }

    function test_owner_proposes_and_the_proposed_account_accepts() public {
        v.proposeOwner(alice);
        vm.prank(alice);
        v.acceptOwnership();
        assertEq(v.owner(), alice);
        assertEq(v.pendingOwner(), address(0));
    }

    function test_owner_can_replace_a_proposal() public {
        v.proposeOwner(alice);
        v.proposeOwner(bob);
        vm.prank(bob);
        v.acceptOwnership();
        assertEq(v.owner(), bob);
    }

    function test_only_the_proposed_account_can_accept() public {
        v.proposeOwner(alice);
        vm.prank(bob);
        vm.expectRevert();
        v.acceptOwnership();
    }

    function test_owner_sets_fee_within_limit() public {
        v.setFee(500);
        assertEq(v.feeBps(), 500);
    }

    function test_fee_above_limit_reverts() public {
        vm.expectRevert();
        v.setFee(1001);
    }

    function test_non_owner_cannot_set_fee() public {
        vm.prank(bob);
        vm.expectRevert();
        v.setFee(1);
    }
}
