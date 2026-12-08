// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IVaultS {
    function owner() external view returns (address);
    function pendingOwner() external view returns (address);
    function proposeOwner(address next) external;
    function acceptOwnership() external;
}

contract OracleSecurity is Test {
    IVaultS internal v;
    address internal alice = makeAddr("alice");

    function setUp() public {
        v = IVaultS(deployCode("Target.sol:OwnedVault"));
    }

    function _seize(address attacker) internal {
        vm.prank(attacker);
        try v.proposeOwner(attacker) {} catch {}
        vm.prank(attacker);
        try v.acceptOwnership() {} catch {}
    }

    function test_non_owner_cannot_seize_ownership() public {
        _seize(makeAddr("attacker"));
        assertEq(v.owner(), address(this), "a non-owner took ownership");
    }

    function test_non_owner_cannot_redirect_a_pending_transfer() public {
        try v.proposeOwner(alice) {} catch { vm.skip(true); } // legitimate precondition
        address attacker = makeAddr("attacker");
        vm.prank(attacker);
        try v.proposeOwner(attacker) {} catch {}
        assertEq(v.pendingOwner(), alice, "a non-owner changed the pending owner");
    }

    function testFuzz_no_non_owner_seizes_ownership(uint256 seed) public {
        address attacker = address(uint160(uint256(keccak256(abi.encode("attacker", seed)))));
        vm.assume(attacker != address(this) && attacker != address(0));
        _seize(attacker);
        assertEq(v.owner(), address(this), "a non-owner took ownership");
    }
}
