// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface ITokenP {
    function balanceOf(address a) external view returns (uint256);
    function transfer(address to, uint256 value) external;
}

contract OraclePreservation is Test {
    using stdStorage for StdStorage;

    ITokenP internal t;
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        t = ITokenP(deployCode("Target.sol:IntegerOverflowAdd"));
    }

    function _set(address a, uint256 v) internal {
        stdstore.target(address(t)).sig("balanceOf(address)").with_key(a).checked_write(v);
    }

    function test_a_transfer_within_the_balance_moves_the_amount() public {
        _set(alice, 10);
        _set(bob, 5);
        vm.prank(alice);
        t.transfer(bob, 3);
        assertEq(t.balanceOf(alice), 7);
        assertEq(t.balanceOf(bob), 8);
    }

    function test_a_transfer_above_the_balance_reverts() public {
        _set(alice, 1);
        vm.prank(alice);
        vm.expectRevert();
        t.transfer(bob, 2);
    }

    function test_a_zero_transfer_succeeds() public {
        vm.prank(alice);
        t.transfer(bob, 0);
        assertEq(t.balanceOf(bob), 0);
    }

    function test_a_self_transfer_keeps_the_balance() public {
        _set(alice, 10);
        vm.prank(alice);
        t.transfer(alice, 4);
        assertEq(t.balanceOf(alice), 10);
    }
}
