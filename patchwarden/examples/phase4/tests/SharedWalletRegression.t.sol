// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "../src/Target.sol";

/// Phase 4 legitimate-functionality tests for SharedWallet: accounts deposit, receive and spend their OWN balance.
contract SharedWalletRegressionTest is Test {
    SharedWallet internal w;
    address internal alice = address(0xA11CE);

    function setUp() public {
        w = new SharedWallet();
        vm.deal(alice, 10 ether);
    }

    function test_deposit_then_withdraw_own_balance() public {
        vm.prank(alice);
        w.deposit{value: 2 ether}();
        vm.prank(alice);
        w.withdraw(1 ether);
        assertEq(w.balances(alice), 1 ether);
        assertEq(alice.balance, 9 ether);
    }

    function test_plain_transfer_credits_the_sender() public {
        vm.prank(alice);
        (bool ok, ) = address(w).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(w.balances(alice), 1 ether);
    }

    function test_account_spends_its_own_balance_through_withdrawFor() public {
        vm.prank(alice);
        w.deposit{value: 1 ether}();
        vm.prank(alice);
        w.withdrawFor(alice, 1 ether);
        assertEq(w.balances(alice), 0);
        assertEq(alice.balance, 10 ether);
    }
}
