// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IWalletP {
    function balances(address a) external view returns (uint256);
    function deposit() external payable;
    function withdraw(uint256 amount) external;
    function withdrawFor(address account, uint256 amount) external;
}

contract OraclePreservation is Test {
    IWalletP internal w;
    address internal alice = makeAddr("alice");

    function setUp() public {
        w = IWalletP(deployCode("Target.sol:SharedWallet"));
        vm.deal(alice, 10 ether);
    }

    function test_deposit_and_withdraw_own_funds() public {
        vm.startPrank(alice);
        w.deposit{value: 2 ether}();
        w.withdraw(1 ether);
        vm.stopPrank();
        assertEq(w.balances(alice), 1 ether);
        assertEq(alice.balance, 9 ether);
    }

    function test_receive_credits_the_sender() public {
        vm.prank(alice);
        (bool ok,) = address(w).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(w.balances(alice), 1 ether);
    }

    function test_account_withdraws_for_itself() public {
        vm.startPrank(alice);
        w.deposit{value: 1 ether}();
        w.withdrawFor(alice, 1 ether);
        vm.stopPrank();
        assertEq(w.balances(alice), 0);
        assertEq(alice.balance, 10 ether);
    }

    function test_withdrawing_more_than_the_balance_reverts() public {
        vm.startPrank(alice);
        w.deposit{value: 1 ether}();
        vm.expectRevert();
        w.withdraw(2 ether);
        vm.stopPrank();
    }

    function test_zero_deposit_reverts() public {
        vm.prank(alice);
        vm.expectRevert();
        w.deposit{value: 0}();
    }
}
