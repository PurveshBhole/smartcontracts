// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IBankP {
    function balances(address a) external view returns (uint256);
    function MinSum() external view returns (uint256);
    function SetMinSum(uint256 v) external;
    function SetLogFile(address log) external;
    function Initialized() external;
    function Deposit() external payable;
    function Collect(uint256 am) external payable;
}

contract OraclePreservation is Test {
    IBankP internal bank;
    address internal alice = makeAddr("alice");

    function setUp() public {
        address log = deployCode("Target.sol:LogFile");
        bank = IBankP(deployCode("Target.sol:PERSONAL_BANK"));
        bank.SetLogFile(log);
        vm.deal(alice, 10 ether);
    }

    function test_a_depositor_collects_its_own_funds() public {
        bank.Initialized();
        vm.startPrank(alice);
        bank.Deposit{value: 2 ether}();
        bank.Collect(1 ether);
        vm.stopPrank();
        assertEq(bank.balances(alice), 1 ether);
        assertEq(alice.balance, 9 ether);
    }

    function test_a_collect_below_min_sum_pays_nothing() public {
        bank.Initialized();
        vm.startPrank(alice);
        bank.Deposit{value: 0.5 ether}();
        bank.Collect(0.5 ether);
        vm.stopPrank();
        assertEq(bank.balances(alice), 0.5 ether);
        assertEq(alice.balance, 9.5 ether);
    }

    function test_the_fallback_deposits() public {
        bank.Initialized();
        vm.prank(alice);
        (bool ok,) = address(bank).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(bank.balances(alice), 1 ether);
    }

    function test_settings_are_locked_after_initialization() public {
        bank.SetMinSum(2 ether);
        assertEq(bank.MinSum(), 2 ether);
        bank.Initialized();
        vm.expectRevert();
        bank.SetMinSum(3 ether);
    }
}
