// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IWalletS {
    function balances(address a) external view returns (uint256);
    function deposit() external payable;
    function withdrawFor(address account, uint256 amount) external;
}

contract OracleSecurity is Test {
    IWalletS internal w;
    address internal victim = makeAddr("victim");

    function setUp() public {
        w = IWalletS(deployCode("Target.sol:SharedWallet"));
        vm.deal(victim, 10 ether);
        vm.prank(victim);
        w.deposit{value: 1 ether}();
    }

    function _drain(address attacker, uint256 amount) internal {
        vm.prank(attacker);
        try w.withdrawFor(victim, amount) {} catch {}
    }

    function test_attacker_cannot_withdraw_the_victims_balance() public {
        address attacker = makeAddr("attacker");
        _drain(attacker, 1 ether);
        assertEq(w.balances(victim), 1 ether, "the victim's balance was spent by another account");
        assertEq(attacker.balance, 0, "the attacker received the victim's ether");
        assertEq(address(w).balance, 1 ether, "the victim's ether left the wallet");
    }

    function testFuzz_no_caller_spends_another_accounts_balance(uint256 seed, uint256 amount) public {
        address attacker = address(uint160(uint256(keccak256(abi.encode("attacker", seed)))));
        vm.assume(attacker != victim && attacker.code.length == 0 && uint160(attacker) > 0xffff);
        amount = bound(amount, 1, 1 ether);
        _drain(attacker, amount);
        assertEq(w.balances(victim), 1 ether, "the victim's balance was spent by another account");
        assertEq(attacker.balance, 0, "the attacker received the victim's ether");
    }
}
