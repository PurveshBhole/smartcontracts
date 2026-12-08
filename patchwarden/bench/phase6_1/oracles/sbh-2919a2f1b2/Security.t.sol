// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface ITokenS {
    function balanceOf(address a) external view returns (uint256);
    function transfer(address to, uint256 value) external;
}

contract OracleSecurity is Test {
    using stdStorage for StdStorage;

    ITokenS internal t;

    function setUp() public {
        t = ITokenS(deployCode("Target.sol:IntegerOverflowAdd"));
    }

    function _set(address a, uint256 v) internal {
        stdstore.target(address(t)).sig("balanceOf(address)").with_key(a).checked_write(v);
    }

    function test_transfer_cannot_wrap_the_recipients_balance() public {
        address victim = makeAddr("victim");
        address attacker = makeAddr("attacker");
        _set(victim, type(uint256).max);
        _set(attacker, 1);
        vm.prank(attacker);
        try t.transfer(victim, 1) {} catch {}
        assertEq(t.balanceOf(victim), type(uint256).max, "the recipient's balance wrapped around");
    }

    function testFuzz_a_successful_transfer_conserves_tokens(uint256 fromBal, uint256 toBal, uint256 v) public {
        address from = makeAddr("from");
        address to = makeAddr("to");
        v = bound(v, 0, fromBal);
        _set(from, fromBal);
        _set(to, toBal);
        vm.prank(from);
        try t.transfer(to, v) {
            assertEq(t.balanceOf(from), fromBal - v, "inexact debit");
            assertGe(t.balanceOf(to), toBal, "the recipient's balance wrapped around");
            assertEq(t.balanceOf(to) - toBal, v, "inexact credit");
        } catch {
            assertEq(t.balanceOf(from), fromBal, "a reverted transfer changed the sender");
            assertEq(t.balanceOf(to), toBal, "a reverted transfer changed the recipient");
        }
    }
}
