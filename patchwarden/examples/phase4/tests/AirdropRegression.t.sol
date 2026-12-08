// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "../src/Target.sol";

/// Phase 4 legitimate-functionality tests for Airdrop: every address can claim once and receives its points.
contract AirdropRegressionTest is Test {
    Airdrop internal a;
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    function setUp() public {
        a = new Airdrop();
    }

    function test_each_address_claims_once() public {
        vm.prank(alice);
        a.claim();
        vm.prank(bob);
        a.claim();
        assertEq(a.points(alice), 100);
        assertEq(a.points(bob), 100);
        assertTrue(a.claimed(alice) && a.claimed(bob));
    }
}
