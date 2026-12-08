// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "../src/Target.sol";

/// Phase 4 legitimate-functionality tests for CheckInRegistry: by design, members check in repeatedly and every
/// check-in counts a visit (the inferred "succeeds at most once" property is NOT a requirement).
contract CheckInRegistryRegressionTest is Test {
    CheckInRegistry internal r;
    address internal alice = address(0xA11CE);

    function setUp() public {
        r = new CheckInRegistry();
    }

    function test_members_check_in_repeatedly() public {
        vm.startPrank(alice);
        r.checkIn();
        r.checkIn();
        r.checkIn();
        vm.stopPrank();
        assertEq(r.visits(alice), 3);
        assertTrue(r.checkedIn(alice));
    }
}
