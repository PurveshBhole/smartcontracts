// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IAirdropP {
    function claim() external;
    function points(address a) external view returns (uint256);
    function claimed(address a) external view returns (bool);
}

contract OraclePreservation is Test {
    IAirdropP internal d;

    function setUp() public {
        d = IAirdropP(deployCode("Target.sol:Airdrop"));
    }

    function test_a_first_claim_grants_100_and_marks_the_address() public {
        address a = makeAddr("alice");
        vm.prank(a);
        d.claim();
        assertEq(d.points(a), 100);
        assertTrue(d.claimed(a));
    }

    function test_distinct_addresses_each_claim_once() public {
        address a = makeAddr("alice");
        address b = makeAddr("bob");
        vm.prank(a);
        d.claim();
        vm.prank(b);
        d.claim();
        assertEq(d.points(a), 100);
        assertEq(d.points(b), 100);
    }
}
