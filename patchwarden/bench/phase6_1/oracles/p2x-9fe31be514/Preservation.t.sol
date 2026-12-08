// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface ICounterP {
    function add(uint256 x) external;
    function total() external view returns (uint256);
}

contract OraclePreservation is Test {
    ICounterP internal c;

    function setUp() public {
        c = ICounterP(deployCode("Target.sol:Counter"));
    }

    function test_additions_accumulate() public {
        c.add(5);
        c.add(7);
        assertEq(c.total(), 12);
    }

    function test_an_addition_reaching_the_maximum_succeeds() public {
        c.add(type(uint256).max - 1);
        c.add(1);
        assertEq(c.total(), type(uint256).max);
    }

    function test_adding_zero_keeps_total() public {
        c.add(3);
        c.add(0);
        assertEq(c.total(), 3);
    }

    function testFuzz_fitting_additions_accumulate(uint128 a, uint128 b) public {
        c.add(a);
        c.add(b);
        assertEq(c.total(), uint256(a) + uint256(b));
    }
}
