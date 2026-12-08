// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

/// The target is compiled with solc 0.4.25, so it is deployed from its artifact and used through an interface.
interface ICounter {
    function add(uint256 x) external;
    function total() external view returns (uint256);
}

/// Phase 4 legitimate-functionality tests for Counter: ordinary additions keep accumulating.
contract CounterRegressionTest is Test {
    ICounter internal c;

    function setUp() public {
        c = ICounter(deployCode("Target.sol:Counter"));
    }

    function test_additions_accumulate() public {
        c.add(5);
        c.add(7);
        assertEq(c.total(), 12);
    }

    function test_a_large_addition_that_fits_succeeds() public {
        c.add(type(uint256).max - 1);
        c.add(1);
        assertEq(c.total(), type(uint256).max);
    }
}
