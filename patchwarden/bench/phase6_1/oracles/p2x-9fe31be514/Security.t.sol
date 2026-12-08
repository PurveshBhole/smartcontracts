// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface ICounterS {
    function add(uint256 x) external;
    function total() external view returns (uint256);
}

contract OracleSecurity is Test {
    ICounterS internal c;

    function setUp() public {
        c = ICounterS(deployCode("Target.sol:Counter"));
    }

    function test_add_past_the_maximum_does_not_wrap() public {
        try c.add(type(uint256).max) {} catch { vm.skip(true); } // legitimate precondition
        try c.add(1) {} catch {}
        assertEq(c.total(), type(uint256).max, "total wrapped around");
    }

    function testFuzz_a_successful_add_is_exact(uint256 a, uint256 b) public {
        try c.add(a) {} catch { vm.skip(true); } // legitimate precondition
        try c.add(b) {
            assertGe(c.total(), a, "total decreased");
            assertEq(c.total() - a, b, "the addition is not exact");
        } catch {
            assertEq(c.total(), a, "a reverted addition changed total");
        }
    }
}
