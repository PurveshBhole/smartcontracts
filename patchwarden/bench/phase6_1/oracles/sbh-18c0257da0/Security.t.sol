// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "./OracleLayout.sol";

interface IOverflowS {
    function add(uint256 value) external returns (bool);
}

contract OracleSecurity is Test {
    IOverflowS internal o;

    function setUp() public {
        o = IOverflowS(deployCode("Target.sol:Overflow"));
    }

    function _bal() internal view returns (uint256) {
        return uint256(vm.load(address(o), bytes32(OracleLayout.Overflow_sellerBalance)));
    }

    function _setBal(uint256 v) internal {
        vm.store(address(o), bytes32(OracleLayout.Overflow_sellerBalance), bytes32(v));
    }

    function test_add_past_the_maximum_does_not_wrap() public {
        _setBal(type(uint256).max);
        try o.add(1) {} catch {}
        assertEq(_bal(), type(uint256).max, "sellerBalance wrapped around");
    }

    function testFuzz_a_successful_add_is_exact(uint256 start, uint256 v) public {
        _setBal(start);
        try o.add(v) {
            assertGe(_bal(), start, "sellerBalance decreased");
            assertEq(_bal() - start, v, "the addition is not exact");
        } catch {
            assertEq(_bal(), start, "a reverted addition changed sellerBalance");
        }
    }
}
