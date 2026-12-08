// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "./OracleLayout.sol";

interface IOverflowP {
    function add(uint256 value) external returns (bool);
}

contract OraclePreservation is Test {
    IOverflowP internal o;

    function setUp() public {
        o = IOverflowP(deployCode("Target.sol:Overflow"));
    }

    function _bal() internal view returns (uint256) {
        return uint256(vm.load(address(o), bytes32(OracleLayout.Overflow_sellerBalance)));
    }

    function test_additions_accumulate() public {
        o.add(5);
        o.add(7);
        assertEq(_bal(), 12);
    }

    function test_an_addition_reaching_the_maximum_succeeds() public {
        vm.store(address(o), bytes32(OracleLayout.Overflow_sellerBalance), bytes32(type(uint256).max - 1));
        o.add(1);
        assertEq(_bal(), type(uint256).max);
    }
}
