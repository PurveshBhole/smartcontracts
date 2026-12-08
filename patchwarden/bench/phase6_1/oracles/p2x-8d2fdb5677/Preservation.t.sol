// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IEscrowP {
    function stage() external view returns (uint8);
    function amount() external view returns (uint256);
    function fund() external payable;
    function release() external;
    function refund() external;
}

contract OraclePreservation is Test {
    IEscrowP internal e;
    address internal seller = makeAddr("seller");
    address internal arbiter = makeAddr("arbiter");

    function setUp() public {
        e = IEscrowP(deployCode("Target.sol:EscrowStages", abi.encode(seller, arbiter)));
        vm.deal(address(this), 10 ether);
    }

    receive() external payable {}

    function test_the_buyer_funds_the_escrow() public {
        e.fund{value: 1 ether}();
        assertEq(uint256(e.stage()), 1);
        assertEq(e.amount(), 1 ether);
    }

    function test_release_pays_the_seller() public {
        e.fund{value: 1 ether}();
        e.release();
        assertEq(seller.balance, 1 ether);
        assertEq(uint256(e.stage()), 2);
    }

    function test_the_arbiter_can_release() public {
        e.fund{value: 1 ether}();
        vm.prank(arbiter);
        e.release();
        assertEq(seller.balance, 1 ether);
    }

    function test_refund_from_funded_pays_the_buyer() public {
        e.fund{value: 1 ether}();
        uint256 before = address(this).balance;
        vm.prank(seller);
        e.refund();
        assertEq(address(this).balance, before + 1 ether);
        assertEq(uint256(e.stage()), 3);
    }

    function test_an_unauthorized_refund_reverts() public {
        e.fund{value: 1 ether}();
        vm.prank(makeAddr("stranger"));
        vm.expectRevert();
        e.refund();
    }

    function test_only_the_buyer_can_fund() public {
        vm.deal(seller, 1 ether);
        vm.prank(seller);
        vm.expectRevert();
        e.fund{value: 1 ether}();
    }
}
