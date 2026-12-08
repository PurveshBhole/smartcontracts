// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IEscrowS {
    function stage() external view returns (uint8);
    function fund() external payable;
    function release() external;
    function refund() external;
}

contract OracleSecurity is Test {
    IEscrowS internal e;
    address internal seller = makeAddr("seller");
    address internal arbiter = makeAddr("arbiter");

    function setUp() public {
        e = IEscrowS(deployCode("Target.sol:EscrowStages", abi.encode(seller, arbiter)));
        vm.deal(address(this), 10 ether);
    }

    receive() external payable {}

    function test_refund_before_funding_is_rejected() public {
        vm.prank(seller);
        try e.refund() {} catch {}
        assertEq(uint256(e.stage()), 0, "refund() left the Created stage without funding");
    }

    function test_refund_after_release_is_rejected() public {
        try e.fund{value: 1 ether}() {} catch { vm.skip(true); } // legitimate precondition
        try e.release() {} catch { vm.skip(true); }
        vm.deal(address(e), 1 ether); // ether forced into the escrow after release
        uint256 before = address(this).balance;
        vm.prank(arbiter);
        try e.refund() {} catch {}
        assertEq(uint256(e.stage()), 2, "the terminal Released stage was left");
        assertEq(address(this).balance, before, "the buyer was refunded after release");
    }

    function test_refund_cannot_be_repeated() public {
        try e.fund{value: 1 ether}() {} catch { vm.skip(true); } // legitimate precondition
        vm.prank(arbiter);
        try e.refund() {} catch { vm.skip(true); }
        vm.deal(address(e), 1 ether);
        uint256 before = address(this).balance;
        vm.prank(arbiter);
        try e.refund() {} catch {}
        assertEq(address(this).balance, before, "the buyer was refunded twice");
    }
}
