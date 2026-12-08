// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IBecP {
    function totalSupply() external view returns (uint256);
    function balanceOf(address a) external view returns (uint256);
    function transfer(address to, uint256 value) external returns (bool);
    function approve(address spender, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
    function batchTransfer(address[] calldata receivers, uint256 value) external returns (bool);
    function pause() external;
}

contract OraclePreservation is Test {
    IBecP internal t;
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        t = IBecP(deployCode("Target.sol:BecToken"));
    }

    function test_the_deployer_holds_the_total_supply() public {
        assertEq(t.balanceOf(address(this)), t.totalSupply());
    }

    function test_a_batch_transfer_credits_every_receiver() public {
        address[] memory rs = new address[](2);
        rs[0] = alice;
        rs[1] = bob;
        uint256 before = t.balanceOf(address(this));
        t.batchTransfer(rs, 100);
        assertEq(t.balanceOf(alice), 100);
        assertEq(t.balanceOf(bob), 100);
        assertEq(t.balanceOf(address(this)), before - 200);
    }

    function test_transfer_approve_and_transfer_from() public {
        t.transfer(alice, 50);
        vm.prank(alice);
        t.approve(bob, 30);
        vm.prank(bob);
        t.transferFrom(alice, bob, 30);
        assertEq(t.balanceOf(alice), 20);
        assertEq(t.balanceOf(bob), 30);
    }

    function test_a_paused_token_rejects_transfers() public {
        t.pause();
        vm.expectRevert();
        t.transfer(alice, 1);
    }

    function test_a_batch_with_more_than_20_receivers_reverts() public {
        address[] memory rs = new address[](21);
        for (uint256 i = 0; i < 21; i++) {
            rs[i] = address(uint160(1000 + i));
        }
        vm.expectRevert();
        t.batchTransfer(rs, 1);
    }

    function test_a_zero_value_batch_reverts() public {
        address[] memory rs = new address[](1);
        rs[0] = alice;
        vm.expectRevert();
        t.batchTransfer(rs, 0);
    }
}
