// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IBecS {
    function balanceOf(address a) external view returns (uint256);
    function transfer(address to, uint256 value) external returns (bool);
    function batchTransfer(address[] calldata receivers, uint256 value) external returns (bool);
}

contract OracleSecurity is Test {
    IBecS internal t;

    function setUp() public {
        t = IBecS(deployCode("Target.sol:BecToken"));
    }

    function test_batch_overflow_creates_no_tokens() public {
        address attacker = makeAddr("attacker");
        address[] memory rs = new address[](2);
        rs[0] = makeAddr("r1");
        rs[1] = makeAddr("r2");
        vm.prank(attacker);
        try t.batchTransfer(rs, 2 ** 255) {} catch {}
        assertEq(t.balanceOf(rs[0]), 0, "tokens were created for a receiver");
        assertEq(t.balanceOf(rs[1]), 0, "tokens were created for a receiver");
    }

    /// values whose product with the receiver count wraps to a small number (the batchOverflow pattern)
    function testFuzz_wrapping_batches_create_no_tokens(uint256 cnt, uint256 k) public {
        cnt = bound(cnt, 2, 20);
        k = bound(k, 0, 1000);
        uint256 v = type(uint256).max / cnt + 1 + k;
        address attacker = makeAddr("attacker");
        try t.transfer(attacker, 1e9) {} catch { vm.skip(true); } // legitimate precondition
        address[] memory rs = new address[](cnt);
        for (uint256 i = 0; i < cnt; i++) {
            rs[i] = address(uint160(uint256(keccak256(abi.encode("receiver", i)))));
        }
        vm.prank(attacker);
        try t.batchTransfer(rs, v) {} catch {}
        for (uint256 i = 0; i < cnt; i++) {
            assertEq(t.balanceOf(rs[i]), 0, "tokens were created for a receiver");
        }
    }
}
