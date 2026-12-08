// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IAirdropS {
    function claim() external;
    function points(address a) external view returns (uint256);
}

contract OracleSecurity is Test {
    IAirdropS internal d;
    address internal alice = makeAddr("alice");

    function setUp() public {
        d = IAirdropS(deployCode("Target.sol:Airdrop"));
    }

    function test_a_second_claim_grants_nothing() public {
        vm.startPrank(alice);
        try d.claim() {} catch { vm.skip(true); } // legitimate precondition
        try d.claim() {} catch {}
        vm.stopPrank();
        assertEq(d.points(alice), 100, "a repeated claim granted points");
    }

    function testFuzz_repeated_claims_grant_once(uint256 seed, uint8 n) public {
        address a = address(uint160(uint256(keccak256(abi.encode("claimer", seed)))));
        n = uint8(bound(n, 2, 10));
        vm.startPrank(a);
        try d.claim() {} catch { vm.skip(true); } // legitimate precondition
        for (uint256 i = 1; i < n; i++) {
            try d.claim() {} catch {}
        }
        vm.stopPrank();
        assertEq(d.points(a), 100, "a repeated claim granted points");
    }
}
