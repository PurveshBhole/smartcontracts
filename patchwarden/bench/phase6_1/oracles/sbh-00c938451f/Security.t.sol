// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface ICallerS {
    function callAddress(address a) external;
}

contract CalleeS {
    bool internal accept;

    constructor(bool accept_) {
        accept = accept_;
    }

    fallback() external payable {
        require(accept, "rejected");
    }
}

contract OracleSecurity is Test {
    ICallerS internal c;

    function setUp() public {
        c = ICallerS(deployCode("Target.sol:Caller"));
    }

    function test_a_failed_call_is_not_ignored() public {
        CalleeS rejecter = new CalleeS(false);
        (bool ok,) = address(c).call(abi.encodeWithSignature("callAddress(address)", address(rejecter)));
        assertFalse(ok, "callAddress succeeded although the call failed");
    }
}
