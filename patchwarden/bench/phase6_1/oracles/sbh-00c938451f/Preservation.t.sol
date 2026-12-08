// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface ICallerP {
    function callAddress(address a) external;
}

contract CalleeP {
    bool internal accept;

    constructor(bool accept_) {
        accept = accept_;
    }

    fallback() external payable {
        require(accept, "rejected");
    }
}

contract OraclePreservation is Test {
    ICallerP internal c;

    function setUp() public {
        c = ICallerP(deployCode("Target.sol:Caller"));
    }

    function test_a_call_to_an_accepting_contract_succeeds() public {
        CalleeP accepter = new CalleeP(true);
        c.callAddress(address(accepter));
    }

    function test_a_call_to_an_account_without_code_succeeds() public {
        c.callAddress(makeAddr("eoa"));
    }
}
