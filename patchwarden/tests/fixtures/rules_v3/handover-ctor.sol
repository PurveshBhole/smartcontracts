// SPDX-License-Identifier: MIT
// Synthetic contract for the model-proposed-properties arm (not benchmark code): the same two-step hand-over, in a
// contract whose constructor takes arguments (they are synthesized from their types, as for rule-inferred
// properties).
pragma solidity 0.8.28;

contract HandoverCtor {
    address public admin;
    address public nominee;
    uint256 public rate;
    uint256 public cap;

    constructor(address first, uint256 maxRate) {
        admin = first;
        cap = maxRate;
    }

    function nominate(address who) external {
        nominee = who;
    }

    function accept() external {
        require(msg.sender == nominee, "not nominated");
        admin = nominee;
        nominee = address(0);
    }

    function setRate(uint256 r) external {
        require(msg.sender == admin, "not admin");
        require(r <= cap, "too high");
        rate = r;
    }
}
