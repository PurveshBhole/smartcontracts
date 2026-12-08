// SPDX-License-Identifier: MIT
// Synthetic contract for the model-proposed-properties arm (not benchmark code): the two-step hand-over lets
// anyone nominate the next admin, so an attacker nominates itself and accepts (two calls).
pragma solidity 0.8.28;

contract Handover {
    address public admin;
    address public nominee;
    uint256 public rate;

    constructor() {
        admin = msg.sender;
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
        require(r <= 500, "too high");
        rate = r;
    }
}
