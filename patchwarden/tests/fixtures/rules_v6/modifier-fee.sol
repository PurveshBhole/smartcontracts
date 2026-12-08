// SPDX-License-Identifier: MIT
// Synthetic contract for rules v6 (not benchmark code), positive: a modifier charges a quota without checking it, so
// the first call of a new account wraps the quota below zero.
pragma solidity ^0.4.24;

contract Metered {
    mapping(address => uint256) public quota;
    uint256 public served;

    modifier charge(uint256 units) {
        quota[msg.sender] = quota[msg.sender] - units;
        _;
    }

    function serve(uint256 units) public charge(units) {
        served = served + 1;
    }
}
