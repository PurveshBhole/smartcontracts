// SPDX-License-Identifier: MIT
// Synthetic contract for rules v6 (not benchmark code), positive: an unchecked library addition credits the caller.
// The wrap needs two calls (the first sets a large credit), so the probe needs a set-up prefix.
pragma solidity ^0.4.24;

library Unsafe {
    function plus(uint256 a, uint256 b) internal pure returns (uint256) {
        return a + b;
    }
}

contract Ledger {
    using Unsafe for uint256;

    mapping(address => uint256) public credit;

    function add(uint256 amount) public {
        credit[msg.sender] = credit[msg.sender].plus(amount);
    }
}
