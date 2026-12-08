// SPDX-License-Identifier: MIT
// Synthetic contract for rules v6 (not benchmark code), positive: a product that a state-changing function returns
// wraps. No stored value is involved, so no v1-v5 rule proposes a check for it; the wrap probe does.
pragma solidity ^0.4.24;

contract Quote {
    uint256 public calls;

    function quote(uint256 price, uint256 amount) public returns (uint256) {
        calls = calls + 1;
        return price * amount;
    }
}
