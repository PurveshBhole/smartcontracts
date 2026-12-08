// SPDX-License-Identifier: MIT
// Synthetic contract for rules v6 (not benchmark code): heavy() compiles as written, but its instrumented copy does
// not ("stack too deep": each probe call needs stack slots the nested expression did not). The copy then leaves out
// heavy()'s sites and keeps move()'s.
pragma solidity ^0.4.24;

contract Deep {
    mapping(address => uint256) public balances;
    uint256 public total;

    function heavy(uint256 a1, uint256 a2, uint256 a3, uint256 a4, uint256 a5, uint256 a6) public returns (uint256) {
        uint256 b1 = a2 + 1;
        uint256 b2 = a3 + 2;
        total = a5 + (a4 + (a3 + (a2 + (a1 + (b2)))));
        return total;
    }

    function move(address to, uint256 v) public {
        balances[msg.sender] -= v;
        balances[to] += v;
    }
}
