// SPDX-License-Identifier: MIT
// Synthetic contract for rules v5 (not benchmark code): an unguarded decrement by a constant (solc 0.4: no overflow
// checks). v1-v4 need a caller-supplied operand; v5 (A1) checks the update whatever its operand.
pragma solidity ^0.4.24;

contract Tickets {
    uint256 public remaining;
    mapping(address => uint256) public held;

    function take() public {
        remaining -= 1;
        held[msg.sender] += 1;
    }
}
