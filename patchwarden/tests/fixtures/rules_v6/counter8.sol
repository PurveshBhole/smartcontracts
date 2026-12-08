// SPDX-License-Identifier: MIT
// Synthetic contract for rules v6 (not benchmark code), possible-wrap tier positive: an 8-bit round counter packed
// after an address wraps after 256 calls. Unreachable within three transactions (no main-run finding); from a stored
// value of 255 one call wraps it (the possible-wrap tier must write the packed value without touching the owner).
pragma solidity ^0.4.24;

contract Rounds {
    address public owner;
    uint8 public round;
    uint256 public opened;

    constructor() public {
        owner = msg.sender;
    }

    function next() public {
        require(owner != address(0));
        round++;
        opened = now;
    }
}
