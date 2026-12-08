// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden Phase 2 NEGATIVE CONTROL (authored fixture, not a dataset contract).
 * Intended behaviour: togglePause flips the flag on every call; setFee counts updates; ping
 * records the caller's latest block. Plausible-looking relations are invalid here and must be
 * REJECTED by the inference rules' applicability conditions (with recorded reasons): toggles
 * and counters are not idempotent, and a per-caller block marker is not a single-use flag.
 */
contract Settings {
    address public owner;
    bool public paused;
    uint256 public fee;
    uint256 public updates;
    mapping(address => uint256) public lastPing;

    constructor() {
        owner = msg.sender;
    }

    function togglePause() external {
        require(msg.sender == owner, "not owner");
        paused = !paused;
    }

    function setFee(uint256 f) external {
        require(msg.sender == owner, "not owner");
        fee = f;
        updates += 1;
    }

    function ping() external {
        lastPing[msg.sender] = block.number;
    }
}
