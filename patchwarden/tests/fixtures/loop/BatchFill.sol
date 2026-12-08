// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden TEST FIXTURE (not an example and not a dataset contract).
 *
 * fill(n) loops n times over an attacker-chosen n, so a bounded symbolic run (--loop 3)
 * cannot explore every path. Nothing writes `owner` after construction, so the only thing
 * standing between this contract and PROVED_BOUNDED is the incomplete loop exploration.
 * Used by tests/integration/test_phase11_e2e.py to check that loop-bound incompleteness
 * and Halmos timeouts are classified UNKNOWN on real tool output.
 */
contract BatchFill {
    address public owner;
    mapping(uint256 => uint256) public slots;

    constructor() {
        owner = msg.sender;
    }

    function fill(uint256 n) external {
        for (uint256 i = 0; i < n; i++) {
            slots[i] = i + 1;
        }
    }
}
