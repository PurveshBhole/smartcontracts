// SPDX-License-Identifier: MIT
pragma solidity 0.4.25;

/*
 * patchwarden Phase 3 controlled example (authored fixture, not a dataset contract).
 * Family: arithmetic. Variant: VULNERABLE.
 * Intended requirement: add(x) only ever increases total (a running, never-decreasing counter).
 * Seeded defect: total += x is unchecked (solc 0.4.25 wraps), so a large x overflows total and
 *   makes it decrease.
 */
contract Counter {
    uint256 public total;

    function add(uint256 x) public {
        total += x;
    }
}
