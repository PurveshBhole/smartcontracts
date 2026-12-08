// SPDX-License-Identifier: MIT
pragma solidity 0.4.25;

/*
 * patchwarden Phase 3 controlled example (authored fixture, not a dataset contract).
 * Family: arithmetic. Variant: CORRECTED.
 * An explicit overflow check keeps total monotonically non-decreasing.
 */
contract Counter {
    uint256 public total;

    function add(uint256 x) public {
        require(total + x >= total);
        total += x;
    }
}
