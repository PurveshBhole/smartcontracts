// SPDX-License-Identifier: MIT
// Synthetic contract for rules v6 (not benchmark code), negative control (solc 0.8): checked arithmetic everywhere
// except a loop increment in an unchecked block, which never wraps (it stays below the array length).
pragma solidity 0.8.28;

contract Batch {
    uint256[] public items;
    uint256 public total;

    function push(uint256 v) external {
        require(items.length < 3);
        items.push(v);
        total += v;
    }

    function sum() external returns (uint256 s) {
        uint256 n = items.length;
        for (uint256 i = 0; i < n; ) {
            s += items[i];
            unchecked {
                ++i;
            }
        }
        total = s;
    }
}
