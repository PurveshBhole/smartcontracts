// SPDX-License-Identifier: MIT
// Synthetic contract for rules v6 (not benchmark code), solc 0.5: sites in view and pure functions (the copy must
// drop those keywords, since 0.5 rejects storage writes in view functions) and an unguarded subtraction.
pragma solidity ^0.5.0;

contract Forms05 {
    uint256 public stock = 10;

    function remaining(uint256 sold) public view returns (uint256) {
        return stock - sold;
    }

    function double(uint256 x) public pure returns (uint256) {
        return x * 2;
    }

    function take(uint256 n) public {
        stock -= n;
    }
}
