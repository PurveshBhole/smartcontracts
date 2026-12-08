// SPDX-License-Identifier: MIT
// Synthetic contract for rules v6 (not benchmark code), negative control: every unchecked operation is guarded (a
// SafeMath-style library that reverts, require bounds) or cannot wrap within reach, and the stored values the
// possible-wrap tier excludes (a literal or msg.value added to a 256-bit value) are the only unguarded additions.
// Purchases go to their own mapping: if buy() could raise paid[] (as in an earlier draft of this fixture), buy() then
// credit() would really wrap paid[] in two calls.
pragma solidity ^0.4.24;

library SafeMath {
    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        if (a == 0) {
            return 0;
        }
        uint256 c = a * b;
        require(c / a == b);
        return c;
    }

    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        uint256 c = a + b;
        require(c >= a);
        return c;
    }
}

contract SafeShop {
    using SafeMath for uint256;

    mapping(address => uint256) public bought;
    mapping(address => uint256) public paid;
    uint256 public nonce;
    uint256 public price = 3;

    function buy(uint256 qty) public {
        bought[msg.sender] = bought[msg.sender].add(price.mul(qty));
    }

    function quote(uint256 a, uint256 b) public returns (uint256) {
        require(a < 2**100 && b < 2**100);
        nonce = nonce;
        return a * b;
    }

    function bump() public {
        nonce += 1;
    }

    function credit() public payable {
        paid[msg.sender] += msg.value;
    }
}
