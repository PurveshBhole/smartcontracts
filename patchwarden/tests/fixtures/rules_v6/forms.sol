// SPDX-License-Identifier: MIT
// Synthetic contract for rules v6 (not benchmark code): the operation forms the instrumenter rewrites (binary,
// compound assignment, prefix and postfix statements, nested operands, a library, a modifier, an inherited internal
// function, a loop counter, a pure and a view function, 8-, 64- and 128-bit products, a dynamic-array length
// increment) and one it records as skipped (a postfix increment whose value is used).
pragma solidity ^0.4.24;

library SafeMath {
    function add(uint256 a, uint256 b) internal pure returns (uint256 c) { c = a + b; assert(c >= a); return c; }
    function sub(uint256 a, uint256 b) internal pure returns (uint256) { assert(b <= a); return a - b; }
}

contract Base {
    uint256 public total;
    uint8 public small;
    modifier bump() { total = total + 1; _; }
    function _inc(uint256 x) internal returns (uint256) { return x * 3; }
}

contract Forms is Base {
    using SafeMath for uint256;

    mapping(address => uint256) public balances;
    uint256[] public arr;
    uint64 public w64;
    uint128 public w128;

    function deposit() public payable bump { balances[msg.sender] += msg.value; }
    function give(address to, uint256 v) public { balances[to] = balances[to].add(v); balances[msg.sender] -= v; }
    function calc(uint256 a, uint256 b) public view returns (uint256) { return a * b + _pure(a); }
    function _pure(uint256 a) internal pure returns (uint256) { return a + 7; }
    function tick() public { small++; ++small; small += 3; uint256 i; for (i = 0; i < 2; i++) { total = _inc(total); } }
    function grow() public { arr.length++; arr[arr.length - 1] = 5; }
    function post() public returns (uint256 id) { id = total++; }
    function widths(uint64 a, uint64 b, uint128 c, uint128 d) public { w64 = a * b; w128 = c * d; }
    function nested(uint256 a, uint256 b, uint256 c) public { total = (a + b) * (c - a); }
}
