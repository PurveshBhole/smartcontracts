// SPDX-License-Identifier: MIT
// Synthetic contract for rules v6 (not benchmark code): locations the instrumented copy would evaluate twice. A
// location with a call or an increment inside is never rewritten (the copy would repeat its side effect); simple
// locations, with one level of nested index, are.
pragma solidity ^0.4.24;

contract Lvalues {
    mapping(uint256 => uint256) public a;
    mapping(address => uint256) public b;
    address[] public owners;
    uint256 public n;

    function next() internal returns (uint256) {
        n += 1;
        return n;
    }

    function sideIdx(uint256 v) public {
        a[n++] += v;
    }

    function callIdx() public {
        a[next()]++;
    }

    function nested(uint256 i) public {
        b[owners[i]]++;
    }

    function plain(uint256 v) public {
        a[v] += v;
    }
}
