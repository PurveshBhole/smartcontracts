// SPDX-License-Identifier: MIT
// Synthetic contract for rules v5 (not benchmark code): an unchecked subtraction of a stored fee from the ether sent,
// stored for the caller (solc 0.4). v3/v4 check only + and * in expressions; v5 (A3) checks the subtraction.
pragma solidity ^0.4.24;

contract FeeShop {
    uint256 public fee = 100;
    mapping(address => uint256) public credit;

    function buy() public payable {
        uint256 net = msg.value - fee;
        credit[msg.sender] = net;
    }
}
