// SPDX-License-Identifier: MIT
// Synthetic contract for rules v5 (not benchmark code), negative control: the unguarded patterns of the other v5
// fixtures under solc 0.8, where arithmetic is checked (an overflow or underflow reverts instead of wrapping).
pragma solidity ^0.8.0;

contract CheckedVault {
    uint256 public fee = 100;
    uint256 public remaining;
    mapping(address => uint256) public balances;
    mapping(address => uint256) public credit;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) public {
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }

    function take() public {
        remaining -= 1;
    }

    function buy() public payable {
        uint256 net = msg.value - fee;
        credit[msg.sender] = net;
    }
}
