// SPDX-License-Identifier: MIT
// Synthetic contract for rules v5 (not benchmark code): an unguarded debit in a function that sends ether
// (solc 0.4: no overflow checks). v1-v4 skip functions that send ether; v5 (A2) checks the debit.
pragma solidity ^0.4.24;

contract Vault {
    mapping(address => uint256) public balances;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) public {
        balances[msg.sender] -= amount;
        msg.sender.transfer(amount);
    }
}
