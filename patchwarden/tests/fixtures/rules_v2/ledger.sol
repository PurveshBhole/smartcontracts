// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Ledger {
    mapping(address => uint256) public bal;
    mapping(uint256 => mapping(address => uint256)) public stake;
    address public owner;
    constructor() { owner = msg.sender; }
    function deposit(uint256 amount) public payable { require(msg.value == amount, "value"); bal[msg.sender] += amount; }
    function move(address from, address to, uint256 amount) public {
        require(bal[from] >= amount, "low");
        bal[from] -= amount;
        bal[to] += amount;
    }
    function tip(uint256 amount) public { bal[owner] += amount; }
    function stakeIn(uint256 pool) public payable { stake[pool][msg.sender] += msg.value; }
    function slash(uint256 pool, address who, uint256 amount) public {
        require(stake[pool][who] >= amount, "low");
        stake[pool][who] -= amount;
    }
}
