// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
// rules v3 development fixture (synthetic): supply bookkeeping (U5 supply_consistency) and a bound checked in one
// function only (U6 check_everywhere)
contract Supply {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    uint256 public cap;
    address public owner;
    constructor() { owner = msg.sender; cap = 1000000; totalSupply = 1000; balances[msg.sender] = totalSupply; }
    function mint(address to, uint256 amt) public { require(msg.sender == owner); require(totalSupply + amt <= cap); totalSupply += amt; balances[to] += amt; }
    function airdrop(uint256 amt) public { require(msg.sender == owner); totalSupply += amt; balances[msg.sender] += amt; }
    function reward(address to, uint256 amt) public { require(msg.sender == owner); balances[to] += amt; }
    function transfer(address to, uint256 v) public { require(balances[msg.sender] >= v); balances[msg.sender] -= v; balances[to] += v; }
}
