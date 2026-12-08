// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
// rules v3 development fixture (synthetic): allowance read with swapped keys; no deployed state holds a balance
// (tier 2: symbolic storage)
contract Swapped {
    mapping(address => uint256) public balances;
    mapping(address => mapping(address => uint256)) public allowed;
    function transfer(address to, uint256 v) public { require(balances[msg.sender] >= v); balances[msg.sender] -= v; balances[to] += v; }
    function approve(address s, uint256 v) public { allowed[msg.sender][s] = v; }
    function transferFrom(address from, address to, uint256 v) public {
        require(allowed[msg.sender][from] >= v);
        require(balances[from] >= v);
        allowed[msg.sender][from] -= v;
        balances[from] -= v;
        balances[to] += v;
    }
}
