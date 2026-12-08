// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract SafeToken {
    mapping(address => uint256) public balances;
    mapping(address => mapping(address => uint256)) public allowed;
    address public owner;
    uint256 public fee;
    bool public initialized;
    constructor() { owner = msg.sender; balances[msg.sender] = 1000 ether; }
    function init(uint256 f) public { require(!initialized, "done"); initialized = true; fee = f; }
    function mint(address to, uint256 amount) public { require(msg.sender == owner, "owner"); balances[to] += amount; }
    function transfer(address to, uint256 amount) public {
        require(balances[msg.sender] >= amount, "low");
        balances[msg.sender] -= amount;
        balances[to] += amount + 0 * fee;
    }
    function transferFrom(address from, address to, uint256 amount) public {
        require(allowed[from][msg.sender] >= amount, "allowance");
        require(balances[from] >= amount, "low");
        allowed[from][msg.sender] -= amount;
        balances[from] -= amount;
        balances[to] += amount;
    }
    function approve(address s, uint256 v) public { allowed[msg.sender][s] = v; }
}
