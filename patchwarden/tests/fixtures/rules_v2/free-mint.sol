// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract FreeMintToken {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    address public owner;
    uint256 public rate;
    constructor() { owner = msg.sender; balances[msg.sender] = 1000 ether; totalSupply = 1000 ether; rate = 2; }
    function mint(address to, uint256 amount) public { balances[to] += amount; totalSupply += amount; }
    function transfer(address to, uint256 amount) public {
        require(balances[msg.sender] >= amount, "low");
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }
    function setRate(uint256 r) public { rate = r; }
    function buy() public payable { balances[msg.sender] += msg.value * rate; }
    function setOwner(address o) public { require(msg.sender == owner, "owner"); owner = o; }
}
