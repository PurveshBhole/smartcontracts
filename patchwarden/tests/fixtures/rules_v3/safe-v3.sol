// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
// rules v3 development fixture (synthetic): the v3 patterns written correctly; v3 must confirm nothing here
contract SafeV3 {
    struct Rec { uint256 amount; address owner; }
    mapping(uint256 => Rec) public recs;
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    uint256 public cap;
    uint256 public buyPrice;
    address public owner;
    bool public initialized;
    uint256 public startTime;
    constructor() { owner = msg.sender; cap = 1000000; buyPrice = 2; }
    function init() public { require(msg.sender == owner); require(!initialized); initialized = true; startTime = block.timestamp; }
    function setPrice(uint256 p) public { require(msg.sender == owner); require(p <= 1000); buyPrice = p; }
    function buy() public payable { uint256 amount = msg.value * buyPrice; require(totalSupply + amount <= cap); totalSupply += amount; balances[msg.sender] += amount; }
    function create(uint256 id, uint256 amount) public { require(recs[id].owner == address(0)); recs[id] = Rec(amount, msg.sender); }
    function update(uint256 id, uint256 amount) public { require(recs[id].owner == msg.sender); recs[id].amount = amount; }
    function transfer(address to, uint256 v) public { require(balances[msg.sender] >= v); balances[msg.sender] -= v; balances[to] += v; }
    function withdraw() public { require(startTime > 0); payable(owner).transfer(address(this).balance); }
}
