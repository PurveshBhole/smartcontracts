// SPDX-License-Identifier: MIT
// patchwarden TEST FIXTURE: every SlithIR write/guard pattern analysis/effects.py must summarise.
pragma solidity 0.8.28;
contract Probe {
    enum State { Created, Funded, Released }
    State public state;
    address public owner;
    bool public paused;
    uint256 public fee;
    mapping(address => uint256) public balances;
    mapping(address => bool) public claimed;
    mapping(address => mapping(address => uint256)) public allowance;
    constructor() { owner = msg.sender; }
    function fund() external payable { require(state == State.Created, "s"); balances[msg.sender] += msg.value; state = State.Funded; }
    function release() external { require(state == State.Funded); state = State.Released; }
    function claim() external { require(!claimed[msg.sender]); claimed[msg.sender] = true; balances[msg.sender] += 1; }
    function setFee(uint256 f) external { require(msg.sender == owner); fee = f; }
    function toggle() external { paused = !paused; }
    function withdraw(uint256 amt) external { require(balances[msg.sender] >= amt); balances[msg.sender] -= amt; payable(msg.sender).transfer(amt); }
    function burnFrom(address who, uint256 amt) external { require(allowance[who][msg.sender] >= amt); allowance[who][msg.sender] -= amt; balances[who] -= amt; }
    function resetFee() external { delete fee; }
}
