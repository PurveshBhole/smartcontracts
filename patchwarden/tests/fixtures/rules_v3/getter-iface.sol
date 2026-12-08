// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
// rules v3 development fixture (synthetic): an interface function implemented by a public state variable (the
// contract is deployable) and a free credit
interface IPair { function factory() external view returns (address); function swap(uint256 a) external; }
contract Pair is IPair {
    address public override factory;
    mapping(address => uint256) public balances;
    constructor() { factory = msg.sender; }
    function swap(uint256 a) external override { balances[msg.sender] += a; }
}
