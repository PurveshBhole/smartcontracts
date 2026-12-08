// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
// rules v3 development fixture (synthetic): a constructor that calls contracts at hard-coded addresses
// (environment stubs) and an unprotected burn of any account's balance
interface IRouter { function factory() external view returns (address); function WETH() external view returns (address); }
interface IFactory { function createPair(address a, address b) external returns (address); }
contract RouterToken {
    mapping(address => uint256) public balances;
    address public pair;
    IRouter public constant router = IRouter(0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D);
    constructor() {
        pair = IFactory(router.factory()).createPair(address(this), router.WETH());
        balances[msg.sender] = 1000000;
    }
    function transfer(address to, uint256 v) public { require(balances[msg.sender] >= v); balances[msg.sender] -= v; balances[to] += v; }
    function burn(address account, uint256 v) public { require(balances[account] >= v); balances[account] -= v; }
}
