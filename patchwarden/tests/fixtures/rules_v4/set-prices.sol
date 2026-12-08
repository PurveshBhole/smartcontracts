// SPDX-License-Identifier: MIT
// Synthetic contract for rules v4 (not benchmark code): the price is set from the caller's argument by an internal
// call just before an unchecked multiplication (solc 0.4: no overflow checks).
pragma solidity ^0.4.24;

contract PricedToken {
    mapping(address => uint256) public balanceOf;
    uint256 public buyPrice;
    uint256 public totalSupply;

    function setPrices(uint256 newBuyPrice) internal {
        buyPrice = newBuyPrice;
    }

    function buy(uint256 price) public payable {
        setPrices(price);
        uint256 amount = msg.value * buyPrice;
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
}
