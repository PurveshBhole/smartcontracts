pragma solidity ^0.4.24;
// rules v3 development fixture (synthetic): an unchecked price multiplication (U4 no_overflow_expr)
contract PriceToken {
    mapping(address => uint256) public balances;
    uint256 public buyPrice;
    address public owner;
    constructor() public { owner = msg.sender; buyPrice = 2; }
    function setPrice(uint256 p) public { require(msg.sender == owner); buyPrice = p; }
    function buy() public payable {
        uint256 amount = msg.value * buyPrice;
        balances[msg.sender] += amount;
    }
}
