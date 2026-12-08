pragma solidity ^0.4.24;
// rules v3 development fixture (synthetic): anyone may trigger a payout TO THE OWNER (not a theft; U9 fix)
contract Tips {
    address public owner;
    mapping(address => uint256) public tips;
    constructor() public { owner = msg.sender; }
    function tip() public payable { tips[msg.sender] += msg.value; }
    function withdraw() public { owner.transfer(address(this).balance); }
}
