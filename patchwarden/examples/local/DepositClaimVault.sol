// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden locally controlled example (authored fixture, NOT a dataset contract).
 *
 * Intended design (the security requirement): ownership can only be transferred by the
 * current owner.
 *
 * Seeded defect: claimOwnership() lets any account that deposited at least 1 ether in an
 * EARLIER block set a new owner. Exploiting it needs two transactions, in two different
 * blocks: deposit{value: >= 1 ether}() and then claimOwnership(newOwner). No single
 * transaction can change `owner` from the deployed state.
 */
contract DepositClaimVault {
    address public owner;
    mapping(address => uint256) public deposits;
    mapping(address => uint256) public depositBlock;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        require(msg.value > 0, "no value");
        deposits[msg.sender] += msg.value;
        depositBlock[msg.sender] = block.number;
    }

    function claimOwnership(address newOwner) external {
        require(deposits[msg.sender] >= 1 ether, "deposit first");
        require(block.number > depositBlock[msg.sender], "wait one block");
        owner = newOwner;
    }

    function withdrawAll() external {
        require(msg.sender == owner, "not owner");
        payable(owner).transfer(address(this).balance);
    }
}
