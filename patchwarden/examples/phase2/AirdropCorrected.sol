// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden Phase 2 controlled example (authored fixture, not a dataset contract).
 * Family: single-use operation. Variant: CORRECTED (claim checks the marker).
 * Intended requirement: each address may claim its airdrop points at most once.
 */
contract Airdrop {
    mapping(address => bool) public claimed;
    mapping(address => uint256) public points;

    function claim() external {
        require(!claimed[msg.sender], "already claimed");
        claimed[msg.sender] = true;
        points[msg.sender] += 100;
    }
}
