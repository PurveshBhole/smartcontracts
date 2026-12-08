// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden Phase 2 controlled example (authored fixture, not a dataset contract).
 * Family: single-use operation. Variant: VULNERABLE.
 * Intended requirement: each address may claim its airdrop points at most once.
 * Seeded defect: claim() records the claim but never checks it, so it can be repeated.
 */
contract Airdrop {
    mapping(address => bool) public claimed;
    mapping(address => uint256) public points;

    function claim() external {
        claimed[msg.sender] = true;
        points[msg.sender] += 100;
    }
}
