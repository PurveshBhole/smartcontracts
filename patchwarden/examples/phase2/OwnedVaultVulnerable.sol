// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden Phase 2 controlled example (authored fixture, not a dataset contract).
 * Family: access control. Variant: VULNERABLE.
 * Intended requirement: the owner changes only through proposeOwner (by the current owner)
 * followed by acceptOwnership (by the proposed account).
 * Seeded defect: proposeOwner() lacks its owner check, so any account can propose itself and
 * then accept: a two-transaction ownership takeover.
 */
contract OwnedVault {
    address public owner;
    address public pendingOwner;
    uint256 public feeBps;

    constructor() {
        owner = msg.sender;
    }

    function proposeOwner(address next) external {
        pendingOwner = next;
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "not proposed");
        owner = pendingOwner;
        pendingOwner = address(0);
    }

    function setFee(uint256 bps) external {
        require(msg.sender == owner, "not owner");
        require(bps <= 1000, "fee too high");
        feeBps = bps;
    }
}
