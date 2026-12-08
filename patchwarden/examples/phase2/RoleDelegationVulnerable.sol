// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// DEV control (Phase 3.1): role delegation with a seeded defect: grantOperator lacks the admin check.
/// Otherwise identical to RoleDelegationCorrected.
contract RoleDelegation {
    address public owner;
    mapping(address => bool) public isAdmin;
    mapping(address => bool) public isOperator;
    uint256 public actions;

    constructor() {
        owner = msg.sender;
        isAdmin[msg.sender] = true;
    }

    function setAdmin(address account, bool enabled) external {
        require(msg.sender == owner, "not owner");
        isAdmin[account] = enabled;
    }

    function grantOperator(address account) external { // SEEDED: missing admin check
        isOperator[account] = true;
    }

    function revokeOperator(address account) external {
        require(isAdmin[msg.sender], "not admin");
        isOperator[account] = false;
    }

    function renounceOperator() external {
        isOperator[msg.sender] = false;
    }

    function act() external {
        require(isOperator[msg.sender], "not operator");
        actions += 1;
    }
}
