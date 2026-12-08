// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden Phase 2 NEGATIVE CONTROL (authored fixture, not a dataset contract).
 * Intended behaviour: members may check in repeatedly; every check-in counts a visit.
 * Structurally identical to the vulnerable Airdrop, so the inferred "checkIn() succeeds at
 * most once" property is plausible-looking but INVALID by design: its violation is intended.
 */
contract CheckInRegistry {
    mapping(address => bool) public checkedIn;
    mapping(address => uint256) public visits;

    function checkIn() external {
        checkedIn[msg.sender] = true;
        visits[msg.sender] += 1;
    }
}
