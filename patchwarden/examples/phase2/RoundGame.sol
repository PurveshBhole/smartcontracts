// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden Phase 2 NEGATIVE CONTROL (authored fixture, not a dataset contract).
 * Intended behaviour: anyone may restart the game at any time (a new round), so Closed is NOT
 * a terminal stage and Closed -> Betting is a valid transition. Inferred state-machine
 * properties (terminal Closed, transitions only Betting -> Closed) are plausible-looking but
 * INVALID by design.
 */
contract RoundGame {
    enum Phase { Betting, Closed }

    Phase public phase;
    uint256 public round;

    function close() external {
        require(phase == Phase.Betting, "not betting");
        phase = Phase.Closed;
    }

    function restart() external {
        phase = Phase.Betting;
        round += 1;
    }
}
