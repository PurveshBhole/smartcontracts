// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden TEST FIXTURE (Phase 2.1, refinement audit). f() and g() are each reachable after
 * open(), but no sequence containing both can complete: after f() the phase is 2 and g()
 * requires 1 (and vice versa). Per-function reachability therefore does not imply that the
 * sequence [open, f, g] (or [f, g]) is reachable.
 */
contract PairGate {
    uint8 public phase;
    uint256 public counter;

    function open() external {
        require(phase == 0, "not closed");
        phase = 1;
    }

    function f() external {
        require(phase == 1, "not open");
        phase = 2;
        counter += 1;
    }

    function g() external {
        require(phase == 1, "not open");
        phase = 3;
        counter += 1;
    }
}
