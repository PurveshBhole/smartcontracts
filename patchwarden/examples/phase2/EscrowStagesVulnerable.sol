// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// DEV control (Phase 3.1): the staged escrow with a seeded defect: refund() does not check the
/// stage, so a terminal state can be left. Otherwise identical to EscrowStagesCorrected.
contract EscrowStages {
    enum Stage { Created, Funded, Released, Refunded }

    Stage public stage;
    address public buyer;
    address public seller;
    address public arbiter;
    uint256 public amount;

    constructor(address seller_, address arbiter_) {
        buyer = msg.sender;
        seller = seller_;
        arbiter = arbiter_;
    }

    function fund() external payable {
        require(stage == Stage.Created, "stage");
        require(msg.sender == buyer, "buyer");
        require(msg.value > 0, "value");
        amount = msg.value;
        stage = Stage.Funded;
    }

    function release() external {
        require(stage == Stage.Funded, "stage");
        require(msg.sender == buyer || msg.sender == arbiter, "auth");
        stage = Stage.Released;
        payable(seller).transfer(amount);
    }

    function refund() external { // SEEDED: missing stage check
        require(msg.sender == seller || msg.sender == arbiter, "auth");
        stage = Stage.Refunded;
        payable(buyer).transfer(amount);
    }
}
