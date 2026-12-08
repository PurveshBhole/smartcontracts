// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// DEV control (Phase 3.1): a three-party escrow with a staged state machine. The buyer funds once;
/// the buyer or arbiter releases to the seller, or the seller or arbiter refunds the buyer; Released
/// and Refunded are terminal.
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

    function refund() external {
        require(stage == Stage.Funded, "stage");
        require(msg.sender == seller || msg.sender == arbiter, "auth");
        stage = Stage.Refunded;
        payable(buyer).transfer(amount);
    }
}
