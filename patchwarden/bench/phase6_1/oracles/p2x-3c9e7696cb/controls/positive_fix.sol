
pragma solidity 0.8.28;









contract OwnedVault {
    address public owner;
    address public pendingOwner;
    uint256 public feeBps;

    constructor() {
        owner = msg.sender;
    }

    function proposeOwner(address next) external {
        require(msg.sender == owner, "not owner");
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
