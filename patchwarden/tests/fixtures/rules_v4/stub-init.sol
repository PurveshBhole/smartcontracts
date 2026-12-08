// SPDX-License-Identifier: MIT
// Synthetic contract for rules v4 (not benchmark code): init can be called again by anyone and reads the token it is
// given, so a re-initialisation needs a token argument that answers decimals(). v3's environment stub kept a created
// instance at an address of its own, which a symbolic witness could pass and the concrete replay did not have.
pragma solidity 0.8.28;

interface IERC20Meta {
    function decimals() external view returns (uint8);
}

contract Pool {
    address public maintainer;
    address public baseToken;
    uint256 public lpFeeRate;
    uint8 public baseDecimals;

    constructor() {
        maintainer = msg.sender;
        lpFeeRate = 3;
    }

    function init(address newMaintainer, address base, uint256 fee) external {
        require(fee <= 100, "fee");
        baseDecimals = IERC20Meta(base).decimals();
        baseToken = base;
        maintainer = newMaintainer;
        lpFeeRate = fee;
    }

    function setFee(uint256 fee) external {
        require(msg.sender == maintainer, "maintainer");
        lpFeeRate = fee;
    }
}
