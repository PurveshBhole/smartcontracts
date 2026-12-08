// SPDX-License-Identifier: MIT
// Synthetic contract for the v4 model-proposed-properties arm (not benchmark code): balances are read through view
// functions (shares are private and scaled by an immutable), and burnFrom lets anyone burn anyone's shares.
pragma solidity 0.8.28;

contract ShareToken {
    mapping(address => uint256) private _shares;
    uint256 private _total;
    uint256 public immutable scale;

    constructor() {
        scale = 3;
        _shares[msg.sender] = 1000;
        _total = 1000;
    }

    function balanceOf(address a) public view returns (uint256) {
        return _shares[a] * scale;
    }

    function totalSupply() external view returns (uint256) {
        return _total * scale;
    }

    function transfer(address to, uint256 amount) external {
        require(_shares[msg.sender] >= amount, "balance");
        _shares[msg.sender] -= amount;
        _shares[to] += amount;
    }

    function burnFrom(address from, uint256 amount) external {
        require(_shares[from] >= amount, "balance");
        _shares[from] -= amount;
        _total -= amount;
    }
}
