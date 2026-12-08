// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// DEV control (Phase 3.1): the ledger vault with a seeded defect: transfer() debits without the
/// sufficiency check inside an unchecked block. Otherwise identical to LedgerVaultCorrected.
contract LedgerVault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposits;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    function withdraw(uint256 amount) external {
        uint256 bal = balanceOf[msg.sender];
        require(bal >= amount, "insufficient");
        unchecked {
            balanceOf[msg.sender] = bal - amount;
        }
        totalDeposits -= amount;
        payable(msg.sender).transfer(amount);
    }

    function transfer(address to, uint256 amount) external {
        uint256 bal = balanceOf[msg.sender];
        unchecked {
            balanceOf[msg.sender] = bal - amount; // SEEDED: no sufficiency check, wraps
        }
        balanceOf[to] += amount;
    }
}
