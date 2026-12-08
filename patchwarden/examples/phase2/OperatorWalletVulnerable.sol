// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * patchwarden Phase 2.1 controlled example (authored fixture, not a dataset contract).
 * Family: accounting / authorized cross-account effects. Variant: VULNERABLE.
 * Intended requirement: an account's balance can only be spent by the account itself or by the
 * operator that account designated (withdrawFrom by the operator is intended behaviour).
 * Seeded defect: withdrawFrom() checks the operator the CALLER designated, so any account can
 * name itself operator of a victim (setOperator(victim)) and then drain the victim.
 */
contract OperatorWallet {
    mapping(address => uint256) public balances;
    mapping(address => address) public operatorOf;

    function deposit() external payable {
        require(msg.value > 0, "no value");
        balances[msg.sender] += msg.value;
    }

    function setOperator(address op) external {
        operatorOf[msg.sender] = op;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }

    function withdrawFrom(address account, uint256 amount) external {
        require(operatorOf[msg.sender] == account, "not operator");
        require(balances[account] >= amount, "insufficient");
        balances[account] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
