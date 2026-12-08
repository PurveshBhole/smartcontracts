// SPDX-License-Identifier: MIT
// Synthetic contract for rules v5 (not benchmark code), negative control: the patterns of the other v5 fixtures,
// each guarded (require before the debit, the decrement and the subtraction; a SafeMath-style library debit).
pragma solidity ^0.4.24;

library SafeSub {
    function sub(uint256 a, uint256 b) internal pure returns (uint256) {
        assert(b <= a);
        return a - b;
    }
}

contract GuardedShop {
    using SafeSub for uint256;

    uint256 public fee = 100;
    uint256 public remaining = 10;
    mapping(address => uint256) public balances;
    mapping(address => uint256) public held;
    mapping(address => uint256) public credit;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        msg.sender.transfer(amount);
    }

    function take() public {
        require(remaining > 0);
        remaining -= 1;
        held[msg.sender] += 1;
    }

    function buy() public payable {
        require(msg.value >= fee);
        uint256 net = msg.value - fee;
        credit[msg.sender] = net;
    }

    function spend(uint256 amount) public {
        balances[msg.sender] = balances[msg.sender].sub(amount);
    }
}
