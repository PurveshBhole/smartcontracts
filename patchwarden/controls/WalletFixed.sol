/*
 * patchwarden benign control (authored test fixture, NOT a dataset contract).
 * Derived from sb-heists smartbugs-curated/0.4.x/contracts/dataset/access_control/wallet_04_confused_sign.sol
 * Change: withdraw() checks amount <= balances[msg.sender] (correct comparison direction).
 */
pragma solidity ^0.4.24;

contract WalletFixed {
    address creator;

    mapping(address => uint256) balances;

    constructor() public {
        creator = msg.sender;
    }

    function deposit() public payable {
        assert(balances[msg.sender] + msg.value > balances[msg.sender]);
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) public {
        require(amount <= balances[msg.sender]);
        msg.sender.transfer(amount);
        balances[msg.sender] -= amount;
    }

    function migrateTo(address to) public {
        require(creator == msg.sender);
        to.transfer(this.balance);
    }
}
