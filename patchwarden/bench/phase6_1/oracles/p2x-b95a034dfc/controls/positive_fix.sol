
pragma solidity 0.8.28;







contract SharedWallet {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        require(msg.value > 0, "no value");
        balances[msg.sender] += msg.value;
    }

    receive() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }

    function withdrawFor(address account, uint256 amount) external {
        require(msg.sender == account, "not account");
        require(balances[account] >= amount, "insufficient");
        balances[account] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
