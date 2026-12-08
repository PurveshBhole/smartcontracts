
pragma solidity 0.8.28;







contract Airdrop {
    mapping(address => bool) public claimed;
    mapping(address => uint256) public points;

    function claim() external {
        require(!claimed[msg.sender], "claimed");
        claimed[msg.sender] = true;
        points[msg.sender] += 100;
    }
}
