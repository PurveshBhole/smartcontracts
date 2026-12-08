pragma solidity ^0.4.24;
contract Points {
    mapping(address => uint256) public points;
    address public master;
    constructor() public { master = msg.sender; }
    function grant(address who, uint256 v) public { require(msg.sender == master); points[who] += v; }
    function send(address to, uint256 v) public {
        require(points[msg.sender] >= v);
        points[msg.sender] -= v;
        points[to] += v;
    }
}
