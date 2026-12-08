pragma solidity ^0.4.24;
contract LooseAllowanceToken {
    mapping(address => uint256) public balances;
    mapping(address => mapping(address => uint256)) public allowed;
    constructor() public { balances[msg.sender] = 1000000; }
    function transfer(address to, uint256 v) public returns (bool) {
        require(balances[msg.sender] >= v);
        balances[msg.sender] -= v;
        balances[to] += v;
        return true;
    }
    function transferFrom(address from, address to, uint256 v) public returns (bool) {
        uint256 a = allowed[from][msg.sender];
        bool ok = a <= v;
        if (ok && balances[from] >= v) {
            balances[from] -= v;
            balances[to] += v;
            return true;
        }
        return false;
    }
    function approve(address s, uint256 v) public returns (bool) { allowed[msg.sender][s] = v; return true; }
}
