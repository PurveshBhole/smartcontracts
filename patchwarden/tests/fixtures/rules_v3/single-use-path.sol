// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
// rules v3 development fixture (synthetic): a "done" marker set on one path only; repeating the call on the other
// path is legitimate (single_use false-alarm fix), and a reservoir paid out to a ledger (supply direction -1)
contract Claim {
    bool public done;
    mapping(address => uint256) public got;
    uint256 public pool;
    function fund(uint256 n) public { pool += n; }
    function finish() public {
        require(!done);
        if (pool > 0) { done = true; pool -= 1; got[msg.sender] += 1; }
    }
}
