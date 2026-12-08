// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
// rules v3 development fixture (synthetic): records overwritten by other accounts (U7 record_integrity)
contract Records {
    struct Rec { uint256 amount; address owner; }
    mapping(uint256 => Rec) public recs;
    function create(uint256 id, uint256 amount) public { require(recs[id].owner == address(0)); recs[id] = Rec(amount, msg.sender); }
    function update(uint256 id, uint256 amount) public { recs[id].amount = amount; }
    function safeUpdate(uint256 id, uint256 amount) public { require(recs[id].owner == msg.sender); recs[id].amount = amount; }
}
