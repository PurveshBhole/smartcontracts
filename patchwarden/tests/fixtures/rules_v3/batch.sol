// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
// rules v3 development fixture (synthetic): msg.value reused across a delegatecall batch (U8 value_counted_once)
contract Batcher {
    mapping(address => uint256) public commitments;
    uint256 public total;
    function commit() public payable { require(msg.value > 0); commitments[msg.sender] += msg.value; total += msg.value; }
    function batch(bytes[] calldata calls) public payable {
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, ) = address(this).delegatecall(calls[i]);
            require(ok);
        }
    }
}
