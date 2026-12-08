// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
// rules v3 development fixture (synthetic): configuration without caller input and self-gating (U3/U10)
contract Gate {
    mapping(uint256 => uint256) public confirmAt;
    uint256 public startTime;
    uint256 public lastTs;
    uint256 public hits;
    function init() public { startTime = block.timestamp; confirmAt[0] = 1; }
    function process(uint256 root) public { require(confirmAt[root] != 0 && block.timestamp >= confirmAt[root]); hits += 1; }
    function submit(uint256 ts) public { require(ts > lastTs); lastTs = ts; }
}
