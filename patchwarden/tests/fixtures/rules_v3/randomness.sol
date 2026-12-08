// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
// rules v3 development fixture (synthetic): block data decides a payout (static tier)
contract Coin {
    uint256 public wins;
    function play() public payable {
        require(msg.value == 1 ether);
        if (uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % 2 == 0) {
            wins += 1;
            payable(msg.sender).transfer(2 ether);
        }
    }
    receive() external payable {}
}
