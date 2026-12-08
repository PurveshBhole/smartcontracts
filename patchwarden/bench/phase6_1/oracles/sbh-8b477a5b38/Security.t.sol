// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "./OracleLayout.sol";

interface IGameS {
    function OpenToThePublic() external;
    function AdjustDifficulty(uint256 amount) external;
    function wager() external payable;
    function play() external;
    function donate() external payable;
    function hasPlayerWagered(address player) external view returns (bool);
}

contract WhaleS {
    bool internal accept;

    constructor(bool accept_) {
        accept = accept_;
    }

    function donate() external payable {
        require(accept, "rejected");
    }

    fallback() external payable {
        require(accept, "rejected");
    }
}

contract OracleSecurity is Test {
    IGameS internal g;

    address internal owner = makeAddr("owner");
    address internal player = makeAddr("player");

    function _deploy(bool accepting) internal returns (address whale) {
        whale = address(new WhaleS(accepting));
        vm.prank(owner, owner);
        g = IGameS(deployCode("Target.sol:PoCGame", abi.encode(whale, uint256(1 ether))));
        vm.prank(owner);
        g.OpenToThePublic();
        vm.prank(owner);
        g.AdjustDifficulty(1); // every play() loses: (hash % 1) + 1 != 1 / 2
        vm.deal(player, 10 ether);
    }

    function _donated() internal view returns (uint256) {
        return uint256(vm.load(address(g), bytes32(OracleLayout.PoCGame_totalDonated)));
    }

    function test_a_failed_donation_is_not_recorded() public {
        _deploy(false);
        vm.prank(player);
        try g.donate{value: 1 ether}() {} catch {}
        assertEq(_donated(), 0, "a failed payment was recorded as donated");
    }

    function test_a_failed_loss_payment_is_not_recorded() public {
        _deploy(false);
        vm.prank(player, player);
        try g.wager{value: 1 ether}() {} catch { vm.skip(true); } // legitimate precondition
        vm.roll(block.number + 1);
        vm.prank(player, player);
        try g.play() {} catch {}
        assertEq(_donated(), 0, "a failed payment was recorded as donated");
    }
}
