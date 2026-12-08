// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "./OracleLayout.sol";

interface IGameP {
    function OpenToThePublic() external;
    function AdjustDifficulty(uint256 amount) external;
    function wager() external payable;
    function play() external;
    function donate() external payable;
    function hasPlayerWagered(address player) external view returns (bool);
}

contract WhaleP {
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

contract OraclePreservation is Test {
    IGameP internal g;

    address internal owner = makeAddr("owner");
    address internal player = makeAddr("player");

    function _deploy(bool accepting) internal returns (address whale) {
        whale = address(new WhaleP(accepting));
        vm.prank(owner, owner);
        g = IGameP(deployCode("Target.sol:PoCGame", abi.encode(whale, uint256(1 ether))));
        vm.prank(owner);
        g.OpenToThePublic();
        vm.prank(owner);
        g.AdjustDifficulty(1); // every play() loses: (hash % 1) + 1 != 1 / 2
        vm.deal(player, 10 ether);
    }

    function _donated() internal view returns (uint256) {
        return uint256(vm.load(address(g), bytes32(OracleLayout.PoCGame_totalDonated)));
    }

    function test_a_donation_reaches_the_whale_and_is_counted() public {
        address whale = _deploy(true);
        vm.prank(player);
        g.donate{value: 1 ether}();
        assertEq(whale.balance, 1 ether);
        assertEq(_donated(), 1 ether);
    }

    function test_a_lost_wager_pays_half_to_the_whale() public {
        address whale = _deploy(true);
        vm.prank(player, player);
        g.wager{value: 1 ether}();
        vm.roll(block.number + 1);
        vm.prank(player, player);
        g.play();
        assertEq(whale.balance, 0.5 ether);
        assertFalse(g.hasPlayerWagered(player));
        assertEq(_donated(), 0.5 ether);
    }

    function test_a_wager_must_equal_the_bet_limit() public {
        _deploy(true);
        vm.prank(player, player);
        vm.expectRevert();
        g.wager{value: 0.5 ether}();
    }

    function test_a_closed_game_rejects_donations() public {
        address whale = address(new WhaleP(true));
        vm.prank(owner, owner);
        g = IGameP(deployCode("Target.sol:PoCGame", abi.encode(whale, uint256(1 ether))));
        vm.deal(player, 1 ether);
        vm.prank(player);
        vm.expectRevert();
        g.donate{value: 1 ether}();
    }
}
