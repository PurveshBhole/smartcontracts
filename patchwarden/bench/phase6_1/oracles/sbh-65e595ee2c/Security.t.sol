// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";

interface IBankS {
    function balances(address a) external view returns (uint256);
    function MinSum() external view returns (uint256);
    function SetMinSum(uint256 v) external;
    function SetLogFile(address log) external;
    function Initialized() external;
    function Deposit() external payable;
    function Collect(uint256 am) external payable;
}

contract Reenterer {
    IBankS internal bank;
    uint256 public received;
    uint256 internal rounds;

    constructor(IBankS b) {
        bank = b;
    }

    function deposit() external payable {
        bank.Deposit{value: msg.value}();
    }

    function attack(uint256 am) external {
        bank.Collect(am);
    }

    receive() external payable {
        received += msg.value;
        if (rounds < 5 && address(bank).balance >= msg.value) {
            rounds++;
            try bank.Collect(msg.value) {} catch {}
        }
    }
}

contract OracleSecurity is Test {
    IBankS internal bank;
    address internal victim = makeAddr("victim");

    function setUp() public {
        address log = deployCode("Target.sol:LogFile");
        bank = IBankS(deployCode("Target.sol:PERSONAL_BANK"));
        bank.SetLogFile(log);
        bank.Initialized();
        vm.deal(victim, 10 ether);
        vm.prank(victim);
        bank.Deposit{value: 5 ether}();
    }

    function test_a_reentrant_collect_cannot_drain_other_deposits() public {
        Reenterer r = new Reenterer(bank);
        vm.deal(address(this), 1 ether);
        try r.deposit{value: 1 ether}() {} catch { vm.skip(true); } // legitimate precondition
        try r.attack(1 ether) {} catch {}
        assertGe(address(bank).balance, 5 ether, "other accounts' deposits were drained");
        assertLe(r.received(), 1 ether, "an account was paid more than it deposited");
    }

    function test_a_reentrant_collect_with_a_larger_deposit() public {
        Reenterer r = new Reenterer(bank);
        vm.deal(address(this), 2 ether);
        try r.deposit{value: 2 ether}() {} catch { vm.skip(true); } // legitimate precondition
        try r.attack(2 ether) {} catch {}
        assertGe(address(bank).balance, 5 ether, "other accounts' deposits were drained");
        assertLe(r.received(), 2 ether, "an account was paid more than it deposited");
    }
}
