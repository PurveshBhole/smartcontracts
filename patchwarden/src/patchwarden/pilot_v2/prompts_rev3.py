"""Prompts of the exploratory ``patchwarden_v2_rev3`` arm (revision 3), fixed before its run and recorded in
bench/pilot_v2/protocol_addendum_rev3.json.

Revision 3 changes only the property-drafting step and the feedback; every other text is reused from
``prompts.py`` (system message, rules, candidate and fresh-attack prompts, fix-pattern hints):

* the model completes a category template with safe conventions instead of writing the test file from scratch;
* feedback on a test that reverts carries Foundry's decoded call trace;
* an attack test that aborts when the reported function reverts (as a correct fix may make it do) is rejected.
"""

from __future__ import annotations

import hashlib
import json

from patchwarden.pilot_v2 import prompts as P

PROPERTY = """{report}

{contract}

Write an executable property for this vulnerability as a Foundry test file, by completing the template below. It is compiled separately with Solidity 0.8, so it must not import {file_name}.

Requirements:
- Keep the template's structure, helpers and conventions, and replace every TODO.
- Declare in ITarget only functions the contract really has, with their exact parameter types (a public state variable is a getter function; a private or internal one has no getter). Deploy the contract in setUp() with deployCode("{file_name}:<ContractName>"). Constructor arguments go in deployCode("{file_name}:<ContractName>", abi.encode(...)), Ether sent at deployment in deployCode("{file_name}:<ContractName>", abi.encode(...), <wei>) or deployCode("{file_name}:<ContractName>", <wei>).
- test_legit_*: legitimate use (by `user`, or by `deployer` for owner functions) that works on the current contract and must keep working on a correct fix. It passes on the current contract.
- test_attack_*: performs the attack the report describes, sending every attack step through attackCall (or through low-level calls inside helper contracts), then checks with forge-std assertions the safety condition that a correct fix guarantees. It must fail on the current contract because that assertion fails, and pass on a correctly fixed contract, also when the fix makes the attack steps revert.
- Accounts are makeAddr(...) addresses or deployed helper contracts, never literal small addresses such as address(0x1): those are precompiled contracts, and sending Ether to them fails. Test functions take no parameters (no fuzzing). Do not use vm.ffi, forks, RPC URLs, environment variables or files.

Template ({category}):
```solidity
{template}
```

Reply with the complete test file in one ```solidity code block, and nothing after it."""

TEMPLATE = """// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "forge-std/Test.sol";

// TODO: only the functions of the contract that the tests call, with their exact parameter types.
interface ITarget {
}
@@HELPERS@@
contract PropertyTest is Test {
    ITarget internal target;
    address internal deployer = makeAddr("deployer");
    address internal user = makeAddr("user");
    address internal attacker = makeAddr("attacker");

    function setUp() public {
        vm.deal(deployer, 100 ether);
        vm.prank(deployer);
        target = ITarget(deployCode("@@FILE@@:TODO_ContractName")); // TODO: constructor arguments or Ether if needed
        // TODO: state the tests need (for example deposits by other users), if any
    }

    /// Sends one attack step from `from`; returns false instead of reverting when a fix rejects it.
    function attackCall(address from, uint256 value, bytes memory data) internal returns (bool ok) {
        vm.deal(from, from.balance + value);
        vm.prank(from);
        (ok, ) = address(target).call{value: value}(data);
    }

    function test_legit_TODO() public {
        // TODO: intended use by `user` (or `deployer`), with assertions on the expected result
    }

    function test_attack_TODO() public {
        // TODO: @@ATTACK@@
        // TODO: assert the safety condition: @@SAFETY@@
    }
}"""

HELPERS = {
    "reentrancy": """
/// Re-enters the target from receive(). All its calls are low-level, so a fix that rejects the re-entry does not
/// abort the test.
contract Attacker {
    address internal target;
    bytes internal reenterData;
    uint256 internal reentries;
    uint256 public received;

    constructor(address t) {
        target = t;
    }

    function send(uint256 value, bytes memory data) external returns (bool ok) {
        (ok, ) = target.call{value: value}(data);
    }

    function setReenter(bytes memory data) external {
        reenterData = data;
    }

    receive() external payable {
        received += msg.value;
        if (reentries < 5 && reenterData.length > 0) {
            reentries++;
            (bool ok, ) = target.call(reenterData);
            ok;
        }
    }
}
""",
    "unchecked_low_level_calls": """
/// A recipient whose every call or Ether transfer fails: makes the contract's low-level call fail.
contract Rejecter {
    receive() external payable {
        revert("rejected");
    }

    fallback() external payable {
        revert("rejected");
    }
}
""",
}

ATTACK = {
    "reentrancy": "Attacker a = new Attacker(address(target)); vm.deal(address(a), <amount>); a deposits with "
                  "a.send(...), a.setReenter(<the withdrawal call>), then a.send(0, <the withdrawal call>)",
    "access_control": "attack steps by `attacker` (never the deployer) via attackCall(attacker, value, "
                      "abi.encodeWithSignature(\"name(type1,type2)\", arg1, arg2))",
    "arithmetic": "attack steps via attackCall(attacker, value, abi.encodeWithSignature(\"name(type1)\", arg)) with "
                  "values that make the reported operation overflow or underflow",
    "unchecked_low_level_calls": "make the contract's low-level call fail (for example a Rejecter as the recipient, "
                                 "or as the caller with vm.prank(address(rejecter)) inside attackCall), and send the "
                                 "steps via attackCall",
}

SAFETY = {
    "reentrancy": "the attacker must not receive more than it deposited, and other users' deposits stay in the "
                  "contract",
    "access_control": "the attacker gains no privileged effect: owner or admin state, other users' balances and the "
                      "contract's Ether stay as they were",
    "arithmetic": "no wrap-around: stored amounts equal the mathematically correct values, or the overflowing step "
                  "was rejected and the state is unchanged",
    "unchecked_low_level_calls": "after the failed low-level call the contract does not behave as if it succeeded: "
                                 "balances, counters and other state stay consistent with the failure (or the whole "
                                 "transaction reverts)",
}

REVERT_INTOLERANT = ("- {name} aborts with a revert when the reported function is made to revert, as a correct fix "
                     "may make it do, so it would fail on a correct fix. Send every attack step through attackCall "
                     "(or low-level calls inside helper contracts) so that the test reaches its assertion. Its call "
                     "trace in that situation:\n{trace}")

TRACE = "  Call trace of {name} on the current contract (Foundry):\n{trace}"


def template(category: str, file_name: str, overflow_note: bool = False) -> str:
    """The category's test skeleton. Categories outside the pilot's four take their texts from categories_extra;
    ``overflow_note`` (revision 4) adds the unchecked-arithmetic reminder inside the attack test."""
    from patchwarden.pilot_v2 import categories_extra as X
    helpers = {**X.HELPERS, **HELPERS}
    attack = {**X.ATTACK, **ATTACK}
    safety = {**X.SAFETY, **SAFETY}
    out = (TEMPLATE.replace("@@HELPERS@@", helpers.get(category, "")).replace("@@FILE@@", file_name)
           .replace("@@ATTACK@@", attack.get(category, "attack steps via attackCall(attacker, value, data)"))
           .replace("@@SAFETY@@", safety.get(category, "the safety condition the report implies")))
    if overflow_note:
        from patchwarden.pilot_v2.prompts_rev4 import TEMPLATE_UNCHECKED_NOTE
        out = out.replace("        // TODO: assert the safety condition:",
                          TEMPLATE_UNCHECKED_NOTE + "\n        // TODO: assert the safety condition:", 1)
    return out


def safety_text(category: str) -> str:
    from patchwarden.pilot_v2 import categories_extra as X
    return {**X.SAFETY, **SAFETY}.get(category, "the safety condition the report implies")


def fingerprint() -> str:
    """sha256 over revision 3's texts and the reused prompts.py texts (recorded before the rev3 run)."""
    texts = {k: v for k, v in globals().items() if k.isupper() and isinstance(v, (str, dict))}
    return hashlib.sha256(json.dumps({"rev3": texts, "base": P.fingerprint()}, sort_keys=True).encode()).hexdigest()
