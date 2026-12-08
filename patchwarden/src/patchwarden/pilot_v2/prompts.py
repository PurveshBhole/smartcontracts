"""Every prompt the pilot's model-based arms send, fixed before any model run (their hash is recorded in
bench/pilot_v2/protocol_addendum.json). All arms share the system message, the report, the contract section, the
fix rules and the reply format; only the arm-specific parts differ."""

from __future__ import annotations

import hashlib
import json

SYSTEM = ("You are an expert Solidity smart-contract security engineer. You fix vulnerabilities in contracts "
          "written for Solidity 0.4 and 0.5.")

CONTRACT = "Contract file {file_name}:\n```solidity\n{source}\n```"

RULES = ("Rules for the fix:\n"
         "- Keep the pragma line and the contract names.\n"
         "- Do not rename or remove public or external functions or change their parameters, unless that is the "
         "fix itself.\n"
         "- Make the smallest change that removes the vulnerability; do not rewrite or reformat unrelated code.\n"
         "- Legitimate users must still be able to use the contract as intended.\n"
         "- The fixed file must compile with the compiler its pragma selects among solc 0.4.24, 0.4.25 and 0.5.0.")

REPLY_PATCH = ("Reply with the complete fixed contract file {file_name} in one ```solidity code block, and nothing "
               "after it.")

# ---------------------------------------------------------------- controls
DIRECT = "{report}\n\n{contract}\n\n{rules}\n\n{reply}"

COMPILER_FEEDBACK = ("The fixed file does not compile. {problem}\n\nCorrect it without undoing the security fix. "
                     "{reply}")
NO_CODE = "Your reply did not contain the complete fixed contract in one ```solidity code block."
CUT_OFF = ("Your reply was cut off at the output limit before the complete fixed contract; reply with the "
           "contract only.")
SOLC_ERRORS = "solc {solc} reported:\n```\n{errors}\n```"

# ---------------------------------------------------------------- patchwarden v2: executable property
PROPERTY = """{report}

{contract}

Write an executable property for this vulnerability as a Foundry test file. It is compiled separately with Solidity 0.8, so it must not import {file_name}.

Requirements:
- Start with `// SPDX-License-Identifier: UNLICENSED`, `pragma solidity ^0.8.13;` and `import "forge-std/Test.sol";`, and put the tests in one contract that extends Test.
- Declare an interface with the functions of the contract that you need (a public state variable is a getter function). Deploy the contract in setUp() with `deployCode("{file_name}:<ContractName>")`. Constructor arguments go in `deployCode("{file_name}:<ContractName>", abi.encode(...))`, Ether sent at deployment in `deployCode("{file_name}:<ContractName>", abi.encode(...), <wei>)` or `deployCode("{file_name}:<ContractName>", <wei>)`.
- Write at least one test named test_legit_<what>: legitimate use that must keep working on a correct fix. It passes on the current contract.
- Write at least one test named test_attack_<what>: it performs the attack the report describes, then checks with forge-std assertions (assertTrue, assertEq, assertLe, assertGe, ...) the safety condition that a correct fix guarantees. It must fail on the current contract because that assertion fails (the attack succeeds), not because a call reverts. It must pass on a correctly fixed contract, also when the fix makes the attack revert: make the attack's calls with try/catch or a low-level call and assert on the resulting state.
- Use helper contracts where the attack needs them (for example an attacker contract with a receive() function), and vm.deal, vm.prank and vm.warp for accounts, Ether and time. Test functions take no parameters (no fuzzing).
- Do not use vm.ffi, forks, RPC URLs, environment variables or files.

Reply with the complete test file in one ```solidity code block, and nothing after it."""

PROPERTY_FEEDBACK = """Running your test file against the current contract gave:
{feedback}

Correct the test file so that on the current contract every test_legit_* test passes and every test_attack_* test fails because its assertion fails. Reply with the complete test file in one ```solidity code block, and nothing after it."""

NO_TEST = "Your reply did not contain a complete Foundry test file in one ```solidity code block."

# ---------------------------------------------------------------- patchwarden v2: candidate patches
CANDIDATE = """{report}

{contract}

An executable property for this vulnerability (a Foundry test file, compiled separately with Solidity 0.8). On the current contract its test_attack_* tests fail because the attack succeeds, and its test_legit_* tests pass. A correct fix makes every test_attack_* test pass and keeps every test_legit_* test passing:
```solidity
{property}
```
{extra_tests}
Most suspicious functions:
{suspicious}

Fix approach for this candidate: {hint}

{rules}
{history}
{reply}"""

EXTRA_TESTS = """
These further attack tests broke an earlier fix; a correct fix must make them pass too:
```solidity
{tests}
```
"""

HISTORY = """
Earlier candidate fixes were rejected:
{items}
Write a fix that avoids these problems.
"""

HISTORY_ITEM = """Candidate {label} (approach: {hint}):
```diff
{diff}
```
Rejected: {why}
"""

# ---------------------------------------------------------------- patchwarden v2: fresh attack on the best candidate
REATTACK = """{report}

The contract below was fixed for this vulnerability, and the fix passes these property tests:
```solidity
{property}
```

Fixed contract file {file_name}:
```solidity
{patched}
```

Try to break the fix. Write a NEW attack on the fixed contract that still violates the safety condition of the report, in a different way from the existing test_attack_* tests. Use the same conventions: a Foundry test file with `pragma solidity ^0.8.13;` and `import "forge-std/Test.sol";`, an interface, and `deployCode("{file_name}:<ContractName>")` in setUp(). Name its tests test_attack_reattack_<what>. Each must perform the attack and then assert the safety condition with forge-std assertions, so that it fails when the attack succeeds and passes when the attack is blocked (make the attack's calls with try/catch or a low-level call). Do not use vm.ffi, forks, RPC URLs, environment variables or files.

Reply with the complete test file in one ```solidity code block, and nothing after it."""

# one hint per candidate (k = 3), by category
HINTS = {
    "reentrancy": [
        "checks-effects-interactions: update the contract's state (balances, counters) before the external call",
        "a reentrancy lock: a boolean mutex that rejects nested calls into the vulnerable function(s)",
        "limit the external call: send Ether with transfer() (2300 gas stipend), or record what is owed and let "
        "the user withdraw it in a separate call",
    ],
    "arithmetic": [
        "explicit overflow and underflow checks with require() around the vulnerable arithmetic",
        "SafeMath-style internal functions (add, sub, mul that revert on overflow) used at the vulnerable "
        "operations",
        "validate the inputs (bounds on amounts, prices, durations) before the arithmetic so that the overflow "
        "cannot be reached",
    ],
    "access_control": [
        "an ownership check: require(msg.sender == owner), or an onlyOwner modifier, on the privileged operation",
        "correct the initialization or the constructor so that ownership and privileged state are set once, by "
        "the deployer",
        "correct the faulty condition or bound in the vulnerable statement so that users can act only on what is "
        "theirs",
    ],
    "unchecked_low_level_calls": [
        "check the low-level call's return value and revert with require() when the call fails",
        "use transfer() (which reverts on failure) instead of send() or call() where Ether is sent",
        "update state only after the call is known to have succeeded, and undo or skip the update when it fails",
    ],
}


def fingerprint() -> str:
    """sha256 over every template and hint (recorded before any model run)."""
    texts = {k: v for k, v in globals().items() if k.isupper() and isinstance(v, (str, dict))}
    return hashlib.sha256(json.dumps(texts, sort_keys=True).encode()).hexdigest()


def contract_section(file_name: str, source: str) -> str:
    return CONTRACT.format(file_name=file_name, source=source.rstrip("\n"))


def system() -> dict:
    return {"role": "system", "content": SYSTEM}


def user(text: str) -> dict:
    return {"role": "user", "content": text}


def assistant(text: str) -> dict:
    return {"role": "assistant", "content": text}
