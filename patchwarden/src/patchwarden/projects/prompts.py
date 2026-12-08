"""Prompts of the project-level arms (business-logic benchmarks). Fixed before any run on those benchmarks; their
fingerprint is recorded in the run protocol."""

from __future__ import annotations

import hashlib
import json

SYSTEM = ("You are an expert Solidity smart-contract security engineer. You fix vulnerabilities in real DeFi projects "
          "with the smallest correct change.")

REPORT = "Vulnerability report:\n{report}"

FILE = "FILE: {path}\n```solidity\n{content}\n```"

FILES = "Project files (paths relative to the project root):\n\n{files}"

RULES = ("Rules for the fix:\n"
         "- Fix the vulnerability so that it can no longer cause a loss of user or protocol funds.\n"
         "- Legitimate use must keep working, and the project's existing tests must keep passing.\n"
         "- Change only what the fix needs. Do not edit test files.\n"
         "- Do not rename or remove existing functions, or change their parameters or return values.")

EDIT_FORMAT = """Reply with your changes as edit blocks, one block per change, in exactly this format:

FILE: <path relative to the project root>
<<<<<<< SEARCH
<lines copied exactly from the current file, including indentation>
=======
<the new lines>
>>>>>>> REPLACE

Copy the SEARCH lines exactly and keep each SEARCH block short but unique in its file. Reply with the edit blocks only."""

EDITABLE = "- Only these files can be changed: {files}. The other files are shown for context."

TEST_FILE = "test files cannot be changed"

DIRECT = "{report}\n\n{files}\n\n{rules}\n\n{edit_format}"

FEEDBACK = ("Your edits could not be used. {problem}\n\nReply with corrected edit blocks against the original files "
            "(the earlier edits were not applied).")
EDIT_ERRORS = "They could not be applied:\n{errors}"
BUILD_ERRORS = "The project does not build with them:\n```\n{errors}\n```"
SUITE_BROKEN = "The project's existing tests now fail: {tests}"

# ---------------------------------------------------------------- patchwarden v2 on a project (Foundry)
FIXTURE = """{report}

{files}

Example tests from this project (they show how its contracts are deployed and configured):
{examples}

Step 1 of 2: write the test fixture for an executable property of this vulnerability: a Foundry test file that will be saved as `{test_path}` and compiled inside this project. Write:
- the imports and the test contract (you may import the project's contracts and inherit from its existing test base contracts, as the examples do);
- setUp(): deploy and configure the contracts involved, the way the existing tests do, so that legitimate use works;
- one test named test_fixture_ready that performs one legitimate interaction and asserts its effect.
Accounts are makeAddr(...) addresses or deployed helper contracts, never small literal addresses such as address(0x1). Solidity 0.8 reverts on arithmetic overflow: compute wrap-around values inside unchecked {{ }}. Do not use vm.ffi, forks, RPC URLs, environment variables or files.

Reply with the complete test file in one ```solidity code block, and nothing after it."""

FIXTURE_FEEDBACK = """Running your fixture in the project gave:
{feedback}

Correct it so that it compiles, setUp() succeeds and test_fixture_ready passes. Reply with the complete test file in one ```solidity code block, and nothing after it."""

PROPERTY = """{report}

{files}

Step 2 of 2: complete the executable property. The fixture below is verified: it compiles in the project, setUp() succeeds and test_fixture_ready passes. Keep it, and add:
- test_legit_*: legitimate use that works on the current code and must keep working on a correct fix (it passes now).
- test_attack_*: performs the attack the report describes, making every attack step with try/catch or a low-level call so that a fix that makes a step revert does not abort the test, then asserts with forge-std assertions the safety condition a correct fix guarantees (no loss of user or protocol funds). It must fail on the current code because that assertion fails, and pass on a correctly fixed project.
Test functions take no parameters (no fuzzing). Do not use vm.ffi, forks, RPC URLs, environment variables or files.

```solidity
{fixture}
```

Reply with the complete test file in one ```solidity code block, and nothing after it."""

PROPERTY_FEEDBACK = """Running your test file in the project on the current code gave:
{feedback}

Correct it so that on the current code every test_legit_* test passes and every test_attack_* test fails because its assertion fails. Reply with the complete test file in one ```solidity code block, and nothing after it."""

PROPERTY_DIRECT = """{report}

{files}

Example tests from this project (they show how its contracts are deployed and configured):
{examples}

Write an executable property of this vulnerability: a Foundry test file that will be saved as `{test_path}` and compiled inside this project. Write:
- the imports and the test contract (you may import the project's contracts and inherit from its existing test base contracts, as the examples do);
- setUp(): deploy and configure the contracts involved, the way the existing tests do, so that legitimate use works;
- test_legit_*: legitimate use that works on the current code and must keep working on a correct fix (it passes now);
- test_attack_*: performs the attack the report describes, making every attack step with try/catch or a low-level call so that a fix that makes a step revert does not abort the test, then asserts with forge-std assertions the safety condition a correct fix guarantees (no loss of user or protocol funds). It must fail on the current code because that assertion fails, and pass on a correctly fixed project.
Accounts are makeAddr(...) addresses or deployed helper contracts, never small literal addresses such as address(0x1). Solidity 0.8 reverts on arithmetic overflow: compute wrap-around values inside unchecked {{ }}. Test functions take no parameters (no fuzzing). Do not use vm.ffi, forks, RPC URLs, environment variables or files.

Reply with the complete test file in one ```solidity code block, and nothing after it."""

CANDIDATE_ORACLE = """{report}

{files}

A correct fix makes the incident's attack fail (no loss of user or protocol funds) while the protocol's normal transactions keep succeeding.

Fix approach for this candidate: {hint}

{rules}
{history}
{edit_format}"""

CANDIDATE = """{report}

{files}

An executable property for this vulnerability (a Foundry test file in this project). On the current code its test_attack_* tests fail because the attack succeeds, and its test_legit_* tests pass. A correct fix makes every test_attack_* test pass, keeps every test_legit_* test passing and keeps the project's existing tests passing:
```solidity
{property}
```
{extra}
Fix approach for this candidate: {hint}

{rules}
{history}
{edit_format}"""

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

REATTACK = """{report}

The project was fixed for this vulnerability (changed files below), and the fix passes these property tests:
```solidity
{property}
```

{files}

Try to break the fix. Write a NEW Foundry test file for this project, with the same setUp, whose tests are named test_attack_reattack_<what>: each performs a different attack that still causes the loss of funds the report describes, making attack steps with try/catch or low-level calls, then asserts the safety condition, so that it fails when the attack succeeds and passes when it is blocked. Do not use vm.ffi, forks, RPC URLs, environment variables or files.

Reply with the complete test file in one ```solidity code block, and nothing after it."""

GENERIC_HINTS = [
    "correct the accounting: make every balance, share, fee and reward update consistent with the amounts actually "
    "transferred, rounding against the caller",
    "add the missing check: validate inputs, the caller's authority and the state preconditions before the "
    "vulnerable step",
    "restructure the vulnerable flow: update state before external calls and make the operation atomic, so that "
    "intermediate or manipulated states cannot be exploited",
]

TYPE_HINTS = {
    "accounting-error": [
        "correct the accounting formula at the reported function (units, scaling, rounding direction, order of updates)",
        "recompute the amounts from the state actually held instead of trusting caller-provided or cached values",
        "add invariant checks that make the operation revert when balances or shares would become inconsistent",
    ],
    "price-manipulation": [
        "stop using a spot price or balance that can be moved within one transaction; use a time-weighted or "
        "external price, or the protocol's own accounting",
        "bound the price change per operation and reject trades whose price deviates beyond a tolerance",
        "add a delay or lock so that a price manipulated in this transaction cannot be used in the same transaction",
    ],
    "access-control": [
        "restrict the privileged function to its intended caller (owner, role or the contract itself)",
        "validate the caller-supplied addresses and permissions the function trusts",
        "remove or disable the unprotected path that lets anyone reach privileged logic",
    ],
    "input-validation": [
        "validate every caller-supplied parameter (addresses, amounts, array lengths, encoded data) before use",
        "reject calls whose parameters point to contracts or tokens the protocol does not control",
        "check return values and post-conditions of external calls made with the inputs",
    ],
    "reentrancy": [
        "checks-effects-interactions: update state before the external call",
        "a reentrancy lock on the vulnerable functions (including the ones that share state with them)",
        "move the value transfer to a separate pull-style withdrawal",
    ],
}


def fingerprint() -> str:
    texts = {k: v for k, v in globals().items() if k.isupper() and isinstance(v, (str, dict, list))}
    return hashlib.sha256(json.dumps(texts, sort_keys=True).encode()).hexdigest()


def system() -> dict:
    return {"role": "system", "content": SYSTEM}


def user(text: str) -> dict:
    return {"role": "user", "content": text}


def assistant(text: str) -> dict:
    return {"role": "assistant", "content": text}
