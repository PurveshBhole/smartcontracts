"""Prompts of revision 4 (``patchwarden_v2_rev4``), fixed before its first run (bench/pilot_v2/hard/preregistration.json).

Revision 4 = revision 3 plus:

* R4, a validated fixture first: from deployment facts extracted from the source (contracts in the file,
  constructors, contract-typed state variables and the functions that set them), the model writes only the fixture
  (interface, helpers, setUp and one test_fixture_ready test of a legitimate interaction). It is accepted when it
  builds, setUp succeeds and test_fixture_ready passes (2 attempts, with compiler errors or the call trace fed back).
  The property is then written on top of the verified fixture. Without a verified fixture, revision 3's property step
  runs instead.
* R5, test-side overflow: the templates say to compute wrap-around values inside unchecked { }, and an overflow panic
  (which can only come from the test's own Solidity 0.8 code; the contract is 0.4/0.5) is explained in the feedback.
"""

from __future__ import annotations

import hashlib
import json

from patchwarden.pilot_v2 import prompts_rev3 as P3

FIXTURE = """{report}

{contract}

Deployment facts (extracted from the source):
{facts}

Step 1 of 2: write the test fixture for an executable property of this vulnerability. Complete only these parts of the template below:
- ITarget: the functions of the contract the tests will call, with their exact parameter types (a public state variable is a getter function; a private or internal one has none).
- the helper contracts the tests need;
- setUp(): deploy the contract and everything it depends on (the other contracts in the file it needs, constructor arguments, Ether, initialization calls) so that legitimate use works. Use deployCode("{file_name}:<ContractName>") for every contract of the file, with constructor arguments in abi.encode(...) and Ether as a final argument;
- one test named test_fixture_ready that performs one legitimate interaction (for example a deposit or a normal call by `user`) and asserts its effect.
Leave test_legit_TODO and test_attack_TODO as they are; they are written in step 2.
Accounts are makeAddr(...) addresses or deployed helper contracts, never literal small addresses such as address(0x1) (precompiled contracts). Solidity 0.8 reverts on arithmetic overflow: compute wrap-around values inside unchecked {{ }}. Do not use vm.ffi, forks, RPC URLs, environment variables or files.

Template ({category}):
```solidity
{template}
```

Reply with the complete test file in one ```solidity code block, and nothing after it."""

FIXTURE_FEEDBACK = """Running your fixture against the current contract gave:
{feedback}

Correct the fixture so that it compiles, setUp() succeeds and test_fixture_ready passes. Reply with the complete test file in one ```solidity code block, and nothing after it."""

NO_FIXTURE_TEST = "- There is no test named test_fixture_ready."

PROPERTY = """{report}

{contract}

Step 2 of 2: complete the executable property. The fixture in this test file is verified: it builds, setUp() deploys the contract and what it depends on, and test_fixture_ready passes. Keep the fixture (setUp, helpers, test_fixture_ready); you may add functions to ITarget and new helper contracts. Replace test_legit_TODO and test_attack_TODO with:
- test_legit_*: legitimate use (by `user`, or by `deployer` for owner functions) that works on the current contract and must keep working on a correct fix. It passes on the current contract.
- test_attack_*: performs the attack the report describes, sending every attack step through attackCall (or through low-level calls inside helper contracts), then checks with forge-std assertions the safety condition: {safety}. It must fail on the current contract because that assertion fails, and pass on a correctly fixed contract, also when the fix makes the attack steps revert.
Solidity 0.8 reverts on arithmetic overflow: compute wrap-around values inside unchecked {{ }}. Test functions take no parameters (no fuzzing). Do not use vm.ffi, forks, RPC URLs, environment variables or files.

```solidity
{fixture}
```

Reply with the complete test file in one ```solidity code block, and nothing after it."""

PANIC_NOTE = ("- {name}: the arithmetic overflow panic comes from the test's own Solidity 0.8 code (the contract under "
              "test is compiled with 0.4/0.5, which has no overflow checks): compute wrap-around values inside "
              "unchecked {{ }}.")

FACTS_HEADER = "Contracts in {file_name}:"

TEMPLATE_UNCHECKED_NOTE = "    // Solidity 0.8 reverts on overflow: compute wrap-around values inside unchecked { }."


def fingerprint() -> str:
    texts = {k: v for k, v in globals().items() if k.isupper() and isinstance(v, (str, dict))}
    return hashlib.sha256(json.dumps({"rev4": texts, "rev3": P3.fingerprint()}, sort_keys=True).encode()).hexdigest()
