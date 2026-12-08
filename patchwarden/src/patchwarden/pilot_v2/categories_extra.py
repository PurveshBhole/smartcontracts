"""Category texts for the five harder sb-heists categories (bad randomness, denial of service, front-running, time
manipulation, other), used by the hard-case run (bench/pilot_v2/hard/). The pilot's four categories keep their texts
in prompts.py / prompts_rev3.py; these only add entries for categories the pilot did not have, and are recorded in the
hard-case pre-registration before any run on those cases.

* HINTS: one fix-pattern hint per candidate (k = 3), as prompts.HINTS.
* ATTACK, SAFETY, HELPERS: the category template's attack outline, safety condition and helper contracts (revision 3
  and later), as prompts_rev3.ATTACK / SAFETY / HELPERS.
"""

from __future__ import annotations

import hashlib
import json

CATEGORY_TEXT = {
    "bad_randomness": "bad randomness (a predictable \"random\" value)",
    "denial_of_service": "denial of service",
    "front_running": "front-running (transaction-order dependence)",
    "time_manipulation": "time manipulation (dependence on the block timestamp)",
    "other": "other (see the reported lines)",
}

HINTS = {
    "bad_randomness": [
        "stop deriving the outcome from values known when the transaction runs (blockhash, block.timestamp, "
        "block.number, block.difficulty): use a commit-reveal scheme",
        "settle in a later transaction: commit to a future block now and compute the outcome from it only after that "
        "block exists, rejecting stale or unavailable block hashes",
        "remove the profit from predicting the value: require a commitment made before the value is known, or "
        "restrict who can trigger the draw",
    ],
    "denial_of_service": [
        "pull payments: record what each recipient is owed and let them withdraw it, instead of sending to them in "
        "the same transaction",
        "bound the work per transaction: no loops over arrays that other users can grow without limit; process in "
        "bounded batches",
        "do not let one participant block everyone: a failing recipient or call must not make the whole operation "
        "revert",
    ],
    "front_running": [
        "commit-reveal: participants first submit a hash of their choice and reveal it later, so a pending "
        "transaction reveals nothing worth copying",
        "bind the result to the sender and let the caller set the conditions it accepts (for example an expected "
        "price or reward), rejecting the call when they changed",
        "remove the race: make the sensitive action independent of transaction order (for example require the "
        "allowance to be set to zero before it is changed)",
    ],
    "time_manipulation": [
        "do not use block.timestamp (now) as a source of randomness or with exact equality; a miner can shift it by "
        "several seconds",
        "use longer time windows or block numbers for time rules, compared against a deadline stored in advance",
        "make the outcome independent of the exact timestamp of the transaction that settles it",
    ],
    "other": [
        "correct the reported statement itself so that it no longer corrupts the contract's state or funds",
        "initialize every storage variable and storage pointer explicitly before it is used",
        "add the missing check that keeps callers from overwriting state that is not theirs",
    ],
}

ATTACK = {
    "bad_randomness": "an attacker contract computes the same \"random\" value in the same transaction (the same block "
                      "variables; use vm.roll / vm.warp / vm.prevrandao to set them) and uses it to win; send its "
                      "calls as low-level calls",
    "denial_of_service": "the attacker puts the contract in the blocking state (for example a participant whose "
                         "receive() reverts, or growing an array), then a legitimate user tries to use the contract "
                         "through a low-level call",
    "front_running": "the attacker learns the legitimate user's pending choice and acts first with it (simulate the "
                     "mempool by letting the attacker call first), via attackCall",
    "time_manipulation": "the attacker, acting as a miner, chooses block.timestamp with vm.warp within a few seconds "
                         "and calls via attackCall to win or bypass the time rule",
    "other": "the attack the report describes, via attackCall",
}

SAFETY = {
    "bad_randomness": "the attacker must not win more than its fair share: predicting the value from block variables "
                      "must not give it the prize",
    "denial_of_service": "after the attack, legitimate users can still use the contract: their call succeeds and has "
                         "its effect",
    "front_running": "the attacker cannot take the reward, price or allowance that the legitimate user's transaction "
                     "was going to get",
    "time_manipulation": "choosing the timestamp within a miner's tolerance must not let the attacker win or bypass "
                         "the time rule",
    "other": "the contract's state and funds stay as legitimate use would leave them",
}

HELPERS = {
    "denial_of_service": """
/// A participant whose every call or Ether transfer fails: blocks a contract that pushes Ether to it.
contract Rejecter {
    receive() external payable {
        revert("rejected");
    }

    fallback() external payable {
        revert("rejected");
    }

    function call(address target, uint256 value, bytes memory data) external payable returns (bool ok) {
        (ok, ) = target.call{value: value}(data);
    }
}
""",
}


def fingerprint() -> str:
    texts = {k: v for k, v in globals().items() if k.isupper() and isinstance(v, (str, dict))}
    return hashlib.sha256(json.dumps(texts, sort_keys=True).encode()).hexdigest()
