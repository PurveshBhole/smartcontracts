"""patchwarden rules v4: an overlay on rules v3 (itself an overlay on v2 and on the frozen v1 detector, rules hash
f0acc0e40298cddf).

Nothing under ``analysis/``, ``discovery/``, ``properties/``, ``symbolic/``, ``replay/``, ``rules_v2/`` or
``rules_v3/`` is edited, so v1, v2 and v3 stay reproducible. :func:`install` first installs v3 (which installs v2 and
refuses to run if the frozen v1 files changed), then patches the loaded modules of ONE process (call it in a fresh
child process, before any detection):

* :mod:`.env_v4`     the neutral environment stub is placed with ``vm.etch(<address>, type(AegisEnvStub).runtimeCode)``
                     instead of being created with ``new`` first. Fix of a v3 defect: the created instance had an
                     address of its own (the first address the symbolic engine assigns), which a symbolic address
                     argument could take; the same address is empty in the concrete Foundry replay, so such a witness
                     never reproduced (the DODO ``init`` violation of the v3 run);
* :mod:`.facts_v4`   the lines at which a function calls each internal function, so the order of an internal
                     call and an arithmetic operation in the same body is known;
* :mod:`.infer_v4`   U4 (``no_overflow_expr``): a stored operand assigned a parameter or a constant by the same
                     call BEFORE the operation (directly or through an internal call) is that parameter or constant
                     (v3 dropped such operands, so the rule did not fire on ``setPrices(p); x = msg.value * buyPrice``);
                     and a probe candidate for every unchecked multiplication, with one operand pinned to
                     ``2**(bits-1)``: the solver then faces a shift instead of a full multiplication it could not
                     decide (17 inconclusive checks on the original of CVE-2018-14087 in v3);
* :mod:`.explore_v4` scheduling: one-call pruning (a single call that cannot change what a property observes is not
                     checked; v3 pruned only the last call of longer sequences), a short first pass (every unit capped
                     at ``PASS1_S``; units stopped by that cap are run again with the full cap after every other unit)
                     and the modular tier (one call from an arbitrary storage state, PropertyGPT's checking order,
                     own budget, never replayed and never counted).

``discovery.run.rules_hash`` becomes ``<v3 rules hash>+v4.<hash of this package>``.

DEVELOPMENT rules: written after reading v3's misses on the PropertyGPT benchmark. Results obtained with them on that
benchmark are development results, not a held-out evaluation.
"""

from __future__ import annotations

import functools
import hashlib
from pathlib import Path

VERSION = "v4"
_STATE: dict = {"installed": False}


def package_files() -> list[Path]:
    return sorted(Path(__file__).resolve().parent.glob("*.py"))


def v4_code_hash() -> str:
    h = hashlib.sha256()
    for f in package_files():
        h.update(f.name.encode())
        h.update(f.read_bytes())
    return h.hexdigest()[:12]


@functools.lru_cache(maxsize=1)
def rules_v4_hash() -> str:
    from patchwarden.rules_v3 import rules_v3_hash

    return f"{rules_v3_hash()}+{VERSION}.{v4_code_hash()}"


def install(require_frozen_v1: bool = True) -> str:
    """Install v3 (and through it v2) then the v4 overlay into this process (idempotent); returns the v4 hash."""
    if _STATE["installed"]:
        return rules_v4_hash()
    from patchwarden import rules_v3
    from patchwarden.discovery import run as R

    rules_v3.install(require_frozen_v1=require_frozen_v1)
    from . import env_v4, explore_v4, facts_v4, infer_v4

    _STATE["saved"] = {"infer_candidates": R.infer_candidates, "rules_hash": R.rules_hash}
    facts_v4.install()
    env_v4.install()
    infer_v4.install()
    explore_v4.install()
    R.infer_candidates = infer_v4.infer_candidates
    R.rules_hash = rules_v4_hash
    _STATE["installed"] = True
    return rules_v4_hash()


def uninstall() -> None:
    """Restore what :func:`install` replaced, then uninstall v3 (tests use it so other suites are unaffected)."""
    if not _STATE["installed"]:
        return
    from patchwarden import rules_v3
    from patchwarden.discovery import run as R

    from . import env_v4, explore_v4, facts_v4, infer_v4

    sv = _STATE.pop("saved")
    explore_v4.uninstall()
    infer_v4.uninstall()
    env_v4.uninstall()
    facts_v4.uninstall()
    R.infer_candidates = sv["infer_candidates"]
    R.rules_hash = sv["rules_hash"]
    infer_v4.STASH.clear()
    rules_v4_hash.cache_clear()
    _STATE["installed"] = False
    rules_v3.uninstall()
