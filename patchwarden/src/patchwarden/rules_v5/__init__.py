"""patchwarden rules v5: an overlay on rules v4 (itself an overlay on v3, v2 and the frozen v1 detector, rules hash
f0acc0e40298cddf) that widens the arithmetic (SWC-101) checks.

Nothing under ``analysis/``, ``discovery/``, ``properties/``, ``symbolic/``, ``replay/``, ``rules_v2/``, ``rules_v3/``
or ``rules_v4/`` is edited, so v1-v4 stay reproducible. :func:`install` first installs v4 (which installs v3 and v2
and refuses to run if the frozen v1 files changed), then patches the loaded modules of ONE process (call it in a
fresh child process, before any detection):

* :mod:`.facts_v5`    every ``-`` on value types, with operand provenance, checking and sinks (v3 records only ``+``
                      and ``*``; that record is unchanged, so v4's candidates are unchanged);
* :mod:`.infer_v5`    new candidates, after every v4 candidate:
                      A1  v1's wraparound check (``no_wraparound``) for ``+=`` / ``-=`` updates whose operand is not
                          a caller-supplied parameter (``msg.value``, a constant, a stored or computed value), and
                          for ``*=`` by a literal constant of at least 1;
                      A2  the same check in functions that send ether or call out (v1 skipped them);
                      A3  the expression check (``no_overflow_expr``) for ``a - b`` (v3/v4: ``+`` and ``*`` only);
* :mod:`.explore_v5`  the new candidates run only in time v4 leaves unused: v4's rankings and unit order are v4's
                      exactly, and every v4 unit (both passes) runs before any new unit, under the same hard budget;
                      the modular tier (never counted) covers v4's candidates only.

The threat model, the per-run limits, the claim rule (a finding is a violation reproduced by concrete replay) and
the templates' meaning are v4's.

``discovery.run.rules_hash`` becomes ``<v4 rules hash>+v5.<hash of this package>``.

DEVELOPMENT rules: written after the exploratory analysis of v4's misses on CGT sample 1 (``results/cgt``,
``scripts/cgt_coverage.py``: 51 of the 121 missed vulnerable contracts had state updates outside v1's pattern). No
contract, function or variable name and no label is used as evidence. They are evaluated on CGT units no arm has
run (sample 2); any result on sample 1 would be a development result.
"""

from __future__ import annotations

import functools
import hashlib
from pathlib import Path

VERSION = "v5"
_STATE: dict = {"installed": False}


def package_files() -> list[Path]:
    return sorted(Path(__file__).resolve().parent.glob("*.py"))


def v5_code_hash() -> str:
    h = hashlib.sha256()
    for f in package_files():
        h.update(f.name.encode())
        h.update(f.read_bytes())
    return h.hexdigest()[:12]


@functools.lru_cache(maxsize=1)
def rules_v5_hash() -> str:
    from patchwarden.rules_v4 import rules_v4_hash

    return f"{rules_v4_hash()}+{VERSION}.{v5_code_hash()}"


def install(require_frozen_v1: bool = True) -> str:
    """Install v4 (and through it v3 and v2) then the v5 overlay into this process (idempotent); returns the v5
    hash."""
    if _STATE["installed"]:
        return rules_v5_hash()
    from patchwarden import rules_v4
    from patchwarden.discovery import run as R

    rules_v4.install(require_frozen_v1=require_frozen_v1)
    from . import explore_v5, facts_v5, infer_v5

    _STATE["saved"] = {"infer_candidates": R.infer_candidates, "rules_hash": R.rules_hash}
    facts_v5.install()
    infer_v5.install()
    explore_v5.install()
    R.infer_candidates = infer_v5.infer_candidates
    R.rules_hash = rules_v5_hash
    _STATE["installed"] = True
    return rules_v5_hash()


def uninstall() -> None:
    """Restore what :func:`install` replaced, then uninstall v4 (tests use it so other suites are unaffected)."""
    if not _STATE["installed"]:
        return
    from patchwarden import rules_v4
    from patchwarden.discovery import run as R

    from . import explore_v5, facts_v5, infer_v5

    sv = _STATE.pop("saved")
    explore_v5.uninstall()
    infer_v5.uninstall()
    facts_v5.uninstall()
    R.infer_candidates = sv["infer_candidates"]
    R.rules_hash = sv["rules_hash"]
    rules_v5_hash.cache_clear()
    _STATE["installed"] = False
    rules_v4.uninstall()
