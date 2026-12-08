"""patchwarden rules v6: an overlay on rules v5 (itself an overlay on v4, v3, v2 and the frozen v1 detector, rules hash
f0acc0e40298cddf) that checks arithmetic wraps directly, with wrap probes, and adds a separately reported
possible-wrap tier.

Nothing under ``analysis/``, ``discovery/``, ``properties/``, ``symbolic/``, ``replay/``, ``rules_v2/`` ...
``rules_v5/`` is edited, so v1-v5 stay reproducible. :func:`install` first installs v5 (which installs v4, v3 and
v2 and refuses to run if the frozen v1 files changed), then patches the loaded modules of ONE process (call it in a
fresh child process, before any detection):

* :mod:`.probe`        the probe sites (every unchecked unsigned ``+``, ``-``, ``*`` an entry point can execute) and
                       the instrumented copy of the source, which counts wraps without changing any computed value;
* :mod:`.facts_v6`     the sites as additive contract and function facts (earlier facts unchanged);
* :mod:`.infer_v6`     P1: one ``no_wrap_probe`` candidate per state-mutating entry point that can execute a site
                       (after every v5 candidate; v1-v5 candidates unchanged);
* :mod:`.templates_v6` the ``no_wrap_probe`` template (the wrap counter does not change across a successful last
                       call) and the seeded inputs of the possible-wrap tier;
* :mod:`.explore_v6`   phase P (probe units on the copy, capped, first) before v5's exploration in the same hard
                       budget; probe witnesses are confirmed only by a replay on the copy AND an identical-outcome
                       replay on the original; the possible-wrap tier runs in the slot of v4's modular tier (which
                       v6 does not run) and is reported in ``tiers.json`` (``rules_v6.possible_wrap``), never as a
                       finding of the main criterion.

The threat model (EOA adversary, sequences of up to 3 transactions, one transaction per block on the pinned
schedule), the per-run limits and the claim rule (a finding is a violation reproduced by concrete replay) are v5's.

``discovery.run.rules_hash`` becomes ``<v5 rules hash>+v6.<hash of this package>``.

DEVELOPMENT rules: written after studying v4/v5's misses on CGT development contracts judged vulnerable (samples 1
and 2); no not-vulnerable contract was read or run with v6 before its pre-registered test. No contract, function or
variable name and no label is used as evidence.
"""

from __future__ import annotations

import functools
import hashlib
from pathlib import Path

VERSION = "v6"
NEW_TEMPLATES = {"no_wrap_probe": "function_contract"}
NEW_SEQUENCE_TEMPLATES = {"no_wrap_probe": 1}  # the measured call; exploration adds the set-up prefixes
NEW_TEMPLATE_FAMILY = {"no_wrap_probe": "arithmetic"}
_STATE: dict = {"installed": False}


def package_files() -> list[Path]:
    return sorted(Path(__file__).resolve().parent.glob("*.py"))


def v6_code_hash() -> str:
    h = hashlib.sha256()
    for f in package_files():
        h.update(f.name.encode())
        h.update(f.read_bytes())
    return h.hexdigest()[:12]


@functools.lru_cache(maxsize=1)
def rules_v6_hash() -> str:
    from patchwarden.rules_v5 import rules_v5_hash

    return f"{rules_v5_hash()}+{VERSION}.{v6_code_hash()}"


def install(require_frozen_v1: bool = True) -> str:
    """Install v5 (and through it v4, v3, v2) then the v6 overlay into this process (idempotent); returns the v6
    hash."""
    if _STATE["installed"]:
        return rules_v6_hash()
    from patchwarden import rules_v5
    from patchwarden.bench import findings as F
    from patchwarden.discovery import run as R
    from patchwarden.properties import model as M

    rules_v5.install(require_frozen_v1=require_frozen_v1)
    from . import explore_v6, facts_v6, infer_v6, templates_v6

    _STATE["saved"] = {"templates": dict(M.TEMPLATES), "sequence_templates": dict(M.SEQUENCE_TEMPLATES),
                       "template_family": dict(F.TEMPLATE_FAMILY),
                       "infer_candidates": R.infer_candidates, "rules_hash": R.rules_hash}
    for name, kind in NEW_TEMPLATES.items():
        M.TEMPLATES[name] = M.PropertyKind(kind)
    M.SEQUENCE_TEMPLATES.update(NEW_SEQUENCE_TEMPLATES)
    F.TEMPLATE_FAMILY.update(NEW_TEMPLATE_FAMILY)
    facts_v6.install()
    templates_v6.install()
    explore_v6.install()
    R.infer_candidates = infer_v6.infer_candidates
    R.rules_hash = rules_v6_hash
    _STATE["installed"] = True
    return rules_v6_hash()


def uninstall() -> None:
    """Restore what :func:`install` replaced, then uninstall v5 (tests use it so other suites are unaffected)."""
    if not _STATE["installed"]:
        return
    from patchwarden import rules_v5
    from patchwarden.bench import findings as F
    from patchwarden.discovery import run as R
    from patchwarden.properties import model as M

    from . import explore_v6, facts_v6, infer_v6, templates_v6

    sv = _STATE.pop("saved")
    explore_v6.uninstall()
    templates_v6.uninstall()
    facts_v6.uninstall()
    R.infer_candidates = sv["infer_candidates"]
    R.rules_hash = sv["rules_hash"]
    for d, k in ((M.TEMPLATES, "templates"), (M.SEQUENCE_TEMPLATES, "sequence_templates"),
                 (F.TEMPLATE_FAMILY, "template_family")):
        d.clear()
        d.update(sv[k])
    infer_v6.PROBE_IDS.clear()
    infer_v6.STASH.clear()
    rules_v6_hash.cache_clear()
    _STATE["installed"] = False
    rules_v5.uninstall()
