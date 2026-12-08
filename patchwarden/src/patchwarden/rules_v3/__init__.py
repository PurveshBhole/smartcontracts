"""patchwarden rules v3: an overlay on rules v2, which is an overlay on the frozen v1 detector (rules hash f0acc0e40298cddf).

Nothing under ``analysis/``, ``discovery/``, ``properties/``, ``symbolic/``, ``replay/`` or ``rules_v2/`` is edited,
so v1 and v2 stay reproducible. :func:`install` first installs v2 (which refuses to run if the frozen v1 files
changed), then patches the loaded modules of ONE process (call it in a fresh child process, before any detection):

* :mod:`.facts_v3`   extra Slither facts; library calls are not external calls; getter-implemented interface
                     functions do not make a contract abstract;
* :mod:`.env_v3`     neutral environment stubs at hard-coded addresses and at one attacker address; symbolic
                     storage for tier 2;
* :mod:`.infer_v3`   the v3 inference rules (``discovery.run.infer_candidates``);
* :mod:`.templates_v3` builders of the new and changed templates (``TemplateCompiler``); replay of pinned
                     payload calls (``properties.templates.resolve_sequence``, ``pipeline.resolve_sequence``);
* :mod:`.explore_v3` exploration on by default with pruning, setup prefixes, two workers, workspace hygiene;
                     the tier-2 and static tiers; a fallback target choice (``discovery.run.run_discovery``,
                     ``discovery.explore``, ``pipeline.select_target``);
* ``discovery.run.rules_hash``: ``<v2 rules hash>+v3.<hash of this package>``;
* ``bench.findings.TEMPLATE_FAMILY``: the scoring family of each new template (the category table is unchanged).

DEVELOPMENT rules: written after reading v1's and v2's misses on the PropertyGPT benchmark. Results obtained with
them on that benchmark are development results, not a held-out evaluation.
"""

from __future__ import annotations

import functools
import hashlib
from pathlib import Path

VERSION = "v3"
NEW_TEMPLATES = {"no_overflow_expr": "function_contract", "supply_consistency": "accounting",
                 "check_everywhere": "state_invariant", "record_integrity": "accounting",
                 "value_counted_once": "accounting"}
NEW_SEQUENCE_TEMPLATES = {"no_overflow_expr": 1, "supply_consistency": 1, "value_counted_once": 1}
NEW_TEMPLATE_FAMILY = {"no_overflow_expr": "arithmetic", "supply_consistency": "asset_conservation",
                       "check_everywhere": "state_transition", "record_integrity": "account_isolation",
                       "value_counted_once": "accounting"}
_STATE: dict = {"installed": False}


def package_files() -> list[Path]:
    return sorted(Path(__file__).resolve().parent.glob("*.py"))


def v3_code_hash() -> str:
    h = hashlib.sha256()
    for f in package_files():
        h.update(f.name.encode())
        h.update(f.read_bytes())
    return h.hexdigest()[:12]


@functools.lru_cache(maxsize=1)
def rules_v3_hash() -> str:
    from patchwarden.rules_v2 import rules_v2_hash

    return f"{rules_v2_hash()}+{VERSION}.{v3_code_hash()}"


def install(require_frozen_v1: bool = True) -> str:
    """Install v2 then the v3 overlay into this process (idempotent); returns the v3 rules hash."""
    if _STATE["installed"]:
        return rules_v3_hash()
    from patchwarden import rules_v2
    from patchwarden.bench import findings as F
    from patchwarden.discovery import run as R
    from patchwarden.properties import model as M
    from patchwarden.properties.templates import TemplateCompiler

    rules_v2.install(require_frozen_v1=require_frozen_v1)
    from . import env_v3, explore_v3, facts_v3, infer_v3, templates_v3

    _STATE["saved"] = {
        "templates": dict(M.TEMPLATES), "sequence_templates": dict(M.SEQUENCE_TEMPLATES),
        "template_family": dict(F.TEMPLATE_FAMILY),
        "builders": {a: TemplateCompiler.__dict__.get(a) for a in templates_v3.BUILDERS},
        "infer_candidates": R.infer_candidates, "rules_hash": R.rules_hash}
    for name, kind in NEW_TEMPLATES.items():
        M.TEMPLATES[name] = M.PropertyKind(kind)
    M.SEQUENCE_TEMPLATES.update(NEW_SEQUENCE_TEMPLATES)
    for attr, fn in templates_v3.BUILDERS.items():
        setattr(TemplateCompiler, attr, fn)
    templates_v3.install()
    facts_v3.install()
    env_v3.install()
    explore_v3.install()
    R.infer_candidates = infer_v3.infer_candidates
    R.rules_hash = rules_v3_hash
    F.TEMPLATE_FAMILY.update(NEW_TEMPLATE_FAMILY)
    _STATE["installed"] = True
    return rules_v3_hash()


def uninstall() -> None:
    """Restore what :func:`install` replaced, then uninstall v2 (tests use it so other suites are unaffected)."""
    if not _STATE["installed"]:
        return
    from patchwarden import rules_v2
    from patchwarden.bench import findings as F
    from patchwarden.discovery import run as R
    from patchwarden.properties import model as M
    from patchwarden.properties.templates import TemplateCompiler

    from . import env_v3, explore_v3, facts_v3, infer_v3, templates_v3

    sv = _STATE.pop("saved")
    explore_v3.uninstall()
    env_v3.uninstall()
    facts_v3.uninstall()
    templates_v3.uninstall()
    M.TEMPLATES.clear()
    M.TEMPLATES.update(sv["templates"])
    M.SEQUENCE_TEMPLATES.clear()
    M.SEQUENCE_TEMPLATES.update(sv["sequence_templates"])
    F.TEMPLATE_FAMILY.clear()
    F.TEMPLATE_FAMILY.update(sv["template_family"])
    for attr, fn in sv["builders"].items():
        if fn is None:
            delattr(TemplateCompiler, attr)
        else:
            setattr(TemplateCompiler, attr, fn)
    R.infer_candidates = sv["infer_candidates"]
    R.rules_hash = sv["rules_hash"]
    infer_v3.STASH.clear()
    rules_v3_hash.cache_clear()
    _STATE["installed"] = False
    rules_v2.uninstall()
