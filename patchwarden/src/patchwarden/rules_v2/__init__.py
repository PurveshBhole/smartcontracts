"""patchwarden rules v2: an overlay on the frozen v1 detector (rules hash f0acc0e40298cddf).

Nothing under ``discovery/``, ``analysis/``, ``properties/``, ``symbolic/`` or ``replay/`` is edited, so the v1
rules hash and every v1 result stay reproducible. :func:`install` patches the loaded modules of ONE process
(call it in a fresh child process, before any detection):

* ``properties.model.TEMPLATES`` / ``SEQUENCE_TEMPLATES``: the new templates ``no_free_credit``,
  ``config_integrity``, ``no_wraparound_deep``;
* ``TemplateCompiler``: their builders, and an ``_t_account_isolation`` that also accepts the deployer as victim
  and nested ledgers (v1 parameters still use the v1 builder);
* ``discovery.run.infer_candidates``: v1 inference plus the v2 rules (:mod:`.infer_v2`);
* ``discovery.run.prioritize``: the v1 rankings with the deep-wraparound checks moved last;
* ``symbolic.detect.Detector.detect_property``: pruning, ordering, batched builds, early stop (:mod:`.detect_v2`);
* ``discovery.run.rules_hash``: ``<v1 hash>+v2.<hash of this package>``, recorded in every run;
* ``bench.findings.TEMPLATE_FAMILY``: the scoring family of each new template.

These rules were written AFTER reading v1's misses on the PropertyGPT benchmark: results obtained with them on
that benchmark are development results, not a held-out evaluation.
"""

from __future__ import annotations

import functools
import hashlib
from pathlib import Path

VERSION = "v2"
NEW_TEMPLATES = {"no_free_credit": "accounting", "config_integrity": "access_control",
                 "no_wraparound_deep": "function_contract"}
NEW_SEQUENCE_TEMPLATES = {"no_free_credit": 1, "config_integrity": 1, "no_wraparound_deep": 3}
# Scoring families (patchwarden.findings/1) of the new templates; the category -> family table is NOT changed.
NEW_TEMPLATE_FAMILY = {"no_free_credit": "accounting", "config_integrity": "authorization",
                       "no_wraparound_deep": "arithmetic"}
FROZEN_V1_RULES_HASH = "f0acc0e40298cddf"
_STATE: dict = {"installed": False, "v1_hash": None}


def package_files() -> list[Path]:
    return sorted(Path(__file__).resolve().parent.glob("*.py"))


def v2_code_hash() -> str:
    h = hashlib.sha256()
    for f in package_files():
        h.update(f.name.encode())
        h.update(f.read_bytes())
    return h.hexdigest()[:12]


@functools.lru_cache(maxsize=1)
def rules_v2_hash() -> str:
    """``<v1 rules hash>+v2.<package hash>``; computed once per process like the v1 hash."""
    v1 = _STATE["v1_hash"]
    if v1 is None:
        from patchwarden.discovery import run as R

        v1 = R.rules_hash()
    return f"{v1}+{VERSION}.{v2_code_hash()}"


def install(require_frozen_v1: bool = True) -> str:
    """Install the overlay into this process (idempotent); returns the v2 rules hash."""
    if _STATE["installed"]:
        return rules_v2_hash()
    from patchwarden.bench import findings as F
    from patchwarden.discovery import run as R
    from patchwarden.properties import model as M
    from patchwarden.properties.templates import TemplateCompiler
    from patchwarden.symbolic.detect import Detector

    from . import detect_v2, infer_v2, templates_v2

    v1 = R.rules_hash()  # the frozen files as loaded, before anything is patched
    if require_frozen_v1 and v1 != FROZEN_V1_RULES_HASH:
        raise RuntimeError(f"v1 rules hash is {v1}, expected the frozen {FROZEN_V1_RULES_HASH}: the v1 files changed")
    _STATE["v1_hash"] = v1
    _STATE["saved"] = {
        "templates": dict(M.TEMPLATES), "sequence_templates": dict(M.SEQUENCE_TEMPLATES),
        "template_family": dict(F.TEMPLATE_FAMILY),
        "builders": {a: TemplateCompiler.__dict__.get(a) for a in templates_v2.BUILDERS},
        "detect_property": Detector.__dict__["detect_property"],
        "infer_candidates": R.infer_candidates, "rules_hash": R.rules_hash, "prioritize": R.prioritize}
    for name, kind in NEW_TEMPLATES.items():
        M.TEMPLATES[name] = M.PropertyKind(kind)
    M.SEQUENCE_TEMPLATES.update(NEW_SEQUENCE_TEMPLATES)
    for attr, fn in templates_v2.BUILDERS.items():
        setattr(TemplateCompiler, attr, fn)
    Detector.detect_property = detect_v2.detect_property
    R.infer_candidates = infer_v2.infer_candidates
    R.prioritize = infer_v2.prioritize
    R.rules_hash = rules_v2_hash
    F.TEMPLATE_FAMILY.update(NEW_TEMPLATE_FAMILY)
    _STATE["installed"] = True
    return rules_v2_hash()


def uninstall() -> None:
    """Restore exactly what :func:`install` replaced (tests use it so the v1 suite is never affected)."""
    if not _STATE["installed"]:
        return
    from patchwarden.bench import findings as F
    from patchwarden.discovery import run as R
    from patchwarden.properties import model as M
    from patchwarden.properties.templates import TemplateCompiler
    from patchwarden.symbolic.detect import Detector

    sv = _STATE.pop("saved")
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
    Detector.detect_property = sv["detect_property"]
    R.infer_candidates = sv["infer_candidates"]
    R.prioritize = sv["prioritize"]
    R.rules_hash = sv["rules_hash"]
    rules_v2_hash.cache_clear()
    _STATE["installed"] = False
