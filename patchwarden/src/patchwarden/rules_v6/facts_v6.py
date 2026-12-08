"""Rules v6: additive contract facts (``ContractFacts.v6``, ``FunctionFacts.v6``).

``ContractFacts.v6`` is :func:`patchwarden.rules_v6.probe.extract_sites` for the contract (the wrap-probe sites, the file
locations the instrumented copy needs, and per entry point the stored values the possible-wrap tier may seed);
``FunctionFacts.v6`` is ``{"sites": [site ids], "reads": {...}}`` for each entry point. v1-v5 facts are unchanged, so
every earlier candidate is unchanged. Never fails the analysis: on an error the facts are ``None`` and rules v6
proposes nothing for that contract (recorded in ``ContractFacts.v6_error``).
"""

from __future__ import annotations

from typing import Any

from patchwarden.logging_utils import get_logger

log = get_logger("rules_v6")
_ORIG: dict[str, Any] = {}


def contract_facts(self, c: Any, all_contracts: list, include_cfg: bool, solc_version: str | None):
    from . import probe

    cf = _ORIG["contract_facts"](self, c, all_contracts, include_cfg, solc_version)
    cf.v6 = None
    cf.v6_error = None
    if c.is_interface or c.is_library:
        return cf
    try:
        v6 = probe.extract_sites(c, all_contracts, solc_version)
        fns = [f for f in c.functions if not f.is_shadowed]
        by_name = {}
        for i, f in enumerate(fns):
            by_name.setdefault(_key(f), i)
        for ff in cf.functions:
            i = by_name.get(_fkey(ff))
            ff.v6 = {"sites": list(v6["functions"].get(i, [])), "reads": v6["reads"].get(i) or {}} \
                if i is not None else None
        cf.v6 = v6
    except Exception as exc:  # additive facts: never fail the analysis on them
        log.warning("rules v6: probe-site extraction failed for %s: %r", getattr(c, "name", c), exc)
        cf.v6_error = f"{type(exc).__name__}: {exc}"[:300]
    return cf


def _key(f: Any) -> tuple:
    if getattr(f, "is_fallback", False):
        return ("<fallback>",)
    if getattr(f, "is_receive", False):
        return ("<receive>",)
    if f.is_constructor:
        return ("<constructor>",)
    return (f.solidity_signature,)


def _fkey(ff: Any) -> tuple:
    if ff.is_fallback:
        return ("<fallback>",)
    if ff.is_receive:
        return ("<receive>",)
    if ff.is_constructor:
        return ("<constructor>",)
    return (ff.signature,)


def install() -> None:
    from patchwarden.analysis.slither_runner import _Extractor

    if _ORIG:
        return
    _ORIG["contract_facts"] = _Extractor.__dict__["contract_facts"]  # v3's wrapper (of the frozen one)
    _Extractor.contract_facts = contract_facts


def uninstall() -> None:
    from patchwarden.analysis.slither_runner import _Extractor

    if not _ORIG:
        return
    _Extractor.contract_facts = _ORIG.pop("contract_facts")
