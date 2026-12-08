"""Rules v4: additive function facts (``FunctionFacts.v4``).

``call_lines``  callee name -> the source lines, in the function's OWN body, of the nodes that call it. The frozen
                write effects of an internal callee carry the callee's line, which says nothing about where the
                call happens; with these lines U4 orders an internal call and an arithmetic operation of the same
                body. A callee called on several lines has every line listed.
``returns``     the canonical ABI types of the function's return values (None for a value that is not elementary);
                used by the model-proposed-properties arm to read view functions.

Never fails the analysis: on an error the fact is ``None`` and the rules use v3's behaviour.
"""

from __future__ import annotations

from typing import Any

from patchwarden.logging_utils import get_logger

log = get_logger("rules_v4")
_ORIG: dict[str, Any] = {}


def _node_line(node: Any) -> int | None:
    sm = getattr(node, "source_mapping", None)
    lines = getattr(sm, "lines", None) if sm is not None else None
    return lines[0] if lines else None


def call_lines(fn: Any) -> dict[str, list[int]]:
    out: dict[str, list[int]] = {}
    for node in getattr(fn, "nodes", None) or []:
        ln = _node_line(node)
        if ln is None:
            continue
        for ic in getattr(node, "internal_calls", None) or []:
            callee = getattr(ic, "function", ic)
            name = getattr(callee, "name", None)
            if name and ln not in out.setdefault(name, []):
                out[name].append(ln)
    return out


def abi_of(t: Any) -> str | None:
    """Canonical ABI type of an elementary return type (contracts -> address, enums -> uint8); None otherwise."""
    from slither.core.declarations import Contract, Enum
    from slither.core.solidity_types import ElementaryType, UserDefinedType

    if isinstance(t, ElementaryType):
        n = str(t.name)
        return {"uint": "uint256", "int": "int256", "byte": "bytes1"}.get(n, n)
    if isinstance(t, UserDefinedType):
        if isinstance(t.type, Contract):
            return "address"
        if isinstance(t.type, Enum):
            return "uint8"
    return None


def returns(fn: Any) -> list[str | None]:
    return [abi_of(t) for t in (getattr(fn, "return_type", None) or [])]


def function_facts(self, f: Any, entry_ids: set, include_cfg: bool):
    ff = _ORIG["function_facts"](self, f, entry_ids, include_cfg)
    extras: dict[str, Any] = {}
    for key, get in (("call_lines", lambda: call_lines(f)), ("returns", lambda: returns(f))):
        try:
            extras[key] = get()
        except Exception as exc:  # additive facts: never fail the analysis on them
            log.warning("rules v4: %s extraction failed for %s: %r", key, getattr(f, "name", f), exc)
            extras[key] = None
    ff.v4 = extras
    return ff


def install() -> None:
    from patchwarden.analysis.slither_runner import _Extractor

    if _ORIG:
        return
    _ORIG["function_facts"] = _Extractor.__dict__["function_facts"]  # v3's wrapper of the frozen extractor
    _Extractor.function_facts = function_facts


def uninstall() -> None:
    from patchwarden.analysis.slither_runner import _Extractor

    if not _ORIG:
        return
    _Extractor.function_facts = _ORIG.pop("function_facts")
