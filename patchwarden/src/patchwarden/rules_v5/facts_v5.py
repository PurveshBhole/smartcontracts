"""Rules v5: additive function facts (``FunctionFacts.v5``).

``arith_sub``  every ``-`` on value types in the function's own body, recorded like v3's ``arith`` records ``+`` and
               ``*``: operand provenance (``param:``, ``msg.value``, ``storage:``, ``constant:`` ...), whether it is
               checked (solc >= 0.8 outside ``unchecked``), where the result goes (storage, an ether amount, an
               internal call argument, a return value), its first source line and its expression. v3's ``arith``
               is left as it is (``+`` and ``*`` only), so v4's candidates do not change.

Never fails the analysis: on an error the fact is ``None`` and the v5 subtraction rule proposes nothing for that
function.
"""

from __future__ import annotations

from typing import Any

from patchwarden.logging_utils import get_logger

log = get_logger("rules_v5")
_ORIG: dict[str, Any] = {}


def arith_sub(fn: Any) -> list[dict]:
    """``a - b`` operations of ``fn`` (v3's provenance, sink and checking helpers, unchanged)."""
    from slither.slithir.operations import Binary, BinaryType

    from patchwarden.rules_v3 import facts_v3 as F3

    legacy = F3._solc_lt_08(fn)
    prov = F3._Prov(fn)
    irs, nodes = [], []
    for node in fn.nodes:
        for ir in node.irs:
            irs.append(ir)
            nodes.append(node)
    out = []
    for i, ir in enumerate(irs):
        prov.note(ir)
        if not isinstance(ir, Binary) or ir.type != BinaryType.SUBTRACTION:
            continue
        node = nodes[i]
        checked = (not legacy) and bool(getattr(getattr(node, "scope", None), "is_checked", True))
        try:
            typ = str(ir.lvalue.type)
        except Exception:
            typ = "uint256"
        out.append({"op": "-", "left": prov.kind(ir.variable_left), "right": prov.kind(ir.variable_right),
                    "type": {"uint": "uint256", "int": "int256"}.get(typ, typ), "checked": checked,
                    "sinks": sorted(F3._sinks(irs, i, ir.lvalue)), "line": (F3._lines(node) or [None])[0],
                    "expression": str(node.expression) if node.expression is not None else ""})
    return out


def function_facts(self, f: Any, entry_ids: set, include_cfg: bool):
    ff = _ORIG["function_facts"](self, f, entry_ids, include_cfg)
    extras: dict[str, Any] = {}
    try:
        extras["arith_sub"] = arith_sub(f)
    except Exception as exc:  # additive facts: never fail the analysis on them
        log.warning("rules v5: arith_sub extraction failed for %s: %r", getattr(f, "name", f), exc)
        extras["arith_sub"] = None
    ff.v5 = extras
    return ff


def install() -> None:
    from patchwarden.analysis.slither_runner import _Extractor

    if _ORIG:
        return
    _ORIG["function_facts"] = _Extractor.__dict__["function_facts"]  # v4's wrapper (of v3's, of the frozen one)
    _Extractor.function_facts = function_facts


def uninstall() -> None:
    from patchwarden.analysis.slither_runner import _Extractor

    if not _ORIG:
        return
    _Extractor.function_facts = _ORIG.pop("function_facts")
