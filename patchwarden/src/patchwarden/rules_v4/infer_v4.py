"""Rules v4 inference: v1 + v2 + v3, with two changes to U4 (``no_overflow_expr``).

1. Stored operands assigned earlier in the same call. v3 dropped a stored operand whenever some write to it had a
   smaller line number than the operation. A write made by an internal callee carries the CALLEE's line, so
   ``function test(uint p) payable { setPrices(p); uint amount = msg.value * buyPrice; ... }`` lost its candidate
   (``setPrices`` is written above ``test``), and a write that really comes first made the operand unusable
   although its value is known. v4 orders writes by where they happen in the measured function's own body (the
   call-site line of the internal call, from ``FunctionFacts.v4.call_lines``), and when exactly one write precedes
   the operation and assigns a parameter or a constant, the operand IS that parameter or constant. Any other
   earlier write (several writes, an update, a value of other provenance) still drops the operand, as in v3.
   A write inside a branch is treated as happening (static approximation, disclosed).

2. Multiplication probes. For every unchecked multiplication candidate, a probe candidate states the same property
   with one operand pinned to ``2**(bits-1)`` (the assertion only covers runs in which that operand has that value).
   The solver could not decide v3's full 256-bit multiplications (17 inconclusive checks on the original of
   CVE-2018-14087); with one factor a power of two the product is a shift. A probe narrows the search, it widens
   nothing: a violation it finds is a violation of the unpinned property, replayed concretely like any other; a
   probe that holds proves nothing about other values (it is a separate candidate, never a proof of the original).
   The pinned side: the operand that is not ``msg.value`` (bounded by the frozen per-transaction cap), preferring a
   caller input.
"""

from __future__ import annotations

import copy
from typing import Any

from patchwarden.analysis.facts import FunctionFacts
from patchwarden.discovery.infer import Candidate
from patchwarden.logging_utils import get_logger
from patchwarden.rules_v3 import env_v3
from patchwarden.rules_v3.infer_v3 import InferenceV3

log = get_logger("rules_v4")
STASH: dict[str, dict] = {}  # this process: contract name -> {"candidates": [Candidate]} (the modular tier)
_ORIG: dict[str, Any] = {}


def _before(f: FunctionFacts, e: dict, line: int | None) -> bool:
    """Does write effect ``e`` happen before the operation on ``line`` in ``f``'s body?"""
    if line is None:
        return True
    via = str(e.get("via") or "function")
    if via.startswith("internal:"):
        cl = ((getattr(f, "v4", None) or {}).get("call_lines") or {}).get(via[9:])
        if cl:
            return min(cl) < line
    if via.startswith("modifier:"):
        return True  # a modifier's writes before ``_`` precede the body (conservative: the operand is resolved or dropped)
    return (e.get("line") or 0) < line


def _pin_side(params: dict) -> str | None:
    left, right = str(params.get("left") or ""), str(params.get("right") or "")
    sides = [s for s, v in (("left", left), ("right", right)) if v and not v.isdigit() and ".value" not in v]
    if not sides:
        return None
    caller_input = [s for s in sides if ".arg" in (left if s == "left" else right)]
    return (caller_input or sides)[0]


class InferenceV4(InferenceV3):
    """v3 inference with the two U4 changes above."""

    def _operand_dsl(self, f: FunctionFacts, k: str, line: int | None) -> tuple[str | None, bool]:
        if not k.startswith("storage:"):
            return super()._operand_dsl(f, k, line)
        sv = self.c.var(k[8:])
        if sv is None or sv.is_mapping or not sv.observable or not (sv.value_abi or "").startswith("uint"):
            return None, False
        prior = [e for e in f.write_effects if e["variable"] == sv.name and _before(f, e, line)]
        if not prior:
            return f"at{{P}}.{sv.name}", False
        if len(prior) == 1 and prior[0].get("op") == "assign":
            v = str(prior[0].get("value") or "")
            if v.startswith("param:"):
                return super()._operand_dsl(f, v, line)
            if v.startswith("constant:") and v[9:].isdigit():
                return v[9:], False
        return None, False

    def no_overflow_expr(self, base: list[Candidate]) -> None:
        n0 = len(self.out)
        super().no_overflow_expr(base)
        for cand in list(self.out[n0:]):
            if cand.template != "no_overflow_expr" or cand.property is None:
                continue
            p = cand.property.get("params") or {}
            if p.get("op") != "*":
                continue
            side = _pin_side(p)
            if side is None:
                continue
            bits = int(p.get("bits") or 256)
            probe = copy.deepcopy(cand)
            probe.id = f"{cand.id}.probe"
            probe.title = f"{cand.title} (probe: {p[side]} = 2**{bits - 1})"
            probe.rationale = (f"{cand.rationale}; probe: the same property checked only on runs in which {p[side]} "
                               f"equals 2**{bits - 1}, so the multiplication becomes a shift the solver can decide "
                               "(rules v4)")
            probe.evidence = [*cand.evidence, {"kind": "probe", "pinned": side, "value": f"2**{bits - 1}"}]
            probe.property["id"], probe.property["title"] = probe.id, probe.title
            probe.property["params"] = {**p, "pin": {"side": side, "exponent": bits - 1}}
            probe.property["evidence"]["justification"] = "Inferred from code (not an independently established " \
                                                          "requirement): " + probe.rationale
            probe.property["evidence"]["details"]["candidate_id"] = probe.id
            self.out.append(probe)

    def run(self) -> list[Candidate]:
        out = super().run()
        STASH[self.c.name] = {"candidates": list(out)}
        return out


def infer_candidates(c, sdg: dict) -> list[Candidate]:
    """Deterministic: the same facts always yield the same candidates in the same order."""
    env_v3.register(c)
    return InferenceV4(c, sdg).run()


# ------------------------------------------------------------------------------------------ the probe template
def _t_no_overflow_expr(self, p, reg, points, il) -> dict:
    """v3's builder; with ``params.pin`` the assertion covers only runs in which the pinned operand equals
    ``2**exponent``."""
    from patchwarden.errors import PropertyError
    from patchwarden.properties.dsl import DslContext, compile_expr
    from patchwarden.rules_v3 import templates_v3 as T

    res = T._t_no_overflow_expr(self, p, reg, points, il)
    pin = p.params.get("pin")
    if not pin or res.get("unsupported"):
        return res
    lc = T._last_call(self, p, points)
    last, before, after = lc
    expr = str(p.params[pin["side"]]).replace("{L}", str(last)).replace("{P}", str(before))
    try:
        x = compile_expr(expr, DslContext(points, il, reg, max_point=after))
    except PropertyError as exc:
        return T._unsupported(f"no_overflow_expr probe operand cannot be observed: {exc}")
    k = int(pin["exponent"])
    prefix = f"!ok{last} || "
    if not str(res.get("assertion") or "").startswith(prefix):
        return T._unsupported("no_overflow_expr probe: unexpected assertion form")
    body = res["assertion"][len(prefix):]
    res["assertion"] = f"{prefix}(uint256({x}) != (uint256(1) << {k})) || ({body})"
    res["notes"] = [*res.get("notes", []), f"probe: only runs in which {p.params[pin['side']]} == 2**{k}"]
    return res


def install() -> None:
    from patchwarden.properties.templates import TemplateCompiler

    if _ORIG:
        return
    _ORIG["builder"] = TemplateCompiler.__dict__.get("_t_no_overflow_expr")
    TemplateCompiler._t_no_overflow_expr = _t_no_overflow_expr


def uninstall() -> None:
    from patchwarden.properties.templates import TemplateCompiler

    if not _ORIG:
        return
    TemplateCompiler._t_no_overflow_expr = _ORIG.pop("builder")
