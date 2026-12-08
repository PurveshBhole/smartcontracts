"""A small, validated expression language for property assumptions and assertions.

Expressions are Solidity boolean/arithmetic expressions extended with *state references*:

    pre.X / post.X                  scalar state variable X at the start / end of the sequence
    pre.M[k] / post.M[k1][k2]       (nested) mapping entries
    pre.eth(a) / post.eth(a)        ether balance of address expression a
    before.X / after.X              state immediately before / after the current step
                                    (only inside per-step assertions)
    at<k>.X                         state after the first k transactions of the sequence
                                    (at0 = pre, at<depth> = post); Phase 2 relational templates

and *input references*:

    caller                          the adversary address (single-caller properties)
    s0.caller, s1.value, s0.ok      per-step caller / msg.value / call success
    s0.<param>, arg.<param>         function arguments (arg.* = step 0)
    target, deployer

State references are compiled into observation locals captured at the right point of the
call sequence; the remaining text must only contain identifiers from an allowlist, so
assignments, function calls with side effects and arbitrary code are rejected.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from patchwarden.analysis.facts import StateVar
from patchwarden.errors import PropertyError

POINT_WORDS = ("pre", "post", "before", "after", "at<k>")
_OBS_START = re.compile(r"\b(pre|post|before|after|at\d+)\.(?:(eth)\s*\(|([A-Za-z_]\w*))")
_STEP_REF = re.compile(r"\b(s\d+)\.([A-Za-z_]\w*)\b")
_ARG_REF = re.compile(r"\barg\.([A-Za-z_]\w*)\b")
_IDENT = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\b")
_SINGLE_EQ = re.compile(r"(?<![=!<>])=(?!=)")

ALLOWED_WORDS = {
    "true", "false", "type", "max", "min", "wei", "gwei", "ether",
    "address", "bool", "bytes32",
    *(f"uint{n}" for n in range(8, 257, 8)), *(f"int{n}" for n in range(8, 257, 8)), "uint", "int",
    *(f"bytes{n}" for n in range(1, 33)),
}

ZERO_OF = {"address": "address(0)", "bool": "false"}


def zero_literal(abi: str) -> str:
    if abi in ZERO_OF:
        return ZERO_OF[abi]
    if abi.startswith("bytes"):
        return f"{abi}(0)"
    return "0"


def solidity_type(abi: str) -> str:
    return abi


@dataclass
class Observation:
    local: str
    point: int
    kind: str  # "storage" | "raw" | "eth"
    var: str | None
    keys: list[str]
    sol_type: str
    address_expr: str | None
    text: str
    slot: int | None = None
    offset: int | None = None
    size_bytes: int | None = None
    key_abis: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return dict(self.__dict__)


class ObservationRegistry:
    def __init__(self, layout: dict[str, StateVar], prefix: str = "o"):
        self.layout = layout
        self.prefix = prefix
        self._by_key: dict[tuple, Observation] = {}
        self.items: list[Observation] = []

    def _new(self, **kw) -> Observation:
        obs = Observation(local=f"{self.prefix}{len(self.items)}", **kw)
        self.items.append(obs)
        return obs

    def storage(self, point: int, var: str, keys: list[str], text: str, raw: bool = False) -> Observation:
        sv = self.layout.get(var)
        if sv is None:
            raise PropertyError(f"unknown state variable {var!r} (known: {sorted(self.layout)})")
        if not sv.observable:
            raise PropertyError(f"state variable {var!r} of type {sv.type} cannot be observed in Phase 1 "
                                "(needs a known slot and an elementary value type)")
        if len(keys) != len(sv.key_abis):
            raise PropertyError(f"{var!r} expects {len(sv.key_abis)} index expression(s), got {len(keys)}")
        key = ("raw" if raw else "storage", point, var, tuple(keys))
        if key not in self._by_key:
            self._by_key[key] = self._new(point=point, kind="raw" if raw else "storage", var=var, keys=list(keys),
                                          sol_type="uint256" if raw else solidity_type(sv.value_abi),
                                          address_expr=None, text=text, slot=sv.slot, offset=sv.offset or 0,
                                          size_bytes=sv.size_bytes, key_abis=list(sv.key_abis))
        return self._by_key[key]

    def eth(self, point: int, addr_expr: str, text: str) -> Observation:
        key = ("eth", point, addr_expr)
        if key not in self._by_key:
            self._by_key[key] = self._new(point=point, kind="eth", var=None, keys=[], sol_type="uint256",
                                          address_expr=addr_expr, text=text)
        return self._by_key[key]

    def at_point(self, p: int) -> list[Observation]:
        return [o for o in self.items if o.point == p]


@dataclass
class DslContext:
    points: dict[str, int]
    names: dict[str, str]  # DSL input name -> Solidity expression
    registry: ObservationRegistry
    max_point: int | None = None  # observations must be at or before this point (assumptions: 0)
    extra_allowed: set[str] = field(default_factory=set)


def _matching(text: str, start: int, open_ch: str, close_ch: str) -> int:
    """Index of the bracket closing the one at ``start``."""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    raise PropertyError(f"unbalanced {open_ch}{close_ch} in expression: {text!r}")


def _compile_inputs(text: str, ctx: DslContext) -> str:
    def step_ref(m: re.Match) -> str:
        key = f"{m.group(1)}.{m.group(2)}"
        if key not in ctx.names:
            raise PropertyError(f"unknown step reference {key!r}")
        return ctx.names[key]

    def arg_ref(m: re.Match) -> str:
        key = f"arg.{m.group(1)}"
        if key not in ctx.names:
            raise PropertyError(f"unknown argument reference {key!r}")
        return ctx.names[key]

    text = _STEP_REF.sub(step_ref, text)
    text = _ARG_REF.sub(arg_ref, text)

    def ident(m: re.Match) -> str:
        word = m.group(1)
        return ctx.names.get(word, word)

    return _IDENT.sub(ident, text)


def compile_expr(expr: str, ctx: DslContext) -> str:
    """Compile a DSL expression into Solidity, registering the observations it needs."""
    if not isinstance(expr, str) or not expr.strip():
        raise PropertyError("empty expression")
    if any(ch in expr for ch in ";{}\"'`\\"):
        raise PropertyError(f"forbidden character in expression: {expr!r}")
    if _SINGLE_EQ.search(expr.replace("==", "  ").replace("!=", "  ").replace("<=", "  ").replace(">=", "  ")):
        raise PropertyError(f"assignment is not allowed in expressions: {expr!r}")
    out: list[str] = []
    i = 0
    generated: set[str] = set()
    while i < len(expr):
        m = _OBS_START.search(expr, i)
        if not m:
            out.append(_compile_inputs(expr[i:], ctx))
            break
        out.append(_compile_inputs(expr[i:m.start()], ctx))
        word = m.group(1)
        if word not in ctx.points:
            raise PropertyError(f"'{word}.' is not available in this context (available: {sorted(ctx.points)})")
        point = ctx.points[word]
        if ctx.max_point is not None and point > ctx.max_point:
            raise PropertyError(f"'{word}.' cannot be used here (assumptions may only reference the pre-state)")
        if m.group(2):  # eth(
            open_idx = m.end() - 1
            close_idx = _matching(expr, open_idx, "(", ")")
            inner = compile_expr(expr[open_idx + 1:close_idx], DslContext(ctx.points, ctx.names, ctx.registry,
                                                                          point, ctx.extra_allowed))
            obs = ctx.registry.eth(point, inner, expr[m.start():close_idx + 1])
            out.append(obs.local)
            generated.add(obs.local)
            i = close_idx + 1
            continue
        var = m.group(3)
        j = m.end()
        keys: list[str] = []
        while j < len(expr) and expr[j] == "[":
            close_idx = _matching(expr, j, "[", "]")
            keys.append(compile_expr(expr[j + 1:close_idx], DslContext(ctx.points, ctx.names, ctx.registry,
                                                                       point, ctx.extra_allowed)))
            j = close_idx + 1
        obs = ctx.registry.storage(point, var, keys, expr[m.start():j])
        out.append(obs.local)
        generated.add(obs.local)
        i = j
    sol = "".join(out)
    _validate_identifiers(sol, ctx, generated)
    return f"({sol.strip()})"


def _validate_identifiers(sol: str, ctx: DslContext, generated: set[str]) -> None:
    allowed = ALLOWED_WORDS | set(ctx.names.values()) | ctx.extra_allowed | generated | {
        o.local for o in ctx.registry.items}
    # Names may be compound Solidity expressions (e.g. "address(this)"); allow their identifiers.
    for v in list(ctx.names.values()):
        allowed |= set(re.findall(r"[A-Za-z_]\w*", v))
    for m in _IDENT.finditer(sol):
        word = m.group(1)
        if word not in allowed:
            raise PropertyError(f"unknown identifier {word!r} in expression (compiled: {sol!r})")
