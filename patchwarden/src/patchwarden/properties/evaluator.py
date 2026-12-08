"""Exact evaluator for the Solidity boolean expressions that patchwarden compiles from property
specifications (assumptions and assertions).

It lets an independent execution backend (the Anvil JSON-RPC replay) evaluate the *same*
property that the symbolic harness asserted, over concretely observed values, instead of a
template-specific approximation.

Supported grammar (what :mod:`patchwarden.properties.dsl` and the templates emit, plus the common
Solidity forms users write in the DSL):

    literals      123  0xabc  true  false  1 ether / gwei / wei
    identifiers   observation locals and input locals bound by the caller
    casts         address(x) uint160(x) uintN(x) intN(x) bool(x) bytesN(x) type(uintN).max/min
    unary         !  -  ~
    binary        * / %  + -  << >>  < <= > >=  == !=  &  ^  |  &&  ||

Semantics follow Solidity 0.8 checked arithmetic on unsigned 256-bit words: an overflow,
underflow or division by zero raises :class:`EvaluationError` (the Solidity expression would
revert), so callers report "not evaluable" rather than guessing. ``&&``/``||`` short-circuit
exactly like Solidity: the skipped operand is parsed but never evaluated.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

UINT256_MAX = (1 << 256) - 1
UNITS = {"wei": 1, "gwei": 10**9, "ether": 10**18}

_TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<hex>0x[0-9a-fA-F]+)
  | (?P<num>\d+)
  | (?P<op>&&|\|\||==|!=|<=|>=|<<|>>|[-+*/%<>!~&|^().,])
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
""", re.X)

_BINARY_PREC = {
    "||": 1, "&&": 2,
    "|": 3, "^": 4, "&": 5,
    "==": 6, "!=": 6,
    "<": 7, "<=": 7, ">": 7, ">=": 7,
    "<<": 8, ">>": 8,
    "+": 9, "-": 9,
    "*": 10, "/": 10, "%": 10,
}


class EvaluationError(Exception):
    """The expression cannot be evaluated (unknown name, revert-equivalent arithmetic, syntax)."""


@dataclass
class _Tok:
    kind: str
    text: str


def tokenize(expr: str) -> list[_Tok]:
    out: list[_Tok] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise EvaluationError(f"unexpected character {expr[pos]!r} in {expr!r}")
        pos = m.end()
        kind = m.lastgroup
        if kind == "ws":
            continue
        out.append(_Tok(kind, m.group(kind)))
    return out


def _int_bits(name: str) -> tuple[bool, int] | None:
    m = re.fullmatch(r"(u?)int(\d*)", name)
    if not m:
        return None
    bits = int(m.group(2) or "256")
    if bits % 8 or not 8 <= bits <= 256:
        return None
    return (m.group(1) == "u", bits)


def _is_cast_name(name: str) -> bool:
    return name in ("address", "bool") or _int_bits(name) is not None or bool(
        re.fullmatch(r"bytes([1-9]|[12]\d|3[0-2])", name))


# --- parsing to an AST of tuples -------------------------------------------------------------
# ("lit", value) ("var", name) ("un", op, node) ("bin", op, l, r) ("cast", type, node)

class _Parser:
    def __init__(self, tokens: list[_Tok]):
        self.t = tokens
        self.i = 0

    def peek(self) -> _Tok | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self, text: str | None = None) -> _Tok:
        tok = self.peek()
        if tok is None or (text is not None and tok.text != text):
            raise EvaluationError(f"expected {text!r}, got {tok.text if tok else 'end of input'!r}")
        self.i += 1
        return tok

    def expr(self, min_prec: int = 1):
        left = self.unary()
        while True:
            tok = self.peek()
            if tok is None or tok.kind != "op" or tok.text not in _BINARY_PREC:
                return left
            prec = _BINARY_PREC[tok.text]
            if prec < min_prec:
                return left
            self.i += 1
            right = self.expr(prec + 1)
            left = ("bin", tok.text, left, right)

    def unary(self):
        tok = self.peek()
        if tok is None:
            raise EvaluationError("unexpected end of expression")
        if tok.kind == "op" and tok.text in ("!", "-", "~"):
            self.i += 1
            return ("un", tok.text, self.unary())
        node = self.primary()
        nxt = self.peek()
        if nxt is not None and nxt.kind == "ident" and nxt.text in UNITS:
            self.i += 1
            node = ("bin", "*", node, ("lit", UNITS[nxt.text]))
        return node

    def primary(self):
        tok = self.take()
        if tok.kind == "hex":
            return ("lit", int(tok.text, 16))
        if tok.kind == "num":
            return ("lit", int(tok.text))
        if tok.kind == "op" and tok.text == "(":
            node = self.expr()
            self.take(")")
            return node
        if tok.kind == "ident":
            name = tok.text
            if name == "true":
                return ("lit", True)
            if name == "false":
                return ("lit", False)
            if name == "type":
                self.take("(")
                tname = self.take().text
                self.take(")")
                self.take(".")
                which = self.take().text
                ib = _int_bits(tname)
                if ib is None or which not in ("max", "min"):
                    raise EvaluationError(f"unsupported type({tname}).{which}")
                unsigned, bits = ib
                if unsigned:
                    return ("lit", (1 << bits) - 1 if which == "max" else 0)
                return ("lit", (1 << (bits - 1)) - 1 if which == "max" else -(1 << (bits - 1)))
            nxt = self.peek()
            if nxt is not None and nxt.text == "(" and _is_cast_name(name):
                self.take("(")
                node = self.expr()
                self.take(")")
                return ("cast", name, node)
            return ("var", name)
        raise EvaluationError(f"unexpected token {tok.text!r}")


def parse(expr: str):
    p = _Parser(tokenize(expr))
    node = p.expr()
    if p.peek() is not None:
        raise EvaluationError(f"trailing tokens in expression: {[t.text for t in p.t[p.i:]]}")
    return node


def free_names(expr: str) -> set[str]:
    """Identifiers an expression needs bound (useful to report missing observations)."""
    out: set[str] = set()

    def walk(n):
        tag = n[0]
        if tag == "var":
            out.add(n[1])
        elif tag == "un":
            walk(n[2])
        elif tag == "bin":
            walk(n[2])
            walk(n[3])
        elif tag == "cast":
            walk(n[2])

    walk(parse(expr))
    return out


# --- evaluation -------------------------------------------------------------------------------

def _as_bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    raise EvaluationError(f"expected a bool, got {v!r}")


def _check_uint(v: Any) -> int:
    if not isinstance(v, int) or isinstance(v, bool):
        raise EvaluationError(f"expected an integer, got {v!r}")
    if v < 0 or v > UINT256_MAX:
        raise EvaluationError("checked arithmetic overflow/underflow (the Solidity expression would revert)")
    return v


def _cast(tname: str, v: Any) -> Any:
    if tname == "bool":
        return _as_bool(v)
    if isinstance(v, bool):
        raise EvaluationError(f"cannot cast bool to {tname}")
    if tname == "address":
        if v < 0 or v >= (1 << 160):
            raise EvaluationError("address() argument out of uint160 range")
        return v
    if tname.startswith("bytes"):
        return v & UINT256_MAX
    unsigned, bits = _int_bits(tname)  # type: ignore[misc]
    w = v & ((1 << bits) - 1)  # explicit conversions truncate
    if unsigned:
        return w
    return w - (1 << bits) if w >= (1 << (bits - 1)) else w


def _eval(node, env: dict[str, Any]) -> Any:
    tag = node[0]
    if tag == "lit":
        return node[1]
    if tag == "var":
        if node[1] not in env:
            raise EvaluationError(f"unbound identifier {node[1]!r}")
        return env[node[1]]
    if tag == "cast":
        return _cast(node[1], _eval(node[2], env))
    if tag == "un":
        v = _eval(node[2], env)
        if node[1] == "!":
            return not _as_bool(v)
        if node[1] == "-":
            if isinstance(v, bool):
                raise EvaluationError("unary minus on bool")
            return -v
        return UINT256_MAX ^ _check_uint(v)
    op, ln, rn = node[1], node[2], node[3]
    if op == "&&":
        return _as_bool(_eval(ln, env)) and _as_bool(_eval(rn, env))  # short-circuit
    if op == "||":
        return _as_bool(_eval(ln, env)) or _as_bool(_eval(rn, env))  # short-circuit
    a, b = _eval(ln, env), _eval(rn, env)
    if op in ("==", "!="):
        if isinstance(a, bool) != isinstance(b, bool):
            raise EvaluationError(f"type mismatch in {op}: {a!r} vs {b!r}")
        return (a == b) if op == "==" else (a != b)
    if isinstance(a, bool) or isinstance(b, bool):
        raise EvaluationError(f"operator {op} applied to a bool")
    if op == "<":
        return a < b
    if op == "<=":
        return a <= b
    if op == ">":
        return a > b
    if op == ">=":
        return a >= b
    if op == "+":
        return _check_uint(_check_uint(a) + _check_uint(b))
    if op == "-":
        return _check_uint(_check_uint(a) - _check_uint(b))
    if op == "*":
        return _check_uint(_check_uint(a) * _check_uint(b))
    if op in ("/", "%"):
        if _check_uint(b) == 0:
            raise EvaluationError("division by zero (the Solidity expression would revert)")
        return _check_uint(a) // b if op == "/" else _check_uint(a) % b
    if op == "<<":
        return (_check_uint(a) << _check_uint(b)) & UINT256_MAX
    if op == ">>":
        return _check_uint(a) >> _check_uint(b)
    if op == "&":
        return _check_uint(a) & _check_uint(b)
    if op == "|":
        return _check_uint(a) | _check_uint(b)
    if op == "^":
        return _check_uint(a) ^ _check_uint(b)
    raise EvaluationError(f"unsupported operator {op}")


def evaluate(expr: str, env: dict[str, Any]) -> Any:
    """Evaluate a compiled expression. ``env`` maps identifiers to Python ints/bools (addresses
    are ints)."""
    return _eval(parse(expr), env)


def evaluate_bool(expr: str, env: dict[str, Any]) -> bool:
    return _as_bool(evaluate(expr, env))
