"""Per-function state effects and guard comparisons extracted from SlithIR (Phase 2 facts).

These facts feed the Semantic Dependency Graph and deterministic property inference. They are
*syntactic* summaries of what a function does to storage, recorded with the evidence (line,
expression, containing function) needed to justify an inferred property:

``write_effects`` -- one record per storage write (directly or through internal calls/modifiers)::

    {"variable": "balances", "keys": ["msg.sender"], "op": "rmw", "operator": "+",
     "operand": "msg.value", "value": None, "via": "function", "line": 14, "expression": "..."}

    op ∈ assign (value = kind of the assigned value), rmw (read-modify-write of the same location:
    operator + operand), toggle (x = !x), delete.

``guard_comparisons`` -- one record per comparison of a storage location inside a
``require``/``assert`` (function body, modifiers, internal helpers)::

    {"variable": "state", "keys": [], "op": "==", "other": "constant:0", ...}

Value kinds: ``constant:<v>`` (enum members are resolved to their integer value, bools to
true/false), ``param:<name>``, ``msg.sender``, ``msg.value``, ``tx.origin``, ``env:<name>``,
``storage:<var>``, ``not:<kind>``, ``expr`` (computed), ``other``.

Limitations (recorded in docs): ``if (cond) revert()`` guards are not recognised as guards;
parameters of internal callees are reported under the callee's parameter names (``via``
says which function they belong to); struct members and arrays are summarised as ``other`` keys.
"""

from __future__ import annotations

from typing import Any

MAX_DEPTH = 3
_FLIP = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}
_CMP = set(_FLIP)


def _line(node: Any) -> int | None:
    try:
        lines = node.source_mapping.lines
        return int(lines[0]) if lines else None
    except Exception:
        return None


def collect_effects(f: Any) -> tuple[list[dict], list[dict]]:
    """(write_effects, guard_comparisons) for function ``f`` including its modifiers and the
    internal functions it calls (up to MAX_DEPTH)."""
    from slither.core.declarations import SolidityVariableComposed
    from slither.core.declarations.enum import Enum
    from slither.core.declarations.solidity_variables import SolidityFunction
    from slither.core.variables.local_variable import LocalVariable
    from slither.core.variables.state_variable import StateVariable
    from slither.slithir.operations import (
        Assignment,
        Binary,
        Delete,
        Index,
        InternalCall,
        Member,
        SolidityCall,
        TypeConversion,
        Unary,
    )
    from slither.slithir.operations.unary import UnaryType
    from slither.slithir.variables import Constant, ReferenceVariable, TemporaryVariable

    effects: list[dict] = []
    guards: list[dict] = []
    seen: set = set()
    checks = {SolidityFunction("require(bool)"), SolidityFunction("require(bool,string)"),
              SolidityFunction("assert(bool)")}

    def scan(fn: Any, via: str, depth: int, bind: dict | None = None) -> None:
        # Phase 3.1: callee parameters are bound to the caller's argument kinds (``bind``), so keys such as
        # ``_balances[from]`` inside an internal helper resolve to ``msg.sender`` / ``param:<entry param>``.
        bind = bind or {}
        key = (id(fn), tuple(sorted(bind.items())))
        if fn is None or depth > MAX_DEPTH or key in seen or not hasattr(fn, "nodes"):
            return
        seen.add(key)
        params = {id(p) for p in getattr(fn, "parameters", [])}
        local_alias: dict[int, tuple] = {}  # local variable holding a storage read -> (var, keys)
        local_kind: dict[int, str] = {}  # local variable -> kind of the value assigned to it (msg.sender, param:x ...)
        temp_arith: dict[int, tuple] = {}  # TMP = <storage-or-alias> <op> <other> -> (op, loc, other kind)
        pending: list[tuple] = []  # (callee, bind) for internal calls with bound arguments
        refs: dict[int, tuple] = {}  # REF -> ("storage", var, keys) | ("const", kind)
        temps: dict[int, str] = {}  # TMP -> kind
        temp_loc: dict[int, tuple] = {}  # TMP that is a (converted) storage read -> (var, keys)
        temp_not_loc: dict[int, tuple] = {}  # TMP = !<storage bool> -> (var, keys)
        temp_cmp: dict[int, dict] = {}  # TMP = <storage> <op> <other>

        def kind(v: Any) -> str:
            if isinstance(v, Constant):
                val = v.value
                if isinstance(val, bool):
                    return f"constant:{'true' if val else 'false'}"
                return f"constant:{val}"
            if isinstance(v, ReferenceVariable):
                r = refs.get(id(v))
                if r and r[0] == "const":
                    return r[1]
                if r and r[0] == "storage":
                    return f"storage:{r[1]}"
                return "other"
            if isinstance(v, StateVariable):
                return f"constant:{v.expression}" if v.is_constant and v.expression is not None else f"storage:{v.name}"
            if isinstance(v, SolidityVariableComposed):
                return v.name if v.name in ("msg.sender", "msg.value", "tx.origin") else f"env:{v.name}"
            if isinstance(v, LocalVariable) and id(v) in params:
                return bind.get(id(v), f"param:{v.name}")
            if isinstance(v, TemporaryVariable):
                return temps.get(id(v), "expr")
            if isinstance(v, LocalVariable):
                return local_kind.get(id(v), "other")
            return "other"

        def loc(v: Any) -> tuple | None:
            if isinstance(v, StateVariable) and not v.is_constant and not getattr(v, "is_immutable", False):
                return (v.name, ())
            if isinstance(v, ReferenceVariable):
                r = refs.get(id(v))
                if r and r[0] == "storage":
                    return (r[1], tuple(r[2]))
            if isinstance(v, TemporaryVariable):
                return temp_loc.get(id(v))
            return None

        def rloc(v: Any) -> tuple | None:  # a storage location read directly or through a local alias
            return loc(v) or (local_alias.get(id(v)) if isinstance(v, LocalVariable) else None)

        for node in fn.nodes:
            line = _line(node)
            expr = str(node.expression) if node.expression is not None else str(node)
            unchecked = not getattr(getattr(node, "scope", None), "is_checked", True)
            for ir in node.irs:
                if isinstance(ir, InternalCall) and getattr(ir, "function", None) is not None:
                    callee = ir.function
                    rs = return_summary(callee)
                    if ir.lvalue is not None and rs is not None:
                        if rs[0] == "principal":
                            temps[id(ir.lvalue)] = rs[1]
                        elif rs[0] == "state":
                            temp_loc[id(ir.lvalue)] = (rs[1], ())
                            temps[id(ir.lvalue)] = f"storage:{rs[1]}"
                    b = {id(p): kind(a) for p, a in zip(getattr(callee, "parameters", []) or [], ir.arguments or [])}
                    pending.append((callee, b))
                    continue
                if isinstance(ir, Index):
                    base = loc(ir.variable_left)
                    if base is not None:
                        refs[id(ir.lvalue)] = ("storage", base[0], [*base[1], kind(ir.variable_right)])
                elif isinstance(ir, Member):
                    left = ir.variable_left
                    if isinstance(left, Enum):
                        name = str(ir.variable_right)
                        if name in left.values:
                            refs[id(ir.lvalue)] = ("const", f"constant:{left.values.index(name)}")
                    else:
                        base = loc(left)
                        if base is not None:
                            refs[id(ir.lvalue)] = ("storage", base[0], [*base[1], f".{ir.variable_right}"])
                elif isinstance(ir, TypeConversion):
                    temps[id(ir.lvalue)] = kind(ir.variable)
                    lv = loc(ir.variable)
                    if lv is not None:
                        temp_loc[id(ir.lvalue)] = lv
                elif isinstance(ir, Unary) and ir.type == UnaryType.BANG:
                    temps[id(ir.lvalue)] = f"not:{kind(ir.rvalue)}"
                    lv = loc(ir.rvalue)
                    if lv is not None:
                        temp_not_loc[id(ir.lvalue)] = lv
                elif isinstance(ir, Binary):
                    op = getattr(ir.type, "value", str(ir.type))
                    target = loc(ir.lvalue) if not isinstance(ir.lvalue, TemporaryVariable) else None
                    if target is not None:  # write: x = x <op> y  (or x = a <op> b)
                        l, r = loc(ir.variable_left), loc(ir.variable_right)
                        if l == target or r == target:
                            other = ir.variable_right if l == target else ir.variable_left
                            effects.append({"variable": target[0], "keys": list(target[1]), "op": "rmw",
                                            "operator": op, "operand": kind(other), "value": None,
                                            "via": via, "line": line, "expression": expr, "unchecked": unchecked})
                        else:
                            effects.append({"variable": target[0], "keys": list(target[1]), "op": "assign",
                                            "operator": None, "operand": None, "value": "expr",
                                            "via": via, "line": line, "expression": expr, "unchecked": unchecked})
                    else:
                        temps[id(ir.lvalue)] = "expr"
                        if op in ("+", "-", "*") and isinstance(ir.lvalue, TemporaryVariable):
                            l2, r2 = rloc(ir.variable_left), rloc(ir.variable_right)
                            if l2 is not None:
                                temp_arith[id(ir.lvalue)] = (op, l2, kind(ir.variable_right))
                            elif r2 is not None and op in ("+", "*"):
                                temp_arith[id(ir.lvalue)] = (op, r2, kind(ir.variable_left))
                        if op in _CMP:
                            l, r = loc(ir.variable_left), loc(ir.variable_right)
                            if l is not None or r is not None:
                                if l is not None:
                                    rec = {"variable": l[0], "keys": list(l[1]), "op": op,
                                           "other": kind(ir.variable_right)}
                                else:
                                    rec = {"variable": r[0], "keys": list(r[1]), "op": _FLIP[op],
                                           "other": kind(ir.variable_left)}
                                temp_cmp[id(ir.lvalue)] = rec
                elif isinstance(ir, Assignment):
                    target = loc(ir.lvalue)
                    if target is not None:
                        ta = temp_arith.get(id(ir.rvalue))
                        if ta is not None and ta[1] == target:  # x = <read of x> <op> y (possibly via a local)
                            effects.append({"variable": target[0], "keys": list(target[1]), "op": "rmw",
                                            "operator": ta[0], "operand": ta[2], "value": None, "via": via,
                                            "line": line, "expression": expr, "unchecked": unchecked,
                                            "through_local": True})
                            continue
                        value = kind(ir.rvalue)
                        toggled = id(ir.rvalue) in temp_not_loc and temp_not_loc[id(ir.rvalue)] == target
                        effects.append({"variable": target[0], "keys": list(target[1]),
                                        "op": "toggle" if toggled else "assign", "operator": None, "operand": None,
                                        "value": None if toggled else value, "via": via, "line": line,
                                        "expression": expr, "unchecked": unchecked})
                    elif isinstance(ir.lvalue, LocalVariable) and id(ir.lvalue) not in params:
                        lv = loc(ir.rvalue)
                        if lv is not None:
                            local_alias[id(ir.lvalue)] = lv
                        else:
                            local_alias.pop(id(ir.lvalue), None)
                        k = kind(ir.rvalue)
                        if k.startswith(("msg.sender", "param:", "constant:", "storage:", "tx.origin")):
                            local_kind[id(ir.lvalue)] = k
                        else:
                            local_kind.pop(id(ir.lvalue), None)
                    elif isinstance(ir.lvalue, TemporaryVariable):
                        temps[id(ir.lvalue)] = kind(ir.rvalue)
                elif isinstance(ir, Delete):
                    target = loc(ir.lvalue)
                    if target is not None:
                        effects.append({"variable": target[0], "keys": list(target[1]), "op": "delete",
                                        "operator": None, "operand": None, "value": None, "via": via,
                                        "line": line, "expression": expr})
                elif isinstance(ir, SolidityCall) and ir.function in checks and ir.arguments:
                    arg = ir.arguments[0]
                    rec = None
                    if id(arg) in temp_cmp:
                        rec = dict(temp_cmp[id(arg)])
                    elif id(arg) in temp_not_loc:
                        v, keys = temp_not_loc[id(arg)]
                        rec = {"variable": v, "keys": list(keys), "op": "==", "other": "constant:false"}
                    elif loc(arg) is not None:
                        v, keys = loc(arg)
                        rec = {"variable": v, "keys": list(keys), "op": "==", "other": "constant:true"}
                    if rec is not None:
                        rec.update({"via": via, "line": line, "expression": expr})
                        guards.append(rec)
            handled = {id(callee) for callee, _b in pending}
            for callee, b in pending:
                scan(callee, f"internal:{getattr(callee, 'name', '?')}", depth + 1, b)
            pending.clear()
            for ic in getattr(node, "internal_calls", []):  # anything not seen as an InternalCall IR
                callee = getattr(ic, "function", ic)
                if id(callee) not in handled:
                    scan(callee, f"internal:{getattr(callee, 'name', '?')}", depth + 1)

    for m in getattr(f, "modifiers", []):
        scan(m, f"modifier:{m.name}", 1)
    scan(f, "function", 0)
    return _dedup(effects), _dedup(guards)


_RET_CACHE: dict[int, tuple | None] = {}


def return_summary(fn: Any, depth: int = 0) -> tuple | None:
    """What an internal function returns, when it is one simple thing (Phase 3.1): ``("principal",
    "msg.sender")`` for ``_msgSender()``-style helpers, ``("state", name)`` for a getter of one storage
    variable (``owner()``). ``None`` otherwise. Used to resolve keys and comparisons through helpers."""
    from slither.core.declarations import SolidityVariableComposed
    from slither.core.variables.state_variable import StateVariable
    from slither.slithir.operations import InternalCall, Return, TypeConversion

    if fn is None or depth > 3 or not hasattr(fn, "nodes"):
        return None
    if id(fn) in _RET_CACHE:
        return _RET_CACHE[id(fn)]
    _RET_CACHE[id(fn)] = None
    tmp: dict[int, tuple] = {}
    found: set = set()
    for node in fn.nodes:
        for ir in node.irs:
            if isinstance(ir, InternalCall) and ir.lvalue is not None:
                rs = return_summary(ir.function, depth + 1)
                if rs is not None:
                    tmp[id(ir.lvalue)] = rs
            elif isinstance(ir, TypeConversion) and id(ir.variable) in tmp:
                tmp[id(ir.lvalue)] = tmp[id(ir.variable)]
            elif isinstance(ir, Return):
                vals = [v for v in ir.values if v is not None]
                if len(vals) != 1:
                    found.add(None)
                    continue
                v = vals[0]
                if isinstance(v, SolidityVariableComposed) and v.name == "msg.sender":
                    found.add(("principal", "msg.sender"))
                elif isinstance(v, StateVariable) and not v.is_constant:
                    found.add(("state", v.name))
                elif id(v) in tmp:
                    found.add(tmp[id(v)])
                else:
                    found.add(None)
    out = found.pop() if len(found) == 1 else None
    _RET_CACHE[id(fn)] = out
    return out


def _dedup(records: list[dict]) -> list[dict]:
    out, keys = [], set()
    for r in records:
        k = tuple(sorted((k, str(v)) for k, v in r.items()))
        if k not in keys:
            keys.add(k)
            out.append(r)
    return out
