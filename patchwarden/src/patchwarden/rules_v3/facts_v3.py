"""Rules v3: extra code facts, patched into the frozen Slither extractor at run time (see ``install``).

Nothing under ``analysis/`` is edited; the frozen extractor is wrapped in the patched process only.

Changed frozen behaviour (v3):

* ``_Extractor.collect_external_calls``: a call to an internal or private library function (``x.add(y)`` under
  ``using SafeMath for uint``) is library code compiled into the contract, not an external call. v1/v2 recorded
  it as one, so every SafeMath-using function looked like it had external effects (and v2's no_free_credit and the
  v1 idempotency rule skipped it).
* ``_Extractor.contract_facts``: a function Slither lists as unimplemented but which a public state variable of the
  same name implements (an interface getter) no longer makes the contract abstract. Such a contract compiles and
  deploys; v1/v2 reported "no deployable contract" for it.

Added facts (attribute ``v3`` on FunctionFacts / ContractFacts; used only by the v3 rules):

  function ``arith``          every ``+`` / ``*`` on value types: operand provenance (param:, msg.value,
                              storage:, constant:), whether it is checked (solc >= 0.8 outside ``unchecked``),
                              and where the result goes (storage, an ether amount, an internal call argument)
  function ``block_taint``    block data (timestamp, number, difficulty/prevrandao, coinbase, gaslimit, blockhash)
                              followed through assignments, conversions, hashing, ``%`` and byte indexing into a
                              branch condition, a storage index or a payment
  function ``self_delegatecall``  ``address(this).delegatecall(data)`` with ``data`` from a parameter
  function ``callee_names``   internal callees (transitively) by name, to attribute facts of private helpers
  function ``eth_payees``     state variables (through ``payable(x)`` conversions) that receive ether
  function ``unconditional_writes``  state variables written on EVERY path through the function body (the write
                              node dominates every exit; one level of internal calls followed)
  contract ``struct_maps``       ``mapping(<elementary> => struct)`` variables whose first struct member is an
                                 elementary value: its ABI type and size (member 0 sits at the entry's base slot)
  contract ``address_literals``  hard-coded 20-byte addresses in the analysed file (environment stubs)
  contract ``stub_functions``    selector -> return ABI types of every external/public function declared in the
                                 analysed file (the environment stub answers them with neutral values)
  contract ``getter_implemented``  function names counted as implemented by a public state variable
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from patchwarden.analysis.facts import ExternalCall
from patchwarden.logging_utils import get_logger

log = get_logger("rules_v3")

BLOCK_SOURCES = {"block.timestamp", "now", "block.number", "block.difficulty", "block.prevrandao",
                 "block.coinbase", "block.gaslimit", "block.basefee"}
HASH_FUNCS = ("keccak256", "sha3", "sha256", "ripemd160")
_ADDR_LIT = re.compile(r"(?<![0-9a-fA-Fx])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
MIN_LITERAL_ADDRESS = 0x10000  # precompiles and small sentinels are never stubbed

_ORIG: dict[str, Any] = {}


# ------------------------------------------------------------------------------------------ helpers
def _lines(obj: Any) -> list[int]:
    try:
        return list(obj.source_mapping.lines)
    except Exception:
        return []


def _solc_lt_08(fn: Any) -> bool:
    v = getattr(getattr(fn, "compilation_unit", None), "solc_version", None) or ""
    m = re.match(r"0\.(\d+)\.", str(v))
    return bool(m) and int(m.group(1)) < 8


def abi_of_type(t: Any) -> str | None:
    """ABI type string of a Slither type for a return value; None for structs/mappings/tuples."""
    from slither.core.solidity_types import ArrayType, ElementaryType, UserDefinedType

    if isinstance(t, ElementaryType):
        n = str(t.name)
        return {"uint": "uint256", "int": "int256", "byte": "bytes1"}.get(n, n)
    if isinstance(t, UserDefinedType):
        from slither.core.declarations import Contract, Enum

        if isinstance(t.type, Contract):
            return "address"
        if isinstance(t.type, Enum):
            return "uint8"
        return None
    if isinstance(t, ArrayType) and not t.is_fixed_array:
        inner = abi_of_type(t.type)
        return None if inner is None else f"{inner}[]"
    return None


# ------------------------------------------------------------------------------------------ external calls
def collect_external_calls(self, f: Any) -> list[ExternalCall]:
    """The frozen collection, minus calls to internal/private library functions (inlined library code)."""
    from slither.slithir.operations import HighLevelCall, LibraryCall, LowLevelCall, Send, Transfer

    calls: list[ExternalCall] = []
    funcs = [f] + [getattr(ic, "function", ic) for ic in f.all_internal_calls()] + list(f.modifiers)
    seen_fn: set = set()
    for fn in funcs:
        if not hasattr(fn, "nodes") or id(fn) in seen_fn:
            continue
        seen_fn.add(id(fn))
        for node in fn.nodes:
            expr = str(node.expression) if node.expression is not None else ""
            for ir in node.irs:
                if isinstance(ir, LowLevelCall):
                    calls.append(ExternalCall(
                        kind=str(ir.function_name), destination=str(ir.destination),
                        destination_kind=self.destination_kind(ir.destination, fn),
                        forwards_all_gas=ir.call_gas is None,
                        sends_value=ir.call_value is not None and str(ir.call_value) != "0",
                        expression=expr, lines=_lines(node)))
                elif isinstance(ir, (Transfer, Send)):
                    calls.append(ExternalCall(
                        kind="transfer" if isinstance(ir, Transfer) else "send",
                        destination=str(ir.destination),
                        destination_kind=self.destination_kind(ir.destination, fn),
                        forwards_all_gas=False, sends_value=True, expression=expr, lines=_lines(node)))
                elif isinstance(ir, HighLevelCall):
                    if isinstance(ir, LibraryCall):
                        callee = getattr(ir, "function", None)
                        if str(getattr(callee, "visibility", "")) in ("internal", "private"):
                            continue  # compiled into the contract: not an external effect (v3)
                    dest = ir.destination
                    calls.append(ExternalCall(
                        kind="high_level", destination=f"{dest}.{getattr(ir, 'function_name', '')}",
                        destination_kind=self.destination_kind(dest, fn),
                        forwards_all_gas=ir.call_gas is None,
                        sends_value=ir.call_value is not None and str(ir.call_value) != "0",
                        expression=expr, lines=_lines(node)))
    return calls


# ------------------------------------------------------------------------------------------ function extras
class _Prov:
    """Operand provenance inside one function body (no SSA; straight-line approximation)."""

    def __init__(self, fn: Any):
        self.fn = fn
        self.params = {id(p): p.name for p in (getattr(fn, "parameters", None) or [])}
        self.local: dict[int, str] = {}
        self.tmp: dict[int, str] = {}

    def kind(self, v: Any) -> str:
        from slither.core.declarations import SolidityVariable, SolidityVariableComposed
        from slither.core.solidity_types import ElementaryType
        from slither.core.variables.local_variable import LocalVariable
        from slither.core.variables.state_variable import StateVariable
        from slither.slithir.variables import Constant, TemporaryVariable

        if isinstance(v, Constant):
            return f"constant:{v.value}"
        if isinstance(v, StateVariable):
            if v.is_constant:
                return f"constant_var:{v.name}"
            if getattr(v, "is_immutable", False):
                return f"immutable:{v.name}"
            return f"storage:{v.name}" if isinstance(v.type, ElementaryType) else "other"
        if isinstance(v, SolidityVariableComposed):
            n = str(v.name)
            return n if n in ("msg.value", "msg.sender", "tx.origin") else f"env:{n}"
        if isinstance(v, SolidityVariable):
            n = str(v.name)
            return "env:block.timestamp" if n == "now" else f"env:{n}"
        if isinstance(v, LocalVariable) and id(v) in self.params:
            return f"param:{self.params[id(v)]}"
        if isinstance(v, LocalVariable):
            return self.local.get(id(v), "other")
        if isinstance(v, TemporaryVariable):
            return self.tmp.get(id(v), "expr")
        return "other"

    def note(self, ir: Any) -> None:
        from slither.core.variables.local_variable import LocalVariable
        from slither.slithir.operations import Assignment, TypeConversion
        from slither.slithir.variables import TemporaryVariable

        if isinstance(ir, Assignment) and isinstance(ir.lvalue, LocalVariable) and id(ir.lvalue) not in self.params:
            self.local[id(ir.lvalue)] = self.kind(ir.rvalue)
        elif isinstance(ir, TypeConversion) and isinstance(ir.lvalue, TemporaryVariable):
            self.tmp[id(ir.lvalue)] = self.kind(ir.variable)


def _storage_lvalue(v: Any) -> bool:
    from slither.core.variables.state_variable import StateVariable
    from slither.slithir.variables import ReferenceVariable

    if isinstance(v, StateVariable):
        return True
    if isinstance(v, ReferenceVariable):
        return isinstance(getattr(v, "points_to_origin", None), StateVariable)
    return False


def _ir_reads(ir: Any) -> list:
    try:
        return list(ir.read)
    except Exception:
        return []


def _sinks(irs: list, start: int, seed: Any) -> set[str]:
    """Where a value computed at ``irs[start]`` flows within the same function (forward taint, no SSA)."""
    from slither.slithir.operations import (HighLevelCall, InternalCall, LibraryCall, LowLevelCall, Return, Send,
                                            Transfer)

    tainted = {id(seed)}
    out: set[str] = set()
    for ir in irs[start + 1:]:
        reads = _ir_reads(ir)
        hit = any(id(r) in tainted for r in reads)
        if not hit:
            continue
        if isinstance(ir, (Transfer, Send)) and id(getattr(ir, "call_value", None)) in tainted:
            out.add("ether")
        if isinstance(ir, (LowLevelCall, HighLevelCall)) and not isinstance(ir, LibraryCall) \
                and id(getattr(ir, "call_value", None)) in tainted:
            out.add("ether")
        if isinstance(ir, InternalCall) or isinstance(ir, LibraryCall):
            out.add("internal")
        if isinstance(ir, Return):
            out.add("return")
        lv = getattr(ir, "lvalue", None)
        if lv is not None:
            if _storage_lvalue(lv):
                out.add("storage")
            tainted.add(id(lv))
    return out


def _arith(fn: Any) -> list[dict]:
    from slither.slithir.operations import Binary, BinaryType

    ops = {BinaryType.ADDITION: "+", BinaryType.MULTIPLICATION: "*"}
    legacy = _solc_lt_08(fn)
    prov = _Prov(fn)
    irs, nodes = [], []
    for node in fn.nodes:
        for ir in node.irs:
            irs.append(ir)
            nodes.append(node)
    out = []
    for i, ir in enumerate(irs):
        prov.note(ir)
        if not isinstance(ir, Binary) or ir.type not in ops:
            continue
        node = nodes[i]
        checked = (not legacy) and bool(getattr(getattr(node, "scope", None), "is_checked", True))
        try:
            typ = str(ir.lvalue.type)
        except Exception:
            typ = "uint256"
        out.append({"op": ops[ir.type], "left": prov.kind(ir.variable_left), "right": prov.kind(ir.variable_right),
                    "type": {"uint": "uint256", "int": "int256"}.get(typ, typ), "checked": checked,
                    "sinks": sorted(_sinks(irs, i, ir.lvalue)), "line": (_lines(node) or [None])[0],
                    "expression": str(node.expression) if node.expression is not None else ""})
    return out


def _block_taint(fn: Any) -> dict:
    from slither.core.declarations import SolidityFunction, SolidityVariable, SolidityVariableComposed
    from slither.slithir.operations import (Binary, BinaryType, Condition, HighLevelCall, Index, InternalCall,
                                            LowLevelCall, Send, SolidityCall, Transfer)

    tainted: set[int] = set()
    mixed: set[int] = set()  # tainted values that went through a hash, a modulo or a byte index
    rec = {"sources": set(), "to_condition": False, "to_index": False, "to_payment": False, "to_storage": False,
           "to_call": False, "mixed": False, "lines": set()}

    def is_src(v: Any) -> str | None:
        if isinstance(v, (SolidityVariableComposed, SolidityVariable)) and str(v.name) in BLOCK_SOURCES:
            return "block.timestamp" if str(v.name) == "now" else str(v.name)
        return None

    for node in fn.nodes:
        for ir in node.irs:
            reads = _ir_reads(ir)
            srcs = [s for s in (is_src(r) for r in reads) if s]
            hit = bool(srcs) or any(id(r) in tainted for r in reads)
            lv = getattr(ir, "lvalue", None)
            if isinstance(ir, SolidityCall):
                fname = str(getattr(ir, "function", ""))
                if fname.startswith(("blockhash", "block.blockhash")):
                    rec["sources"].add("blockhash")
                    if lv is not None:
                        tainted.add(id(lv))
                    rec["lines"].update(_lines(node))
                    continue
                if hit and fname.startswith(("require", "assert")):
                    rec["to_condition"] = True
                    rec["lines"].update(_lines(node))
                if hit and fname.startswith(HASH_FUNCS) and lv is not None:
                    mixed.add(id(lv))
            if not hit:
                continue
            rec["sources"].update(srcs)
            rec["lines"].update(_lines(node))
            mix_in = any(id(r) in mixed for r in reads)
            if isinstance(ir, Condition):
                rec["to_condition"] = True
            if isinstance(ir, Index):
                idx = getattr(ir, "variable_right", None)
                base = getattr(ir, "variable_left", None)
                if idx is not None and (id(idx) in tainted or is_src(idx)):
                    rec["to_index"] = True
                    if id(idx) in mixed:
                        rec["mixed"] = True
                if base is not None and id(base) in tainted and lv is not None:
                    mixed.add(id(lv))  # a byte of a hash / of block data
            if isinstance(ir, Binary) and ir.type in (BinaryType.MODULO, BinaryType.DIVISION) and lv is not None:
                mixed.add(id(lv))
            if isinstance(ir, (Transfer, Send, LowLevelCall, HighLevelCall)):
                if id(getattr(ir, "call_value", None)) in tainted:
                    rec["to_payment"] = True
                rec["to_call"] = True
            if isinstance(ir, InternalCall):
                rec["to_call"] = True
            if lv is not None:
                tainted.add(id(lv))
                if mix_in:
                    mixed.add(id(lv))
                if _storage_lvalue(lv):
                    rec["to_storage"] = True
            if mix_in and (isinstance(ir, Condition) or rec["to_index"]):
                rec["mixed"] = True
    if mixed and (rec["to_condition"] or rec["to_index"] or rec["to_payment"]):
        rec["mixed"] = rec["mixed"] or bool(mixed)
    return {k: (sorted(v) if isinstance(v, set) else v) for k, v in rec.items()}


def _origins(fn: Any) -> dict[int, Any]:
    """Temporary/local -> the variable it was converted or copied from (``address(this)``, ``payable(owner)``)."""
    from slither.core.variables.local_variable import LocalVariable
    from slither.slithir.operations import Assignment, TypeConversion
    from slither.slithir.variables import TemporaryVariable

    out: dict[int, Any] = {}
    for node in fn.nodes:
        for ir in node.irs:
            if isinstance(ir, TypeConversion) and isinstance(ir.lvalue, TemporaryVariable):
                out[id(ir.lvalue)] = ir.variable
            elif isinstance(ir, Assignment) and isinstance(ir.lvalue, (LocalVariable, TemporaryVariable)):
                out[id(ir.lvalue)] = ir.rvalue
    return out


def _resolve(v: Any, origins: dict[int, Any]) -> Any:
    seen = set()
    while id(v) in origins and id(v) not in seen:
        seen.add(id(v))
        v = origins[id(v)]
    return v


def _is_loop_node(n: Any) -> bool:
    t = getattr(n, "type", None)
    return getattr(t, "name", "") in ("STARTLOOP", "IFLOOP") or str(getattr(t, "value", "")) in ("BEGIN_LOOP",
                                                                                                "IF_LOOP")


def _self_delegatecall(self, fn: Any) -> list[dict]:
    from slither.core.declarations import SolidityVariable
    from slither.slithir.operations import LowLevelCall

    origins = _origins(fn)
    in_loop = any(_is_loop_node(n) for n in fn.nodes)
    out = []
    for node in fn.nodes:
        for ir in node.irs:
            if not isinstance(ir, LowLevelCall) or str(ir.function_name) != "delegatecall":
                continue
            dest = _resolve(ir.destination, origins)
            is_this = (isinstance(dest, SolidityVariable) and str(dest) == "this") or \
                self.destination_kind(ir.destination, fn) == "this"
            if is_this:
                out.append({"line": (_lines(node) or [None])[0], "in_loop": in_loop})
    return out


def _eth_payees(fn: Any) -> list[str]:
    """State variables (through conversions such as ``payable(owner)``) that receive ether from ``fn``."""
    from slither.core.variables.state_variable import StateVariable
    from slither.slithir.operations import LowLevelCall, Send, Transfer

    origins = _origins(fn)
    out = []
    for node in fn.nodes:
        for ir in node.irs:
            if isinstance(ir, (Transfer, Send)) or (isinstance(ir, LowLevelCall) and
                                                    getattr(ir, "call_value", None) is not None):
                dest = _resolve(ir.destination, origins)
                if isinstance(dest, StateVariable) and dest.name not in out:
                    out.append(dest.name)
    return out


def _reverts(node: Any) -> bool:
    if str(getattr(node, "type", "")).endswith("THROW"):
        return True
    for ir in getattr(node, "irs", []) or []:
        f = getattr(ir, "function", None)
        if f is not None and str(getattr(f, "name", "")).startswith("revert"):
            return True
    return False


def _exits(fn: Any) -> list:
    """Nodes where a SUCCESSFUL execution can end (no successor and not a revert/throw)."""
    return [n for n in fn.nodes if not getattr(n, "sons", None) and not _reverts(n)]


def _node_writes(node: Any) -> set[str]:
    out = set()
    for v in getattr(node, "state_variables_written", []) or []:
        out.add(v.name)
    return out


def _unconditional_writes(fn: Any, depth: int = 0) -> list[str]:
    """State variables written in a node that dominates every exit node of ``fn`` (so every successful
    execution writes them); internal calls made from such nodes contribute their own unconditional writes."""
    exits = _exits(fn)
    if not exits:
        return []
    out: set[str] = set()
    for node in fn.nodes:
        try:
            on_all = all(node is e or node in (getattr(e, "dominators", None) or set()) for e in exits)
        except Exception:
            on_all = False
        if not on_all:
            continue
        out |= _node_writes(node)
        if depth < 1:
            for ic in getattr(node, "internal_calls", []) or []:
                callee = getattr(ic, "function", ic)
                if hasattr(callee, "nodes"):
                    out |= set(_unconditional_writes(callee, depth + 1))
    return sorted(out)


def _callees(fn: Any) -> list[str]:
    out = []
    try:
        for ic in fn.all_internal_calls():
            callee = getattr(ic, "function", ic)
            n = getattr(callee, "name", None)
            if n and n not in out:
                out.append(n)
    except Exception:
        pass
    return out


def function_facts(self, f: Any, entry_ids: set, include_cfg: bool):
    ff = _ORIG["function_facts"](self, f, entry_ids, include_cfg)
    extras: dict[str, Any] = {}
    for key, fn in (("arith", lambda: _arith(f)), ("block_taint", lambda: _block_taint(f)),
                    ("self_delegatecall", lambda: _self_delegatecall(self, f)), ("callee_names", lambda: _callees(f)),
                    ("unconditional_writes", lambda: _unconditional_writes(f)), ("eth_payees", lambda: _eth_payees(f))):
        try:
            extras[key] = fn()
        except Exception as exc:  # additive facts: never fail the analysis on them
            log.warning("rules v3: %s extraction failed for %s: %r", key, getattr(f, "name", f), exc)
            extras[key] = None
    ff.v3 = extras
    return ff


# ------------------------------------------------------------------------------------------ contract extras
def _getter_names(c: Any) -> set[str]:
    out = set()
    for v in getattr(c, "state_variables", []) or []:
        if str(getattr(v, "visibility", "")) == "public":
            out.add(v.name)
    return out


def _stub_functions(all_contracts: list) -> dict[str, list[str]]:
    from eth_utils import keccak

    out: dict[str, list[str]] = {}
    for c in all_contracts:
        for f in getattr(c, "functions_declared", []) or []:
            if f.is_constructor or str(getattr(f, "visibility", "")) not in ("external", "public"):
                continue
            if getattr(f, "is_fallback", False) or getattr(f, "is_receive", False):
                continue
            try:
                sig = f.solidity_signature
            except Exception:
                continue
            rets = []
            ok = True
            for r in getattr(f, "returns", []) or []:
                a = abi_of_type(r.type)
                if a is None:
                    ok = False
                    break
                rets.append(a)
            if not ok:
                continue
            sel = "0x" + keccak(text=sig)[:4].hex()
            out.setdefault(sel, rets)
        for v in getattr(c, "state_variables", []) or []:  # public getters of other contracts in the file
            if str(getattr(v, "visibility", "")) != "public":
                continue
            a = abi_of_type(v.type)
            if a is None:
                continue
            out.setdefault("0x" + keccak(text=f"{v.name}()")[:4].hex(), [a])
    return out


_SIZES = {"address": 20, "bool": 1}


def _abi_size(abi: str) -> int | None:
    if abi in _SIZES:
        return _SIZES[abi]
    m = re.fullmatch(r"u?int(\d+)", abi)
    if m:
        return int(m.group(1)) // 8
    m = re.fullmatch(r"bytes(\d+)", abi)
    if m:
        return int(m.group(1))
    return None


def _struct_maps(c: Any) -> dict[str, dict]:
    """``mapping(<elementary key> => struct S)`` state variables whose first member is elementary."""
    from slither.core.declarations.structure import Structure
    from slither.core.solidity_types import MappingType, UserDefinedType

    out: dict[str, dict] = {}
    for v in getattr(c, "state_variables", []) or []:
        t = v.type
        if not isinstance(t, MappingType):
            continue
        k = abi_of_type(t.type_from)
        to = t.type_to
        if k is None or not isinstance(to, UserDefinedType) or not isinstance(to.type, Structure):
            continue
        elems = list(getattr(to.type, "elems_ordered", []) or [])
        if not elems:
            continue
        m0 = elems[0]
        a = abi_of_type(m0.type)
        size = _abi_size(a) if a else None
        if a is None or size is None:
            continue
        out[v.name] = {"key_abis": [k], "member": m0.name, "abi": a, "size_bytes": size,
                       "members": [e.name for e in elems]}
    return out


def _address_literals(c: Any) -> list[int]:
    try:
        path = Path(getattr(c.source_mapping.filename, "absolute", c.source_mapping.filename))
        text = path.read_text(errors="replace")
    except Exception:
        return []
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    vals = sorted({int(m.group(0), 16) for m in _ADDR_LIT.finditer(text)})
    return [v for v in vals if v >= MIN_LITERAL_ADDRESS]


def contract_facts(self, c: Any, all_contracts: list, include_cfg: bool, solc_version: str | None):
    cf = _ORIG["contract_facts"](self, c, all_contracts, include_cfg, solc_version)
    getters = _getter_names(c)
    fixed = []
    if cf.kind == "abstract" and not c.is_interface and not c.is_library and not getattr(c, "is_abstract", False):
        unimplemented = [f.name for f in c.functions
                         if not getattr(f, "is_shadowed", False)
                         and not getattr(f, "is_implemented", True) and not getattr(f, "is_constructor", False)
                         and not f.name.startswith("slitherConstructor")]
        if unimplemented and all(n in getters for n in unimplemented):
            cf.kind = "contract"
            inherited_by_others = any(c in getattr(o, "inheritance", []) for o in all_contracts if o is not c)
            cf.deployable = not inherited_by_others
            fixed = sorted(set(unimplemented))
    extras: dict[str, Any] = {"getter_implemented": fixed}
    try:
        extras["address_literals"] = _address_literals(c)
    except Exception as exc:
        log.warning("rules v3: address literal scan failed for %s: %r", c.name, exc)
        extras["address_literals"] = []
    try:
        extras["struct_maps"] = _struct_maps(c)
    except Exception as exc:
        log.warning("rules v3: struct map scan failed for %s: %r", c.name, exc)
        extras["struct_maps"] = {}
    try:
        extras["stub_functions"] = _stub_functions(all_contracts)
    except Exception as exc:
        log.warning("rules v3: stub function scan failed: %r", exc)
        extras["stub_functions"] = {}
    cf.v3 = extras
    return cf


# ------------------------------------------------------------------------------------------ install
def install() -> None:
    from patchwarden.analysis.slither_runner import _Extractor

    if _ORIG:
        return
    _ORIG.update({"collect_external_calls": _Extractor.__dict__["collect_external_calls"],
                  "function_facts": _Extractor.__dict__["function_facts"],
                  "contract_facts": _Extractor.__dict__["contract_facts"]})
    _Extractor.collect_external_calls = collect_external_calls
    _Extractor.function_facts = function_facts
    _Extractor.contract_facts = contract_facts


def uninstall() -> None:
    from patchwarden.analysis.slither_runner import _Extractor

    if not _ORIG:
        return
    for k, v in _ORIG.items():
        setattr(_Extractor, k, v)
    _ORIG.clear()
