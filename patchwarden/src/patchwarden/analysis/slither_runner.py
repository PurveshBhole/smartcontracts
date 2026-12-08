"""Slither-based static and semantic analysis.

Produces structured facts per contract: storage layout, entry points (canonical ABI
signatures and selectors), transitive storage reads/writes, internal call graph, external
calls (with destination provenance and gas forwarding), ether transfers, self-destruction,
authorization conditions (``msg.sender``/``tx.origin`` checks in functions, modifiers and
called helpers), CFG summaries, and Slither detector warnings.

Everything here is deterministic; no language model is involved.
"""

from __future__ import annotations

import inspect
import re
import traceback
from pathlib import Path
from typing import Any

from patchwarden.analysis.facts import (
    AuthPredicate,
    ContractFacts,
    ExternalCall,
    FunctionFacts,
    Param,
    StateVar,
)
from patchwarden.config import Config
from patchwarden.datasets.manifest import DetectorView
from patchwarden.errors import PatchWardenError, UnsupportedFeatureError
from patchwarden.logging_utils import get_logger
from patchwarden.toolchain.solc import ensure_solc
from patchwarden.analysis.effects import collect_effects

log = get_logger("analysis")

MAX_CFG_NODES = 400
MAX_INTERNAL_DEPTH = 4


# ---------------------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------------------

def split_top_level(params: str) -> list[str]:
    """Split ``a,(b,c),d[]`` on top-level commas."""
    out, depth, cur = [], 0, []
    for ch in params:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def signature_param_types(signature: str) -> list[str]:
    if "(" not in signature:
        return []
    inner = signature[signature.index("(") + 1: signature.rindex(")")]
    return split_top_level(inner)


SUPPORTED_ABI_RE = re.compile(r"^(address|bool|string|bytes([1-9]|[12][0-9]|3[0-2])?|u?int(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?)(\[\d*\])*$")


def abi_type_supported(t: str) -> bool:
    """Phase 1 harnesses support elementary types, bytes/string and (nested) arrays thereof."""
    return bool(SUPPORTED_ABI_RE.match(t)) and "(" not in t


_ELEMENTARY_ALIASES = {"uint": "uint256", "int": "int256", "byte": "bytes1", "address payable": "address"}


def abi_of_value_type(t: Any) -> str | None:
    """Canonical ABI type of an elementary *value* type stored in one slot region."""
    from slither.core.declarations import Contract, Enum
    from slither.core.solidity_types import ElementaryType, UserDefinedType

    if isinstance(t, ElementaryType):
        name = _ELEMENTARY_ALIASES.get(t.name, t.name)
        if name in ("string", "bytes"):
            return None
        return name
    if isinstance(t, UserDefinedType):
        if isinstance(t.type, Contract):
            return "address"
        if isinstance(t.type, Enum):
            return "uint8"
    return None


def mapping_abis(t: Any) -> tuple[list[str], str | None]:
    """(key ABI types outermost-first, innermost value ABI type) for (nested) mappings."""
    from slither.core.solidity_types import MappingType

    keys: list[str] = []
    while isinstance(t, MappingType):
        k = abi_of_value_type(t.type_from)
        keys.append(k or "")
        t = t.type_to
    return keys, abi_of_value_type(t)


def _lines(obj: Any) -> list[int]:
    try:
        return list(obj.source_mapping.lines)
    except Exception:
        return []


def _selector(signature: str) -> str | None:
    if not signature:
        return None
    from slither.utils.function import get_function_id

    return f"0x{get_function_id(signature):08x}"


# ---------------------------------------------------------------------------------------
# Compilation target
# ---------------------------------------------------------------------------------------

def infer_remappings(project_root: Path) -> list[str]:
    """Best-effort remappings for source-only projects (e.g. FORGE-Curated)."""
    remaps: dict[str, str] = {}
    for lib_dir in sorted(project_root.rglob("lib")):
        if not lib_dir.is_dir() or "node_modules" in lib_dir.parts:
            continue
        for dep in sorted(p for p in lib_dir.iterdir() if p.is_dir()):
            target = dep / "src" if (dep / "src").is_dir() else dep
            remaps.setdefault(f"{dep.name}/", str(target) + "/")
            if dep.name == "openzeppelin-contracts" and (dep / "contracts").is_dir():
                remaps.setdefault("@openzeppelin/contracts/", str(dep / "contracts") + "/")
            if dep.name == "openzeppelin-contracts-upgradeable" and (dep / "contracts").is_dir():
                remaps.setdefault("@openzeppelin/contracts-upgradeable/", str(dep / "contracts") + "/")
    for nm in sorted(project_root.rglob("node_modules")):
        if nm.is_dir():
            for scoped in nm.glob("@*"):
                remaps.setdefault(f"{scoped.name}/", str(scoped) + "/")
    return [f"{k}={v}" for k, v in remaps.items()]


def compile_target(cfg: Config, view: DetectorView, file: str | None) -> dict:
    """Decide what to compile. Returns dict(path, solc, remappings, root)."""
    version = view.task.compiler.version
    if not version:
        raise UnsupportedFeatureError("no compiler version could be resolved for this task")
    solc = ensure_solc(version)
    root = view.source_root
    if file:
        path = root / file
    elif view.entry_path() is not None:
        path = view.entry_path()
    else:
        guided_files = []
        if view.guidance is not None:
            for f in view.guidance.findings:
                for loc in f.locations:
                    if loc.get("file"):
                        guided_files.append(loc["file"])
        matches = []
        for gf in guided_files:
            matches += [p for p in view.source_files() if p.name == Path(gf).name]
        if not matches:
            raise UnsupportedFeatureError(
                "multi-file task: pass --file <path relative to the task source root> (blind mode never "
                "infers the file from labels)")
        path = matches[0]
    if not path.is_file():
        raise PatchWardenError(f"analysis target not found: {path}")
    remaps = [] if view.task.detector_source.location == "task_dir" else infer_remappings(root)
    return {"path": path, "solc": solc, "remappings": remaps, "root": root}


# ---------------------------------------------------------------------------------------
# Fact extraction
# ---------------------------------------------------------------------------------------

class _Extractor:
    def __init__(self) -> None:
        from slither.core.declarations import SolidityFunction, SolidityVariable, SolidityVariableComposed

        self.SENDER = SolidityVariableComposed("msg.sender")
        self.ORIGIN = SolidityVariableComposed("tx.origin")
        self.VALUE = SolidityVariableComposed("msg.value")
        self.THIS = SolidityVariable("this")
        self.SELFDESTRUCTS = {SolidityFunction("selfdestruct(address)"), SolidityFunction("suicide(address)")}

    def principal(self, v: Any) -> str | None:
        if v == self.SENDER:
            return "msg.sender"
        if v == self.ORIGIN:
            return "tx.origin"
        return None

    # -- authorization -------------------------------------------------------------------
    def predicates_in_irs(self, node: Any, via: str) -> tuple[list[AuthPredicate], list[dict]]:
        from slither.core.solidity_types import ElementaryType, MappingType, UserDefinedType
        from slither.core.declarations import Contract
        from slither.core.variables.state_variable import StateVariable
        from slither.slithir.operations import Binary, BinaryType, Index

        from slither.slithir.operations import InternalCall, TypeConversion

        from patchwarden.analysis.effects import return_summary

        preds: list[AuthPredicate] = []
        ledger: list[dict] = []
        expr = str(node.expression) if node.expression is not None else str(node)
        # Phase 3.1: results of internal helpers (``_msgSender()`` -> msg.sender, ``owner()`` -> _owner)
        ret: dict[int, tuple] = {}
        contract = getattr(getattr(node, "function", None), "contract", None)
        for ir in node.irs:
            if isinstance(ir, InternalCall) and ir.lvalue is not None:
                rs = return_summary(ir.function)
                if rs is not None:
                    ret[id(ir.lvalue)] = rs
            elif isinstance(ir, TypeConversion) and id(ir.variable) in ret:
                ret[id(ir.lvalue)] = ret[id(ir.variable)]

        def principal_of(v: Any) -> str | None:
            return self.principal(v) or (ret[id(v)][1] if ret.get(id(v), (None,))[0] == "principal" else None)

        def state_of(v: Any) -> Any:
            if isinstance(v, StateVariable):
                return v
            rs = ret.get(id(v))
            if rs and rs[0] == "state" and contract is not None:
                fn_ = getattr(node, "function", None)
                scopes = [getattr(fn_, "contract_declarer", None), contract, *getattr(contract, "inheritance", [])]
                for cc in scopes:  # private parent variables are not visible by name from the child
                    for sv in list(getattr(cc, "state_variables_declared", []) or []) + \
                            list(getattr(cc, "state_variables", []) or []):
                        if sv.name == rs[1]:
                            return sv
            return None

        for ir in node.irs:
            if isinstance(ir, Binary) and ir.type in (BinaryType.EQUAL, BinaryType.NOT_EQUAL):
                for a, b0 in ((ir.variable_left, ir.variable_right), (ir.variable_right, ir.variable_left)):
                    p = principal_of(a)
                    b = state_of(b0)
                    if p and isinstance(b, StateVariable) and not b.is_constant:
                        t = b.type
                        is_addr = (isinstance(t, ElementaryType) and str(t) == "address") or (
                            isinstance(t, UserDefinedType) and isinstance(t.type, Contract))
                        if is_addr:
                            preds.append(AuthPredicate("equals", p, b.name, via, expr, _lines(node)))
            elif isinstance(ir, Index):
                base, key = ir.variable_left, ir.variable_right
                p = self.principal(key)
                if p and isinstance(base, StateVariable) and isinstance(base.type, MappingType):
                    vt = base.type.type_to
                    vt_s = str(vt)
                    if vt_s in ("address", "bool") or (isinstance(vt, UserDefinedType) and isinstance(vt.type, Contract)):
                        preds.append(AuthPredicate("mapping_nonzero", p, base.name, via, expr, _lines(node)))
                    elif vt_s.startswith("uint") or vt_s.startswith("int"):
                        ledger.append({"variable": base.name, "principal": p, "expression": expr,
                                       "lines": _lines(node), "via": via})
        return preds, ledger

    def collect_authorization(self, f: Any) -> tuple[list[AuthPredicate], list[dict]]:
        preds: list[AuthPredicate] = []
        ledger: list[dict] = []

        def is_cond(n: Any) -> bool:
            try:
                return bool(n.contains_require_or_assert() or n.contains_if() or n.is_conditional(False))
            except TypeError:
                return bool(n.contains_require_or_assert() or n.contains_if())

        def scan_function(fn: Any, via: str, depth: int, conditional_only: bool, seen: set) -> None:
            if fn is None or depth > MAX_INTERNAL_DEPTH or id(fn) in seen:
                return
            seen.add(id(fn))
            for node in getattr(fn, "nodes", []):
                cond = is_cond(node)
                if cond or not conditional_only:
                    p, l = self.predicates_in_irs(node, via)
                    preds.extend(p)
                    ledger.extend(l)
                for ic in getattr(node, "internal_calls", []):
                    callee = getattr(ic, "function", ic)
                    if hasattr(callee, "nodes"):
                        # Helpers called from a condition (e.g. require(isOwner())) feed the condition
                        # with their whole body; other helpers contribute their own conditions.
                        scan_function(callee, f"internal:{getattr(callee, 'name', '?')}", depth + 1,
                                      conditional_only=not cond, seen=seen)

        seen: set = set()
        # Modifiers first so their checks are attributed to "modifier:<name>".
        for m in getattr(f, "modifiers", []):
            scan_function(m, f"modifier:{m.name}", 1, True, seen)
        scan_function(f, "function", 0, True, seen)
        # de-duplicate
        uniq: dict = {}
        for p in preds:
            uniq.setdefault((p.kind, p.principal, p.variable, p.via, p.expression), p)
        return list(uniq.values()), ledger

    # -- external calls ------------------------------------------------------------------
    def destination_kind(self, dest: Any, fn: Any) -> str:
        from slither.core.declarations import SolidityVariable
        from slither.core.variables.local_variable import LocalVariable
        from slither.core.variables.state_variable import StateVariable
        from slither.slithir.variables import Constant

        if dest == self.SENDER:
            return "msg.sender"
        if dest == self.THIS or (isinstance(dest, SolidityVariable) and str(dest) == "this"):
            return "this"
        if isinstance(dest, Constant):
            return "constant"
        if isinstance(dest, StateVariable):
            return "constant" if (dest.is_constant or getattr(dest, "is_immutable", False)) else "storage"
        params = list(getattr(fn, "parameters", []) or [])
        if isinstance(dest, LocalVariable) and dest in params:
            return "parameter"
        try:
            from slither.analyses.data_dependency.data_dependency import is_dependent

            if any(is_dependent(dest, p, fn) for p in params):
                return "parameter"
            if is_dependent(dest, self.SENDER, fn):
                return "msg.sender"
            contract = getattr(fn, "contract", None)
            if contract is not None:
                for sv in contract.state_variables:
                    if is_dependent(dest, sv, fn):
                        return "constant" if sv.is_constant else "storage"
        except Exception:
            pass
        return "other"

    def collect_external_calls(self, f: Any) -> list[ExternalCall]:
        from slither.slithir.operations import HighLevelCall, LowLevelCall, Send, Transfer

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
                        dest = ir.destination
                        calls.append(ExternalCall(
                            kind="high_level", destination=f"{dest}.{getattr(ir, 'function_name', '')}",
                            destination_kind=self.destination_kind(dest, fn),
                            forwards_all_gas=ir.call_gas is None,
                            sends_value=ir.call_value is not None and str(ir.call_value) != "0",
                            expression=expr, lines=_lines(node)))
        return calls

    def has_selfdestruct(self, f: Any) -> bool:
        for ir in f.all_solidity_calls():
            if getattr(ir, "function", None) in self.SELFDESTRUCTS:
                return True
        return False

    # -- CFG -------------------------------------------------------------------------------
    @staticmethod
    def cfg(f: Any) -> dict:
        nodes = []
        for n in list(f.nodes)[:MAX_CFG_NODES]:
            nodes.append({"id": n.node_id, "type": str(n.type).replace("NodeType.", ""),
                          "expression": str(n.expression) if n.expression is not None else None,
                          "lines": _lines(n), "sons": [s.node_id for s in n.sons]})
        return {"nodes": nodes, "truncated": len(f.nodes) > MAX_CFG_NODES}

    # -- function / contract -------------------------------------------------------------------
    def function_facts(self, f: Any, entry_ids: set, include_cfg: bool) -> FunctionFacts:
        is_fallback = bool(getattr(f, "is_fallback", False))
        is_receive = bool(getattr(f, "is_receive", False))
        is_ctor = bool(f.is_constructor)
        sig = "" if (is_fallback or is_receive or is_ctor) else f.solidity_signature
        ptypes = signature_param_types(f.solidity_signature) if not (is_fallback or is_receive) else []
        params = []
        unsupported = []
        for i, p in enumerate(f.parameters):
            t = ptypes[i] if i < len(ptypes) else str(p.type)
            name = p.name or f"arg{i}"
            params.append(Param(name=name, type=t))
            if not abi_type_supported(t):
                unsupported.append(f"parameter {name} has unsupported ABI type {t}")
        if f.view:
            mut = "view"
        elif f.pure:
            mut = "pure"
        elif f.payable:
            mut = "payable"
        else:
            mut = "nonpayable"
        auth, ledger = self.collect_authorization(f)
        try:
            cond_vars = sorted({v.name for v in f.all_conditional_state_variables_read()})
        except Exception:
            cond_vars = []
        internal_calls = []
        for ic in f.internal_calls:
            callee = getattr(ic, "function", ic)
            internal_calls.append(getattr(callee, "canonical_name", None) or str(getattr(callee, "name", callee)))
        env_reads: set[str] = set()
        try:
            for v in f.all_solidity_variables_read():
                name = str(v)
                if name.startswith("block.") or name in ("now", "tx.gasprice"):
                    env_reads.add("block.timestamp" if name == "now" else name)
            for sc in f.all_solidity_calls():
                fname = str(getattr(sc, "function", sc))
                if fname.startswith("blockhash") or fname.startswith("block.blockhash"):
                    env_reads.add("blockhash")
                elif fname.startswith("gasleft") or fname.startswith("msg.gas"):
                    env_reads.add("gasleft")
        except Exception:
            pass
        try:
            write_effects, guard_comparisons = collect_effects(f)
        except Exception as exc:  # effect facts are additive; never fail the analysis on them
            log.warning("effect extraction failed for %s: %r", f.name, exc)
            write_effects, guard_comparisons = [], []
        return FunctionFacts(
            name=f.name,
            signature=sig,
            selector=_selector(sig),
            visibility=str(f.visibility),
            state_mutability=mut,
            is_constructor=is_ctor,
            is_fallback=is_fallback,
            is_receive=is_receive,
            is_entry_point=id(f) in entry_ids,
            modifiers=[m.name for m in f.modifiers],
            params=params,
            abi_supported=not unsupported,
            state_reads=sorted({v.name for v in f.all_state_variables_read()}),
            state_writes=sorted({v.name for v in f.all_state_variables_written()}),
            direct_state_writes=sorted({v.name for v in f.state_variables_written}),
            internal_calls=sorted(set(internal_calls)),
            external_calls=self.collect_external_calls(f),
            sends_eth=bool(f.can_send_eth()),
            selfdestruct=self.has_selfdestruct(f),
            authorization=auth,
            ledger_checks=ledger,
            conditions_read_vars=cond_vars,
            lines=_lines(f),
            unsupported_reasons=unsupported,
            cfg=self.cfg(f) if include_cfg else None,
            env_reads=sorted(env_reads),
            write_effects=write_effects,
            guard_comparisons=guard_comparisons,
        )

    def contract_facts(self, c: Any, all_contracts: list, include_cfg: bool, solc_version: str | None) -> ContractFacts:
        inherited_by_others = any(c in getattr(o, "inheritance", []) for o in all_contracts if o is not c)
        if c.is_interface:
            kind = "interface"
        elif c.is_library:
            kind = "library"
        elif getattr(c, "is_abstract", False):
            kind = "abstract"
        else:
            kind = "contract"
        state_vars = []
        for v in c.state_variables_ordered:
            slot = offset = size = None
            const = bool(v.is_constant)
            immutable = bool(getattr(v, "is_immutable", False))
            if not const and not immutable:
                try:
                    slot, offset = c.compilation_unit.storage_layout_of(c, v)
                    size = v.type.storage_size[0]
                except Exception:
                    pass
            from slither.core.solidity_types import MappingType

            if isinstance(v.type, MappingType):
                key_abis, value_abi = mapping_abis(v.type)
            else:
                key_abis, value_abi = [], abi_of_value_type(v.type)
            enum_values: list[str] = []
            try:
                from slither.core.declarations.enum import Enum
                from slither.core.solidity_types import UserDefinedType

                if isinstance(v.type, UserDefinedType) and isinstance(v.type.type, Enum):
                    enum_values = list(v.type.type.values)
            except Exception:
                enum_values = []
            state_vars.append(StateVar(name=v.name, type=str(v.type), visibility=str(v.visibility), slot=slot,
                                       offset=offset, size_bytes=size, declared_in=v.contract.name,
                                       constant=const, immutable=immutable, value_abi=value_abi,
                                       key_abis=key_abis, enum_values=enum_values))
        entry_ids = {id(f) for f in c.functions_entry_points}
        functions = [self.function_facts(f, entry_ids, include_cfg) for f in c.functions if not f.is_shadowed]
        authority_candidates = self.contract_authority(c, functions)
        ctor = c.constructor
        ctor_params = []
        if ctor is not None:
            ptypes = signature_param_types(ctor.solidity_signature)
            ctor_params = [Param(name=p.name or f"arg{i}", type=ptypes[i] if i < len(ptypes) else str(p.type))
                           for i, p in enumerate(ctor.parameters)]
        # Phase 3: a "contract" with unimplemented functions (legacy pre-0.6 abstract contracts and
        # interface-like declarations such as parity's WalletAbi) cannot be deployed. Two kinds of
        # Slither entries must not count: shadowed functions (e.g. IERC20 declarations overridden by an
        # inherited implementation; `function_facts` skips them too) and Slither's synthetic
        # `slitherConstructor*` pseudo-functions, which report is_implemented == False.
        unimplemented = [f.name for f in c.functions
                         if not getattr(f, "is_shadowed", False)
                         and not getattr(f, "is_implemented", True) and not getattr(f, "is_constructor", False)
                         and not f.name.startswith("slitherConstructor")]
        if kind == "contract" and unimplemented:
            kind = "abstract"
        deployable = kind == "contract" and not inherited_by_others
        return ContractFacts(
            name=c.name, kind=kind,
            file=str(getattr(c.source_mapping.filename, "relative", c.source_mapping.filename)) if c.source_mapping else "",
            lines=_lines(c), inheritance=[b.name for b in c.inheritance], state_vars=state_vars,
            functions=functions, deployable=deployable, constructor_params=ctor_params,
            constructor_payable=bool(ctor.payable) if ctor is not None else False, solc_version=solc_version,
            authority_candidates=authority_candidates)

    def contract_authority(self, c: Any, functions: list[FunctionFacts]) -> list[AuthPredicate]:
        """Authority predicates from every function body and every modifier DEFINITION."""
        preds: dict[tuple, AuthPredicate] = {}
        for f in functions:
            for p in f.authorization:
                preds.setdefault((p.kind, p.principal, p.variable), p)
        for m in getattr(c, "modifiers", []):
            for node in getattr(m, "nodes", []):
                p_list, _ = self.predicates_in_irs(node, f"modifier:{m.name}")
                for p in p_list:
                    preds.setdefault((p.kind, p.principal, p.variable), p)
        return list(preds.values())


# ---------------------------------------------------------------------------------------
# Detectors
# ---------------------------------------------------------------------------------------

def run_detectors(sl: Any) -> dict:
    from slither.detectors import all_detectors
    from slither.detectors.abstract_detector import AbstractDetector

    classes = [d for d in vars(all_detectors).values()
               if inspect.isclass(d) and issubclass(d, AbstractDetector) and d is not AbstractDetector]
    for d in classes:
        sl.register_detector(d)
    results, errors = [], []
    for inst in list(getattr(sl, "detectors", []) or getattr(sl, "_detectors", [])):
        try:
            for r in inst.detect() or []:
                results.append({
                    "check": r.get("check"),
                    "impact": r.get("impact"),
                    "confidence": r.get("confidence"),
                    "description": (r.get("description") or "").strip()[:800],
                    "elements": [{"type": e.get("type"), "name": e.get("name"),
                                  "lines": (e.get("source_mapping") or {}).get("lines", [])[:20]}
                                 for e in r.get("elements", [])[:10]],
                })
        except Exception as exc:  # a single crashing detector must not abort the analysis
            errors.append({"detector": getattr(inst, "ARGUMENT", type(inst).__name__), "error": repr(exc)[:300]})
    order = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3, "Optimization": 4}
    results.sort(key=lambda r: (order.get(r["impact"], 9), r["check"] or ""))
    return {"detectors_registered": len(classes), "results": results, "errors": errors}


# ---------------------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------------------

def analyze(cfg: Config, view: DetectorView, file: str | None = None) -> tuple[dict, list[ContractFacts]]:
    """Run Slither on the detector-visible sources of a task. Returns (analysis dict, facts)."""
    from slither import Slither

    target = compile_target(cfg, view, file)
    include_cfg = bool(cfg.get("analysis.include_cfg", True))
    kwargs: dict[str, Any] = {"solc": str(target["solc"].path)}
    if target["remappings"]:
        kwargs["solc_remaps"] = target["remappings"]
        kwargs["solc_args"] = f"--allow-paths {target['root']}"
    record: dict[str, Any] = {
        "inputs": {
            "target_file": str(target["path"].relative_to(view.source_root)),
            "source_root": str(view.source_root),
            "solc": target["solc"].as_dict(),
            "remappings": target["remappings"],
        }
    }
    try:
        sl = Slither(str(target["path"]), **kwargs)
    except Exception as exc:
        record.update({"status": "COMPILATION_FAILED", "error": repr(exc)[-3000:]})
        return record, []
    ex = _Extractor()
    facts: list[ContractFacts] = []
    all_contracts = list(sl.contracts)
    for c in all_contracts:
        try:
            facts.append(ex.contract_facts(c, all_contracts, include_cfg, view.task.compiler.version))
        except Exception as exc:
            log.warning("fact extraction failed for %s: %s", c.name, exc)
            record.setdefault("extraction_errors", []).append(
                {"contract": c.name, "error": repr(exc), "trace": traceback.format_exc()[-2000:]})
    detectors = run_detectors(sl) if cfg.get("analysis.run_detectors", True) else {"skipped": True}
    call_graph = {
        f"{c.name}.{fn.signature or fn.name}": {
            "internal": fn.internal_calls,
            "external": [f"{ec.kind}:{ec.destination}" for ec in fn.external_calls],
        }
        for c in facts for fn in c.functions
    }
    record.update({
        "status": "OK",
        "contracts": [c.to_dict() for c in facts],
        "deployable_contracts": [c.name for c in facts if c.deployable],
        "call_graph": call_graph,
        "detectors": detectors,
    })
    return record, facts
