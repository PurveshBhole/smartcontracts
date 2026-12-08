"""Property templates: compile a :class:`Property` against a :class:`ContractFacts` into bounded
:class:`CheckPlan` objects, one per call sequence.

Each template fixes the observations, assumptions, assertion and default non-vacuity covers.
:func:`enumerate_sequences` lists every call sequence (length 1..d over the complete set of
state-mutating entry points, including fallback/receive) a property must be checked on, and
records why coverage might be incomplete (unsupported ABI types, enumeration cap) so that
classification can refuse to claim ``PROVED_BOUNDED``. Nothing here emits Solidity.
"""

from __future__ import annotations

import itertools
import re
from typing import Any

from eth_abi import encode as abi_encode
from eth_utils import keccak

from patchwarden.analysis.facts import ContractFacts, FunctionFacts, StateVar
from patchwarden.analysis.hypotheses import ledger_variables
from patchwarden.config import Config
from patchwarden.errors import PropertyError
from patchwarden.properties.dsl import DslContext, ObservationRegistry, compile_expr, zero_literal
from patchwarden.properties.harness import leaf_type_supported
from patchwarden.properties.model import Authorization, Property
from patchwarden.properties.plan import (
    FALLBACK_SIG,
    RECEIVE_SIG,
    AllowedFunction,
    CheckPlan,
    ConcreteCall,
    Cover,
    EnvironmentPlan,
    SequenceEnumeration,
    StepPlan,
)

USER_ADDR_BASE = 0xA6E15000  # @user1 -> 0xA6E15001, ...
_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_UNIT_RE = re.compile(r"^(\d+)\s*(wei|gwei|ether)$")

# Special accounts that exist only in test environments; an EOA adversary is never one of them.
HEVM_ADDR = int.from_bytes(keccak(b"hevm cheat code")[12:], "big")
SVM_ADDR = int.from_bytes(keccak(b"svm cheat code")[12:], "big")
CONSOLE_ADDR = 0x000000000000000000636F6E736F6C652E6C6F67
FOUNDRY_TEST_ADDR = 0x7FA9385BE102AC3EAC297483DD6233D62B3E1496
SPECIAL_ADDRESS_CONSTANTS = {"AEGIS_HEVM": HEVM_ADDR, "AEGIS_SVM": SVM_ADDR, "AEGIS_CONSOLE": CONSOLE_ADDR}
# Adversary EOAs are assumed to live above the precompile / low-address range.
MIN_EOA = 0xFFFF
# Environment fields every backend pins identically (block number, timestamp, chain id).
PINNED_ENV = {"block.timestamp", "block.number", "block.chainid"}


def normalize_addr(expr: str) -> str:
    """Wrap a plain 0x address literal as ``address(uint160(...))`` to avoid EIP-55 checksum
    errors from mixed-case literals; leave other expressions untouched."""
    if isinstance(expr, str) and _ADDR_RE.match(expr.strip()):
        return f"address(uint160({int(expr, 16)}))"
    return expr


def addr_int(expr: str) -> int | None:
    """Concrete integer for an address expression produced by :func:`normalize_addr`."""
    if expr is None:
        return None
    s = expr.strip()
    if _ADDR_RE.match(s):
        return int(s, 16)
    m = re.fullmatch(r"address\(uint160\((0x[0-9a-fA-F]+|\d+)\)\)", s)
    return int(m.group(1), 0) if m else None


def resolve_value(tok: Any, abi_type: str | None, deployer_sol: str, deployer_int: int | None) -> tuple[str, Any]:
    """Resolve a property-file value/token into (Solidity expression, concrete Python value or
    None when the token is an arbitrary Solidity expression that cannot be evaluated here).

    Phase 3: a list resolves element-wise for a dynamic-array type (``T[]``; the Solidity
    expression is unused because concrete constructor arguments are passed ABI-encoded), and a
    plain token for a ``string`` parameter is a string literal."""
    if isinstance(tok, list):
        if not (abi_type or "").endswith("[]"):
            raise PropertyError(f"a list value needs an array type, got {abi_type!r}")
        vals = [resolve_value(t, abi_type[:-2], deployer_sol, deployer_int)[1] for t in tok]
        return ("/*array*/", None if any(v is None for v in vals) else vals)
    if abi_type == "string" and isinstance(tok, str) and not tok.startswith("@"):
        lit = tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] == '"' else tok
        if any(ch in lit for ch in '"\\\n'):
            raise PropertyError(f"unsupported characters in string value {tok!r}")
        return (f'"{lit}"', lit)
    if isinstance(tok, bool):
        return ("true" if tok else "false", tok)
    if isinstance(tok, int):
        return (f"address(uint160({tok}))", tok) if abi_type == "address" else (str(tok), tok)
    s = str(tok).strip()
    if s == "@deployer":
        return deployer_sol, deployer_int
    if s.startswith("@user"):
        try:
            a = USER_ADDR_BASE + int(s[5:])
        except ValueError as exc:
            raise PropertyError(f"invalid address token {s!r}") from exc
        return f"address(uint160({a}))", a
    if s == "@attacker":
        raise PropertyError("@attacker cannot be used in deployment or setup values (the adversary is symbolic)")
    if _ADDR_RE.match(s):
        return f"address(uint160({int(s, 16)}))", int(s, 16)
    if s in ("true", "false"):
        return s, s == "true"
    if re.fullmatch(r"\d+", s):
        v = int(s)
        return (f"address(uint160({v}))", v) if abi_type == "address" else (s, v)
    if re.fullmatch(r"0x[0-9a-fA-F]+", s):
        v = int(s, 16)
        if abi_type and abi_type.startswith("bytes") and abi_type[5:].isdigit():
            n = int(abi_type[5:])
            return f"{abi_type}({s})", v.to_bytes(32, "big")[-n:] if v < (1 << (8 * n)) else None
        return (f"address(uint160({v}))", v) if abi_type == "address" else (str(v), v)
    m = _UNIT_RE.match(s)
    if m:
        v = int(m.group(1)) * {"wei": 1, "gwei": 10**9, "ether": 10**18}[m.group(2)]
        return str(v), v
    return s, None


def _abi_ready(abi_type: str, v: Any) -> Any:
    if abi_type.endswith("[]") and isinstance(v, list):
        return [_abi_ready(abi_type[:-2], e) for e in v]
    if abi_type == "address":
        return "0x" + f"{int(v):040x}"
    if abi_type.startswith("bytes") and abi_type[5:].isdigit() and isinstance(v, int):
        return v.to_bytes(32, "big")[-int(abi_type[5:]):]
    return v


def encode_args(types: list[str], values: list[Any] | None) -> str | None:
    if values is None or any(v is None for v in values):
        return None
    try:
        return abi_encode(types, [_abi_ready(t, v) for t, v in zip(types, values)]).hex() if types else ""
    except Exception:
        return None


def _nonmatching_selector(selectors: set[str]) -> str:
    cand = 0xAE915E00
    while f"0x{cand:08x}" in selectors:
        cand += 1
    return f"{cand:08x}"


def entry_points(c: ContractFacts, p: Property) -> tuple[list[AllowedFunction], list[dict], list[str] | None]:
    """(allowed, automatically excluded with reasons, user-declared restriction or None)."""
    want = p.target.functions
    restricted = None if want == ["*"] else list(want)
    excl = set(p.target.exclude_functions)
    if excl:
        restricted = (restricted or ["*"]) + [f"!{e}" for e in sorted(excl)]
    has_receive = any(f.is_receive for f in c.entry_points())
    selectors = {f.selector for f in c.functions if f.selector}
    allowed: list[AllowedFunction] = []
    excluded: list[dict] = []
    for f in c.mutating_entry_points():
        if f.is_fallback or f.is_receive:
            sig, name = (FALLBACK_SIG, "fallback") if f.is_fallback else (RECEIVE_SIG, "receive")
            raw = "" if (f.is_receive or not has_receive) else _nonmatching_selector(selectors)
            af = AllowedFunction(sig, name, [], "", f.payable, name, [], raw)
        elif not f.signature:
            continue
        elif not f.abi_supported or not all(leaf_type_supported(pr.type) for pr in f.params):
            bad = [pr.type for pr in f.params if not leaf_type_supported(pr.type)]
            excluded.append({"signature": f.signature,
                             "reason": "; ".join(f.unsupported_reasons) or
                                       f"parameter type(s) {bad} not supported by fixed-sequence harnesses"})
            continue
        else:
            af = AllowedFunction(f.signature, f.name, [pr.type for pr in f.params], f.selector or "0x00000000",
                                 f.payable, "function", [pr.name for pr in f.params])
        if af.signature in excl or af.name in excl:
            continue
        if want != ["*"] and af.signature not in want and af.name not in want:
            continue
        allowed.append(af)
    return allowed, excluded, restricted


def _find_function(c: ContractFacts, sig_or_name: str) -> FunctionFacts:
    for f in c.functions:
        if sig_or_name in ("fallback", FALLBACK_SIG) and f.is_fallback:
            return f
        if sig_or_name in ("receive", RECEIVE_SIG) and f.is_receive:
            return f
        if f.signature == sig_or_name or (f.name == sig_or_name and f.signature):
            return f
    raise PropertyError(f"function {sig_or_name!r} not found in {c.name}")


def _allowed_from_facts(f: FunctionFacts) -> AllowedFunction:
    if f.is_fallback:
        return AllowedFunction(FALLBACK_SIG, "fallback", [], "", f.payable, "fallback", [], "")
    if f.is_receive:
        return AllowedFunction(RECEIVE_SIG, "receive", [], "", f.payable, "receive", [], "")
    return AllowedFunction(f.signature, f.name, [pr.type for pr in f.params], f.selector or "0x00000000",
                           f.payable, "function", [pr.name for pr in f.params])


def _facts_for(c: ContractFacts, af: AllowedFunction) -> FunctionFacts | None:
    for f in c.functions:
        if af.kind == "fallback" and f.is_fallback:
            return f
        if af.kind == "receive" and f.is_receive:
            return f
        if af.kind == "function" and f.signature == af.signature:
            return f
    return None


def unmodeled_behaviours(c: ContractFacts, seq: list[AllowedFunction]) -> list[str]:
    """Behaviour the symbolic model does not represent faithfully. A PASS on a sequence that
    exercises any of these cannot be reported as PROVED_BOUNDED."""
    out: list[str] = []
    for af in seq:
        f = _facts_for(c, af)
        if f is None:
            continue
        for ec in f.external_calls:
            if ec.kind in ("delegatecall", "callcode") and ec.destination_kind not in ("constant", "this"):
                out.append(f"{af.signature}: {ec.kind} to a {ec.destination_kind}-controlled address "
                           "(callee code is not modeled)")
            elif ec.kind == "high_level" and ec.destination_kind != "this":
                out.append(f"{af.signature}: external call {ec.destination} (callee contract code is not "
                           "deployed in the harness)")
            elif ec.forwards_all_gas and ec.kind in ("call", "staticcall") and ec.destination_kind in (
                    "parameter", "msg.sender", "other"):
                out.append(f"{af.signature}: gas-forwarding {ec.kind} to a {ec.destination_kind}-derived address "
                           "(adversary-controlled callee code / re-entrancy is outside the EOA model)")
        if f.selfdestruct:
            out.append(f"{af.signature}: selfdestruct (only partially modeled by halmos)")
    return sorted(set(out))


def environment_dependencies(c: ContractFacts, seq: list[AllowedFunction]) -> list[str]:
    deps: set[str] = set()
    for af in seq:
        f = _facts_for(c, af)
        if f is not None:
            deps.update(getattr(f, "env_reads", []) or [])
    return sorted(deps)


def _auth_predicates(c: ContractFacts, p: Property) -> list[Authorization]:
    if p.assumptions.authorization:
        return p.assumptions.authorization
    if not p.assumptions.authorization_from_analysis:
        return []
    return [Authorization(kind=ap.kind, principal=ap.principal, variable=ap.variable)
            for ap in c.authority_predicates()]


def _unauthorized_clause(reg: ObservationRegistry, ctx_points, names, caller_expr: str,
                         auth: list[Authorization]) -> list[str]:
    """``caller`` is unauthorized iff it satisfies NONE of the predicates (negate each)."""
    clauses = []
    for a in auth:
        ctx = DslContext(points=ctx_points, names=names, registry=reg, max_point=0, extra_allowed={caller_expr})
        if a.kind == "equals":
            clauses.append(f"!{compile_expr(f'pre.{a.variable} == {caller_expr}', ctx)}")
        elif a.kind == "mapping_nonzero":
            clauses.append(compile_expr(
                f"pre.{a.variable}[{caller_expr}] == {zero_literal(_value_abi(reg, a.variable))}", ctx))
    return clauses


def _value_abi(reg: ObservationRegistry, var: str) -> str:
    sv = reg.layout.get(var)
    return sv.value_abi if sv and sv.value_abi else "uint256"


def _fresh_constraints(local: str) -> list[str]:
    return [f"{local} != target", f"{local} != address(this)", f"{local} != AEGIS_HEVM",
            f"{local} != AEGIS_SVM", f"{local} != AEGIS_CONSOLE"]


class TemplateCompiler:
    def __init__(self, cfg: Config, contract: ContractFacts):
        self.cfg = cfg
        self.c = contract
        self.layout = {v.name: v for v in contract.state_vars}

    # -- helpers ----------------------------------------------------------------------------
    def fixed_function(self, p: Property) -> AllowedFunction | None:
        """Templates that pin the exercised function (pre/post contracts, function assertions)."""
        if p.template == "pre_post" or (p.template == "assertion" and p.params.get("function")):
            fn = _find_function(self.c, p.params["function"])
            if not fn.abi_supported:
                raise PropertyError(f"{fn.signature}: unsupported ABI parameter types")
            return _allowed_from_facts(fn)
        return None

    def fixed_sequence(self, p: Property) -> list[AllowedFunction] | None:
        """Phase 2: an explicit ``target.sequence`` pins the single call sequence to check."""
        if not p.target.sequence:
            return None
        allowed, excluded, _ = entry_points(self.c, p.model_copy(update={"target": p.target.model_copy(
            update={"functions": ["*"], "exclude_functions": []})}))
        by_sig = {a.signature: a for a in allowed}
        by_name = {a.name: a for a in allowed}
        out = []
        for entry in p.target.sequence:
            key = {"fallback": FALLBACK_SIG, "receive": RECEIVE_SIG}.get(entry, entry)
            af = by_sig.get(key) or by_name.get(entry)
            if af is None:
                why = next((e["reason"] for e in excluded if e["signature"] == entry), "not a state-mutating entry point")
                raise PropertyError(f"target.sequence entry {entry!r} cannot be exercised: {why}")
            out.append(af)
        return out

    def depth_for(self, p: Property, override: int | None = None) -> int:
        if p.target.sequence:  # a pinned relation defines its own length
            return len(p.target.sequence)
        d = override or p.bounds.sequence_depth or int(self.cfg.get("symbolic.sequence_depth", 1))
        if not 1 <= d <= 4:
            raise PropertyError("sequence_depth must be between 1 and 4")
        if p.template == "pre_post" and d != 1:
            raise PropertyError("pre_post requires sequence_depth == 1")
        if p.template == "assertion" and p.params.get("assert_each_step") and d != 1:
            raise PropertyError("assert_each_step requires sequence_depth == 1")
        return d

    def environment(self, p: Property, depth: int) -> EnvironmentPlan:
        env = self.cfg.get("environment", {})
        sym = self.cfg.get("symbolic", {})
        vmax = int(str(p.assumptions.msg_value_max or sym.get("msg_value_max", "0")))
        return EnvironmentPlan(
            chain_id=int(env.get("chain_id", 31337)),
            block_number=int(env.get("block_number", 1)),
            block_timestamp=int(env.get("block_timestamp", 1)),
            block_interval=int(env.get("block_interval", 12)),
            caller_balance=max(vmax * depth, 0),
        )

    # -- main ---------------------------------------------------------------------------------
    def compile(self, p: Property, sequence: list[AllowedFunction] | None = None,
                force_function: AllowedFunction | None = None, depth_override: int | None = None,
                env_override: EnvironmentPlan | None = None) -> CheckPlan:
        if sequence is None and force_function is not None:
            sequence = [force_function]
        if sequence is None:
            sequence = self.fixed_sequence(p)
        sym = self.cfg.get("symbolic", {})
        env_cfg = self.cfg.get("environment", {})
        deployer = normalize_addr(p.deployment.deployer or env_cfg.get(
            "deployer", "0x00000000000000000000000000000000000De910"))
        deployer_int = addr_int(deployer)
        fixed = self.fixed_function(p)
        depth = len(sequence) if sequence else self.depth_for(p, depth_override)
        if sequence is None and fixed is not None:
            sequence = [fixed] * depth
        strategy = "fixed_sequence" if sequence else "symbolic_any"
        envp = env_override if env_override is not None else self.environment(p, depth)

        setup_calls = self._setup_calls(p, deployer, deployer_int, envp)
        k = len(setup_calls)
        steps: list[StepPlan] = []
        for i in range(depth):
            fn = sequence[i] if sequence else None
            bn, ts = envp.block_of(1 + k + i)
            steps.append(StepPlan(
                index=i, function=fn,
                caller_local="caller" if p.assumptions.callers == "single" else f"caller{i}",
                value_local=f"val{i}" if (fn is not None and fn.payable) else None,
                arg_locals=[f"s{i}arg{j}" for j in range(len(fn.param_types))] if fn else [],
                block_number=bn, block_timestamp=ts))

        reg = ObservationRegistry(self.layout)
        points = {"pre": 0, "post": depth, **{f"at{k}": k for k in range(depth + 1)}}
        if depth == 1:
            points.update({"before": 0, "after": 1})
        il: dict[str, str] = {"caller": "caller", "probe": "probe", "target": "target", "deployer": "DEPLOYER"}
        for st in steps:
            i = st.index
            il[f"s{i}.caller"] = st.caller_local
            il[f"s{i}.value"] = st.value_local or "0"
            il[f"s{i}.ok"] = f"ok{i}"
            if st.function is not None:
                for j, local in enumerate(st.arg_locals):
                    il[f"s{i}.arg{j}"] = local
                    if j < len(st.function.param_names) and st.function.param_names[j]:
                        il[f"s{i}.{st.function.param_names[j]}"] = local
                        if i == 0:
                            il[f"arg.{st.function.param_names[j]}"] = local
                    if i == 0:
                        il[f"arg.arg{j}"] = local

        builder = getattr(self, f"_t_{p.template}", None)
        if builder is None:
            raise PropertyError(f"template {p.template!r} is not implemented")
        self._steps = steps  # relational templates inspect the concrete call sequence
        spec = builder(p, reg, points, il)
        if p.target.sequence and p.template != "single_use":
            # Phase 2.1: a property pinned to one call sequence is about that sequence, so the whole
            # sequence must be executable (per-function reachability is not enough). single_use is
            # exempt: a complete execution of [f, f] is exactly its violation.
            dc = spec.setdefault("default_covers", [])
            complete = "all_steps_success" in dc or (len(steps) == 1 and "first_step_success" in dc)
            if not complete:
                dc.append("all_steps_success")

        auth = _auth_predicates(self.c, p)
        callers = []
        for st in steps:
            if st.caller_local not in callers:
                callers.append(st.caller_local)
        callers = callers or ["caller"]
        env_assumptions: list[str] = []
        prop_assumptions: list[str] = []
        for cn in callers:
            env_assumptions += [f"uint160({cn}) > {MIN_EOA}", *_fresh_constraints(cn)]
            if not p.assumptions.caller_may_be_deployer:
                prop_assumptions.append(f"{cn} != DEPLOYER")
            if p.assumptions.caller_unauthorized:
                prop_assumptions += _unauthorized_clause(reg, points, il, cn, auth)
        vmax = str(p.assumptions.msg_value_max or sym.get("msg_value_max", "0"))
        for st in steps:
            if st.value_local:
                env_assumptions.append(f"{st.value_local} <= {vmax}")
            if st.function is not None:
                for t, local in zip(st.function.param_types, st.arg_locals):
                    if t == "address":
                        env_assumptions += _fresh_constraints(f"{local}F")
        for e in p.assumptions.extra:
            prop_assumptions.append(compile_expr(e, DslContext(points, il, reg, max_point=0)))
        prop_assumptions += spec.get("assumptions", [])
        uses_probe = any("probe" in o.text for o in reg.items) or any("probe" in a for a in prop_assumptions)
        if uses_probe:
            env_assumptions += _fresh_constraints("probeF")

        unsupported = list(spec.get("unsupported", []))
        allowed, excluded, _restricted = entry_points(self.c, p)
        if strategy == "symbolic_any" and not allowed:
            unsupported.append("no state-mutating entry point with supported ABI types to exercise")

        covers = self._covers(p, spec, reg, points, il)
        ctor_sol, ctor_vals, ctor_hex = self._constructor(p, deployer, deployer_int)
        seq_fns = [s.function for s in steps if s.function is not None]
        return CheckPlan(
            property_id=p.id, title=p.title, kind=p.kind.value, template=p.template,
            contract=self.c.name, deploy_contract=self.c.name, strategy=strategy,
            allowed_functions=allowed, steps=steps, callers_mode=p.assumptions.callers, msg_value_max=vmax,
            env_assumptions_sol=env_assumptions, assumptions_sol=prop_assumptions,
            post_assumptions_sol=list(spec.get("post_assumptions", [])),
            observations=reg.items, assertion_sol=spec["assertion"], covers=covers,
            loop=p.bounds.loop or int(sym.get("loop", 3)),
            array_lengths=p.bounds.array_lengths or list(sym.get("default_array_lengths", [0, 1, 2])),
            dynamic_array_length=int(p.bounds.dynamic_array_length or sym.get("dynamic_array_length", 2)),
            bytes_lengths=p.bounds.bytes_lengths or list(sym.get("default_bytes_lengths", [0, 32, 65])),
            solver_timeout_assertion=p.bounds.solver_timeout_assertion or str(sym.get("solver_timeout_assertion", "60s")),
            timeout_seconds=p.bounds.timeout_seconds or int(sym.get("timeout_seconds", 900)),
            env=envp,
            initial_target_balance=str(resolve_value(p.initial_state.target_balance or sym.get(
                "initial_target_balance", "0"), "uint256", deployer, deployer_int)[1] or 0),
            deployer=deployer, deployer_addr=deployer_int,
            constructor_args_sol=ctor_sol, constructor_args_values=ctor_vals, constructor_calldata_hex=ctor_hex,
            constructor_value=str(resolve_value(p.deployment.value or "0", "uint256", deployer, deployer_int)[1] or 0),
            setup_calls=setup_calls, excluded_entry_points=excluded,
            unmodeled_behaviours=unmodeled_behaviours(self.c, seq_fns),
            environment_dependencies=environment_dependencies(self.c, seq_fns),
            input_locals=il, notes=spec.get("notes", []), unsupported=unsupported,
        )

    def _constructor(self, p: Property, deployer: str, deployer_int: int | None):
        params = self.c.constructor_params
        args = p.deployment.constructor_args
        if len(args) != len(params):
            if params and not args:
                raise PropertyError(f"constructor of {self.c.name} takes {len(params)} argument(s); provide "
                                    "deployment.constructor_args")
            raise PropertyError(f"constructor expects {len(params)} argument(s), got {len(args)}")
        sols, vals = [], []
        for a, prm in zip(args, params):
            s, v = resolve_value(a, prm.type, deployer, deployer_int)
            sols.append(s)
            vals.append(v)
        concrete = None if any(v is None for v in vals) else vals
        return sols, concrete, encode_args([prm.type for prm in params], concrete)

    def _setup_calls(self, p: Property, deployer: str, deployer_int: int | None,
                     envp: EnvironmentPlan) -> list[ConcreteCall]:
        out: list[ConcreteCall] = []
        for k, s in enumerate(p.initial_state.setup_calls):
            caller_sol, caller_val = resolve_value(s.caller, "address", deployer, deployer_int)
            fnf = _find_function(self.c, s.function)
            af = None if (fnf.is_fallback or fnf.is_receive) else _allowed_from_facts(fnf)
            types = af.param_types if af else []
            if len(s.args) != len(types):
                raise PropertyError(f"setup call {s.function} expects {len(types)} argument(s), got {len(s.args)}")
            sols, vals = [], []
            for a, t in zip(s.args, types):
                sv, vv = resolve_value(a, t, deployer, deployer_int)
                sols.append(sv)
                vals.append(vv)
            concrete = None if any(v is None for v in vals) else vals
            enc = encode_args(types, concrete)
            calldata = ("" if af is None else (af.selector.removeprefix("0x") + enc) if enc is not None else None)
            value = resolve_value(s.value or "0", "uint256", deployer, deployer_int)[1]
            if value is None:
                raise PropertyError(f"setup call value {s.value!r} must be a concrete amount")
            bn, ts = envp.block_of(1 + k)
            out.append(ConcreteCall(index=1 + k, caller_sol=caller_sol, caller_addr=caller_val, function=af,
                                    args_sol=sols, args_values=concrete, calldata_hex=calldata, value=int(value),
                                    block_number=bn, block_timestamp=ts))
        return out

    # -- cover construction --------------------------------------------------------------
    def _covers(self, p, spec, reg, points, input_locals) -> list[Cover]:
        chosen: list[Cover] = []
        explicit = {nv.id: nv for nv in p.non_vacuity}
        default_ids = spec.get("default_covers", [])
        for cid in default_ids:
            if cid in explicit and explicit[cid].kind != "custom":
                continue
            chosen.append(self._build_cover(cid, spec, reg, points))
        for nv in p.non_vacuity:
            if nv.kind == "custom":
                if not nv.condition:
                    raise PropertyError(f"custom cover {nv.id!r} needs a condition")
                ctx = DslContext(points, input_locals, reg, max_point=points["post"])
                chosen.append(Cover(id=nv.id, condition_sol=compile_expr(nv.condition, ctx),
                                    required=nv.required, description=nv.description or "custom cover",
                                    assumptions_mode="none" if nv.caller_unauthorized is False else "all"))
            else:
                cover = self._build_cover(nv.id if nv.id in _COVER_KINDS else nv.kind, spec, reg, points)
                cover.required = nv.required
                if nv.id in default_ids:
                    chosen = [c for c in chosen if c.id != nv.id]
                chosen.append(cover)
        return chosen

    def _build_cover(self, cid, spec, reg, points) -> Cover:
        depth = points["post"]
        any_ok = " || ".join(f"ok{i}" for i in range(depth)) or "true"
        if cid == "assumptions_satisfiable":
            return Cover(cid, "true", True, "the setup state and pre-state assumptions are jointly satisfiable")
        if cid == "function_reachable":
            return Cover(cid, any_ok, True, "the exercised function(s) can execute without reverting for some caller "
                         "(guards against a broken harness/selector making the proof vacuous)",
                         assumptions_mode="none")
        if cid in ("attacker_success", "call_success"):
            return Cover(cid, any_ok, False, "at least one unauthorized adversary transaction executes without reverting")
        if cid in ("observer_live", "observer_nondefault"):
            return Cover(cid, spec.get("observer_nondefault_sol", "true"), False,
                         "the observed authority/state can be non-default after deployment")
        if cid == "first_step_success":
            return Cover(cid, "ok0", True, "the adversary's first transaction can succeed (else the relation is vacuous)")
        if cid == "all_steps_success":
            return Cover(cid, " && ".join(f"ok{i}" for i in range(depth)) or "true", True,
                         "every transaction of the relation can succeed together (else the relation is vacuous)")
        if cid == "sequence_executable":
            return Cover(cid, " && ".join(f"ok{i}" for i in range(depth)) or "true", False,
                         "every transaction of this sequence can succeed under the property assumptions "
                         "(complete-sequence reachability; measures the effective exploration depth)")
        if cid == "last_step_success":
            return Cover(cid, f"ok{depth - 1}" if depth else "true", False,
                         "the last transaction of this sequence can execute for some caller (per-function "
                         "reachability evidence used by Phase 2 refinement)", assumptions_mode="none")
        if cid == "outflow_observable":
            obs = reg.eth(0, "target", "pre.eth(target)")
            return Cover(cid, f"{obs.local} > 0", False, "the target holds ether that could be drained")
        raise PropertyError(f"unknown cover kind {cid!r}")

    # ===================================================================================
    # Templates
    # ===================================================================================
    def _t_authority_integrity(self, p, reg, points, il) -> dict:
        var = p.params["variable"]
        sv = self.layout.get(var)
        if sv is None:
            raise PropertyError(f"authority variable {var!r} not found in {self.c.name}")
        if not sv.observable:
            return {"assertion": "true", "unsupported": [f"authority variable {var!r} ({sv.type}) is not "
                    "observable from storage in Phase 1"]}
        depth = points["post"]
        if sv.is_mapping:
            # No previously-unauthorized address may become authorized.
            z = zero_literal(sv.value_abi)
            pre = compile_expr(f"pre.{var}[probe] == {z}", DslContext(points, il, reg, 0))
            post = compile_expr(f"post.{var}[probe]", DslContext(points, il, reg, depth))
            observer = compile_expr(f"post.{var}[caller] != {z}", DslContext(points, il, reg, depth))
            return {
                "assumptions": [pre],
                "assertion": f"{post} == {z}",
                "default_covers": ["assumptions_satisfiable", "function_reachable"],
                "observer_nondefault_sol": observer,
                "notes": [f"authority mapping {var}: a symbolic previously-unauthorized address 'probe' must not "
                          "become authorized through unauthorized callers"],
            }
        pre = compile_expr(f"pre.{var}", DslContext(points, il, reg, 0))
        post = compile_expr(f"post.{var}", DslContext(points, il, reg, depth))
        return {
            "assertion": f"{post} == {pre}",
            "default_covers": ["assumptions_satisfiable", "function_reachable", "observer_nondefault"],
            "observer_nondefault_sol": f"{pre} != {zero_literal(sv.value_abi)}",
            "notes": [f"authority scalar {var}: must be unchanged after any sequence of unauthorized transactions "
                      "(every prefix of a sequence is also checked, so any intermediate change is caught)"],
        }

    def _t_ether_outflow_bounded(self, p, reg, points, il) -> dict:
        depth = points["post"]
        pre_t = reg.eth(0, "target", "pre.eth(target)")
        post_t = reg.eth(depth, "target", "post.eth(target)")
        ledger = p.params.get("ledger")
        if ledger is None:
            ledgers = ledger_variables(self.c)
            ledger = ledgers[0] if ledgers else None
        if ledger:
            sv = self.layout.get(ledger)
            if sv is None or not sv.observable or not sv.is_mapping:
                return {"assertion": "true", "unsupported": [f"ledger {ledger!r} not an observable address mapping"]}
            entitle = compile_expr(f"pre.{ledger}[caller]", DslContext(points, il, reg, 0))
            note = f"net ether leaving the target may not exceed the caller's recorded entitlement {ledger}[caller]"
        else:
            entitle = "0"
            note = "unauthorized callers may not cause a net ether outflow from the target"
        # Overflow-free form: (post >= pre) || (pre - post <= entitlement). The previous
        # `post + entitlement >= pre` reverted (instead of failing) for very large entitlements.
        return {
            "assertion": f"({post_t.local} >= {pre_t.local}) || ({pre_t.local} - {post_t.local} <= {entitle})",
            "default_covers": ["assumptions_satisfiable", "function_reachable", "outflow_observable"],
            "notes": [note, "value the caller sends in during the sequence is credited before measuring the outflow"],
        }

    def _t_write_once(self, p, reg, points, il) -> dict:
        var = p.params["variable"]
        sv = self.layout.get(var)
        if sv is None or not sv.observable:
            return {"assertion": "true", "unsupported": [f"variable {var!r} not observable"]}
        if sv.is_mapping:
            return {"assertion": "true", "unsupported": ["write_once is not defined for mappings"]}
        pre = compile_expr(f"pre.{var}", DslContext(points, il, reg, 0))
        post = compile_expr(f"post.{var}", DslContext(points, il, reg, points["post"]))
        z = zero_literal(sv.value_abi)
        return {
            "assertion": f"({pre} == {z}) || ({post} == {pre})",
            "default_covers": ["assumptions_satisfiable", "function_reachable"],
            "notes": [f"{var} may be set once from its zero value but not changed afterwards by unauthorized callers"],
        }

    def _t_constructor_only(self, p, reg, points, il) -> dict:
        variables = p.params["variables"]
        clauses = []
        for var in variables:
            sv = self.layout.get(var)
            if sv is None or not sv.observable or sv.is_mapping:
                return {"assertion": "true", "unsupported": [f"variable {var!r} not an observable scalar"]}
            pre = compile_expr(f"pre.{var}", DslContext(points, il, reg, 0))
            post = compile_expr(f"post.{var}", DslContext(points, il, reg, points["post"]))
            clauses.append(f"{post} == {pre}")
        return {
            "assertion": " && ".join(clauses) or "true",
            "default_covers": ["assumptions_satisfiable", "function_reachable"],
            "notes": [f"{variables} are set by the constructor and must not change afterwards"],
        }

    def _t_allowed_transitions(self, p, reg, points, il) -> dict:
        var = p.params["variable"]
        allowed = p.params["allowed"]  # list of [from, to]
        sv = self.layout.get(var)
        if sv is None or not sv.observable or sv.is_mapping:
            return {"assertion": "true", "unsupported": [f"variable {var!r} not an observable scalar"]}
        pre = compile_expr(f"pre.{var}", DslContext(points, il, reg, 0))
        post = compile_expr(f"post.{var}", DslContext(points, il, reg, points["post"]))
        same = f"{post} == {pre}"
        trans = [f"({pre} == {int(a)} && {post} == {int(b)})" for a, b in allowed]
        return {
            "assertion": "(" + " || ".join([same, *trans]) + ")",
            "default_covers": ["assumptions_satisfiable", "function_reachable"],
            "notes": [f"{var} may only follow the declared transitions {allowed} (or stay unchanged)"],
        }

    def _t_invariant(self, p, reg, points, il) -> dict:
        inv = p.params["invariant"]
        return {
            "assertion": compile_expr(inv, DslContext(points, il, reg, points["post"])),
            "default_covers": ["assumptions_satisfiable", "function_reachable"],
            "notes": [f"state invariant must hold after the sequence: {inv}"],
        }

    def _t_pre_post(self, p, reg, points, il) -> dict:
        pre_cond = p.params.get("require_pre", "true")
        post_cond = p.params["ensure_post"] if "ensure_post" in p.params else p.params.get("ensure", "true")
        compiled_pre = compile_expr(pre_cond, DslContext(points, il, reg, max_point=0))
        compiled_post = compile_expr(post_cond, DslContext(points, il, reg, max_point=1))
        return {
            "assumptions": [compiled_pre],
            # Assumed AFTER the call (ok0 only exists once the call has executed).
            "post_assumptions": ["ok0"] if p.params.get("assume_success", True) else [],
            "assertion": compiled_post,
            "default_covers": ["assumptions_satisfiable"],
            "notes": [f"function contract for {p.params['function']}: assume {pre_cond}; ensure {post_cond}"],
        }

    def _t_assertion(self, p, reg, points, il) -> dict:
        each = p.params.get("assert_each_step")
        final = p.params.get("assert")
        if each:
            cond = compile_expr(each, DslContext({**points, "before": 0, "after": 1}, il, reg, max_point=1))
            note = "user assertion checked after the (single) step"
        else:
            cond = compile_expr(final, DslContext(points, il, reg, max_point=points["post"]))
            note = "user assertion checked after the sequence"
        return {"assertion": cond, "default_covers": ["assumptions_satisfiable"], "notes": [note]}


    # ----- Phase 2: inference and relational (metamorphic) templates -----------------------
    def _ledger(self, p, key: str = "ledger") -> StateVar | None:
        sv = self.layout.get(p.params.get(key, ""))
        if sv is None or not sv.observable or not sv.is_mapping or sv.key_abis != ["address"]:
            return None
        return sv

    def _same_function_pair(self) -> bool:
        st = self._steps
        return len(st) == 2 and all(x.function is not None for x in st) and \
            st[0].function.signature == st[1].function.signature

    def _t_single_use(self, p, reg, points, il) -> dict:
        if not self._same_function_pair():
            return {"assertion": "true", "unsupported": ["single_use needs target.sequence [f, f]"]}
        ctx = DslContext(points, il, reg, max_point=0)
        assumptions = [compile_expr(f"s1.{n} == s0.{n}", ctx) for n in p.params.get("same_args", [])]
        f = self._steps[0].function.signature
        return {"assertion": "!(ok0 && ok1)", "assumptions": assumptions,
                "default_covers": ["assumptions_satisfiable", "first_step_success"],
                "notes": [f"{f} succeeds at most once"
                          + (f" per value of {p.params['same_args']}" if p.params.get("same_args") else "")
                          + " for the same caller"]}

    def _t_idempotent(self, p, reg, points, il) -> dict:
        if not self._same_function_pair():
            return {"assertion": "true", "unsupported": ["idempotent needs target.sequence [f, f]"]}
        fn = self._steps[0].function
        if any(t in ("bytes", "string") for t in fn.param_types):
            return {"assertion": "true", "unsupported": ["idempotent: dynamic-size arguments cannot be compared"]}
        ctx = DslContext(points, il, reg, max_point=0)
        assumptions = [compile_expr(f"s1.arg{j} == s0.arg{j}", ctx) for j in range(len(fn.param_types))]
        if fn.payable:
            assumptions.append(compile_expr("s1.value == s0.value", ctx))
        post_ctx = DslContext(points, il, reg, max_point=2)
        eqs = [compile_expr(f"at2.{o} == at1.{o}", post_ctx) for o in p.params["observe"]]
        return {"assertion": f"!(ok0 && ok1) || ({' && '.join(eqs) or 'true'})", "assumptions": assumptions,
                "default_covers": ["assumptions_satisfiable", "all_steps_success"],
                "notes": [f"repeating {fn.signature} with identical inputs leaves {p.params['observe']} unchanged"]}

    def _t_ledger_credit(self, p, reg, points, il) -> dict:
        sv = self._ledger(p)
        st = self._steps
        if sv is None or len(st) != 1 or st[0].function is None or not st[0].function.payable:
            return {"assertion": "true", "unsupported": ["ledger_credit needs one payable call and an observable "
                                                         "address-keyed ledger"]}
        ctx = DslContext(points, il, reg, max_point=1)
        pre = compile_expr(f"pre.{sv.name}[caller]", ctx)
        post = compile_expr(f"post.{sv.name}[caller]", ctx)
        return {"assertion": f"!ok0 || ({post} == {pre} + {st[0].value_local})",
                "default_covers": ["assumptions_satisfiable", "first_step_success"],
                "notes": [f"{st[0].function.signature} credits exactly msg.value to {sv.name}[msg.sender]"]}

    def _t_account_isolation(self, p, reg, points, il) -> dict:
        sv = self._ledger(p)
        if sv is None:
            return {"assertion": "true", "unsupported": ["account_isolation needs an observable address-keyed ledger"]}
        victim_sol, victim = resolve_value(p.params["victim"], "address", "DEPLOYER", None)
        if victim is None:
            return {"assertion": "true", "unsupported": ["account_isolation needs a concrete victim address"]}
        callers = []
        for st in self._steps:
            if st.caller_local not in callers:
                callers.append(st.caller_local)
        callers = callers or ["caller"]
        ctx = DslContext(points, il, reg, max_point=0)
        assumptions = [f"({c} != {victim_sol})" for c in callers]
        assumptions += [compile_expr(e.replace("victim", victim_sol), ctx) for e in p.params.get("exclude", [])]
        post_ctx = DslContext(points, il, reg, max_point=points["post"])
        pre = compile_expr(f"pre.{sv.name}[{victim_sol}]", post_ctx)
        post = compile_expr(f"post.{sv.name}[{victim_sol}]", post_ctx)
        rel = p.params.get("relation", "no_decrease")
        assertion = f"{post} >= {pre}" if rel == "no_decrease" else f"{post} == {pre}"
        return {"assertion": assertion, "assumptions": assumptions,
                "observer_nondefault_sol": f"{pre} > 0",
                "default_covers": ["assumptions_satisfiable", "function_reachable", "observer_nondefault"],
                "notes": [f"transactions by other accounts never {'decrease' if rel == 'no_decrease' else 'change'} "
                          f"{sv.name}[{p.params['victim']}]"]}

    def _t_equivalent_operations(self, p, reg, points, il) -> dict:
        sv = self._ledger(p)
        st = self._steps
        if sv is None or len(st) != 2 or any(x.function is None for x in st):
            return {"assertion": "true", "unsupported": ["equivalent_operations needs two calls and a ledger"]}
        f0, f1 = st[0].function, st[1].function
        if f0.payable != f1.payable:
            return {"assertion": "true", "unsupported": ["equivalent_operations: only one operation is payable"]}
        ctx = DslContext(points, il, reg, max_point=0)
        assumptions = [f"(caller0 != caller1)",
                       compile_expr(f"pre.{sv.name}[s0.caller] == pre.{sv.name}[s1.caller]", ctx)]
        if f0.payable:
            assumptions.append(compile_expr("s1.value == s0.value", ctx))
        for j, (t, name) in enumerate(zip(f1.param_types, f1.param_names)):
            if name and name in f0.param_names:
                i = f0.param_names.index(name)
                if f0.param_types[i] == t and t not in ("bytes", "string"):
                    assumptions.append(compile_expr(f"s1.arg{j} == s0.arg{i}", ctx))
        post_ctx = DslContext(points, il, reg, max_point=points["post"])
        eq = compile_expr(f"post.{sv.name}[s0.caller] == post.{sv.name}[s1.caller]", post_ctx)
        return {"assertion": f"!(ok0 && ok1) || {eq}", "assumptions": assumptions,
                "default_covers": ["assumptions_satisfiable", "all_steps_success"],
                "notes": [f"{f0.signature} and {f1.signature} have the same effect on {sv.name}[msg.sender] "
                          "for equal inputs from equal starting balances"]}

    def _t_no_wraparound(self, p, reg, points, il) -> dict:
        """Arithmetic (Phase 3): a direct +/- update of a balance must be monotone in the obvious
        direction. Under a wrapping compiler an overflow (+) or underflow (-) reverses it."""
        var = p.params["variable"]
        sv = self.layout.get(var)
        if sv is None or not sv.observable:
            return {"assertion": "true", "unsupported": [f"variable {var!r} not observable"]}
        keyed, direction = p.params.get("keyed"), p.params.get("direction")
        key_param, mult = p.params.get("key_param"), p.params.get("min_operand_param")
        if keyed and not (sv.is_mapping and sv.key_abis == ["address"]):
            return {"assertion": "true", "unsupported": [f"{var!r} is not an address-keyed mapping"]}
        if key_param and not (sv.is_mapping and len(sv.key_abis) == 1):
            return {"assertion": "true", "unsupported": [f"{var!r} is not a single-key mapping"]}
        if not keyed and not key_param and sv.is_mapping:
            return {"assertion": "true", "unsupported": [f"{var!r} is a mapping but no key was inferred"]}
        # Measure around the LAST update: the earlier call(s) establish a non-zero value so that the
        # last update can wrap (a single update from the zero initial value cannot overflow an addition).
        # Phase 3.1: the sequence may be longer than [f, f] (exploration prefixes); the last step is
        # always the measured call. The entry may be keyed by a parameter of that last call.
        last = points["post"]
        prev = last - 1
        last_step = len(self._steps) - 1
        if key_param and il.get(f"s{last_step}.{key_param}") is None:
            return {"assertion": "true", "unsupported": [f"key parameter {key_param!r} not found in the last call"]}
        ref = f"{var}[caller]" if keyed else f"{var}[s{last_step}.{key_param}]" if key_param else var
        ctx = DslContext(points, il, reg, max_point=last)
        before = compile_expr(f"at{prev}.{ref}", ctx)
        after = compile_expr(f"at{last}.{ref}", ctx)
        okN = f"ok{prev}"
        rel = f"{after} >= {before}" if direction == "increase" else f"{after} <= {before}"
        out = {"assertion": f"!{okN} || ({rel})",
               "default_covers": ["assumptions_satisfiable", "last_step_success"],
               "notes": [f"a successful final update keeps {ref} monotone ({direction}); a wraparound reverses it"]}
        if mult:
            if il.get(f"s{last_step}.{mult}") is None:
                return {"assertion": "true", "unsupported": [f"multiplier parameter {mult!r} not found in the last call"]}
            out["assumptions"] = [compile_expr(f"s{last_step}.{mult} >= 1", DslContext(points, il, reg, max_point=0))]
            out["notes"].append(f"assumes the multiplier {mult} is at least 1")
        return out

    def _t_transfer_conservation(self, p, reg, points, il) -> dict:
        """Asset conservation (Phase 3): a transfer debiting bal[caller] and crediting bal[to] moves
        value without creating or destroying it. Overflow-safe form (no subtraction is evaluated
        unless the monotone direction already holds, so the harness never reverts on a wraparound)."""
        sv = self._ledger(p)
        st = self._steps
        if sv is None or len(st) != 1 or st[0].function is None:
            return {"assertion": "true", "unsupported": ["transfer_conservation needs one call and an "
                                                         "address-keyed uint ledger"]}
        rp = p.params["recipient_param"]
        to = il.get(f"s0.{rp}")
        if to is None:
            return {"assertion": "true", "unsupported": [f"recipient parameter {rp!r} not found in the call"]}
        ctx = DslContext(points, il, reg, max_point=points["post"])
        pre_from = compile_expr(f"pre.{sv.name}[caller]", ctx)
        post_from = compile_expr(f"post.{sv.name}[caller]", ctx)
        pre_to = compile_expr(f"pre.{sv.name}[s0.{rp}]", ctx)
        post_to = compile_expr(f"post.{sv.name}[s0.{rp}]", ctx)
        conserve = f"({post_from} <= {pre_from}) && ({post_to} >= {pre_to}) && "                    f"(({pre_from} - {post_from}) == ({post_to} - {pre_to}))"
        return {"assertion": f"!ok0 || ({conserve})",
                "assumptions": [f"(caller != {to})"],
                "default_covers": ["assumptions_satisfiable", "first_step_success"],
                "notes": [f"{st[0].function.signature} conserves {sv.name} between the caller and {rp}: the amount "
                          "debited from the sender equals the amount credited to the recipient, both monotone"]}

    def _scalar_state(self, var: str) -> StateVar | None:
        sv = self.layout.get(var)
        return sv if sv is not None and sv.observable and not sv.is_mapping else None

    def _t_step_transitions(self, p, reg, points, il) -> dict:
        sv = self._scalar_state(p.params["variable"])
        if sv is None:
            return {"assertion": "true", "unsupported": [f"variable {p.params['variable']!r} not an observable scalar"]}
        depth = points["post"]
        ctx = DslContext(points, il, reg, max_point=depth)
        clauses = []
        for k in range(depth):
            a, b = compile_expr(f"at{k}.{sv.name}", ctx), compile_expr(f"at{k + 1}.{sv.name}", ctx)
            trans = [f"({a} == {int(x)} && {b} == {int(y)})" for x, y in p.params["allowed"]]
            clauses.append("(" + " || ".join([f"{b} == {a}", *trans]) + ")")
        return {"assertion": " && ".join(clauses) or "true",
                "default_covers": ["assumptions_satisfiable", "function_reachable"],
                "notes": [f"every single transaction changes {sv.name} only along {p.params['allowed']}"]}

    def _t_terminal_absorbing(self, p, reg, points, il) -> dict:
        sv = self._scalar_state(p.params["variable"])
        if sv is None:
            return {"assertion": "true", "unsupported": [f"variable {p.params['variable']!r} not an observable scalar"]}
        depth = points["post"]
        ctx = DslContext(points, il, reg, max_point=depth)
        clauses = []
        for k in range(depth):
            a, b = compile_expr(f"at{k}.{sv.name}", ctx), compile_expr(f"at{k + 1}.{sv.name}", ctx)
            clauses += [f"({a} != {int(t)} || {b} == {int(t)})" for t in p.params["terminal"]]
        return {"assertion": " && ".join(clauses) or "true",
                "default_covers": ["assumptions_satisfiable", "function_reachable"],
                "notes": [f"once {sv.name} reaches a terminal value {p.params['terminal']} it never changes"]}


_COVER_KINDS = {"assumptions_satisfiable", "function_reachable", "attacker_success", "call_success",
                "first_step_success", "all_steps_success", "last_step_success", "sequence_executable",
                "observer_live", "observer_nondefault", "outflow_observable"}


def compile_property(cfg: Config, contract: ContractFacts, p: Property,
                     force_function: AllowedFunction | None = None,
                     sequence: list[AllowedFunction] | None = None,
                     depth_override: int | None = None,
                     env_override: EnvironmentPlan | None = None) -> CheckPlan:
    return TemplateCompiler(cfg, contract).compile(p, sequence=sequence, force_function=force_function,
                                                   depth_override=depth_override, env_override=env_override)


def resolve_sequence(cfg: Config, contract: ContractFacts, p: Property, signatures: list[str]) -> list[AllowedFunction]:
    """Map a witness's function signatures back to entry points (for replay)."""
    tc = TemplateCompiler(cfg, contract)
    fixed = tc.fixed_function(p)
    pool = [fixed] if fixed is not None else entry_points(contract, p)[0]
    by_sig = {f.signature: f for f in pool}
    missing = [s for s in signatures if s not in by_sig]
    if missing:
        raise PropertyError(f"witness functions {missing} are not entry points of {contract.name} for this property")
    return [by_sig[s] for s in signatures]


def enumerate_sequences(cfg: Config, contract: ContractFacts, p: Property,
                        depth_override: int | None = None) -> SequenceEnumeration:
    """Every call sequence of length 1..d the property must be checked on. Sequences always start
    from the same deployed state, so every prefix of a sequence is itself checked."""
    tc = TemplateCompiler(cfg, contract)
    depth = tc.depth_for(p, depth_override)
    pinned = tc.fixed_sequence(p)
    if pinned is not None:
        uniq: list[AllowedFunction] = []
        for af in pinned:
            if af.signature not in {u.signature for u in uniq}:
                uniq.append(af)
        return SequenceEnumeration(depth=len(pinned), entry_points=uniq, sequences=[pinned], excluded_entry_points=[],
                                   truncated=False, total_possible=1, max_sequences=p.bounds.max_sequences,
                                   restricted_to=[af.signature for af in pinned])
    fixed = tc.fixed_function(p)
    if fixed is not None:
        entries, excluded, restricted = [fixed], [], [fixed.signature]
    else:
        entries, excluded, restricted = entry_points(contract, p)
    cap = p.bounds.max_sequences
    total = sum(len(entries) ** n for n in range(1, depth + 1))
    seqs: list[list[AllowedFunction]] = []
    for n in range(1, depth + 1):
        for combo in itertools.product(entries, repeat=n):
            if len(seqs) >= cap:
                break
            seqs.append(list(combo))
    return SequenceEnumeration(depth=depth, entry_points=entries, sequences=seqs, excluded_entry_points=excluded,
                               truncated=total > len(seqs), total_possible=total, max_sequences=cap,
                               restricted_to=restricted)


def candidate_functions(cfg: Config, contract: ContractFacts, p: Property) -> list[AllowedFunction]:
    """Backward-compatible: the entry points a property is exercised over."""
    tc = TemplateCompiler(cfg, contract)
    fixed = tc.fixed_function(p)
    return [fixed] if fixed is not None else entry_points(contract, p)[0]
