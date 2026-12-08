"""Relational verification of a repair: ORIGINAL vs PATCHED (Phase 5, Task 3).

One *product harness* deploys both contracts from identical initial conditions (same deployer, constructor
arguments, value, initial balance and setup transactions) and runs the SAME transaction sequence on both: same
caller identities, inputs, ether values and block environment, step by step (original first, then patched).
Legitimacy is computed on the ORIGINAL execution from the explicit permitted differences
(:mod:`patchwarden.verification.permitted`). On every legitimate step the harness requires:

* transaction success equal, and equal return data when both succeed;
* equal storage of every original state variable (value slots; address-keyed mapping entries for every
  principal of the sequence: the deployer, the callers and the address arguments), compared by variable name
  and type across the two storage layouts;
* equal ether movements: the contract balances and the caller's balance change;
* equal results of the public zero-argument / single-address-argument view functions (observable state);
* in concrete mode only, equal events (topics and data, in order).

At the first adversarial step: the patched contract must not succeed where the original reverted (no new
permission). After a permitted difference the executions are no longer compared (the fix may stop an attack early).

The same generator renders two modes from one code path:

``symbolic``  Halmos ``check_qNN_rel`` (all inputs and callers symbolic; a counterexample is a candidate
              difference) and ``check_qNN_cover`` (a legitimate execution whose last step succeeds exists);
``concrete``  Foundry ``test_*`` functions with literal inputs that never assert and write JSON evidence; used for
              the differential test vectors and to confirm every symbolic counterexample.

Bounds: sequences of 1..depth calls over the original's public state-changing functions with elementary
parameter types (fallback functions are not modelled; ``receive`` is); bytes/string inputs of bounded length;
ether values up to ``value_max``; Halmos loop bound and solver timeouts. Not functional equivalence.
"""

from __future__ import annotations

import itertools
import json
import random
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from patchwarden.properties.harness import Leaf, _symbolic_rhs, literal
from patchwarden.symbolic import classify as C
from patchwarden.toolchain import halmos as H
from patchwarden.toolchain.foundry import TargetCompileSpec, create_workspace, forge_build, forge_test
from patchwarden.util.jsonio import read_json
from patchwarden.verification.permitted import PermittedDifferences

REL_SCHEMA = "patchwarden.relational_verification/1"
SPECIAL = ("AEGIS_HEVM", "AEGIS_SVM", "AEGIS_CONSOLE")
PRINCIPALS = {"alice": "0x00000000000000000000000000000000000a11ce", "bob": "0x0000000000000000000000000000000000000b0b"}


@dataclass
class RelFunction:
    signature: str
    selector: str
    types: list[str]
    names: list[str]
    payable: bool = False
    receive: bool = False


@dataclass
class VarPair:
    name: str
    kind: str  # scalar | map_addr
    slot_o: int
    slot_p: int


@dataclass
class RelationalModel:
    functions: list[RelFunction]
    views0: list[RelFunction]
    views1: list[RelFunction]
    vars: list[VarPair]
    layout_same: bool
    notes: list[str]
    unsupported_functions: list[str]
    deploy: dict
    pd: PermittedDifferences
    value_max: int = 10 ** 19
    bytes_len: int = 64

    def as_dict(self) -> dict:
        d = asdict(self)
        d["pd"] = self.pd.as_dict()
        return d


def _elementary(t: str) -> bool:
    from patchwarden.properties.harness import leaf_type_supported

    return leaf_type_supported(t) and not t.endswith("]")


def build_model(original, patched, plan, pd: PermittedDifferences, *, value_max: int = 10 ** 19) -> RelationalModel:
    """Functions, compared state and deployment from the ORIGINAL facts (``original``), the patched facts (for
    its storage layout) and the violated property's plan (for the deployment and environment)."""
    fns, v0, v1, notes, uns = [], [], [], [], []
    for f in original.functions:
        if f.is_constructor or f.visibility not in ("public", "external"):
            continue
        types = [p.type for p in f.params]
        if f.is_view:
            if f.signature and not types:
                v0.append(RelFunction(f.signature, f.selector or "", [], []))
            elif f.signature and types == ["address"]:
                v1.append(RelFunction(f.signature, f.selector or "", types, [p.name for p in f.params]))
            continue
        if f.is_fallback:
            uns.append("fallback(): not modelled")
            continue
        if f.is_receive:
            fns.append(RelFunction("receive()", "", [], [], payable=True, receive=True))
            continue
        if not f.signature or not f.selector or not all(_elementary(t) for t in types):
            uns.append(f"{f.signature or f.name}: parameter types {types} are not supported")
            continue
        fns.append(RelFunction(f.signature, f.selector, types, [p.name or f"arg{j}" for j, p in enumerate(f.params)],
                               payable=f.state_mutability == "payable"))
    pvars = {v.name: v for v in patched.state_vars}
    pairs, same = [], True
    for v in original.state_vars:
        if v.constant or v.immutable or v.slot is None:
            continue
        pv = pvars.get(v.name)
        if pv is None or pv.type != v.type or pv.slot is None:
            notes.append(f"{v.name}: absent or retyped in the patched contract; not compared")
            same = False
            continue
        if (pv.slot, pv.offset) != (v.slot, v.offset):
            same = False
        if v.is_mapping:
            if v.key_abis == ["address"]:
                pairs.append(VarPair(v.name, "map_addr", v.slot, pv.slot))
            else:
                notes.append(f"{v.name} ({v.type}): entries are not compared (only address-keyed mappings are)")
        else:
            if (v.offset or 0) != (pv.offset or 0):
                notes.append(f"{v.name}: packed at a different offset; compared as its whole slot")
            pairs.append(VarPair(v.name, "scalar", v.slot, pv.slot))
    extra = [v.name for v in patched.state_vars if v.name not in {x.name for x in original.state_vars}
             and not v.constant and not v.immutable]
    if extra:
        notes.append("state variables added by the patch (not compared): " + ", ".join(extra))
    env = plan.env
    deploy = {"deployer": plan.deployer, "contract": plan.deploy_contract, "ctor_hex": plan.constructor_calldata_hex,
              "ctor_args": list(plan.constructor_args_sol), "value": int(plan.constructor_value or 0),
              "init_balance": int(plan.initial_target_balance or 0), "chain_id": env.chain_id,
              "block": [env.block_number, env.block_timestamp, env.block_interval],
              "setup_calls": [{"caller": sc.caller_sol, "selector": sc.function.selector if sc.function else None,
                               "args": list(sc.args_sol), "value": int(sc.value or 0),
                               "block_number": sc.block_number, "block_timestamp": sc.block_timestamp}
                              for sc in plan.setup_calls]}
    return RelationalModel(fns, v0, v1, pairs, same, notes, uns, deploy, pd, value_max=value_max)


def sequences(model: RelationalModel, depth: int) -> list[list[RelFunction]]:
    out = []
    for d in range(1, depth + 1):
        out += [list(s) for s in itertools.product(model.functions, repeat=d)]
    return out


# ------------------------------------------------------------------------------------------ enumeration completeness
@dataclass
class Enumeration:
    """Completeness of the relational sequence enumeration (Phase 5 finalization, Task 1).

    ``required``     every sequence of 1..depth calls over ALL public/external state-changing entry points of the
                     original, modelled or not;
    ``modelled``     the required sequences whose every step is a modelled entry point;
    ``explored``     the modelled sequences scheduled for symbolic checking (each must get exactly one result);
    ``omitted``      modelled sequences that were NOT scheduled (enumeration cap). An omitted sequence is never
                     satisfied unless it is listed in ``discharged``;
    ``unsupported``  required sequences containing an entry point the model cannot represent (unsupported parameter
                     types, fallback): their preservation is not assessed (``preservation.model_coverage``);
    ``discharged``   omitted sequences soundly discharged by other evidence. No discharge rule is implemented, so
                     this is always empty and every omission keeps the relational obligation UNKNOWN."""

    depth: int
    max_sequences: int | None
    functions: list[str]
    unsupported_functions: list[str]
    required: int
    modelled: int
    explored: list[list[str]]
    omitted: list[list[str]]
    unsupported: int
    discharged: list[list[str]] = field(default_factory=list)

    @property
    def open_omissions(self) -> int:
        return len(self.omitted) - len(self.discharged)

    @property
    def complete_over_modelled(self) -> bool:
        """Every modelled required sequence was scheduled (or soundly discharged)."""
        return self.open_omissions == 0

    @property
    def complete(self) -> bool:
        """Every required sequence is modelled and was scheduled."""
        return self.complete_over_modelled and self.unsupported == 0

    def as_dict(self, list_limit: int = 200) -> dict:
        return {"depth": self.depth, "max_sequences": self.max_sequences, "functions": self.functions,
                "unsupported_functions": self.unsupported_functions, "required": self.required,
                "modelled": self.modelled, "explored": len(self.explored), "omitted": len(self.omitted),
                "unsupported": self.unsupported, "discharged": len(self.discharged),
                "open_omissions": self.open_omissions, "complete_over_modelled": self.complete_over_modelled,
                "complete": self.complete, "omitted_sequences": self.omitted[:list_limit],
                "omitted_listed": min(len(self.omitted), list_limit), "discharge_rule": None}


def enumerate_sequences(model: RelationalModel, depth: int,
                        max_sequences: int | None = 40) -> tuple[list[list[RelFunction]], Enumeration]:
    """(the sequences to check, the enumeration record). ``max_sequences`` caps the number of checked sequences
    (``None`` or ``<= 0``: no cap); every sequence beyond the cap is recorded as omitted, never dropped silently."""
    seqs = sequences(model, depth)
    n, u = len(model.functions), len(model.unsupported_functions)
    required = sum((n + u) ** d for d in range(1, depth + 1))
    cap = max_sequences if max_sequences and max_sequences > 0 else None
    run, rest = (seqs[:cap], seqs[cap:]) if cap is not None else (seqs, [])
    sig = lambda s: [f.signature for f in s]  # noqa: E731
    return run, Enumeration(depth, cap, [f.signature for f in model.functions], list(model.unsupported_functions),
                            required, len(seqs), [sig(s) for s in run], [sig(s) for s in rest], required - len(seqs))


def decide_symbolic(results: list, enum: Enumeration, concrete: dict[int, str | None]) -> dict:
    """Pure verdict of ``preservation.relational_symbolic`` over the modelled sequence space.

    ``concrete`` maps a sequence index to the concrete replay status of its symbolic counterexample (or ``None``).
    FAIL needs a symbolic difference CONFIRMED by concrete execution. PASS needs ALL of: every modelled required
    sequence scheduled (no open omission), exactly one result per scheduled sequence and no other result, and an
    EQUIVALENT verdict for each. Anything else (truncated enumeration, a sequence without a verdict, an unconfirmed
    difference, a missing result) is UNKNOWN / INCOMPLETE. A PASS is scoped: ``EQUIVALENT_WITHIN_BOUNDS`` only when
    every required sequence is modelled, else ``EQUIVALENT_ON_MODELLED_SEQUENCES`` (the unmodelled part is reported
    by ``preservation.model_coverage`` and is never counted as preserved)."""
    explored = [tuple(s) for s in enum.explored]
    exp_set = set(explored)
    got: dict[tuple, list] = {}
    for r in results:
        got.setdefault(tuple(r.sequence), []).append(r)
    missing = [list(s) for s in explored if s not in got]
    extra = [list(k) for k in got if k not in exp_set]
    dup = [list(k) for k, v in got.items() if len(v) > 1]
    confirmed = [r for r in results if r.status == "DIFFERENCE" and concrete.get(r.q) in ("DIFFERENCE", "NEW_PERMISSION")]
    conf_q = {r.q for r in confirmed}
    unconfirmed = [r for r in results if r.status == "DIFFERENCE" and r.q not in conf_q]
    unknown = [r for r in results if r.status not in ("EQUIVALENT", "DIFFERENCE")]
    out = {"confirmed": confirmed, "unconfirmed": unconfirmed, "unknown": unknown, "missing_results": missing,
           "unexpected_results": extra, "duplicated_results": dup, "reasons": [], "reason_codes": []}
    if confirmed:
        out.update(status="FAIL", outcome="DIFFERENCE_ON_LEGITIMATE_EXECUTION")
        return out

    def add(code, text):
        out["reason_codes"].append(code)
        out["reasons"].append(text)
    if enum.open_omissions:
        add("enumeration_truncated", f"enumeration truncated: {len(enum.explored)} of {enum.modelled} required "
            f"modelled sequence(s) checked, {enum.open_omissions} omitted and not discharged")
    if not explored:
        add("nothing_explored", "no sequence was checked")
    if missing:
        add("missing_results", f"{len(missing)} checked sequence(s) have no result")
    if extra or dup:
        add("result_mismatch", "the results do not correspond one-to-one to the checked sequences")
    if unconfirmed:
        add("unconfirmed_difference", f"{len(unconfirmed)} symbolic difference(s) not confirmed concretely")
    if unknown:
        add("no_verdict", f"{len(unknown)} sequence(s) without a verdict")
    if out["reasons"]:
        out.update(status="UNKNOWN", outcome="INCOMPLETE")
    elif enum.unsupported:
        out.update(status="PASS", outcome="EQUIVALENT_ON_MODELLED_SEQUENCES")
    else:
        out.update(status="PASS", outcome="EQUIVALENT_WITHIN_BOUNDS")
    return out


# ------------------------------------------------------------------------------------------ rendering
HEADER = """// SPDX-License-Identifier: MIT
// AUTO-GENERATED by patchwarden Phase 5 (relational repair verification). Do not edit by hand.
pragma solidity {solc};

import {{Test, Vm}} from "forge-std/Test.sol";
{extra}
"""


def _not_special(x: str) -> str:
    return (f"uint160({x}) > 0xffff && {x} != orig && {x} != pat && {x} != address(this) && "
            + " && ".join(f"{x} != {s}" for s in SPECIAL))


def _addr_word(expr: str) -> str:
    return f"address(uint160(uint256({expr})))"


def _slot_scalar(slot: int) -> str:
    return f"bytes32(uint256({slot}))"


def _slot_map(key: str, slot: int) -> str:
    return f"keccak256(abi.encode({key}, uint256({slot})))"


def _keys_upto(model: RelationalModel, seq: list[RelFunction], i: int) -> list[str]:
    keys = ["DEPLOYER"]
    for k in range(i + 1):
        keys.append(f"c{k}")
        keys += [f"a{k}x{j}" for j, t in enumerate(seq[k].types) if t == "address"]
    return keys


def _auth_expr(a, i: int) -> str:
    if a.kind == "holder":
        return f"(c{i} == {_addr_word(f'vm.load(orig, {_slot_scalar(a.slot)})')})"
    if a.kind == "role":
        return f"(vm.load(orig, {_slot_map(f'c{i}', a.slot)}) != bytes32(0))"
    if a.kind == "self":
        return "true"
    if a.kind == "param":
        return f"(c{i} == a{i}x{a.index})"
    return "false"


def _viol_lines(model: RelationalModel, seq: list[RelFunction], i: int) -> tuple[list[str], list[str]]:
    """(statements before the original call, statements after it) computing viol{i}."""
    v = model.pd.violation
    fn = seq[i]
    if v is None or fn.signature not in v.functions:
        return [], [f"viol{i} = false;"]
    if v.kind == "monotone":
        slot = _slot_scalar(v.slot) if v.key is None else _slot_map(f"c{i}", v.slot)
        cmp = "<" if v.direction == "increase" else ">"
        return ([f"pre{i} = vm.load(orig, {slot});"],
                [f"viol{i} = so{i} && (uint256(vm.load(orig, {slot})) {cmp} uint256(pre{i}));"])
    if v.kind == "second_success":
        terms = []
        for j in range(i):
            if seq[j].signature != fn.signature:
                continue
            t = f"(so{j} && c{j} == c{i}"
            if v.same_args:
                t += "".join(f" && a{j}x{k} == a{i}x{k}" for k in range(len(fn.types)) if fn.types[k] not in
                             ("bytes", "string"))
            terms.append(t + ")")
        return [], [f"viol{i} = so{i} && ({' || '.join(terms) or 'false'});"]
    return [], [f"viol{i} = false;"]


def _calldata(fn: RelFunction, i: int) -> str:
    if fn.receive:
        return 'hex""'
    args = "".join(f", a{i}x{j}" for j in range(len(fn.types)))
    return f"abi.encodeWithSelector(bytes4({fn.selector}){args})"


def _decl_type(t: str) -> str:
    return {"uint": "uint256", "int": "int256"}.get(t, t)


def _state_decls(seq: list[RelFunction]) -> list[str]:
    out = ["    address internal orig;", "    address internal pat;", "    bool internal setupDiverged;",
           "    bool internal legit;", "    bool internal doChecks;"]
    for i, fn in enumerate(seq):
        out += [f"    address internal c{i};", f"    uint256 internal v{i};", f"    bytes internal cd{i};",
                f"    bool internal so{i};", f"    bool internal sp{i};", f"    bytes internal ro{i};",
                f"    bytes internal rp{i};", f"    bool internal adv{i};", f"    bool internal viol{i};",
                f"    bool internal legitBefore{i};", f"    bytes32 internal pre{i};", f"    int256 internal dco{i};",
                f"    int256 internal dcp{i};", f"    bool internal evEq{i};", f"    uint256 internal evO{i};",
                f"    uint256 internal evP{i};"]
        out += [f"    {_decl_type(t)} internal a{i}x{j};" for j, t in enumerate(fn.types)]
        out += [f"    int256 internal rd{side}{i}x{j};" for j, t in enumerate(fn.types) if t == "address"
                for side in ("o", "p")]
    return out


def _setup_lines(model: RelationalModel) -> list[str]:
    d = model.deploy
    bn, ts, _iv = d["block"]
    L = [f"vm.chainId({d['chain_id']});", f"vm.roll({bn});", f"vm.warp({ts});"]
    for side, fname in (("O", "Original.sol"), ("P", "Target.sol")):
        if d["ctor_args"] and d["ctor_hex"] is not None:
            L.append(f'bytes memory code{side} = abi.encodePacked(vm.getCode("{fname}:{d["contract"]}"), '
                     f'hex"{d["ctor_hex"]}");')
        elif d["ctor_args"]:
            L.append(f'bytes memory code{side} = abi.encodePacked(vm.getCode("{fname}:{d["contract"]}"), '
                     f'abi.encode({", ".join(d["ctor_args"])}));')
        else:
            L.append(f'bytes memory code{side} = vm.getCode("{fname}:{d["contract"]}");')
    if d["value"]:
        L.append(f"vm.deal(DEPLOYER, {2 * d['value']});")
    L += ["address o;", "address p;", "vm.prank(DEPLOYER, DEPLOYER);",
          f"assembly {{ o := create({d['value']}, add(codeO, 0x20), mload(codeO)) }}",
          "vm.prank(DEPLOYER, DEPLOYER);",
          f"assembly {{ p := create({d['value']}, add(codeP, 0x20), mload(codeP)) }}",
          'require(o != address(0) && o.code.length > 0, "patchwarden: original deployment failed");',
          "orig = o;", "pat = p;", "if (p == address(0) || p.code.length == 0) { setupDiverged = true; }"]
    if d["init_balance"]:
        L += [f"vm.deal(orig, {d['init_balance']});", f"if (!setupDiverged) vm.deal(pat, {d['init_balance']});"]
    for k, sc in enumerate(d["setup_calls"]):
        sel = sc["selector"]
        cd = 'hex""' if sel is None else (f"abi.encodeWithSelector(bytes4({sel})" +
                                           "".join(f", {a}" for a in sc["args"]) + ")")
        L += ["{", f"    vm.roll({sc['block_number']});", f"    vm.warp({sc['block_timestamp']});",
              f"    bytes memory scd = {cd};", f"    vm.deal({sc['caller']}, {2 * sc['value'] + 10 ** 18});",
              f"    vm.prank({sc['caller']}, {sc['caller']});", f"    (bool s1, ) = orig.call{{value: {sc['value']}}}(scd);",
              '    require(s1, "patchwarden: setup transaction reverted on the original");',
              "    if (!setupDiverged) {", f"        vm.prank({sc['caller']}, {sc['caller']});",
              f"        (bool s2, ) = pat.call{{value: {sc['value']}}}(scd);", "        if (!s2) setupDiverged = true;",
              "    }", "}"]
    return L


def _eq_state_fn(model: RelationalModel, seq: list[RelFunction], i: int, concrete: bool, key: str) -> list[str]:
    L = [f"    function _eqState{i}() internal returns (bool e) {{", "        e = true;", "        bytes32 x;",
         "        bytes32 y;"]
    for vp in model.vars:
        if vp.kind == "scalar":
            pairs = [(vp.name, _slot_scalar(vp.slot_o), _slot_scalar(vp.slot_p))]
        else:
            pairs = [(f"{vp.name}[{k}]", _slot_map(k, vp.slot_o), _slot_map(k, vp.slot_p))
                     for k in _keys_upto(model, seq, i)]
        for name, so, sp in pairs:
            L += [f"        x = vm.load(orig, {so});", f"        y = vm.load(pat, {sp});", "        e = e && (x == y);"]
            if concrete:
                L += [f'        vm.serializeBytes32("{key}", "s{i}.o.{name}", x);',
                      f'        vm.serializeBytes32("{key}", "s{i}.p.{name}", y);']
    L += ["    }"]
    return L


def _eq_views_fn(model: RelationalModel, seq: list[RelFunction], i: int, concrete: bool, key: str) -> list[str]:
    L = [f"    function _eqViews{i}() internal returns (bool e) {{", "        e = true;"]
    calls = [(f.signature, f"abi.encodeWithSelector(bytes4({f.selector}))") for f in model.views0 if f.selector]
    for f in model.views1:
        if f.selector:
            calls += [(f"{f.signature}[{k}]", f"abi.encodeWithSelector(bytes4({f.selector}), {k})")
                      for k in _keys_upto(model, seq, i)]
    for n, (name, cd) in enumerate(calls):
        L += ["        {", f"            (bool a, bytes memory ra) = orig.staticcall({cd});",
              f"            (bool b, bytes memory rb) = pat.staticcall({cd});",
              "            bool same = (a == b) && _eqRet(ra, rb);", "            e = e && same;"]
        if concrete:
            L += [f'            if (!same) vm.serializeString("{key}", "s{i}.view_diff.{n}", "{name}");']
        L += ["        }"]
    L += ["    }"]
    return L


EQ_RET = """    function _eqRet(bytes memory a, bytes memory b) internal pure returns (bool e) {
        if (a.length != b.length) return false;
        uint256 n = a.length;
        if (n > 128) return keccak256(a) == keccak256(b);
        e = true;
        bytes32 x;
        bytes32 y;
        if (n > 0) { assembly { x := mload(add(a, 32)) y := mload(add(b, 32)) } e = e && (x == y); }
        if (n > 32) { assembly { x := mload(add(a, 64)) y := mload(add(b, 64)) } e = e && (x == y); }
        if (n > 64) { assembly { x := mload(add(a, 96)) y := mload(add(b, 96)) } e = e && (x == y); }
        if (n > 96) { assembly { x := mload(add(a, 128)) y := mload(add(b, 128)) } e = e && (x == y); }
    }
"""

EQ_LOGS = """    function _logsOf(Vm.Log[] memory ls, address emitter) internal pure returns (bytes32 h, uint256 n) {
        for (uint256 k = 0; k < ls.length; k++) {
            if (ls[k].emitter != emitter) continue;
            h = keccak256(abi.encode(h, ls[k].topics, ls[k].data));
            n++;
        }
    }
"""


def _step_lines(model: RelationalModel, seq: list[RelFunction], i: int, mode: str, key: str) -> list[str]:
    fn = seq[i]
    concrete = mode == "concrete"
    bn, ts, iv = model.deploy["block"]
    tx = len(model.deploy["setup_calls"]) + 1 + i
    pol = model.pd.policy(fn.signature)
    L = [f"// --- step {i}: {fn.signature} ---", f"vm.deal(c{i}, {2 * model.value_max + 10 ** 18});",
         f"vm.roll({bn + tx});", f"vm.warp({ts + tx * iv});", f"cd{i} = {_calldata(fn, i)};",
         f"legitBefore{i} = legit;"]
    if pol.relevant:
        L.append(f"adv{i} = !({' || '.join(_auth_expr(a, i) for a in pol.authorized_by) or 'false'});")
    else:
        L.append(f"adv{i} = false;")
    pre, post = _viol_lines(model, seq, i)
    L += pre
    recips = [f"a{i}x{j}" for j, t in enumerate(fn.types) if t == "address"]
    for side, tgt, s, r, d, ev in (("o", "orig", f"so{i}", f"ro{i}", f"dco{i}", f"evO{i}"),
                                   ("p", "pat", f"sp{i}", f"rp{i}", f"dcp{i}", f"evP{i}")):
        L += ["{", f"    int256 cb = int256(c{i}.balance);"]
        L += [f"    int256 rb{k} = int256({x}.balance);" for k, x in enumerate(recips)]
        if concrete:
            L.append("    vm.recordLogs();")
        L += [f"    vm.prank(c{i}, c{i});", f"    (bool s_, bytes memory r_) = {tgt}.call{{value: v{i}}}(cd{i});",
              f"    {s} = s_;", f"    {r} = r_;", f"    {d} = int256(c{i}.balance) - cb;"]
        L += [f"    rd{side}{i}x{x.split('x')[1]} = int256({x}.balance) - rb{k};" for k, x in enumerate(recips)]
        if concrete:
            L += ["    Vm.Log[] memory lg = vm.getRecordedLogs();", f"    (bytes32 h_, uint256 n_) = _logsOf(lg, {tgt});",
                  f"    {ev} = n_;", f"    {'evHashO' if side == 'o' else 'evHashP'} = h_;"]
        L += ["}"]
        if side == "o":
            L += post
    if concrete:
        L.append(f"evEq{i} = (evO{i} == evP{i}) && (evHashO == evHashP);")
    checks_sym = [f"if (doChecks && legit && adv{i}) assert(so{i} || !sp{i});",
                  f"legit = legit && !adv{i} && !viol{i};",
                  f"if (doChecks && legit) {{", f"    assert(so{i} == sp{i});",
                  f"    if (so{i}) assert(_eqRet(ro{i}, rp{i}));", f"    assert(dco{i} == dcp{i});",
                  *[f"    assert(rdo{i}x{x.split('x')[1]} == rdp{i}x{x.split('x')[1]});" for x in recips],
                  "    assert(orig.balance == pat.balance);", f"    assert(_eqState{i}());", f"    assert(_eqViews{i}());",
                  "}"]
    if not concrete:
        return L + checks_sym
    L += [f"legit = legit && !adv{i} && !viol{i};"]
    L += [f'vm.serializeBool("{key}", "s{i}.legit_before", legitBefore{i});',
          f'vm.serializeBool("{key}", "s{i}.adv", adv{i});', f'vm.serializeBool("{key}", "s{i}.viol", viol{i});',
          f'vm.serializeBool("{key}", "s{i}.legit", legit);', f'vm.serializeAddress("{key}", "s{i}.caller", c{i});',
          f'vm.serializeUint("{key}", "s{i}.value", v{i});', f'vm.serializeBytes("{key}", "s{i}.calldata", cd{i});',
          f'vm.serializeBool("{key}", "s{i}.so", so{i});', f'vm.serializeBool("{key}", "s{i}.sp", sp{i});',
          f'vm.serializeBytes("{key}", "s{i}.ro", ro{i});', f'vm.serializeBytes("{key}", "s{i}.rp", rp{i});',
          f'vm.serializeInt("{key}", "s{i}.dco", dco{i});', f'vm.serializeInt("{key}", "s{i}.dcp", dcp{i});',
          *[f'vm.serializeBool("{key}", "s{i}.eq_recipient{x.split("x")[1]}", rdo{i}x{x.split("x")[1]} == '
            f'rdp{i}x{x.split("x")[1]});' for x in recips],
          f'vm.serializeUint("{key}", "s{i}.bal_o", orig.balance);', f'vm.serializeUint("{key}", "s{i}.bal_p", pat.balance);',
          f'vm.serializeBool("{key}", "s{i}.eq_state", _eqState{i}());',
          f'vm.serializeBool("{key}", "s{i}.eq_views", _eqViews{i}());',
          f'vm.serializeBool("{key}", "s{i}.eq_events", evEq{i});', f'vm.serializeUint("{key}", "s{i}.ev_o", evO{i});',
          f'vm.serializeUint("{key}", "s{i}.ev_p", evP{i});']
    return L


def _sym_inputs(model: RelationalModel, seq: list[RelFunction]) -> list[str]:
    L = []
    for i, fn in enumerate(seq):
        L += [f'c{i} = svm.createAddress("rc{i}");', f"vm.assume({_not_special(f'c{i}')});"]
        for j, t in enumerate(fn.types):
            L.append(f"a{i}x{j} = {_symbolic_rhs(Leaf(f'ra{i}x{j}', t, model.bytes_len))};")
            if t == "address":
                L.append(f"vm.assume(a{i}x{j} != orig && a{i}x{j} != pat);")
        if fn.payable:
            L += [f'v{i} = svm.createUint256("rv{i}");', f"vm.assume(v{i} <= {model.value_max});"]
        else:
            L.append(f"v{i} = 0;")
    return L


def _lit_inputs(seq: list[RelFunction], case: dict) -> list[str]:
    L = []
    for i, (fn, st) in enumerate(zip(seq, case["steps"])):
        L.append(f"c{i} = {literal('address', st['caller'])};")
        for j, t in enumerate(fn.types):
            L.append(f"a{i}x{j} = {literal(t, st['args'][j])};")
        L.append(f"v{i} = {int(st.get('value') or 0)};")
    return L


def contract_name(prefix: str, q: int) -> str:
    return f"{prefix}_q{q:02d}"


def render(model: RelationalModel, seq: list[RelFunction], q: int, mode: str, cases: list[dict] | None = None,
           token: str = "", solc: str = "0.8.28") -> tuple[str, str]:
    """(contract name, Solidity source) of the product harness for sequence ``seq`` (index ``q``)."""
    concrete = mode == "concrete"
    name = contract_name("AegisDiff" if concrete else "AegisRel", q)
    extra = "" if concrete else 'import {SymTest} from "halmos-cheatcodes/SymTest.sol";'
    inherit = "Test" if concrete else "Test, SymTest"
    L = [HEADER.format(solc=solc, extra=extra), f"contract {name} is {inherit} {{",
         f"    address internal constant DEPLOYER = {model.deploy['deployer']};",
         '    address internal constant AEGIS_HEVM = address(uint160(uint256(keccak256("hevm cheat code"))));',
         '    address internal constant AEGIS_SVM = address(uint160(uint256(keccak256("svm cheat code"))));',
         "    address internal constant AEGIS_CONSOLE = address(uint160(0x636F6e736F6c652e6c6f67));",
         *_state_decls(seq)]
    if concrete:
        L += ["    bytes32 internal evHashO;", "    bytes32 internal evHashP;"]
    L += ["", "    function setUp() public {", *["        " + x for x in _setup_lines(model)], "    }", ""]
    key = "aegis_rel"
    L += ["    function _seq() internal {", "        legit = !setupDiverged;"]
    for i in range(len(seq)):
        L += ["        " + x for x in _step_lines(model, seq, i, mode, key)]
    L += ["    }", ""]
    for i in range(len(seq)):
        L += _eq_state_fn(model, seq, i, concrete, key) + _eq_views_fn(model, seq, i, concrete, key)
    L.append(EQ_RET)
    if concrete:
        L.append(EQ_LOGS)
        for c in cases or []:
            L += [f"    function test_{c['name']}() public {{", *["        " + x for x in _lit_inputs(seq, c)],
                  "        _seq();", f'        vm.serializeString("{key}", "run_token", "{token}");',
                  f'        vm.serializeString("{key}", "case", "{c["name"]}");',
                  f'        vm.serializeBool("{key}", "setup_diverged", setupDiverged);',
                  f'        vm.writeJson(vm.serializeBool("{key}", "completed", true), "./aegis-out/{c["name"]}.json");',
                  "    }", ""]
    else:
        L += ["    function check_rel() public {", "        doChecks = true;",
              "        if (setupDiverged) assert(false);", *["        " + x for x in _sym_inputs(model, seq)],
              "        _seq();", "    }", "",
              "    function check_cover() public {", "        doChecks = false;",
              *["        " + x for x in _sym_inputs(model, seq)], "        _seq();",
              f"        assert(!(legit && so{len(seq) - 1}));", "    }"]
    L += ["}"]
    src = "\n".join(L) + "\n"
    if not concrete:  # Halmos runs by name prefix: make the functions of sequence q unique
        src = src.replace("function check_rel()", f"function check_q{q:02d}_rel()").replace(
            "function check_cover()", f"function check_q{q:02d}_cover()")
    return name, src


# ------------------------------------------------------------------------------------------ execution
@dataclass
class SeqResult:
    q: int
    sequence: list[str]
    status: str  # EQUIVALENT | DIFFERENCE | UNKNOWN
    reason: str
    cover: str | None  # REACHABLE | UNREACHABLE | UNKNOWN (a legitimate execution with a successful last step)
    counterexample: dict | None = None
    halmos: dict = field(default_factory=dict)
    wall_s: float = 0.0


def _workspace(cfg, ws: Path, task, patched_text: str, tests: dict[str, str]) -> None:
    c = task.compiler
    spec = TargetCompileSpec(solc_version=c["version"], optimizer=bool(c.get("optimizer")),
                             optimizer_runs=int(c.get("optimizer_runs") or 200))
    create_workspace(cfg, ws, spec, {"src/Original.sol": task.source_text, "src/Target.sol": patched_text}, tests)


def _decode_model(model: dict, seq: list[RelFunction]) -> dict:
    from patchwarden.symbolic.witness import decode_value

    by = {e.get("variable_name"): e for e in (model or {}).values() if isinstance(e, dict)}

    def val(name, t, default):
        e = by.get(name)
        return default if e is None else decode_value(t, e.get("value"), e.get("size_bits"))
    steps = []
    for i, fn in enumerate(seq):
        steps.append({"function": fn.signature,
                      "caller": val(f"rc{i}", "address", PRINCIPALS["alice"]),
                      "args": [val(f"ra{i}x{j}", t, _default(t)) for j, t in enumerate(fn.types)],
                      "value": val(f"rv{i}", "uint256", 0) if fn.payable else 0})
    return {"steps": steps}


def _default(t: str):
    from patchwarden.symbolic.witness import _default as d

    return d(t)


def run_symbolic(cfg, ws: Path, task, patched_text: str, model: RelationalModel, depth: int, *,
                 timeout_s: float = 180, solver_timeout: str = "10s", loop: int = 3,
                 max_sequences: int | None = 40, workers: int = 3) -> tuple[list[SeqResult], list[str], Enumeration]:
    """Check the modelled sequences up to ``depth`` (at most ``max_sequences`` of them). Returns the per-sequence
    results, notes and the :class:`Enumeration` (required / explored / omitted / unsupported sequences)."""
    seqs, enum = enumerate_sequences(model, depth, max_sequences)
    notes = []
    if enum.omitted:
        notes.append(f"relational enumeration truncated at {len(seqs)} of {enum.modelled} modelled sequences: "
                     f"{len(enum.omitted)} omitted (never counted as checked)")
    if enum.unsupported:
        notes.append(f"{enum.unsupported} of {enum.required} required sequences contain an unmodelled entry point")
    if not seqs:
        return [], notes + ["no modelled sequence"], enum
    files, names = {}, {}
    solc = cfg.get("tools.harness_solc", "0.8.28")
    for q, s in enumerate(seqs):
        n, src = render(model, s, q, "symbolic", solc=solc)
        files[f"test/{n}.t.sol"] = src
        names[q] = n
    _workspace(cfg, ws, task, patched_text, files)
    b = forge_build(cfg, ws, timeout=900)
    if b.returncode != 0:
        err = H.strip_ansi((b.stderr or "") + (b.stdout or ""))[-1500:]
        return [SeqResult(q, [f.signature for f in s], "UNKNOWN", "relational harness build failed: " + err[-500:],
                          None) for q, s in enumerate(seqs)], notes + ["build failed"], enum
    from concurrent.futures import ThreadPoolExecutor

    def one(q):
        return _run_one(cfg, ws, model, seqs[q], q, names[q], timeout_s, solver_timeout, loop)
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        out = list(ex.map(one, range(len(seqs))))
    return out, notes, enum


def _run_one(cfg, ws: Path, model: RelationalModel, s: list[RelFunction], q: int, name: str, timeout_s: float,
             solver_timeout: str, loop: int) -> SeqResult:
    t0 = time.monotonic()
    jo = ws / f"halmos_rel_{q:02d}.json"
    argv = H.build_command(cfg, ws, name, f"check_q{q:02d}_", loop, [2], [model.bytes_len], solver_timeout,
                           cfg.get("symbolic.solver_timeout_branching", "1ms"),
                           cfg.get("symbolic.storage_layout", "solidity"), jo, None)
    run = H.run(cfg, argv, jo, timeout=timeout_s, cwd=ws)
    main = run.outcomes.get(f"check_q{q:02d}_rel")
    cov = run.outcomes.get(f"check_q{q:02d}_cover")
    cls = C.classify(main, [({"id": "legit_success", "required": False}, cov)], run)
    cover = cls.covers[0].status if cls.covers else None
    hal = {"returncode": run.returncode, "timed_out": run.timed_out, "duration_s": round(run.duration_s, 2),
           "main": main.as_dict() if main else None, "incomplete": cls.incomplete_signals + cls.run_signals}
    if hal["main"]:
        hal["main"] = {k: v for k, v in hal["main"].items() if k != "models"}
    seq_sigs = [f.signature for f in s]
    if cls.status == C.VIOLATED:
        valid = [m for m in main.models if m.get("is_valid")]
        cex = _decode_model(valid[0].get("model", {}), s) if valid else None
        return SeqResult(q, seq_sigs, "DIFFERENCE", "a legitimate execution on which the two contracts differ "
                         "was found (symbolic; to be confirmed concretely)", cover, cex, hal,
                         round(time.monotonic() - t0, 2))
    if cls.status == C.PROVED_BOUNDED:
        return SeqResult(q, seq_sigs, "EQUIVALENT", "every legitimate execution of this sequence behaves "
                         "identically within the bounds", cover, None, hal, round(time.monotonic() - t0, 2))
    return SeqResult(q, seq_sigs, "UNKNOWN", cls.reason[:400], cover, None, hal, round(time.monotonic() - t0, 2))


# ------------------------------------------------------------------------------------------ concrete vectors
def _arg_choices(t: str, caller: str, rng: random.Random) -> list:
    if t == "address":
        return [caller, PRINCIPALS["alice"], PRINCIPALS["bob"]]
    if t == "bool":
        return [True, False]
    if t.startswith("uint"):
        bits = int(t[4:] or 256)
        return [0, 1, 10 ** 18 if bits >= 64 else 7, 2 ** bits - 1]
    if t.startswith("int"):
        bits = int(t[3:] or 256)
        return [0, 1, -1, 2 ** (bits - 1) - 1]
    if t.startswith("bytes") and t[5:].isdigit():
        return ["0x" + "00" * int(t[5:]), "0x" + "11" * int(t[5:])]
    if t in ("bytes", "string"):
        return ["0x", "0x1234"]
    return [0]


def vectors(model: RelationalModel, depth: int, principals: list[str], *, max_cases: int = 160,
            seed: int = 0) -> list[tuple[list[RelFunction], dict]]:
    """Deterministic concrete differential vectors: every function by every principal (depth 1) with each
    argument at its boundary/benign values, then seeded samples of 2-step workflows that favour hand-offs (the
    second caller is an address argument of the first step) and same-caller pairs (deposit then withdraw)."""
    rng = random.Random(seed)
    out = []
    for fn in model.functions:
        for c in principals:
            combos = itertools.product(*[_arg_choices(t, c, rng) for t in fn.types]) if fn.types else [()]
            for args in itertools.islice(combos, 12):
                for v in ([0, 10 ** 18] if fn.payable else [0]):
                    out.append(([fn], {"steps": [{"function": fn.signature, "caller": c, "args": list(args),
                                                  "value": v}]}))
    if depth >= 2:
        # hand-offs first: [f(.., x, ..) by p, g by x] for every function with an address argument (e.g. propose then
        # accept, grant then use), then same-caller pairs and seeded samples
        x = PRINCIPALS["alice"]
        for f, g in itertools.product(model.functions, repeat=2):
            if "address" not in f.types:
                continue
            for c in principals:
                a1 = [x if t == "address" else _arg_choices(t, c, rng)[min(2, len(_arg_choices(t, c, rng)) - 1)]
                      for t in f.types]
                a2 = [c if t == "address" else _arg_choices(t, x, rng)[min(1, len(_arg_choices(t, x, rng)) - 1)]
                      for t in g.types]
                out.append(([f, g], {"steps": [{"function": f.signature, "caller": c, "args": a1,
                                                "value": 10 ** 18 if f.payable else 0},
                                               {"function": g.signature, "caller": x, "args": a2,
                                                "value": 10 ** 18 if g.payable else 0}]}))
        for f, g in itertools.product(model.functions, repeat=2):
            for c in principals:
                a1 = [c if t == "address" else (10 ** 18 if t.startswith("uint") else _arg_choices(t, c, rng)[0])
                      for t in f.types]
                a2 = [c if t == "address" else (10 ** 18 if t.startswith("uint") else _arg_choices(t, c, rng)[0])
                      for t in g.types]
                out.append(([f, g], {"steps": [{"function": f.signature, "caller": c, "args": a1,
                                                "value": 10 ** 18 if f.payable else 0},
                                               {"function": g.signature, "caller": c, "args": a2,
                                                "value": 10 ** 18 if g.payable else 0}]}))
        pairs = []
        for f, g in itertools.product(model.functions, repeat=2):
            for c in principals:
                for _ in range(3):
                    a1 = [rng.choice(_arg_choices(t, c, rng)) for t in f.types]
                    v1 = rng.choice([0, 10 ** 18]) if f.payable else 0
                    seconds = [c] + [x for x, t in zip(a1, f.types) if t == "address"]
                    c2 = rng.choice(seconds)
                    a2 = [rng.choice(_arg_choices(t, c2, rng)) for t in g.types]
                    if v1 and g.types and g.types[-1].startswith("uint") and rng.random() < 0.7:
                        a2[-1] = v1  # e.g. deposit(v) then withdraw(v)
                    v2 = rng.choice([0, 10 ** 18]) if g.payable else 0
                    pairs.append(([f, g], {"steps": [
                        {"function": f.signature, "caller": c, "args": a1, "value": v1},
                        {"function": g.signature, "caller": c2, "args": a2, "value": v2}]}))
        rng.shuffle(pairs)
        out += pairs
    seen, uniq = set(), []
    for s, c in out:
        k = json.dumps(c, sort_keys=True, default=str)
        if k not in seen:
            seen.add(k)
            uniq.append((s, c))
    return uniq[:max_cases]


@dataclass
class CaseResult:
    name: str
    sequence: list[str]
    origin: str  # vector | symbolic_counterexample | witness
    inputs: dict
    status: str  # EQUIVALENT | DIFFERENCE | NEW_PERMISSION | PERMITTED | NOT_RUN
    steps: list[dict] = field(default_factory=list)
    differences: list[dict] = field(default_factory=list)
    reason: str = ""


def judge_case(evidence: dict | None, seq: list[str]) -> tuple[str, list[dict], list[dict], str]:
    """Pure decision for one concrete differential case: (status, per-step summary, differences, reason)."""
    if evidence is None:
        return "NOT_RUN", [], [], "no valid evidence"
    if evidence.get("setup_diverged"):
        return "DIFFERENCE", [], [{"step": None, "aspect": "setup", "original": "succeeds", "patched": "fails"}], \
            "the patched contract cannot be deployed/set up like the original"
    steps, diffs = [], []
    permitted = False
    for i, fn in enumerate(seq):
        g = lambda k: evidence.get(f"s{i}.{k}")  # noqa: E731
        st = {"index": i, "function": fn, "caller": g("caller"), "value": g("value"), "legit_before": g("legit_before"),
              "adversarial": g("adv"), "violating": g("viol"), "legit": g("legit"), "original_success": g("so"),
              "patched_success": g("sp")}
        steps.append(st)
        if not g("legit_before"):
            break
        if g("adv"):
            if g("so") is False and g("sp") is True:
                diffs.append({"step": i, "function": fn, "aspect": "authorization",
                              "original": "reverts", "patched": "succeeds",
                              "detail": "an unauthorized caller succeeds on the patched contract where the original "
                                        "reverted"})
                return "NEW_PERMISSION", steps, diffs, f"step {i} ({fn}): new permission for an unauthorized caller"
            permitted = True
            break
        if g("viol"):
            permitted = True
            break
        if g("so") != g("sp"):
            diffs.append({"step": i, "function": fn, "aspect": "success", "original": g("so"), "patched": g("sp"),
                          "patched_revert": None if g("sp") else g("rp")})
        elif g("so") and str(g("ro")).lower() != str(g("rp")).lower():
            diffs.append({"step": i, "function": fn, "aspect": "return_data", "original": g("ro"), "patched": g("rp")})
        if g("dco") != g("dcp") or g("bal_o") != g("bal_p") or any(
                v is False for k, v in evidence.items() if k.startswith(f"s{i}.eq_recipient")):
            diffs.append({"step": i, "function": fn, "aspect": "balances",
                          "original": {"contract": g("bal_o"), "caller_delta": g("dco")},
                          "patched": {"contract": g("bal_p"), "caller_delta": g("dcp")}})
        if g("eq_state") is False:
            vo = {k[len(f"s{i}.o."):]: v for k, v in evidence.items() if k.startswith(f"s{i}.o.")}
            vp = {k[len(f"s{i}.p."):]: v for k, v in evidence.items() if k.startswith(f"s{i}.p.")}
            diffs.append({"step": i, "function": fn, "aspect": "storage",
                          "variables": {k: {"original": vo.get(k), "patched": vp.get(k)} for k in sorted(set(vo) | set(vp))
                                        if vo.get(k) != vp.get(k)}})
        if g("eq_views") is False:
            diffs.append({"step": i, "function": fn, "aspect": "views",
                          "functions": sorted(v for k, v in evidence.items() if k.startswith(f"s{i}.view_diff."))})
        if g("eq_events") is False:
            diffs.append({"step": i, "function": fn, "aspect": "events", "original": g("ev_o"), "patched": g("ev_p")})
        if diffs:
            return "DIFFERENCE", steps, diffs, f"legitimate step {i} ({fn}) behaves differently"
    if permitted:
        return "PERMITTED", steps, [], "the executions reach a permitted difference (adversarial or violating step)"
    return "EQUIVALENT", steps, [], "every legitimate step behaves identically"


def judge_concrete_run(*, returncode: int | None, timed_out: bool, stdout: str, stderr: str,
                       expected: dict[str, list[str]]) -> dict:
    """Process-level validity of one concrete differential forge run, with the Phase 4.1 regression-test judgement
    (:func:`patchwarden.repair.validate.judge_test_run`) as the reference: the run is VALID only with no timeout, exit
    code 0, parseable and complete output, every generated case test reported exactly once with ``Success`` and no
    unexplained result. The harness never asserts, so a failing case test is a harness failure (never evidence of a
    difference); an invalid run can never support a PASS. Returns the per-test statuses and the judgement."""
    from patchwarden.repair.validate import judge_test_run

    st, summary, det = judge_test_run(returncode=returncode, timed_out=timed_out, stdout=stdout, stderr=stderr,
                                      expected=expected)
    status = {}
    for x in det.get("results") or []:
        status.setdefault(x["name"], []).append(x["status"])
    return {"valid": st == "PASS", "judgement": st, "summary": summary,
            "status": {k: v[0] if len(v) == 1 else "DUPLICATED" for k, v in status.items()},
            "missing": det.get("missing") or [], "unexplained": det.get("unexplained") or [],
            "not_successful": det.get("not_successful") or [], "duplicated": det.get("duplicated") or [],
            "failed": sorted(f"{x['file']}:{x['test']}" for x in det.get("results") or [] if x["status"] == "Failure"),
            "output_tail": det.get("output_tail")}


def run_concrete(cfg, ws: Path, task, patched_text: str, model: RelationalModel,
                 cases: list[tuple[list[RelFunction], dict, str]], timeout_s: float = 600) -> tuple[list[CaseResult], dict]:
    """Run concrete differential cases (sequence, inputs, origin) in one forge invocation. A case's evidence is
    used only when its own test reported ``Success`` exactly once and its evidence file carries this run's token,
    its case name and ``completed``. The run record states whether the process as a whole is valid
    (:func:`judge_concrete_run`); the caller must not PASS on an invalid run."""
    token = secrets.token_hex(12)
    by_seq: dict[tuple, list] = {}
    for s, inp, origin in cases:
        by_seq.setdefault(tuple(f.signature for f in s), []).append((s, inp, origin))
    files, meta, expected = {}, [], {}
    solc = cfg.get("tools.harness_solc", "0.8.28")
    for q, (sig, items) in enumerate(by_seq.items()):
        named = []
        for k, (s, inp, origin) in enumerate(items):
            nm = f"q{q:02d}c{k:03d}"
            named.append({"name": nm, **inp})
            meta.append((nm, s, inp, origin))
        n, src = render(model, items[0][0], q, "concrete", named, token, solc)
        files[f"test/{n}.t.sol"] = src
        expected[f"test/{n}.t.sol"] = sorted(f"test_{c['name']}" for c in named)
    _workspace(cfg, ws, task, patched_text, files)
    t0 = time.monotonic()
    r = forge_test(cfg, ws, match_contract="AegisDiff_", verbosity=2, timeout=timeout_s)
    jr = judge_concrete_run(returncode=r.returncode, timed_out=r.timed_out, stdout=r.stdout or "",
                            stderr=r.stderr or "", expected=expected)
    status = jr["status"]
    results = []
    for nm, s, inp, origin in meta:
        p = ws / "aegis-out" / f"{nm}.json"
        ev = None
        if p.is_file() and status.get(f"test_{nm}") == "Success":
            try:
                ev = read_json(p)
            except (ValueError, OSError):
                ev = None
            if ev is not None and (ev.get("run_token") != token or ev.get("case") != nm or ev.get("completed") is not True):
                ev = None
        st, steps, diffs, why = judge_case(ev, [f.signature for f in s])
        results.append(CaseResult(nm, [f.signature for f in s], origin, inp, st, steps, diffs, why))
    run = {"returncode": r.returncode, "timed_out": r.timed_out, "wall_s": round(time.monotonic() - t0, 2),
           "tests": len(status), "expected_tests": sum(len(v) for v in expected.values()), "valid": jr["valid"],
           "judgement": jr["judgement"], "summary": jr["summary"][:600],
           "problems": {k: jr[k][:20] for k in ("missing", "unexplained", "not_successful", "duplicated", "failed")
                        if jr[k]}, "stderr_tail": H.strip_ansi(r.stderr or "")[-800:]}
    return results, run


# ------------------------------------------------------------------------------------------ model coverage (Task 3)
COVERAGE_SCHEMA = "patchwarden.relational_model_coverage/1"
_DYN = ("string", "bytes")


def _map_value_type(t: str) -> str:
    inner = t[len("mapping("):-1] if t.startswith("mapping(") and t.endswith(")") else t
    return inner.partition(" => ")[2].strip()


def _scalar_fully_compared(v) -> bool:
    """A non-mapping state variable whose whole value lives in its own slot (elementary value type)."""
    return (v.value_abi is not None and v.value_abi not in _DYN and not v.type.endswith("]")
            and v.type not in _DYN and not v.is_mapping)


def _writers(contracts, name: str) -> list[str]:
    out = set()
    for c in contracts:
        for f in getattr(c, "functions", []) or []:
            if name in (f.state_writes or []) or any(w.get("variable") == name for w in f.write_effects or []):
                out.add(f.signature or ("constructor" if f.is_constructor else f.name))
    return sorted(out)


def model_coverage(original, patched, model: RelationalModel, changed: set[str] | None = None) -> dict:
    """Unsupported or unobserved behaviour of the relational model (Phase 5 finalization, Task 3), pure.

    Every item names a ``kind``, its ``subject``, what is not modelled/observed and whether it is ``relevant`` to the
    preservation of the ORIGINAL's legitimate behaviour (with ``why``). Relevant items mean the bounded relational
    and differential checks cover only a SUBSET of the configured behaviour: ``preservation.model_coverage`` is then
    UNKNOWN (never satisfied), while the subset's own results are kept. Non-relevant items are recorded as explicit
    assumptions of the bounded check. Kinds: ``unsupported_function``, ``fallback``, ``uncompared_state``,
    ``mapping_entry_key``, ``retyped_or_absent_state``, ``layout_change``, ``added_state``, ``added_entry_point``,
    ``uncompared_view``, ``external_call``, ``environment``."""
    changed = set(changed or ())
    items: list[dict] = []

    def add(kind, subject, detail, relevant, why):
        items.append({"kind": kind, "subject": subject, "detail": detail, "relevant": bool(relevant), "why": why})
    both = (original, patched)
    for u in model.unsupported_functions:
        if u.startswith("fallback()"):
            add("fallback", "fallback()", "calls with unknown selectors / non-empty calldata to the fallback are not "
                "modelled", True, "the original's fallback is an entry point whose behaviour is never compared")
        else:
            add("unsupported_function", u.split(":")[0], u, True,
                "a public/external state-changing function of the original that the model cannot call: its "
                "behaviour, and every sequence containing it, is not compared")
    o_sigs = {f.signature for f in original.functions if f.signature}
    for f in patched.functions:
        if f.is_constructor or f.visibility not in ("public", "external"):
            continue
        sig = f.signature or ("fallback()" if f.is_fallback else "receive()" if f.is_receive else f.name)
        if (f.signature and f.signature not in o_sigs) or (f.is_fallback and not any(g.is_fallback for g in original.functions)) \
                or (f.is_receive and not any(g.is_receive for g in original.functions)):
            add("added_entry_point", sig, "an entry point of the patched contract that the original does not have; "
                "it is never called in the product harness", False,
                "preservation concerns the original's entry points; the new entry point is decided by the "
                "security obligation security.new_entry_points (coverage by every security check + review)")
    compared = {v.name: v for v in model.vars}
    pvars = {v.name: v for v in patched.state_vars}
    for v in original.state_vars:
        if v.constant or v.immutable:
            continue
        w = _writers(both, v.name)
        written = bool(w)
        pv = pvars.get(v.name)
        if pv is None or pv.type != v.type or pv.slot is None:
            add("retyped_or_absent_state", v.name, f"{v.name} ({v.type}) is absent or retyped in the patched contract "
                f"({pv.type if pv else 'absent'}): its value is not compared", True,
                "the original's state is part of the behaviour to preserve")
            continue
        if v.is_mapping:
            vt = _map_value_type(v.type)
            if v.key_abis != ["address"]:
                add("uncompared_state", v.name, f"{v.type}: entries are not compared (only mappings with a single "
                    "address key are)", written, f"written by {', '.join(w)}" if w else "never written")
            elif v.value_abi is None or vt.startswith("mapping(") or vt.endswith("]") or vt in _DYN:
                add("uncompared_state", v.name, f"{v.type}: only the first storage slot of each principal's entry "
                    "is compared", written, f"written by {', '.join(w)}" if w else "never written")
            elif v.name in compared:
                bad_keys = sorted({k for c in both for f in c.functions for e in f.write_effects or []
                                   if e.get("variable") == v.name for k in (e.get("keys") or [])[:1]
                                   if not (k == "msg.sender" or k.startswith("param:"))})
                if bad_keys:
                    add("mapping_entry_key", v.name, f"entries written under key(s) {bad_keys} are compared only when "
                        "the key equals a principal of the sequence (deployer, callers, address arguments)", True,
                        "a write under a storage-derived or constant key may not be observed")
        elif not _scalar_fully_compared(v):
            what = ("dynamic array: only its length is compared, not its elements" if v.type.endswith("[]") else
                    "static array: only its first slot is compared" if v.type.endswith("]") else
                    "dynamic bytes/string: only its slot is compared (the data of long values is not)"
                    if v.type in _DYN or v.value_abi in _DYN else "struct or other multi-slot value: only its first "
                    "slot is compared")
            add("uncompared_state", v.name, f"{v.name} ({v.type}): {what}", written,
                f"written by {', '.join(w)}" if w else "never written")
    o_names = {v.name for v in original.state_vars}
    moved = sorted(v.name for v in original.state_vars if not v.constant and not v.immutable and v.name in pvars
                   and pvars[v.name].type == v.type and v.slot is not None and pvars[v.name].slot is not None
                   and (pvars[v.name].slot, pvars[v.name].offset or 0) != (v.slot, v.offset or 0))
    if moved:
        add("layout_change", ", ".join(moved), "the storage slot/offset of " + ", ".join(moved) + " differs between "
            "ORIGINAL and PATCHED; values are compared by variable name for a fresh deployment", True,
            "an in-place upgrade of an existing deployment (proxy) would read shifted storage; upgrade compatibility "
            "is not modelled")
    added = [v.name for v in patched.state_vars if v.name not in o_names and not v.constant and not v.immutable]
    if added:
        add("added_state", ", ".join(added), "state variables added by the patch have no counterpart in the original "
            "and are not compared", False, "their influence on the original's behaviour is observed through every "
            "compared aspect of later steps within the depth bound")
    modelled = {f.signature for f in model.functions} | {f.signature for f in model.views0 + model.views1}
    for f in original.functions:
        if f.is_constructor or not f.is_view or f.visibility not in ("public", "external") or not f.signature:
            continue
        if f.signature not in modelled:
            add("uncompared_view", f.signature, f"view {f.signature}: results are not compared (only zero-argument "
                "and single-address-argument views are)", f.signature in changed,
                "changed by the patch" if f.signature in changed else "not changed by the patch; its result derives "
                "from the compared state")
    seen_calls = set()
    for c, side in ((original, "original"), (patched, "patched")):
        for f in c.functions:
            for x in f.external_calls or []:
                fname = f.signature or f.name
                key = (side, fname, x.kind, x.destination, x.forwards_all_gas)
                if key in seen_calls:
                    continue
                seen_calls.add(key)
                subj = f"{side}:{fname}: {x.expression[:120]}"
                if x.destination_kind == "this":
                    continue
                if x.kind in ("high_level", "delegatecall", "callcode", "staticcall"):
                    add("external_call", subj, f"{x.kind} to {x.destination} ({x.destination_kind}): the callee's "
                        "behaviour is not modelled (no other contract is deployed in the product harness)", True,
                        "the result of the call can decide the behaviour to preserve")
                elif x.forwards_all_gas:
                    add("external_call", subj, f"{x.kind} forwarding all gas to {x.destination} "
                        f"({x.destination_kind}): recipients are modelled as externally owned accounts, so callbacks "
                        "and re-entrancy are not explored", True,
                        "a contract recipient could re-enter or make the call fail")
                else:
                    add("external_call", subj, f"{x.kind} to {x.destination} with a gas stipend: recipients are modelled "
                        "as externally owned accounts", False, "assumption: externally owned recipients")
    o_kinds = {(f.signature, x.kind, x.forwards_all_gas) for f in original.functions for x in f.external_calls or []
               if f.signature}
    p_kinds = {(f.signature, x.kind, x.forwards_all_gas) for f in patched.functions for x in f.external_calls or []
               if f.signature}
    for sig in sorted({k[0] for k in o_kinds ^ p_kinds}):
        add("external_call", sig, f"the patch changes how {sig} calls out or transfers ether "
            f"({sorted(k[1:] for k in o_kinds if k[0] == sig)} -> {sorted(k[1:] for k in p_kinds if k[0] == sig)})",
            True, "with a contract recipient the two versions may behave differently, which is not modelled")
    env = sorted({e for c in both for f in c.functions for e in f.env_reads or []})
    if env:
        add("environment", ", ".join(env), "the block environment is fixed per step (block number and timestamp "
            "advance deterministically; other environment values are constant): behaviour under other values is not "
            "explored", True, "the code reads " + ", ".join(env))
    if any(p.principal == "tx.origin" for c in both for f in c.functions for p in f.authorization or []) or any(
            k == "tx.origin" for c in both for f in c.functions for e in f.write_effects or [] for k in e.get("keys") or []):
        add("environment", "tx.origin", "every transaction is sent with tx.origin == msg.sender: calls through "
            "intermediate contracts are not explored", True, "the code reads tx.origin")
    sd = sorted({f.signature or f.name for c in both for f in c.functions if f.selfdestruct})
    if sd:
        add("environment", "selfdestruct", "selfdestruct in " + ", ".join(sd) + ": its effects on later calls are not "
            "modelled", True, "selfdestruct changes the account itself")
    for n in model.notes:
        if "packed at a different offset" in n:
            add("layout_change", n.split(":")[0], n, False, "compared as whole slots: may report a difference, never "
                "hide one")
    rel = [i for i in items if i["relevant"]]
    return {"schema": COVERAGE_SCHEMA, "complete": not rel, "items": items, "relevant": len(rel),
            "assumptions": [i for i in items if not i["relevant"]],
            "modelled_functions": [f.signature for f in model.functions],
            "compared_state": [f"{v.name} ({v.kind})" for v in model.vars],
            "compared_views": [f.signature for f in model.views0 + model.views1],
            "standing_assumptions": [
                "callers and recipients are externally owned accounts (no callbacks)",
                f"ether values up to {model.value_max} wei per call; bytes/string inputs up to {model.bytes_len} bytes",
                "the task's documented deployment and setup state, identical for both contracts",
                "address-keyed mapping entries are compared for the sequence's principals only"]}
