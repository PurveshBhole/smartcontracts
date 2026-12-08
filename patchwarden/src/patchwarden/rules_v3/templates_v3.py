"""Rules v3: template builders attached to the frozen TemplateCompiler at run time (see ``install``).

Measured around the LAST call (so exploration may prepend other calls that set the contract up):

  _t_no_free_credit      v2 relation (total of the balance entries the call writes must not increase); v2
                         parameters work unchanged (keys written for step 0 / ``pre`` are re-anchored to the last
                         call)
  _t_config_integrity    v2 relation, plus configuration entries of mappings under constant keys
  _t_no_overflow_expr    a successful last call does not wrap ``a + b`` / ``a * b`` (overflow-free comparison)
  _t_supply_consistency  the change of the total of the ledger entries the call writes equals the change of the
                         supply variable (aliases counted once; changes of 2**254 or more are left to the
                         wraparound templates)

Other new builders:

  _t_check_everywhere    ``X <= C`` (or ``<``) before every sequence implies it after
  _t_record_integrity    the victim's record (observed through its first struct member) is unchanged by
                         another account's calls
  _t_value_counted_once  one batch call credits the caller's ledger entry by at most the value it sent

Changed:

  _t_ether_outflow_bounded  with ``params.authority_payees``: ether the contract pays to its authority
                            address(es) during the sequence is not counted as taken by the caller (v1 builder
                            otherwise, unchanged)
  fixed_sequence            a ``target.sequence`` entry ``payload:<signature>:<hex calldata>`` is one call with
                            concrete calldata (used by value_counted_once); other entries as in v1
  resolve_sequence          (module function, patched into ``properties.templates`` and ``pipeline``) rebuilds such
                            a pinned sequence for replay; other properties as in v1
"""

from __future__ import annotations

import re

from patchwarden.analysis.facts import StateVar
from patchwarden.analysis.hypotheses import ledger_variables
from patchwarden.errors import PropertyError
from patchwarden.properties.dsl import DslContext, compile_expr, zero_literal
from patchwarden.properties.plan import AllowedFunction
from patchwarden.properties.templates import TemplateCompiler, resolve_value

_V1_OUTFLOW = TemplateCompiler.__dict__["_t_ether_outflow_bounded"]
_V1_FIXED_SEQUENCE = TemplateCompiler.__dict__["fixed_sequence"]
WRAP_DELTA = 2 ** 254
_PRE = re.compile(r"(?<![\w.])pre\.")
_S0 = re.compile(r"(?<![\w.])s0\.")


def _unsupported(why: str) -> dict:
    return {"assertion": "true", "unsupported": [why]}


def _sig_of(af: AllowedFunction) -> str:
    return {"fallback": "fallback", "receive": "receive"}.get(af.kind, af.signature)


def _relast(expr: str, last: int) -> str:
    """Re-anchor a step-0 key expression (``s0.argN``, ``pre.X``) to the last call of the sequence."""
    return _PRE.sub(f"at{last}.", _S0.sub(f"s{last}.", str(expr)))


def _last_call(self, p, points) -> tuple[int, int, int] | None:
    st = self._steps
    if not st or st[-1].function is None:
        return None
    want = p.params.get("function")
    if want and _sig_of(st[-1].function) != want:
        return None
    last = len(st) - 1
    return last, points["post"] - 1, points["post"]


# ---------------------------------------------------------------------------------------- last-call measured
def _t_no_free_credit(self, p, reg, points, il) -> dict:
    lc = _last_call(self, p, points)
    if lc is None:
        return _unsupported("no_free_credit: the last call must be the measured function")
    last, before, after = lc
    entries = p.params.get("entries") or []
    if not entries:
        return _unsupported("no_free_credit needs at least one balance entry")
    for ent in entries:
        sv = self.layout.get(ent.get("ledger", ""))
        if sv is None or not sv.observable or not sv.is_mapping or len(sv.key_abis) != len(ent.get("keys") or []):
            return _unsupported(f"ledger {ent.get('ledger')!r} is not an observable mapping with "
                                f"{len(ent.get('keys') or [])} key(s)")
    ents = [{"ledger": e["ledger"], "keys": [_relast(k, last) for k in e["keys"]]} for e in entries]

    def total(word: str) -> str:
        terms = []
        for i, ent in enumerate(ents):
            ref = f"uint256({word}.{ent['ledger']}" + "".join(f"[{k}]" for k in ent["keys"]) + ")"
            alias = [" && ".join(f"({a} == {b})" for a, b in zip(ent["keys"], prev["keys"]))
                     for prev in ents[:i] if prev["ledger"] == ent["ledger"]]
            terms.append(f"((({') || ('.join(alias)})) ? 0 : {ref})" if alias else ref)
        return " + ".join(terms)

    ctx = DslContext(points, il, reg, max_point=after)
    pre, post = compile_expr(total(f"at{before}"), ctx), compile_expr(total(f"at{after}"), ctx)
    shown = ", ".join(e["ledger"] + "".join(f"[{k}]" for k in e["keys"]) for e in entries)
    return {"assertion": f"!ok{last} || ({post} <= {pre})",
            "default_covers": ["assumptions_satisfiable", "last_step_success"],
            "notes": [f"{p.params.get('function')} (the last call) by an unauthorized caller does not increase the "
                      f"total of the balance entries it writes ({shown}); an entry written under two keys that turn "
                      "out equal is counted once"]}


def _t_config_integrity(self, p, reg, points, il) -> dict:
    lc = _last_call(self, p, points)
    if lc is None:
        return _unsupported("config_integrity: the last call must be the measured function")
    _last, before, after = lc
    ctx = DslContext(points, il, reg, max_point=after)
    clauses, shown = [], []
    for v in p.params.get("variables") or []:
        sv = self.layout.get(v)
        if sv is None or not sv.observable or sv.is_mapping:
            return _unsupported(f"variable {v!r} is not an observable scalar")
        clauses.append(f"({compile_expr(f'at{after}.{v}', ctx)} == {compile_expr(f'at{before}.{v}', ctx)})")
        shown.append(v)
    for ent in p.params.get("entries") or []:
        sv = self.layout.get(ent.get("var", ""))
        keys = [str(k) for k in ent.get("keys") or []]
        if sv is None or not sv.observable or not sv.is_mapping or len(keys) != len(sv.key_abis):
            return _unsupported(f"entry {ent!r} is not an observable mapping entry")
        ref = sv.name + "".join(f"[{k}]" for k in keys)
        clauses.append(f"({compile_expr(f'at{after}.{ref}', ctx)} == {compile_expr(f'at{before}.{ref}', ctx)})")
        shown.append(ref)
    if not clauses:
        return _unsupported("config_integrity needs at least one variable")
    return {"assertion": " && ".join(clauses),
            "default_covers": ["assumptions_satisfiable", "last_step_success"],
            "notes": [f"an unauthorized call to {p.params.get('function')} (the last call) leaves {shown} unchanged"]}


def _t_no_overflow_expr(self, p, reg, points, il) -> dict:
    lc = _last_call(self, p, points)
    if lc is None:
        return _unsupported("no_overflow_expr: the last call must be the measured function")
    last, before, after = lc
    op, bits = p.params.get("op"), int(p.params.get("bits") or 256)
    ctx = DslContext(points, il, reg, max_point=after)
    try:
        a = compile_expr(p.params["left"].replace("{L}", str(last)).replace("{P}", str(before)), ctx)
        b = compile_expr(p.params["right"].replace("{L}", str(last)).replace("{P}", str(before)), ctx)
    except (KeyError, PropertyError) as exc:
        return _unsupported(f"no_overflow_expr operands cannot be observed: {exc}")
    mx = f"type(uint{bits}).max"
    if op == "+":
        ok = f"(uint256({a}) <= uint256({mx}) - uint256({b}))"
    elif op == "*":
        ok = f"(uint256({a}) == 0 || uint256({b}) <= uint256({mx}) / uint256({a}))"
    else:
        return _unsupported(f"operator {op!r}")
    return {"assertion": f"!ok{last} || {ok}",
            "default_covers": ["assumptions_satisfiable", "last_step_success"],
            "notes": [f"a successful {p.params.get('function')} does not wrap {p.params.get('expression')} "
                      f"(uint{bits})"]}


def _delta_terms(pre: str, post: str, alias: str | None) -> tuple[str, str, str]:
    inc = f"(({post} > {pre}) ? ({post} - {pre}) : 0)"
    dec = f"(({pre} > {post}) ? ({pre} - {post}) : 0)"
    big = f"((({post} > {pre}) ? ({post} - {pre}) : ({pre} - {post})) >= {WRAP_DELTA})"
    if alias:
        inc, dec, big = f"(({alias}) ? 0 : {inc})", f"(({alias}) ? 0 : {dec})", f"(!({alias}) && {big})"
    return inc, dec, big


def _t_supply_consistency(self, p, reg, points, il) -> dict:
    lc = _last_call(self, p, points)
    if lc is None:
        return _unsupported("supply_consistency: the last call must be the measured function")
    last, before, after = lc
    L, S = p.params.get("ledger"), p.params.get("supply")
    sv = self.layout.get(L or "")
    if sv is None or not sv.observable or sv.key_abis != ["address"]:
        return _unsupported(f"ledger {L!r} is not an observable address-keyed mapping")
    if S is not None:
        ss = self.layout.get(S)
        if ss is None or not ss.observable or ss.is_mapping:
            return _unsupported(f"supply {S!r} is not an observable scalar")
    keys = [_relast(k, last) for k in p.params.get("keys") or []]
    if not 1 <= len(keys) <= 3:
        return _unsupported("supply_consistency handles 1..3 ledger entries")
    ctx = DslContext(points, il, reg, max_point=after)
    incs, decs, bigs = [], [], []
    ckeys = [compile_expr(k, ctx) for k in keys]
    for i, k in enumerate(keys):
        pre = compile_expr(f"at{before}.{L}[{k}]", ctx)
        post = compile_expr(f"at{after}.{L}[{k}]", ctx)
        alias = " || ".join(f"({ckeys[i]} == {ckeys[j]})" for j in range(i)) or None
        inc, dec, big = _delta_terms(pre, post, alias)
        incs.append(inc)
        decs.append(dec)
        bigs.append(big)
    if S is not None:
        sinc, sdec, sbig = _delta_terms(compile_expr(f"at{before}.{S}", ctx), compile_expr(f"at{after}.{S}", ctx), None)
        bigs.append(sbig)
    else:
        sinc = sdec = "0"
    if int(p.params.get("sign") or 1) < 0:  # a reservoir: the ledger's total moves against it
        sinc, sdec = sdec, sinc
    lhs = " + ".join(incs + [sdec])
    rhs = " + ".join(decs + [sinc])
    return {"assertion": f"!ok{last} || {' || '.join(bigs)} || (({lhs}) == ({rhs}))",
            "default_covers": ["assumptions_satisfiable", "last_step_success"],
            "notes": [f"{p.params.get('function')} changes the total of {L}{keys} exactly as it changes "
                      f"{S or 'nothing'} (changes of 2**254 or more are left to the wraparound templates)"]}


# ---------------------------------------------------------------------------------------- other new builders
def _t_check_everywhere(self, p, reg, points, il) -> dict:
    X, C = p.params.get("lhs"), p.params.get("rhs")
    for v in (X, C):
        sv = self.layout.get(v or "")
        if sv is None or not sv.observable or sv.is_mapping:
            return _unsupported(f"{v!r} is not an observable scalar")
    rel = "<" if p.params.get("strict") else "<="
    pre = compile_expr(f"pre.{X} {rel} pre.{C}", DslContext(points, il, reg, max_point=0))
    post = compile_expr(f"post.{X} {rel} post.{C}", DslContext(points, il, reg, max_point=points["post"]))
    return {"assumptions": [pre], "assertion": post,
            "default_covers": ["assumptions_satisfiable", "function_reachable"],
            "notes": [f"{X} {rel} {C} before the sequence implies it after"]}


def _t_record_integrity(self, p, reg, points, il) -> dict:
    R, member, abi = p.params.get("records"), p.params.get("member"), p.params.get("abi")
    base = self.layout.get(R or "")
    if base is None or base.slot is None or not member or not abi:
        return _unsupported(f"record mapping {R!r} has no known slot")
    syn = f"{R}__{member}"
    if syn not in self.layout:  # the registry shares this dict: the synthetic view is observable
        self.layout[syn] = StateVar(name=syn, type=f"mapping(uint256 => {abi})", visibility="internal",
                                    slot=base.slot, offset=0, size_bytes=int(p.params.get("size_bytes") or 32),
                                    declared_in=base.declared_in, value_abi=abi, key_abis=["uint256"])
    victim_sol, victim = resolve_value(p.params.get("victim"), "address", "DEPLOYER", None)
    if victim is None:
        return _unsupported("record_integrity needs a concrete victim address")
    callers = []
    for st in self._steps:
        if st.caller_local not in callers:
            callers.append(st.caller_local)
    key = int(p.params.get("key"))
    ctx = DslContext(points, il, reg, max_point=points["post"])
    pre = compile_expr(f"pre.{syn}[{key}]", ctx)
    post = compile_expr(f"post.{syn}[{key}]", ctx)
    return {"assertion": f"{post} == {pre}", "assumptions": [f"({c} != {victim_sol})" for c in callers or ["caller"]],
            "observer_nondefault_sol": f"{pre} != {zero_literal(abi)}",
            "default_covers": ["assumptions_satisfiable", "function_reachable", "observer_nondefault"],
            "notes": [f"another account's calls do not change record {R}[{key}] ({member}) created by the victim"]}


def _t_value_counted_once(self, p, reg, points, il) -> dict:
    st = self._steps
    if len(st) != 1 or st[0].function is None or st[0].function.kind != "payload":
        return _unsupported("value_counted_once needs one batch call with a concrete payload")
    L = p.params.get("ledger")
    sv = self.layout.get(L or "")
    if sv is None or not sv.observable or sv.key_abis != ["address"]:
        return _unsupported(f"ledger {L!r} is not an observable address-keyed mapping")
    ctx = DslContext(points, il, reg, max_point=points["post"])
    pre = compile_expr(f"pre.{L}[caller]", ctx)
    post = compile_expr(f"post.{L}[caller]", ctx)
    val = il.get("s0.value") or "0"
    return {"assertion": f"!ok0 || ({post} <= {pre}) || ({post} - {pre} <= {val})",
            "default_covers": ["assumptions_satisfiable", "first_step_success"],
            "notes": [f"one {p.params.get('batch_function')} call carrying two {p.params.get('inner_function')} "
                      f"calls credits {L}[caller] by at most the ether it sent"]}


# ---------------------------------------------------------------------------------------- changed v1 behaviour
def _t_ether_outflow_bounded(self, p, reg, points, il) -> dict:
    payees = p.params.get("authority_payees") or []
    out = _V1_OUTFLOW(self, p, reg, points, il)
    if not payees or out.get("unsupported"):
        return out
    depth = points["post"]
    pre_t = reg.eth(0, "target", "pre.eth(target)")
    post_t = reg.eth(depth, "target", "post.eth(target)")
    ledger = p.params.get("ledger")
    if ledger is None:
        ls = ledger_variables(self.c)
        ledger = ls[0] if ls else None
    entitle = compile_expr(f"pre.{ledger}[caller]", DslContext(points, il, reg, 0)) if ledger else "0"
    ctx0 = DslContext(points, il, reg, max_point=0)
    gains, addrs = [], []
    for v in payees:
        sv = self.layout.get(v)
        if sv is None or not sv.observable or sv.is_mapping or sv.value_abi != "address":
            continue
        addr = compile_expr(f"pre.{v}", ctx0)
        a0 = reg.eth(0, addr, f"pre.eth(pre.{v})")
        a1 = reg.eth(depth, addr, f"post.eth(pre.{v})")
        alias = " || ".join(f"({addr} == {x})" for x in addrs)
        inc = f"(({a1.local} > {a0.local}) ? ({a1.local} - {a0.local}) : 0)"
        gains.append(f"(({alias}) ? 0 : {inc})" if alias else inc)
        addrs.append(addr)
    if not gains:
        return out
    d = f"({pre_t.local} - {post_t.local})"
    rest = f"({d} - {entitle})"
    chain, used = [], []
    for g in gains:
        chain.append(f"({rest}{''.join(' - ' + u for u in used)} <= {g})")
        used.append(g)
    out = dict(out)
    out["assertion"] = (f"({post_t.local} >= {pre_t.local}) || ({d} <= {entitle}) || " + " || ".join(chain))
    out["notes"] = list(out.get("notes") or []) + [
        f"ether paid to the authority address(es) {payees} during the sequence is not counted as taken by the "
        "caller (rules v3)"]
    return out


def fixed_sequence(self, p):
    seq = p.target.sequence
    if not seq or not any(str(e).startswith("payload:") for e in seq):
        return _V1_FIXED_SEQUENCE(self, p)
    out = []
    for entry in seq:
        if not str(entry).startswith("payload:"):
            one = p.model_copy(update={"target": p.target.model_copy(update={"sequence": [entry]})})
            out += _V1_FIXED_SEQUENCE(self, one)
            continue
        _tag, sig, data = str(entry).split(":", 2)
        fn = next((f for f in self.c.mutating_entry_points() if f.signature == sig), None)
        if fn is None or not re.fullmatch(r"[0-9a-fA-F]*", data) or len(data) % 2:
            raise PropertyError(f"target.sequence payload entry for {sig!r} cannot be exercised")
        out.append(AllowedFunction(sig, fn.name, [], fn.selector or "0x00000000", fn.payable, "payload", [], data))
    return out


def resolve_sequence(cfg, contract, p, signatures: list[str]) -> list[AllowedFunction]:
    """Map a witness's function signatures back to calls for replay. A sequence pinned with a ``payload:`` entry is
    rebuilt from the property itself (its calldata is part of the property); everything else as in v1."""
    from patchwarden.properties import templates as T

    seq = p.target.sequence or []
    if any(str(e).startswith("payload:") for e in seq):
        pinned = fixed_sequence(TemplateCompiler(cfg, contract), p)
        if [af.signature for af in pinned] != list(signatures):
            raise PropertyError(f"witness functions {list(signatures)} do not match the pinned sequence "
                                f"{[af.signature for af in pinned]} of this property")
        return pinned
    return _ORIG_RESOLVE(cfg, contract, p, signatures) if _ORIG_RESOLVE else T.resolve_sequence(
        cfg, contract, p, signatures)


_ORIG_RESOLVE = None


def install() -> None:
    """Patch the module-level ``resolve_sequence`` (the builders are attached by the package ``install``)."""
    global _ORIG_RESOLVE
    from patchwarden import pipeline as P
    from patchwarden.properties import templates as T

    if _ORIG_RESOLVE is None:
        _ORIG_RESOLVE = T.resolve_sequence
        T.resolve_sequence = resolve_sequence
        P.resolve_sequence = resolve_sequence


def uninstall() -> None:
    global _ORIG_RESOLVE
    from patchwarden import pipeline as P
    from patchwarden.properties import templates as T

    if _ORIG_RESOLVE is not None:
        T.resolve_sequence = _ORIG_RESOLVE
        P.resolve_sequence = _ORIG_RESOLVE
        _ORIG_RESOLVE = None


BUILDERS = {"_t_no_free_credit": _t_no_free_credit, "_t_config_integrity": _t_config_integrity,
            "_t_no_overflow_expr": _t_no_overflow_expr, "_t_supply_consistency": _t_supply_consistency,
            "_t_check_everywhere": _t_check_everywhere, "_t_record_integrity": _t_record_integrity,
            "_t_value_counted_once": _t_value_counted_once, "_t_ether_outflow_bounded": _t_ether_outflow_bounded,
            "fixed_sequence": fixed_sequence}
