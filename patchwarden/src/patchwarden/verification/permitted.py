"""Explicit permitted behavioural differences (Phase 5, Task 3).

Relational verification compares the ORIGINAL and the PATCHED contract on identical sequences. A repair must
change *some* behaviour (the vulnerable one); everything else must stay the same. This module states, per
requirement template and from the ORIGINAL contract's facts only (never from the patch), which executions are
allowed to differ. Every other execution is *legitimate* and must be equivalent.

Two kinds of permitted difference:

``D1 adversarial step`` (authorization requirements: ``authority_integrity``, ``account_isolation`` and the
    ``ether_outflow_bounded`` relation that accompanies it). A step is adversarial iff its function is
    requirement-relevant and its caller is not authorized for that function at that point of the ORIGINAL
    execution. Authorization, per function:

    * a function the original guards with ``msg.sender == v`` / ``m[msg.sender] != 0`` (Slither authorization
      predicates): the current holder of ``v`` / a holder of the role ``m``;
    * an unguarded relevant function of an authority requirement on ``V``: the current holder of ``V`` (only
      the authority may act on it; e.g. ``proposeOwner`` for ``owner``);
    * an account-keyed ledger write (``account_isolation``): the account itself (``balances[msg.sender]`` is
      always self-service; ``balances[account]`` needs ``msg.sender == account``).

    From the first adversarial step on, the two executions may diverge (the patch is allowed to stop the attack
    at its root cause), with one exception checked AT that step: the patched contract must not succeed where the
    original reverted (no new permission for an unauthorized caller).

``D2 violating step`` (behavioural requirements: ``no_wraparound``, ``single_use``). A step whose ORIGINAL
    execution violates the requirement at that step (a successful update that breaks the monotonicity of the
    observed variable; a second successful use by the same caller) may differ from it on.

Steps of requirement-irrelevant functions are never adversarial: any caller's call must behave the same.
Malicious behaviour is never required to stay equivalent; nothing outside D1/D2 is permitted to differ.
Templates without a specification here are UNSUPPORTED for relational verification (reported, never PASS).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SUPPORTED_TEMPLATES = ("authority_integrity", "account_isolation", "ether_outflow_bounded", "no_wraparound",
                       "single_use")


@dataclass
class Auth:
    """One way a caller is authorized for a function: ``holder`` (caller == scalar address variable), ``role``
    (mapping[caller] != 0), ``self`` (always: the effect is keyed by msg.sender), ``param`` (caller == the address
    argument ``index``)."""

    kind: str
    variable: str | None = None
    slot: int | None = None
    index: int | None = None

    def describe(self, fn_params: list[str] | None = None) -> str:
        if self.kind == "holder":
            return f"msg.sender == {self.variable}"
        if self.kind == "role":
            return f"{self.variable}[msg.sender] != 0"
        if self.kind == "self":
            return "the effect is keyed by msg.sender"
        name = (fn_params or [])[self.index] if fn_params and self.index is not None and self.index < len(fn_params) \
            else f"arg{self.index}"
        return f"msg.sender == {name}"


@dataclass
class StepPolicy:
    function: str
    relevant: bool
    authorized_by: list[Auth] = field(default_factory=list)
    note: str = ""


@dataclass
class Violation:
    """D2 per-step violation predicate on the ORIGINAL execution."""

    kind: str  # "monotone" | "second_success"
    functions: list[str]
    variable: str | None = None
    slot: int | None = None
    key: str | None = None  # monotone: None (scalar) | "msg.sender" | "param:<index>"
    direction: str | None = None  # monotone: "increase" | "decrease"
    same_args: bool = False


@dataclass
class PermittedDifferences:
    template: str
    supported: bool
    reason: str
    kind: str = ""  # "D1" | "D2"
    policies: dict = field(default_factory=dict)  # signature -> StepPolicy
    violation: Violation | None = None
    protected: list[str] = field(default_factory=list)
    description: list[str] = field(default_factory=list)

    def policy(self, sig: str) -> StepPolicy:
        return self.policies.get(sig) or StepPolicy(sig, False, [], "not requirement-relevant")

    def as_dict(self) -> dict:
        d = asdict(self)
        d["policies"] = {k: asdict(v) for k, v in self.policies.items()}
        return d


def _fns(contract):
    return [f for f in contract.functions if not f.is_constructor and not f.is_view and
            (f.signature or f.is_receive or f.is_fallback) and f.visibility in ("public", "external")]


def _sig(f) -> str:
    return f.signature or ("receive()" if f.is_receive else "fallback()")


def _var(contract, name: str):
    return next((v for v in contract.state_vars if v.name == name), None)


def _guards(contract, f) -> list[Auth]:
    out = []
    for a in f.authorization or []:
        if a.principal != "msg.sender":
            continue
        v = _var(contract, a.variable)
        if v is None or v.slot is None:
            continue
        if a.kind == "equals" and not v.is_mapping:
            out.append(Auth("holder", a.variable, v.slot))
        elif a.kind == "mapping_nonzero" and v.is_mapping and v.key_abis == ["address"]:
            out.append(Auth("role", a.variable, v.slot))
    return out


def _writers(contract, var: str) -> list:
    return [f for f in _fns(contract) if any(w.get("variable") == var for w in f.write_effects or [])]


def _feeding(contract, var: str, depth: int = 3) -> set[str]:
    """Variables whose stored value flows into writes of ``var`` (``storage:X`` value provenance), transitively."""
    seen, todo = {var}, [var]
    for _ in range(depth):
        nxt = []
        for v in todo:
            for f in _writers(contract, v):
                for w in f.write_effects or []:
                    val = str(w.get("value") or "")
                    if w.get("variable") == v and val.startswith("storage:"):
                        x = val.split(":", 1)[1].split("[")[0]
                        if x not in seen:
                            seen.add(x)
                            nxt.append(x)
        todo = nxt
    return seen


def build(contract, prop_spec: dict) -> PermittedDifferences:
    """The permitted differences for the violated property ``prop_spec`` (an patchwarden.property/1 dict) of the
    ORIGINAL contract ``contract`` (Slither facts)."""
    t = prop_spec.get("template")
    params = prop_spec.get("params") or {}
    if t == "authority_integrity":
        return _authority(contract, params)
    if t in ("account_isolation", "ether_outflow_bounded"):
        return _isolation(contract, params, t)
    if t == "no_wraparound":
        return _wraparound(contract, prop_spec)
    if t == "single_use":
        return _single_use(contract, prop_spec)
    return PermittedDifferences(t or "?", False, f"no permitted-difference specification for template {t!r}: "
                                "relational verification is unsupported for this requirement")


def _authority(contract, params) -> PermittedDifferences:
    V = params.get("variable")
    v = _var(contract, V or "")
    if v is None or v.slot is None:
        return PermittedDifferences("authority_integrity", False, f"authority variable {V!r} not found in the original")
    protected = sorted(_feeding(contract, V))
    pol = {}
    for f in _fns(contract):
        sig = _sig(f)
        writes = {w.get("variable") for w in f.write_effects or []}
        relevant = bool(writes & set(protected))
        if not relevant:
            pol[sig] = StepPolicy(sig, False, [], "does not write the protected authority state")
            continue
        g = _guards(contract, f)
        if g:
            pol[sig] = StepPolicy(sig, True, g, "authorized as the original guards it")
        elif not v.is_mapping:
            pol[sig] = StepPolicy(sig, True, [Auth("holder", V, v.slot)], f"unguarded in the original: only the current "
                                  f"{V} may act on the protected authority")
        elif v.key_abis == ["address"]:
            self_only = all(w.get("keys") == ["msg.sender"] for w in f.write_effects or [] if w.get("variable") == V)
            pol[sig] = StepPolicy(sig, True, [Auth("self")] if self_only else [Auth("role", V, v.slot)],
                                  "renounces the caller's own role" if self_only else f"unguarded: only holders of {V}")
        else:
            pol[sig] = StepPolicy(sig, True, [], f"unguarded write of {V}: no caller is judged authorized")
    desc = [f"protected authority state: {', '.join(protected)} (the requirement variable and the state that flows "
            "into it)",
            "permitted: from the first step at which a caller who is not authorized for a requirement-relevant function "
            "calls it (judged on the ORIGINAL execution), the executions may differ; at that step the patched contract "
            "must not succeed where the original reverted"]
    desc += [f"{s}: authorized iff " + (" or ".join(a.describe() for a in p.authorized_by) or "never") + f" ({p.note})"
             for s, p in pol.items() if p.relevant]
    desc += [f"{s}: not requirement-relevant: every caller's call must behave identically" for s, p in pol.items()
             if not p.relevant]
    return PermittedDifferences("authority_integrity", True, "authorization requirement", "D1", pol, None, protected,
                                desc)


def _isolation(contract, params, template) -> PermittedDifferences:
    M = params.get("ledger")
    if not M:  # ether_outflow_bounded alone: use the address-keyed ledgers the contract debits
        cands = [v.name for v in contract.state_vars if v.is_mapping and v.key_abis == ["address"]
                 and any(w.get("op") in ("rmw", "assign") for f in _writers(contract, v.name) for w in f.write_effects
                         if w.get("variable") == v.name)]
        if len(cands) != 1:
            return PermittedDifferences(template, False, "no unique address-keyed ledger to define account "
                                        "authorization for the outflow requirement")
        M = cands[0]
    v = _var(contract, M)
    if v is None or not v.is_mapping or v.key_abis != ["address"]:
        return PermittedDifferences(template, False, f"ledger {M!r} is not an address-keyed mapping")
    pol = {}
    for f in _fns(contract):
        sig = _sig(f)
        ws = [w for w in f.write_effects or [] if w.get("variable") == M]
        if not ws:
            pol[sig] = StepPolicy(sig, False, [], f"does not write {M}")
            continue
        names = [p.name for p in f.params]
        keys = {tuple(w.get("keys") or []) for w in ws}
        if all(k == ("msg.sender",) for k in keys):
            pol[sig] = StepPolicy(sig, True, [Auth("self")], f"only the caller's own {M} entry is written")
            continue
        idx = None
        for k in keys:
            if len(k) == 1 and k[0].startswith("param:") and k[0][6:] in names:
                i = names.index(k[0][6:])
                if f.params[i].type == "address":
                    idx = i if idx is None or idx == i else -1
        if idx is not None and idx >= 0 and all(k in (("msg.sender",), (f"param:{names[idx]}",)) for k in keys):
            pol[sig] = StepPolicy(sig, True, [Auth("param", index=idx)], f"writes {M}[{names[idx]}]: only that account "
                                  "may act on its own entry")
        else:
            pol[sig] = StepPolicy(sig, True, [], f"writes {M} entries not keyed by the caller or one address argument: "
                                  "no caller is judged authorized")
    desc = [f"protected ledger: {M}",
            "permitted: from the first step at which a caller acts on an entry of another account (judged on the "
            "ORIGINAL execution), the executions may differ; at that step the patched contract must not succeed "
            "where the original reverted"]
    desc += [f"{s}: authorized iff " + (" or ".join(a.describe([p.name for p in next(
        (f for f in _fns(contract) if _sig(f) == s)).params]) for a in pp.authorized_by) or "never") + f" ({pp.note})"
             for s, pp in pol.items() if pp.relevant]
    desc += [f"{s}: not requirement-relevant: every caller's call must behave identically" for s, pp in pol.items()
             if not pp.relevant]
    return PermittedDifferences(template, True, "account authorization requirement", "D1", pol, None, [M], desc)


def _prop_functions(prop_spec: dict) -> list[str]:
    tgt = prop_spec.get("target") or {}
    fns = [s for s in (tgt.get("sequence") or []) if s]
    fns += [s for s in (tgt.get("functions") or []) if s and s != "*"]
    return sorted(dict.fromkeys(fns))


def _wraparound(contract, prop_spec) -> PermittedDifferences:
    p = prop_spec.get("params") or {}
    var = p.get("variable")
    v = _var(contract, var or "")
    if v is None or v.slot is None:
        return PermittedDifferences("no_wraparound", False, f"variable {var!r} not found")
    key = None
    if p.get("keyed"):
        key = "msg.sender"
    elif p.get("key_param"):
        return PermittedDifferences("no_wraparound", False, "key_param-indexed wraparound is not supported relationally")
    elif v.is_mapping:
        return PermittedDifferences("no_wraparound", False, f"{var!r} is a mapping without an inferred key")
    fns = _prop_functions(prop_spec) or [_sig(f) for f in _writers(contract, var)]
    direction = p.get("direction") or "increase"
    vio = Violation("monotone", fns, var, v.slot, key, direction)
    pol = {_sig(f): StepPolicy(_sig(f), False, [], "behavioural requirement: callers are not distinguished")
           for f in _fns(contract)}
    desc = [f"permitted: a step of {', '.join(fns)} that succeeds on the ORIGINAL while making "
            f"{var}{'[msg.sender]' if key else ''} {'decrease' if direction == 'increase' else 'increase'} (the "
            "wraparound) may differ from that step on; every other execution must be identical"]
    return PermittedDifferences("no_wraparound", True, "monotonicity requirement", "D2", pol, vio, [var], desc)


def _single_use(contract, prop_spec) -> PermittedDifferences:
    fns = _prop_functions(prop_spec)
    if len(set(fns)) != 1:
        return PermittedDifferences("single_use", False, "single_use needs a single target function")
    same = bool((prop_spec.get("params") or {}).get("same_args"))
    vio = Violation("second_success", fns, same_args=same)
    pol = {_sig(f): StepPolicy(_sig(f), False, [], "behavioural requirement: callers are not distinguished")
           for f in _fns(contract)}
    desc = [f"permitted: a step of {fns[0]} that succeeds on the ORIGINAL although the same caller"
            + (" (with the same arguments)" if same else "") + " already succeeded it earlier in the sequence may "
            "differ from that step on; every other execution, including every caller's first use, must be identical"]
    return PermittedDifferences("single_use", True, "single-use requirement", "D2", pol, vio, [], desc)
