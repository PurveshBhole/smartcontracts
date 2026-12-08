"""Rules v2: template builders attached to the frozen TemplateCompiler at run time (see ``install``).

  _t_no_free_credit      total of the balance entries one call writes must not increase (alias-aware sum)
  _t_config_integrity    the configuration scalars a call assigns must be unchanged after an unauthorized call
  _t_no_wraparound_deep  the v1 no_wraparound builder, on a pinned [g, g, f] sequence
  _t_account_isolation   the v1 builder, extended to the deployer as victim and to nested ledgers
                         ``L[outer][account]``; v1 parameters still go to the v1 builder unchanged
"""

from __future__ import annotations

from patchwarden.properties.dsl import DslContext, compile_expr
from patchwarden.properties.templates import TemplateCompiler, resolve_value

_V1_ACCOUNT_ISOLATION = TemplateCompiler.__dict__["_t_account_isolation"]
_V1_NO_WRAPAROUND = TemplateCompiler.__dict__["_t_no_wraparound"]


def _unsupported(why: str) -> dict:
    return {"assertion": "true", "unsupported": [why]}


def _t_no_free_credit(self, p, reg, points, il) -> dict:
    st = self._steps
    if len(st) != 1 or st[0].function is None:
        return _unsupported("no_free_credit needs one pinned call")
    entries = p.params.get("entries") or []
    if not entries:
        return _unsupported("no_free_credit needs at least one balance entry")
    for ent in entries:
        sv = self.layout.get(ent.get("ledger", ""))
        if sv is None or not sv.observable or not sv.is_mapping or len(sv.key_abis) != len(ent.get("keys") or []):
            return _unsupported(f"ledger {ent.get('ledger')!r} is not an observable mapping with "
                                f"{len(ent.get('keys') or [])} key(s)")

    def total(word: str) -> str:
        terms = []
        for i, ent in enumerate(entries):
            ref = f"uint256({word}.{ent['ledger']}" + "".join(f"[{k}]" for k in ent["keys"]) + ")"
            alias = [" && ".join(f"({a} == {b})" for a, b in zip(ent["keys"], prev["keys"]))
                     for prev in entries[:i] if prev["ledger"] == ent["ledger"]]
            terms.append(f"((({') || ('.join(alias)})) ? 0 : {ref})" if alias else ref)
        return " + ".join(terms)

    ctx = DslContext(points, il, reg, max_point=points["post"])
    pre, post = compile_expr(total("pre"), ctx), compile_expr(total("post"), ctx)
    shown = ", ".join(e["ledger"] + "".join(f"[{k}]" for k in e["keys"]) for e in entries)
    return {"assertion": f"!ok0 || ({post} <= {pre})",
            "default_covers": ["assumptions_satisfiable", "first_step_success"],
            "notes": [f"{st[0].function.signature} by an unauthorized caller does not increase the total of the "
                      f"balance entries it writes ({shown}); an entry written under two keys that turn out equal "
                      "is counted once"]}


def _t_config_integrity(self, p, reg, points, il) -> dict:
    st = self._steps
    if len(st) != 1 or st[0].function is None:
        return _unsupported("config_integrity needs one pinned call")
    clauses = []
    for v in p.params.get("variables") or []:
        sv = self.layout.get(v)
        if sv is None or not sv.observable or sv.is_mapping:
            return _unsupported(f"variable {v!r} is not an observable scalar")
        pre = compile_expr(f"pre.{v}", DslContext(points, il, reg, 0))
        post = compile_expr(f"post.{v}", DslContext(points, il, reg, points["post"]))
        clauses.append(f"({post} == {pre})")
    if not clauses:
        return _unsupported("config_integrity needs at least one variable")
    return {"assertion": " && ".join(clauses),
            "default_covers": ["assumptions_satisfiable", "first_step_success"],
            "notes": [f"an unauthorized call to {st[0].function.signature} leaves {p.params['variables']} unchanged"]}


def _t_no_wraparound_deep(self, p, reg, points, il) -> dict:
    if len(self._steps) != 3:
        return _unsupported("no_wraparound_deep needs target.sequence [g, g, f]")
    return _V1_NO_WRAPAROUND(self, p, reg, points, il)


def _t_account_isolation(self, p, reg, points, il) -> dict:
    victim_tok = p.params.get("victim")
    outer = p.params.get("outer_key")
    if victim_tok != "@deployer" and outer is None:
        return _V1_ACCOUNT_ISOLATION(self, p, reg, points, il)  # v1 parameters: the frozen builder, unchanged
    sv = self.layout.get(p.params.get("ledger", ""))
    if sv is None or not sv.observable or not sv.is_mapping:
        return _unsupported("account_isolation needs an observable ledger")
    if outer is None and sv.key_abis != ["address"]:
        return _unsupported("account_isolation needs an address-keyed ledger")
    if outer is not None and not (len(sv.key_abis) == 2 and sv.key_abis[1] == "address"):
        return _unsupported("account_isolation with an outer key needs a ledger L[outer][address]")
    if victim_tok == "@deployer":
        victim_sol = "DEPLOYER"
    else:
        victim_sol, victim = resolve_value(victim_tok, "address", "DEPLOYER", None)
        if victim is None:
            return _unsupported("account_isolation needs a concrete victim address")
    outer_sol = None
    if outer is not None:
        outer_sol, outer_val = resolve_value(outer, sv.key_abis[0], "DEPLOYER", None)
        if outer_val is None:
            return _unsupported("account_isolation needs a concrete outer key")
    callers = []
    for st in self._steps:
        if st.caller_local not in callers:
            callers.append(st.caller_local)
    callers = callers or ["caller"]
    ctx = DslContext(points, il, reg, max_point=0)
    assumptions = [f"({c} != {victim_sol})" for c in callers]
    assumptions += [compile_expr(e.replace("victim", victim_sol), ctx) for e in p.params.get("exclude", [])]
    ref = f"{sv.name}[{outer_sol}][{victim_sol}]" if outer_sol is not None else f"{sv.name}[{victim_sol}]"
    post_ctx = DslContext(points, il, reg, max_point=points["post"])
    pre = compile_expr(f"pre.{ref}", post_ctx)
    post = compile_expr(f"post.{ref}", post_ctx)
    rel = p.params.get("relation", "no_decrease")
    assertion = f"{post} >= {pre}" if rel == "no_decrease" else f"{post} == {pre}"
    shown = f"{sv.name}[{outer}][{victim_tok}]" if outer is not None else f"{sv.name}[{victim_tok}]"
    return {"assertion": assertion, "assumptions": assumptions,
            "observer_nondefault_sol": f"{pre} > 0",
            "default_covers": ["assumptions_satisfiable", "function_reachable", "observer_nondefault"],
            "notes": [f"transactions by other accounts never {'decrease' if rel == 'no_decrease' else 'change'} "
                      f"{shown}"]}


BUILDERS = {"_t_no_free_credit": _t_no_free_credit, "_t_config_integrity": _t_config_integrity,
            "_t_no_wraparound_deep": _t_no_wraparound_deep, "_t_account_isolation": _t_account_isolation}
