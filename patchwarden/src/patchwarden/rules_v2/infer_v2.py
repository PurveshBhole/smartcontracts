"""Rules v2: inference rules added on top of the frozen v1 inference (rules hash f0acc0e40298cddf).

These are DEVELOPMENT rules: they were written after reading why the frozen v1 rules missed defects in the
PropertyGPT comparison (docs/PROPERTYGPT_TRACK.md). Like the v1 rules they use only Slither facts and the
Semantic Dependency Graph: no labels, no LLM, and no contract, function or variable names as evidence. Each rule
records its applicability conditions, so near-misses stay visible.

  no_free_credit      (T1) a non-payable bookkeeping call by an unauthorized caller cannot increase the total
                      recorded balance of the accounts it touches (unprotected mint, free credit)
  account_isolation   (T2) the v1 relation for ledgers v1 could not fund: the victim is funded by the
                      constructor (the deployer's balance) or by an unguarded setup call; nested ledgers
                      ``L[outer][account]`` are covered too. Only generated when some cross-account decrease
                      has no recognised authorization (or its debited account is computed)
  config_integrity    (T3) an unauthorized caller cannot change a configuration scalar that other entry points
                      depend on (unprotected setter, re-initialisation); a one-time initialiser is first run by
                      the deployer, as a deployment would
  no_wraparound_deep  (T4) the v1 no_wraparound relation measured after two calls to another function that
                      raises one entry of the same variable (an issuance, [g, g, f]), so an overflow can be set up
                      from the deployed state. These are the most expensive checks: they are ranked after every
                      other candidate (``prioritize``)
  single_use          (T7) the v1 rule is not applied to functions guarded by an authorization predicate (a
                      privileged caller may legitimately repeat them)

A v2 rule that raises is logged and skipped; the v1 candidates are then used unchanged.
"""

from __future__ import annotations

import re
from collections import Counter

from patchwarden.analysis.facts import FunctionFacts, StateVar
from patchwarden.discovery.infer import (
    ADVERSARY,
    ANY_CALLER,
    DELEGATE,
    REJECTED,
    UNAUTHORIZED,
    VICTIM,
    VICTIM_FUNDING,
    Candidate,
    Inference,
    PROPOSED,
    _cid,
    _cond,
    _sig,
    synthesize_value,
)
from patchwarden.logging_utils import get_logger

log = get_logger("rules_v2")

DEBIT_GUARD_OPS = (">=", ">")
OUTER_ADDRESS_TOKEN = "@user3"
OUTER_UINT_TOKEN = 1
FUNDING_UINT = 10 ** 18
MAX_RAISERS = 2


def _credit_like(e: dict) -> bool:
    """An update that can increase the entry: ``+=`` (any operand) or an assignment of a parameter, a computed
    value (SafeMath-style ``x = x.add(y)`` is an assignment of a computed value), a stored value or a non-zero
    constant."""
    if e["op"] == "rmw":
        return e.get("operator") == "+"
    if e["op"] == "assign":
        v = e.get("value") or ""
        return (v.startswith(("param:", "storage:")) or v in ("expr", "other")
                or (v.startswith("constant:") and v != "constant:0"))
    return False


_UINT = re.compile(r"uint(\d*)")


class InferenceV2(Inference):
    """v1 inference plus the v2 rules; v1 candidates keep their ids and order, v2 candidates follow."""

    def run(self) -> list[Candidate]:
        v1 = super().run()
        self.out = []
        self.rule_errors: list[dict] = []
        for name, rule in (("T7_single_use_privileged", self.single_use_privileged),
                           ("T1_no_free_credit", self.no_free_credit),
                           ("T2_account_isolation_widened", self.isolation_widened),
                           ("T3_config_integrity", self.config_integrity),
                           ("T4_no_wraparound_deep", self.wraparound_deep)):
            try:
                rule(v1)
            except Exception as exc:  # logged, never hidden; the v1 candidates stay valid
                self.rule_errors.append({"rule": name, "error": f"{type(exc).__name__}: {exc}"[:300]})
                log.warning("rules v2: rule %s failed on %s: %s", name, self.c.name, exc)
        seen = {c.id for c in v1}
        uniq = list(v1)
        for cand in self.out:
            if cand.id not in seen:
                seen.add(cand.id)
                uniq.append(cand)
        return uniq

    # ---- helpers --------------------------------------------------------------------------------
    def _entry(self, sig: str) -> FunctionFacts | None:
        return next((f for f in self.entries if _sig(f) == sig), None)

    def _balance_ledger(self, name: str) -> tuple[StateVar, str] | None:
        """(var, shape) for an observable uint mapping keyed by account: ``single`` (address => uint) or
        ``nested`` (X => address => uint)."""
        sv = self.c.var(name)
        if sv is None or not sv.observable or not sv.is_mapping or sv.constant:
            return None
        if not (sv.value_abi or "").startswith("uint"):
            return None
        if sv.key_abis == ["address"]:
            return sv, "single"
        if len(sv.key_abis) == 2 and sv.key_abis[1] == "address":
            return sv, "nested"
        return None

    def _key_dsl(self, f: FunctionFacts, k: str, abi: str) -> str | None:
        """DSL expression for a write-effect key of entry function ``f`` (None = cannot be expressed)."""
        k = str(k)
        if k == "msg.sender":
            return "caller" if abi == "address" else None
        if k.startswith("param:"):
            idx = next((j for j, p in enumerate(f.params) if p.name == k[6:]), None)
            if idx is None or f.params[idx].type != abi:
                return None
            return f"s0.arg{idx}"
        if k.startswith("storage:"):
            v = self.c.var(k[8:])
            if v is None or v.is_mapping or not v.observable or v.value_abi != abi:
                return None
            return f"pre.{v.name}"
        if k.startswith("constant:") and abi.startswith("uint") and k[9:].isdigit():
            return k[9:]
        return None

    def _debit_guarded(self, f: FunctionFacts, e: dict) -> bool:
        """A sufficiency guard on the same entry (``require(L[k] >= x)``) marks the update as a debit."""
        return any(g["variable"] == e["variable"] and (g.get("keys") or []) == (e.get("keys") or [])
                   and g["op"] in DEBIT_GUARD_OPS for g in f.guard_comparisons)

    def _writes_ledger(self, f: FunctionFacts) -> bool:
        return any(self._balance_ledger(e["variable"]) for e in f.write_effects)

    @staticmethod
    def _reject_in_place(cand: Candidate) -> None:
        failed = [a for a in cand.applicability if a["holds"] is False]
        cand.status, cand.applicability_status = REJECTED, "rejected"
        cand.rejection_reason = "; ".join(f"{a['condition']}: {a['detail']}" for a in failed)
        cand.applicability_reason = cand.rejection_reason
        cand.property = None

    def _setup_args(self, f: FunctionFacts, fixed: dict[str, object]) -> list | None:
        args = []
        for p in f.params:
            if p.name in fixed:
                args.append(fixed[p.name])
                continue
            m = _UINT.fullmatch(p.type)
            if m and int(m.group(1) or "256") > 64:
                args.append(FUNDING_UINT)
                continue
            tok = synthesize_value(p.type)
            if tok is None:
                return None
            args.append(tok)
        return args

    # ---- T7: single_use is not applied to privileged functions ----------------------------------
    def single_use_privileged(self, v1: list[Candidate]) -> None:
        for cand in v1:
            if cand.template != "single_use" or cand.status == REJECTED:
                continue
            f = self._entry(cand.functions[0]) if cand.functions else None
            if f is None or not f.guarded:
                continue
            preds = sorted({p.expression or f"{p.kind}:{p.variable}" for p in f.authorization
                            if p.kind in ("equals", "mapping_nonzero")})
            cand.applicability.append(_cond(
                "function_not_privileged", False,
                f"{_sig(f)} is guarded by authorization predicate(s) {preds}: a privileged caller may "
                "legitimately repeat it (rules v2)"))
            self._reject_in_place(cand)

    # ---- T1: no free credit ---------------------------------------------------------------------
    def no_free_credit(self, _v1: list[Candidate]) -> None:
        auth_vars = set(self.c.authority_variables())
        for f in self.entries:
            if not f.signature or not f.abi_supported or f.payable or f.external_calls or f.sends_eth \
                    or f.selfdestruct:
                continue
            uint_params = [p.name for p in f.params if p.type.startswith("uint")]
            if not uint_params:
                continue
            entries: dict[tuple, list[dict]] = {}
            unresolved: list[str] = []
            unresolved_credit = False
            for e in f.write_effects:
                lk = self._balance_ledger(e["variable"])
                if lk is None or e["variable"] in auth_vars:
                    continue
                sv, shape = lk
                keys = [str(k) for k in (e.get("keys") or [])]
                if len(keys) != len(sv.key_abis):
                    unresolved.append(f"{sv.name} written without a resolved key")
                    continue
                if shape == "nested" and keys[0] == "msg.sender":
                    continue  # the caller's own grant table (allowance-style), not a balance
                dsl = [self._key_dsl(f, k, a) for k, a in zip(keys, sv.key_abis)]
                if any(d is None for d in dsl):
                    unresolved.append(f"{sv.name}[{']['.join(keys)}]")
                    unresolved_credit = unresolved_credit or (_credit_like(e) and not self._debit_guarded(f, e))
                    continue
                entries.setdefault((sv.name, tuple(dsl)), []).append(e)
            credits = [(k, es) for k, es in entries.items()
                       if any(_credit_like(e) and not self._debit_guarded(f, e) for e in es)]
            if not credits and not unresolved_credit:
                continue
            per_ledger = Counter(L for (L, _keys) in entries)
            single = [(k, es) for k, es in credits if per_ledger[k[0]] == 1]
            ledgers = sorted({L for (L, _keys) in entries})
            sig = _sig(f)
            cand = Candidate(
                id=_cid("asset_consistency", "no_free_credit", sig), family="asset_consistency",
                template="no_free_credit", relation=None, status=PROPOSED,
                title=f"{sig} cannot increase recorded balances without payment",
                rationale=f"{sig} is non-payable, makes no external call and credits "
                          f"{[k[0] + ''.join('[' + x + ']' for x in k[1]) for k, _ in credits]} with a caller-chosen "
                          f"amount ({uint_params}); an unauthorized caller should not be able to raise the total of "
                          "the balances it touches without paying",
                functions=[sig], variables=ledgers)
            cand.applicability = [
                _cond("unguarded_entry", not f.guarded,
                      "no authorization predicate" if not f.guarded else "guarded by an authorization predicate "
                                                                         "(privileged issuance)"),
                _cond("caller_chooses_amount", True, f"uint parameter(s) {uint_params}"),
                _cond("no_payment_or_external_effect", True, "non-payable, no external call, sends no ether"),
                _cond("credits_a_single_entry_of_a_ledger", bool(single),
                      "one entry credited" if single else
                      "every credited ledger has several entries written (a transfer between accounts)"),
                _cond("ledger_keys_resolved", not unresolved,
                      "every balance entry written is keyed by the caller, a parameter or a stored address"
                      if not unresolved else f"entries keyed by computed values: {unresolved}"),
            ]
            cand.evidence = [{"kind": "write_effect", "function": sig, "effect": e} for es in entries.values()
                             for e in es]
            cand.depth = 1
            cand.assumptions = [ADVERSARY, UNAUTHORIZED,
                                "the balances observed are every balance entry the call writes (the caller, "
                                "account parameters and stored accounts); an increase of their total is a credit "
                                "nobody paid for"]
            params = {"entries": [{"ledger": L, "keys": list(keys)} for (L, keys) in entries],
                      "function": sig}
            cand.property = self._property(cand, kind="accounting", params=params, target={"sequence": [sig]},
                                           caller_unauthorized=True, deployer_caller=False,
                                           hyps=self._hyp_refs(ledgers, [sig]))
            self._add(cand)

    # ---- T2: account isolation, widened ------------------------------------------------------------
    def _isolation_parts(self, L: str, shape: str):
        """Decreases of ``L``'s account entries, the cross-account ones, authorization exclusions found in guards
        (v1 logic, generalised to the account key of a nested ledger), grants, unresolved keys and the
        cross-account decreases with no recognised authorization."""
        acct = 0 if shape == "single" else 1
        def debit(f, e) -> bool:
            if e["op"] == "rmw":
                return e.get("operator") == "-"
            if e["op"] == "delete":
                return True
            if e["op"] == "assign":  # SafeMath-style ``x = x.sub(y)``: only with a sufficiency guard on the entry
                v = e.get("value") or ""
                return v == "constant:0" or (v in ("expr", "other") and self._debit_guarded(f, e))
            return False

        decreases = [(f, e) for f in self.entries for e in f.write_effects
                     if e["variable"] == L and len(e.get("keys") or []) == acct + 1 and debit(f, e)]
        cross = [(f, e) for f, e in decreases if str(e["keys"][acct]) != "msg.sender"]
        exclusions, auth_ev, grants, unresolved_keys, unauthorized = [], [], [], [], []
        for f, e in cross:
            key = str(e["keys"][acct])
            if not key.startswith("param:"):
                unresolved_keys.append(f"{_sig(f)} debits {L}[...{key}]")
                continue
            found = False
            for g in f.guard_comparisons:
                if g["keys"] == [key, "msg.sender"] and g["op"] in (">=", ">"):
                    ex, style = f"pre.{g['variable']}[victim][caller] == 0", "allowance"
                elif g["keys"] == [key] and g["op"] == "==" and g["other"] == "msg.sender":
                    ex, style = f"pre.{g['variable']}[victim] != caller", "operator"
                else:
                    continue
                found = True
                if ex not in exclusions:
                    exclusions.append(ex)
                    auth_ev.append({"kind": "guard", "function": _sig(f), "guard": g, "authorization": style})
                    gf, args = self._grant_function(g["variable"], style)
                    if gf is not None:
                        grants.append((_sig(gf), args))
            if not found:
                unauthorized.append(_sig(f))
        return decreases, cross, exclusions, auth_ev, grants, unresolved_keys, sorted(set(unauthorized))

    def _constructor_credit(self, L: str) -> dict | None:
        for f in self.c.functions:
            if not f.is_constructor:
                continue
            for e in f.write_effects:
                if e["variable"] == L and [str(k) for k in (e.get("keys") or [])] == ["msg.sender"] \
                        and _credit_like(e):
                    return e
        return None

    def _setup_funding(self, L: str, shape: str) -> tuple[FunctionFacts, dict, list, object] | None:
        """An unguarded entry point without external effects that credits ``L``'s entry of the caller or of an
        account parameter: (function, effect, setup args, outer key token or None)."""
        found = []
        for i, g in enumerate(self.entries):
            if not self._supported(g) or g.guarded or g.external_calls or g.sends_eth or g.selfdestruct:
                continue
            if not g.signature and not g.payable:
                continue
            entries_of_l = {tuple(str(k) for k in (e.get("keys") or [])) for e in g.write_effects if e["variable"] == L}
            if len(entries_of_l) != 1:
                continue  # writes several entries of the ledger (a transfer), not a funding source
            for e in g.write_effects:
                if e["variable"] != L or not _credit_like(e) or self._debit_guarded(g, e):
                    continue
                keys = [str(k) for k in (e.get("keys") or [])]
                if len(keys) != (1 if shape == "single" else 2):
                    continue
                acct, fixed, outer_tok = keys[-1], {}, None
                if acct.startswith("param:"):
                    fixed[acct[6:]] = VICTIM
                elif acct != "msg.sender":
                    continue
                if shape == "nested":
                    ok = keys[0]
                    sv = self.c.var(L)
                    oabi = sv.key_abis[0]
                    if ok.startswith("param:"):
                        outer_tok = OUTER_ADDRESS_TOKEN if oabi == "address" else OUTER_UINT_TOKEN if \
                            oabi.startswith("uint") else None
                        if outer_tok is None:
                            continue
                        fixed[ok[6:]] = outer_tok
                    elif ok.startswith("constant:") and ok[9:].isdigit() and oabi.startswith("uint"):
                        outer_tok = int(ok[9:])
                    else:
                        continue
                args = self._setup_args(g, fixed) if g.signature else []
                if args is None:
                    continue
                found.append(((not g.payable, len(g.params), i), g, e, args, outer_tok))
                break
        if not found:
            return None
        found.sort(key=lambda x: x[0])
        _k, g, e, args, outer_tok = found[0]
        return g, e, args, outer_tok

    def isolation_widened(self, v1: list[Candidate]) -> None:
        v1_iso = {c.variables[0]: c for c in v1 if c.template == "account_isolation" and c.variables}
        ledgers = []
        for v in self.c.state_vars:
            lk = self._balance_ledger(v.name)
            if lk is not None and v.name not in set(self.c.authority_variables()):
                ledgers.append(lk)
        for sv, shape in ledgers:
            L = sv.name
            if shape == "single":
                c1 = v1_iso.get(L)
                if c1 is None:
                    continue  # no decrease anywhere: nothing to isolate
                failed = [a["condition"] for a in c1.applicability if a["holds"] is False]
                if c1.status != REJECTED or failed != ["victim_can_be_funded"]:
                    continue  # v1 checks it (funded), or it fails for another reason
            decreases, cross, exclusions, auth_ev, grants, unresolved_keys, unauthorized = \
                self._isolation_parts(L, shape)
            if not cross:
                continue  # every decrease is keyed by the caller: no account can debit another
            ctor = self._constructor_credit(L) if shape == "single" else None
            fund = None if ctor is not None else self._setup_funding(L, shape)
            if ctor is None and fund is None:
                continue
            victim = "@deployer" if ctor is not None else VICTIM
            outer_tok = None if fund is None else fund[3]
            setup = []
            if fund is not None:
                g, e, args, _ = fund
                setup.append({"caller": VICTIM, "function": _sig(g), "args": args,
                              "value": VICTIM_FUNDING if g.payable else "0"})
            for gsig, gargs in grants:
                setup.append({"caller": victim, "function": gsig, "args": gargs, "value": "0"})
            focus = unauthorized or sorted({_sig(f) for f, _ in cross})
            entry = f"{L}[{outer_tok}][{victim}]" if shape == "nested" else f"{L}[{victim}]"
            cand = Candidate(
                id=_cid("asset_consistency", "account_isolation", f"v2:{L}:{victim}:{outer_tok}"),
                family="asset_consistency", template="account_isolation",
                relation="independent_account_isolation", status=PROPOSED,
                title=f"transactions by other accounts never decrease {entry}",
                rationale=f"{L} is a per-account ledger decreased by {sorted({_sig(f) for f, _ in decreases})}"
                          + (f"; cross-account decrease(s) with no recognised authorization in {unauthorized}"
                             if unauthorized else "")
                          + (f"; debited account computed in {unresolved_keys}" if unresolved_keys else "")
                          + (f"; decreases authorized by the debited account are excluded ({exclusions})"
                             if exclusions else ""),
                functions=sorted({_sig(f) for f, _ in decreases}), variables=[L])
            funding_detail = (f"the constructor credits {L}[msg.sender] (line {ctor.get('line')}): the deployer "
                              "holds a balance after deployment" if ctor is not None else
                              f"{VICTIM} calls {_sig(fund[0])} in the initial state, which credits {L} "
                              f"({fund[1].get('expression')})")
            cand.applicability = [
                _cond("ledger_decreased_somewhere", True, f"{len(decreases)} decrease effect(s)"),
                _cond("cross_account_decrease_without_recognised_authorization",
                      True if unauthorized else (None if unresolved_keys else False),
                      f"{unauthorized}" if unauthorized else (
                          f"debited account computed: {unresolved_keys}" if unresolved_keys else
                          "every cross-account decrease is guarded by the debited account's authorization "
                          "(checked by v1 rules when a victim can be funded)")),
                _cond("victim_can_be_funded", True, funding_detail),
            ]
            cand.evidence = [{"kind": "write_effect", "function": _sig(f), "effect": e} for f, e in decreases] \
                + auth_ev + ([{"kind": "write_effect", "function": "constructor", "effect": ctor}] if ctor else [])
            fd = [f for f, _ in cross if _sig(f) in unauthorized] or [f for f, _ in cross]
            cand.depth = self._depth_for(fd or [f for f, _ in decreases])
            cand.assumptions = [ADVERSARY, UNAUTHORIZED, f"the adversary is not the victim ({victim})",
                                "initial state: " + funding_detail]
            if exclusions:
                cand.assumptions.append(f"accounts the victim authorized are excluded as adversaries ({exclusions})")
            for gsig, _a in grants:
                cand.assumptions.append(f"initial state: the victim authorized {DELEGATE} via {gsig}")
            params = {"ledger": L, "victim": victim, "relation": "no_decrease", "focus_functions": focus}
            if shape == "nested":
                params["outer_key"] = outer_tok
            if exclusions:
                params["exclude"] = exclusions
            cand.property = self._property(cand, kind="accounting", params=params, depth=cand.depth, setup=setup)
            self._add(cand)

    # ---- T3: configuration integrity ------------------------------------------------------------
    def _consumers(self, v: str, f: FunctionFacts) -> list[str]:
        out = []
        for g in self.entries:
            if g is f or v not in (g.state_reads or []):
                continue
            if v in (g.conditions_read_vars or []) or g.payable or g.sends_eth or self._writes_ledger(g):
                out.append(_sig(g))
        return out

    def config_integrity(self, _v1: list[Candidate]) -> None:
        auth_vars = set(self.c.authority_variables())
        for f in self.entries:
            if not f.signature or not f.abi_supported or f.payable or f.guarded:
                continue
            targets, ev, consumers = [], [], {}
            for e in f.write_effects:
                if e["op"] != "assign" or (e.get("keys") or []):
                    continue
                sv = self.c.var(e["variable"])
                if sv is None or sv.is_mapping or not sv.observable or sv.constant or sv.immutable \
                        or sv.name in auth_vars:
                    continue
                val = e.get("value") or ""
                fresh = val.startswith("param:") or val == "msg.sender" or (
                    val in ("expr", "other") and bool(f.params) and sv.name not in (f.state_reads or []))
                if not fresh:
                    continue
                users = self._consumers(sv.name, f)
                if not users:
                    continue
                if sv.name not in targets:
                    targets.append(sv.name)
                    consumers[sv.name] = users
                ev.append({"kind": "write_effect", "function": _sig(f), "effect": e})
            if not targets:
                continue
            sig = _sig(f)
            written = {e["variable"] for e in f.write_effects}
            one_time = [g for g in f.guard_comparisons if g["variable"] in written and not (g.get("keys") or [])]
            setup, init_ok, init_detail = [], True, "no guard on state the function itself writes"
            if one_time:
                args = self._setup_args(f, {})
                if args is None:
                    init_ok, init_detail = False, ("one-time initialiser whose arguments cannot be synthesized for "
                                                   "the deployer's initialisation")
                else:
                    setup = [{"caller": "@deployer", "function": sig, "args": args, "value": "0"}]
                    init_detail = (f"one-time guard(s) {[g.get('expression') or g['variable'] for g in one_time]}: "
                                   f"the deployer first calls {sig} (typical arguments), as a deployment would")
            cand = Candidate(
                id=_cid("authorization_integrity", "config_integrity", sig), family="authorization_integrity",
                template="config_integrity", relation=None, status=PROPOSED,
                title=f"an unauthorized caller cannot change {targets} through {sig}",
                rationale=f"{sig} has no authorization predicate and assigns {targets} from its inputs; other entry "
                          f"points depend on them ({consumers})",
                functions=[sig], variables=targets)
            cand.applicability = [
                _cond("unguarded_entry", True, "no authorization predicate"),
                _cond("assigns_configuration_from_inputs", True, f"{targets}"),
                _cond("configuration_is_consumed", True, f"{consumers}"),
                _cond("initialisation_modelled", init_ok, init_detail),
            ]
            cand.evidence = ev + [{"kind": "consumers", "function": sig, "readers": consumers}]
            cand.depth = 1
            cand.assumptions = [ADVERSARY, UNAUTHORIZED,
                                "configuration read by other entry points is set by the deployer or an authorized "
                                "account, not by arbitrary callers"]
            if setup:
                cand.assumptions.append("initial state: " + init_detail)
            cand.property = self._property(cand, kind="access_control", params={"variables": targets, "function": sig},
                                           target={"sequence": [sig]}, caller_unauthorized=True,
                                           deployer_caller=False, setup=setup,
                                           hyps=self._hyp_refs(targets, [sig]))
            self._add(cand)

    # ---- T4: deeper wraparound -----------------------------------------------------------------
    def wraparound_deep(self, v1: list[Candidate]) -> None:
        for cand in v1:
            if cand.template != "no_wraparound" or cand.status == REJECTED or not cand.property:
                continue
            params = dict(cand.property["params"])
            if params.get("operator") not in ("+", "*"):
                continue
            wrap = next((a for a in cand.applicability if a["condition"] == "wrapping_arithmetic_possible"), None)
            if wrap is None or wrap["holds"] is not True:
                continue
            fsig, var = cand.functions[0], cand.variables[0]
            raisers = []
            for i, g in enumerate(self.entries):
                if _sig(g) == fsig or not g.signature or not g.abi_supported or g.sends_eth or g.external_calls:
                    continue
                own = [e for e in g.write_effects if e["variable"] == var]
                if len({tuple(str(k) for k in (e.get("keys") or [])) for e in own}) != 1:
                    continue  # writes several entries of the variable (moves value), not an issuance
                if any(_credit_like(e) and not self._debit_guarded(g, e) for e in own):
                    has_uint = any(p.type.startswith("uint") for p in g.params)
                    raisers.append(((not has_uint, g.guarded, i), g))
            raisers.sort(key=lambda x: x[0])
            for _k, g in raisers[:MAX_RAISERS]:
                gsig = _sig(g)
                deep = Candidate(
                    id=_cid("arithmetic", "no_wraparound_deep", f"{cand.id}:{gsig}"), family="arithmetic",
                    template="no_wraparound_deep", relation=None, status=PROPOSED,
                    title=f"{cand.title}, after two calls to {gsig}",
                    rationale=cand.rationale + f"; {gsig} also raises {var}, so two calls to it can build up the "
                                               "values the update needs to wrap from the deployed state",
                    functions=[fsig, gsig], variables=[var])
                deep.applicability = list(cand.applicability) + [
                    _cond("raising_function", True, f"{gsig} increases {var}")]
                deep.evidence = list(cand.evidence) + [
                    {"kind": "write_effect", "function": gsig, "effect": e} for e in g.write_effects
                    if e["variable"] == var]
                deep.depth = 3
                deep.assumptions = [ADVERSARY, ANY_CALLER, wrap["detail"],
                                    f"two calls to {gsig} precede the measured call to {fsig} (same caller)",
                                    "measured around the LAST call of the sequence"]
                if params.get("min_operand_param"):
                    deep.assumptions.append(f"the multiplier {params['min_operand_param']} is at least 1")
                deep.property = self._property(deep, kind="function_contract", params=params,
                                               target={"sequence": [gsig, gsig, fsig]}, caller_unauthorized=False,
                                               deployer_caller=True)
                self._add(deep)


DEFERRED_TEMPLATES = ("no_wraparound_deep",)


def prioritize(cands, sdg, contract, seed: int = 0) -> dict:
    """The frozen v1 rankings, with the deferred (most expensive) v2 templates moved after every other candidate
    in each strategy's order (stable; ranks renumbered)."""
    from patchwarden.discovery.prioritize import STRATEGIES
    from patchwarden.discovery.prioritize import prioritize as v1_prioritize

    out = v1_prioritize(cands, sdg, contract, seed=seed)
    deferred = {c.id for c in cands if c.template in DEFERRED_TEMPLATES}
    for s in STRATEGIES:
        ranking = out.get(s)
        if not isinstance(ranking, list) or not deferred:
            continue
        ordered = [r for r in ranking if r["candidate_id"] not in deferred] + \
                  [r for r in ranking if r["candidate_id"] in deferred]
        out[s] = [dict(r, rank=i + 1) for i, r in enumerate(ordered)]
    out["rules_v2_deferred_templates"] = list(DEFERRED_TEMPLATES)
    return out


def infer_candidates(c, sdg: dict) -> list[Candidate]:
    """Deterministic: the same facts always yield the same candidates in the same order."""
    return InferenceV2(c, sdg).run()
