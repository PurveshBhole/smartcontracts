"""Rules v3: inference rules on top of v1 (frozen, rules hash f0acc0e40298cddf) and v2 (``rules_v2``).

DEVELOPMENT rules, like v2: written after reading why v1/v2 missed labeled defects of the PropertyGPT benchmark.
They use Slither facts (plus the v3 facts of :mod:`.facts_v3`) and the Semantic Dependency Graph only: no labels,
no LLM, and no contract, function or variable names as evidence. Every rule records its applicability conditions.

Changed v2 rules (same template names, same candidate ids for the same keys):

  no_free_credit      (U1) a ledger ``L[caller][x]`` is skipped as "the caller's own grant table" only when some
                      function uses it as an allowance (a guard on ``L[param][msg.sender]``); measured around the
                      LAST call, so other calls may first set the contract up (prefixes)
  account_isolation   (U2) the victim may also be funded by a payable entry point that makes external calls or
                      sends ether (the funding call is concrete; if it reverts, the check is inconclusive, never a
                      finding). A ledger whose victim cannot be funded at all gets a tier-2 candidate (checked from
                      an arbitrary symbolic state; reported separately, never replayed)
  config_integrity    (U3, U10) also: entries of a mapping under a constant key (``m[0] = ...``); values with no
                      caller input (block data, constants) when the function is initializer-like (it writes at least
                      two configuration entries, or a constant-key entry); variables whose only reader is the
                      writer's own guard when the written value comes from a parameter (self-gating)

New candidates:

  no_overflow_expr    (U4) an addition or multiplication that wraps (solc < 0.8, or ``unchecked``) whose operands
                      are caller inputs, msg.value, stored scalars or constants (at least one caller input) and whose
                      result is stored, paid or passed on: a successful last call must not wrap it. Any caller,
                      including the deployer (privileged configuration may be what makes it wrap)
  supply_consistency  (U5) a call that writes balance entries changes their total exactly as it changes the supply
                      variable (a supply variable exists: assigned with the constructor's initial credit, or updated
                      together with the ledger); changes of 2**254 or more are left to the wraparound templates
  check_everywhere    (U6) a bound one function enforces on the UPDATED value (``require(X + y <= C)``) holds after
                      every call: ``X <= C`` before implies ``X <= C`` after
  record_integrity    (U7) a record of a ``mapping(id => struct)`` that the victim created under an id of its choice
                      is not changed by another account's call to a given writer (one candidate per writer)
  value_counted_once  (U8) a payable entry point that delegatecalls the contract itself in a loop, called with a
                      batch of two calls to a payable function crediting ``L[msg.sender]`` by ``msg.value``, must not
                      credit more than the value sent once
  ether outflow       (U9 false-alarm fix) v1's ``ether_outflow_bounded`` counts ether paid to a stored address the
                      caller cannot set (an authority variable, or an address scalar written only by the constructor
                      or by guarded functions) as not taken by the caller
  single_use          (false-alarm fix) rejected when the marker is not written on every successful path
  stored addresses    (false-alarm fix) unauthorized callers are also assumed to differ from every address stored in
                      an observable scalar at the start of the sequence

Static tier (never a finding of the main criterion): block data (timestamp, number, difficulty, coinbase, blockhash)
that is hashed, reduced modulo or indexed (or a blockhash) and then reaches a branch condition, a storage index or a
payment of a state-changing function (predictable randomness, U9 of the template list). Recorded with the line evidence in the run's ``tiers.json``.

A v3 rule that raises is logged and skipped; the v1/v2 candidates are then used unchanged.
"""

from __future__ import annotations

import re

from patchwarden.analysis.facts import FunctionFacts
from patchwarden.discovery.infer import (
    ADVERSARY,
    ANY_CALLER,
    REJECTED,
    UNAUTHORIZED,
    VICTIM,
    VICTIM_FUNDING,
    Candidate,
    PROPOSED,
    _cid,
    _cond,
    _sig,
)
from patchwarden.logging_utils import get_logger
from patchwarden.rules_v2.infer_v2 import (
    FUNDING_UINT,
    OUTER_ADDRESS_TOKEN,
    OUTER_UINT_TOKEN,
    InferenceV2,
    _credit_like,
)

from . import env_v3

log = get_logger("rules_v3")

RECORD_KEY = 7          # record_integrity: the id under which the victim creates its record
WRAP_DELTA = 2 ** 254   # supply_consistency: larger changes are wrap-arounds (left to the arithmetic templates)
STASH: dict[str, dict] = {}  # this process: contract name -> {"tier2": [Candidate], "static": [dict]}


def _bits(abi: str) -> int | None:
    m = re.fullmatch(r"uint(\d*)", abi or "")
    return int(m.group(1) or "256") if m else None


class InferenceV3(InferenceV2):
    """v1 + v2 inference (with the v3 versions of the v2 rules), then the v3 rules."""

    def run(self) -> list[Candidate]:
        self.tier2: list[Candidate] = []
        self.static: list[dict] = []
        base = super().run()
        self.out = []
        for name, rule in (("U1b_single_use_every_path", self.single_use_every_path),
                           ("U4_no_overflow_expr", self.no_overflow_expr),
                           ("U5_supply_consistency", self.supply_consistency),
                           ("U6_check_everywhere", self.check_everywhere),
                           ("U7_record_integrity", self.record_integrity),
                           ("U8_value_counted_once", self.value_counted_once),
                           ("U9_ether_to_authority", self.ether_to_authority),
                           ("U9_static_randomness", self.static_randomness)):
            try:
                rule(base)
            except Exception as exc:  # logged, never hidden; earlier candidates stay valid
                self.rule_errors.append({"rule": name, "error": f"{type(exc).__name__}: {exc}"[:300]})
                log.warning("rules v3: rule %s failed on %s: %s", name, self.c.name, exc)
        seen = {c.id for c in base}
        out = list(base)
        for cand in self.out:
            if cand.id not in seen:
                seen.add(cand.id)
                out.append(cand)
        try:
            self.stored_address_assumptions(out + self.tier2)
        except Exception as exc:
            self.rule_errors.append({"rule": "FA_stored_addresses", "error": f"{type(exc).__name__}: {exc}"[:300]})
        STASH[self.c.name] = {"tier2": list(self.tier2), "static": list(self.static),
                              "rule_errors": list(self.rule_errors), "contract": self.c}
        return out

    # ---- shared helpers ---------------------------------------------------------------------------
    def _v3(self, f: FunctionFacts) -> dict:
        return getattr(f, "v3", None) or {}

    def _cv3(self) -> dict:
        return getattr(self.c, "v3", None) or {}

    def _addr_scalars(self) -> list[str]:
        return [v.name for v in self.c.state_vars if not v.is_mapping and v.value_abi == "address" and v.observable
                and not v.constant and not v.immutable]

    def _allowance_tables(self) -> set[str]:
        """Mappings used as allowances: some guard compares ``M[<param>][msg.sender]``."""
        out = set()
        for f in self.entries:
            for g in f.guard_comparisons:
                ks = [str(k) for k in (g.get("keys") or [])]
                if len(ks) == 2 and ks[0].startswith("param:") and ks[1] == "msg.sender":
                    out.add(g["variable"])
        return out

    # ---- U1: no free credit (v2 rule; caller-first nested ledgers) --------------------------------
    def no_free_credit(self, _v1: list[Candidate]) -> None:
        allowance = self._allowance_tables()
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
                if shape == "nested" and keys[0] == "msg.sender" and (
                        sv.name in allowance or not (e["op"] == "rmw" and e.get("operator") == "+")):
                    continue  # the caller's own grant table (an allowance, or set by assignment), not a balance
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
            per_ledger: dict[str, int] = {}
            for (L, _keys) in entries:
                per_ledger[L] = per_ledger.get(L, 0) + 1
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
                                "nobody paid for",
                                "measured around the LAST call (rules v3): earlier calls by the same adversary may "
                                "set the contract up"]
            params = {"entries": [{"ledger": L, "keys": list(keys)} for (L, keys) in entries], "function": sig}
            cand.property = self._property(cand, kind="accounting", params=params, target={"sequence": [sig]},
                                           caller_unauthorized=True, deployer_caller=False,
                                           hyps=self._hyp_refs(ledgers, [sig]))
            self._add(cand)

    # ---- U2: isolation funding (relaxed) and tier-2 candidates ------------------------------------
    def _setup_funding(self, L: str, shape: str):
        """As v2, but a PAYABLE entry point (or fallback/receive) may also make external calls or send ether
        (the concrete funding call either succeeds or makes the check inconclusive); non-payable functions with
        external calls stay excluded (their credit may stand for a token payment the environment cannot make)."""
        found = []
        for i, g in enumerate(self.entries):
            if not self._supported(g) or g.guarded or g.selfdestruct:
                continue
            if (g.external_calls or g.sends_eth) and not g.payable:
                continue
            if not g.signature and not g.payable:
                continue
            entries_of_l = {tuple(str(k) for k in (e.get("keys") or [])) for e in g.write_effects if e["variable"] == L}
            if len(entries_of_l) != 1:
                continue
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
                    oabi = self.c.var(L).key_abis[0]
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
                effects = bool(g.external_calls or g.sends_eth)
                found.append(((effects, not g.payable, len(g.params), i), g, e, args, outer_tok))
                break
        if not found:
            return None
        found.sort(key=lambda x: x[0])
        _k, g, e, args, outer_tok = found[0]
        return g, e, args, outer_tok

    def isolation_widened(self, v1: list[Candidate]) -> None:
        v1_iso = {c.variables[0]: c for c in v1 if c.template == "account_isolation" and c.variables}
        auth = set(self.c.authority_variables())
        for v in self.c.state_vars:
            lk = self._balance_ledger(v.name)
            if lk is None or v.name in auth:
                continue
            sv, shape = lk
            L = sv.name
            if shape == "single":
                c1 = v1_iso.get(L)
                if c1 is None:
                    continue
                failed = [a["condition"] for a in c1.applicability if a["holds"] is False]
                if c1.status != REJECTED or failed != ["victim_can_be_funded"]:
                    continue
            decreases, cross, exclusions, auth_ev, grants, unresolved_keys, unauthorized = \
                self._isolation_parts(L, shape)
            if not cross:
                continue
            ctor = self._constructor_credit(L) if shape == "single" else None
            fund = None if ctor is not None else self._setup_funding(L, shape)
            tier2 = ctor is None and fund is None
            if tier2 and shape != "single":
                continue  # tier 2 covers single ledgers only (an outer key would be arbitrary)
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
            key = f"v2:{L}:{victim}:{outer_tok}" if not tier2 else f"v3t2:{L}:{victim}"
            cand = Candidate(
                id=_cid("asset_consistency", "account_isolation", key),
                family="asset_consistency", template="account_isolation",
                relation="independent_account_isolation", status=PROPOSED,
                title=f"transactions by other accounts never decrease {entry}"
                      + (" (from an arbitrary state)" if tier2 else ""),
                rationale=f"{L} is a per-account ledger decreased by {sorted({_sig(f) for f, _ in decreases})}"
                          + (f"; cross-account decrease(s) with no recognised authorization in {unauthorized}"
                             if unauthorized else "")
                          + (f"; debited account computed in {unresolved_keys}" if unresolved_keys else "")
                          + (f"; decreases authorized by the debited account are excluded ({exclusions})"
                             if exclusions else ""),
                functions=sorted({_sig(f) for f, _ in decreases}), variables=[L])
            if ctor is not None:
                funding_detail = (f"the constructor credits {L}[msg.sender] (line {ctor.get('line')}): the deployer "
                                  "holds a balance after deployment")
            elif fund is not None:
                funding_detail = (f"{VICTIM} calls {_sig(fund[0])} in the initial state, which credits {L} "
                                  f"({fund[1].get('expression')})"
                                  + (" (a payable call with external effects: rules v3)"
                                     if (fund[0].external_calls or fund[0].sends_eth) else ""))
            else:
                funding_detail = ("no deployed state gives the victim a balance: checked from an ARBITRARY "
                                  "symbolic storage state (tier 2, never replayed, reported separately)")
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
            cand.depth = max(self._depth_for(fd or [f for f, _ in decreases]), 2 if (tier2 and grants) else 1)
            cand.assumptions = [ADVERSARY, UNAUTHORIZED, f"the adversary is not the victim ({victim})",
                                "initial state: " + funding_detail]
            if exclusions:
                cand.assumptions.append(f"accounts the victim authorized are excluded as adversaries ({exclusions})")
            for gsig, _a in grants:
                cand.assumptions.append(f"initial state: the victim authorized a delegate via {gsig}")
            params = {"ledger": L, "victim": victim, "relation": "no_decrease", "focus_functions": focus}
            if shape == "nested":
                params["outer_key"] = outer_tok
            if exclusions:
                params["exclude"] = exclusions
            cand.property = self._property(cand, kind="accounting", params=params, depth=cand.depth,
                                           setup=setup if not tier2 else [g for g in setup if g["caller"] != VICTIM])
            if tier2:
                failed = [a for a in cand.applicability if a["holds"] is False]
                if not failed:
                    cand.applicability_status = "applicable"
                    cand.applicability_reason = "tier 2 (arbitrary symbolic state)"
                    self.tier2.append(cand)
                continue
            self._add(cand)

    # ---- U3/U10: configuration integrity, widened --------------------------------------------------
    def _consumers_v3(self, v: str, f: FunctionFacts, keyed: bool) -> tuple[list[str], bool]:
        out = []
        for g in self.entries:
            if g is f or v not in (g.state_reads or []):
                continue
            if v in (g.conditions_read_vars or []) or g.payable or g.sends_eth or self._writes_ledger(g):
                out.append(_sig(g))
        self_gating = v in (f.conditions_read_vars or [])
        return out, self_gating

    def config_integrity(self, _v1: list[Candidate]) -> None:
        auth_vars = set(self.c.authority_variables())
        for f in self.entries:
            if not f.signature or not f.abi_supported or f.payable or f.guarded:
                continue
            written_cfg: list[tuple[str, list, dict, str]] = []  # (var, const keys, effect, value kind)
            for e in f.write_effects:
                if e["op"] != "assign":
                    continue
                sv = self.c.var(e["variable"])
                if sv is None or not sv.observable or sv.constant or sv.immutable or sv.name in auth_vars:
                    continue
                keys = [str(k) for k in (e.get("keys") or [])]
                if sv.is_mapping:
                    if len(keys) != len(sv.key_abis) or not all(
                            k.startswith("constant:") and re.fullmatch(r"-?\d+", k[9:]) and a.startswith(("uint", "int"))
                            for k, a in zip(keys, sv.key_abis)):
                        continue
                    keys = [k[9:] for k in keys]
                elif keys:
                    continue
                written_cfg.append((sv.name, keys, e, e.get("value") or ""))
            if not written_cfg:
                continue
            initializer_like = len({(v, tuple(k)) for v, k, _e, _val in written_cfg}) >= 2 or any(
                k for _v, k, _e, _val in written_cfg)
            targets, entries, ev, consumers, notes = [], [], [], {}, []
            for v, keys, e, val in written_cfg:
                from_input = val.startswith("param:") or val == "msg.sender" or (
                    val in ("expr", "other") and bool(f.params) and v not in (f.state_reads or []))
                no_input = val.startswith("env:") or (val.startswith("constant:") and val not in (
                    "constant:0", "constant:false"))
                if not from_input and not (no_input and initializer_like):
                    continue
                users, self_gating = self._consumers_v3(v, f, bool(keys))
                if not users and not (self_gating and val.startswith("param:")):
                    continue
                shown = v + "".join(f"[{k}]" for k in keys)
                if keys:
                    if not any(x["var"] == v and x["keys"] == keys for x in entries):
                        entries.append({"var": v, "keys": keys})
                elif v not in targets:
                    targets.append(v)
                consumers[shown] = users or [f"{_sig(f)} (its own guard: self-gating)"]
                if not from_input:
                    notes.append(f"{shown} is assigned {val} (no caller input) by an initializer-like function")
                ev.append({"kind": "write_effect", "function": _sig(f), "effect": e})
            if not targets and not entries:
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
            shown_all = targets + [x["var"] + "".join(f"[{k}]" for k in x["keys"]) for x in entries]
            v2_only = not entries and all(not n for n in notes) and all(
                not c.endswith("(its own guard: self-gating)") for us in consumers.values() for c in us)
            cand = Candidate(
                id=_cid("authorization_integrity", "config_integrity", sig), family="authorization_integrity",
                template="config_integrity", relation=None, status=PROPOSED,
                title=f"an unauthorized caller cannot change {shown_all} through {sig}",
                rationale=f"{sig} has no authorization predicate and assigns {shown_all}; they gate or feed other "
                          f"behaviour ({consumers})" + ("" if v2_only else " (rules v3 widening: " + "; ".join(
                              notes + (["constant-key mapping entries"] if entries else [])
                              + (["self-gating"] if any(c.endswith("self-gating)") for us in consumers.values()
                                                        for c in us) else [])) + ")"),
                functions=[sig], variables=sorted({*targets, *(x["var"] for x in entries)}))
            cand.applicability = [
                _cond("unguarded_entry", True, "no authorization predicate"),
                _cond("assigns_configuration", True, f"{shown_all}"),
                _cond("configuration_is_consumed", True, f"{consumers}"),
                _cond("initialisation_modelled", init_ok, init_detail),
            ]
            cand.evidence = ev + [{"kind": "consumers", "function": sig, "readers": consumers}]
            cand.depth = 1
            cand.assumptions = [ADVERSARY, UNAUTHORIZED,
                                "configuration read by other entry points (or by the writer's own guard) is set by "
                                "the deployer or an authorized account, not by arbitrary callers",
                                "measured around the LAST call (rules v3): earlier calls may set the contract up"]
            if setup:
                cand.assumptions.append("initial state: " + init_detail)
            params = {"variables": targets, "function": sig}
            if entries:
                params["entries"] = entries
            cand.property = self._property(cand, kind="access_control", params=params,
                                           target={"sequence": [sig]}, caller_unauthorized=True,
                                           deployer_caller=False, setup=setup,
                                           hyps=self._hyp_refs(cand.variables, [sig]))
            self._add(cand)

    # ---- false-alarm fix: single use requires the marker on every path -----------------------------
    def single_use_every_path(self, base: list[Candidate]) -> None:
        for cand in base:
            if cand.template != "single_use" or cand.status == REJECTED or not cand.functions:
                continue
            f = self._entry(cand.functions[0])
            uw = self._v3(f).get("unconditional_writes") if f is not None else None
            if uw is None:
                continue
            marker = cand.variables[0] if cand.variables else None
            if marker in uw:
                cand.applicability.append(_cond("marker_set_on_every_successful_call", True,
                                                f"{marker} is written on every successful path (rules v3)"))
                continue
            cand.applicability.append(_cond(
                "marker_set_on_every_successful_call", False,
                f"{marker} is written on some paths only: a successful call that does not set it may be repeated "
                "legitimately (rules v3)"))
            self._reject_in_place(cand)

    # ---- U4: overflow in expressions -------------------------------------------------------------
    def _operand_dsl(self, f: FunctionFacts, k: str, line: int | None) -> tuple[str | None, bool]:
        """(DSL with {L} = last step index and {P} = point before it, caller-controlled?)"""
        if k.startswith("param:"):
            idx = next((j for j, p in enumerate(f.params) if p.name == k[6:]), None)
            if idx is None or not f.params[idx].type.startswith("uint"):
                return None, False
            return f"s{{L}}.arg{idx}", True
        if k == "msg.value":
            return ("s{L}.value", True) if f.payable else (None, False)
        if k.startswith("storage:"):
            sv = self.c.var(k[8:])
            if sv is None or sv.is_mapping or not sv.observable or not (sv.value_abi or "").startswith("uint"):
                return None, False
            if any(e["variable"] == sv.name and (e.get("line") or 0) < (line or 0) for e in f.write_effects):
                return None, False  # written before the operation: the value at the start of the call differs
            return f"at{{P}}.{sv.name}", False
        if k.startswith("constant:") and k[9:].isdigit():
            return k[9:], False
        return None, False

    def no_overflow_expr(self, _base: list[Candidate]) -> None:
        mv = self._solc_minor()
        for f in self.entries:
            if not self._supported(f):
                continue
            seen = set()
            for a in self._v3(f).get("arith") or []:
                if a.get("checked") or not (a.get("type") or "").startswith("uint"):
                    continue
                sinks = set(a.get("sinks") or [])
                if not sinks & {"storage", "ether", "internal"}:
                    continue
                bits = _bits(a["type"]) or 256
                L, ctrlL = self._operand_dsl(f, a["left"], a.get("line"))
                R, ctrlR = self._operand_dsl(f, a["right"], a.get("line"))
                if L is None or R is None or not (ctrlL or ctrlR):
                    continue
                if L.isdigit() and R.isdigit():
                    continue
                # an update ``x += y`` of a stored scalar is v1's no_wraparound (not duplicated here)
                stored = [k[8:] for k in (a["left"], a["right"]) if k.startswith("storage:")]
                if any(e["variable"] in stored and e["op"] == "rmw" and e.get("operator") == a["op"]
                       and e.get("line") == a.get("line") for e in f.write_effects):
                    continue
                ident = (a["op"], L, R)
                if ident in seen:
                    continue
                seen.add(ident)
                sig = _sig(f)
                expr = a.get("expression") or f"{a['left']} {a['op']} {a['right']}"
                cand = Candidate(
                    id=_cid("arithmetic", "no_overflow_expr", f"{sig}:{a['op']}:{a['left']}:{a['right']}"),
                    family="arithmetic", template="no_overflow_expr", relation=None, status=PROPOSED,
                    title=f"{sig}: {a['left']} {a['op']} {a['right']} does not overflow uint{bits}",
                    rationale=f"{sig} computes {a['left']} {a['op']} {a['right']} without overflow checking (line "
                              f"{a.get('line')}: {expr}) and the result is {sorted(sinks)}; at least one operand is "
                              "a caller input",
                    functions=[sig], variables=[k[8:] for k in (a["left"], a["right"]) if k.startswith("storage:")])
                cand.applicability = [
                    _cond("wrapping_arithmetic", True,
                          f"solc {mv[0]}.{mv[1]} < 0.8" if mv and mv < (0, 8) else "inside an unchecked block"),
                    _cond("operands_observable", True, f"{a['left']}, {a['right']}"),
                    _cond("caller_controls_an_operand", True, "a parameter or msg.value"),
                    _cond("result_is_used", True, f"flows to {sorted(sinks)}"),
                ]
                cand.evidence = [{"kind": "arithmetic", "function": sig, "operation": a}]
                cand.depth = 1
                cand.assumptions = [ADVERSARY, ANY_CALLER,
                                    "measured at the LAST call; earlier calls (by any account, including the "
                                    "deployer) may set stored operands",
                                    "a stored operand is read as it is at the start of that call"]
                params = {"op": a["op"], "left": L, "right": R, "bits": bits, "function": sig,
                          "expression": expr[:200]}
                cand.property = self._property(cand, kind="function_contract", params=params,
                                               target={"sequence": [sig]}, caller_unauthorized=False,
                                               deployer_caller=True)
                self._add(cand)

    # ---- U5: supply consistency --------------------------------------------------------------------
    def _supply_vars(self, L: str) -> dict[str, int]:
        """Supply scalars of ledger ``L`` with their direction: +1 when they move with the ledger's total (a
        total supply), -1 when against it (a reservoir the ledger is paid from). Ambiguous variables are left out."""
        out: dict[str, int] = {}
        for v in self.c.state_vars:
            if v.is_mapping or not v.observable or v.constant or v.immutable or not (v.value_abi or "").startswith("uint"):
                continue
            signs = set()
            for f in self.c.functions:
                if f.is_constructor and any(e["variable"] == L and _credit_like(e) and (
                        e.get("value") == f"storage:{v.name}" or e.get("operand") == f"storage:{v.name}")
                                            for e in f.write_effects):
                    signs.add(1)
            for f in self.entries:
                sdir = {e.get("operator") for e in f.write_effects if e["variable"] == v.name and e["op"] == "rmw"}
                ldir = set()
                for e in f.write_effects:
                    if e["variable"] != L:
                        continue
                    if e["op"] == "rmw" and e.get("operator") in ("+", "-"):
                        ldir.add(e["operator"])
                if len(sdir) != 1 or len(ldir) != 1 or not sdir <= {"+", "-"}:
                    continue
                signs.add(1 if sdir == ldir else -1)
            if len(signs) == 1:
                out[v.name] = signs.pop()
        return out

    def supply_consistency(self, base: list[Candidate]) -> None:
        conserved = {c.functions[0] for c in base if c.template == "transfer_conservation" and c.functions}
        for v in self.c.state_vars:
            lk = self._balance_ledger(v.name)
            if lk is None or lk[1] != "single":
                continue
            L = v.name
            supplies = self._supply_vars(L)
            for f in self.entries:
                if not f.signature or not f.abi_supported:
                    continue
                own = [e for e in f.write_effects if e["variable"] == L]
                if not own:
                    continue
                S = next((s for s in sorted(supplies) if s in (f.state_writes or [])), None)
                if S is None and (not supplies or _sig(f) in conserved):
                    continue
                keys, ok = [], True
                for e in own:
                    ks = [str(k) for k in (e.get("keys") or [])]
                    d = self._key_dsl(f, ks[0], "address") if len(ks) == 1 else None
                    if d is None:
                        ok = False
                        break
                    if d not in keys:
                        keys.append(d)
                if not ok or not keys or len(keys) > 3:
                    continue
                sig = _sig(f)
                cand = Candidate(
                    id=_cid("asset_consistency", "supply_consistency", f"{sig}:{L}:{S}"),
                    family="asset_consistency", template="supply_consistency", relation=None, status=PROPOSED,
                    title=f"{sig} changes the total of {L} exactly as it changes {S or 'nothing (no supply update)'}",
                    rationale=f"{L} is a balance ledger with supply variable(s) {supplies} (+1: moves with the "
                              f"total, -1: a reservoir the ledger is paid from); {sig} writes {L}"
                              f"{keys} " + (f"and {S}" if S else "but no supply variable") +
                              ": every unit credited or debited must be matched by the supply",
                    functions=[sig], variables=[L] + ([S] if S else []))
                cand.applicability = [
                    _cond("supply_variable_identified", True, f"{supplies}"),
                    _cond("ledger_entries_resolved", True, f"{keys}"),
                ]
                cand.evidence = [{"kind": "write_effect", "function": sig, "effect": e} for e in own]
                cand.depth = 1
                cand.assumptions = [ADVERSARY, ANY_CALLER,
                                    "the entries observed are every entry of the ledger the call writes (aliases "
                                    "counted once)", "changes of 2**254 or more are wrap-arounds, left to the "
                                    "arithmetic templates", "measured around the LAST call"]
                params = {"ledger": L, "keys": keys, "supply": S, "sign": supplies.get(S, 1) if S else 1,
                          "function": sig}
                cand.property = self._property(cand, kind="accounting", params=params, target={"sequence": [sig]},
                                               caller_unauthorized=False, deployer_caller=True)
                self._add(cand)

    # ---- U6: a post-form bound holds everywhere ------------------------------------------------------
    def check_everywhere(self, _base: list[Candidate]) -> None:
        raised = {e["variable"] for f in self.entries for e in f.write_effects
                  if e["op"] == "rmw" and e.get("operator") == "+"} | {
            e["variable"] for f in self.entries for e in f.write_effects
            if e["op"] == "assign" and e.get("value") in ("expr", "other")}
        done = set()
        for f in self.entries:
            for g in f.guard_comparisons:
                C = g["variable"]
                if g.get("keys") or g["op"] not in (">=", ">") or g.get("other") != "expr":
                    continue
                cv = self.c.var(C)
                if cv is None or cv.is_mapping or not cv.observable or not (cv.value_abi or "").startswith("uint"):
                    continue
                text = g.get("expression") or ""
                for X in sorted(raised):
                    xv = self.c.var(X)
                    if X == C or xv is None or xv.is_mapping or not xv.observable or \
                            not (xv.value_abi or "").startswith("uint"):
                        continue
                    if not re.search(rf"\b{re.escape(X)}\s*(\+|\.add\s*\()", text):
                        continue
                    if (X, C) in done:
                        continue
                    done.add((X, C))
                    strict = g["op"] == ">"
                    others = [_sig(h) for h in self.entries if h is not f and X in (h.state_writes or [])]
                    if not others:
                        continue  # only the checking function raises X
                    rel = "<" if strict else "<="
                    cand = Candidate(
                        id=_cid("state_transition", "check_everywhere", f"{X}:{C}:{rel}"),
                        family="state_transition", template="check_everywhere", relation=None, status=PROPOSED,
                        title=f"{X} {rel} {C} holds after every call",
                        rationale=f"{_sig(f)} requires the UPDATED {X} to stay {rel} {C} ({text}); "
                                  f"{others} also change {X}, so the bound should hold whichever function is called",
                        functions=sorted(set(others)), variables=[X, C])
                    cand.applicability = [
                        _cond("post_form_bound", True, f"{text} (line {g.get('line')})"),
                        _cond("other_writers", True, f"{others}"),
                    ]
                    cand.evidence = [{"kind": "guard", "function": _sig(f), "guard": g}]
                    cand.depth = 1
                    cand.assumptions = [ADVERSARY, ANY_CALLER, f"the bound holds before the call ({X} {rel} {C})"]
                    params = {"lhs": X, "rhs": C, "strict": strict, "focus_functions": sorted(set(others))}
                    cand.property = self._property(cand, kind="state_invariant", params=params, caller_unauthorized=False,
                                                   deployer_caller=True, depth=1)
                    self._add(cand)

    # ---- U7: records keep their values ------------------------------------------------------------
    def record_integrity(self, _base: list[Candidate]) -> None:
        maps = self._cv3().get("struct_maps") or {}
        for R, info in sorted(maps.items()):
            sv = self.c.var(R)
            if sv is None or sv.slot is None or info.get("key_abis") != ["uint256"]:
                continue
            creators, writers = [], []
            for i, g in enumerate(self.entries):
                if not g.signature or not g.abi_supported:
                    continue
                own = [e for e in g.write_effects if e["variable"] == R]
                if not own:
                    continue
                writers.append(g)
                if g.guarded:
                    continue
                for e in own:
                    ks = [str(k) for k in (e.get("keys") or [])]
                    if len(ks) == 1 and ks[0].startswith("param:") and e["op"] == "assign":
                        kname = ks[0][6:]
                        prm = next((p for p in g.params if p.name == kname), None)
                        if prm is None or not prm.type.startswith("uint"):
                            continue
                        args = self._setup_args(g, {kname: RECORD_KEY})
                        if args is not None:
                            creators.append(((bool(g.external_calls), g.payable, len(g.params), i), g, args))
                        break
            if not creators:
                continue
            creators.sort(key=lambda x: x[0])
            _k, cg, cargs = creators[0]
            for w in writers:
                if w.guarded:
                    continue
                wsig = _sig(w)
                cand = Candidate(
                    id=_cid("asset_consistency", "record_integrity", f"{R}:{wsig}"),
                    family="asset_consistency", template="record_integrity",
                    relation="independent_account_isolation", status=PROPOSED,
                    title=f"another account's call to {wsig} does not change the victim's record {R}[{RECORD_KEY}]",
                    rationale=f"{R} maps ids to records; {_sig(cg)} lets an account create the record under an id of "
                              f"its choice; {wsig} writes {R} without an authorization predicate",
                    functions=[wsig], variables=[R])
                cand.applicability = [
                    _cond("records_created_under_chosen_id", True, f"{_sig(cg)} (key parameter)"),
                    _cond("writer_unguarded", True, f"{wsig}"),
                    _cond("record_member_observable", True,
                          f"first member {info['member']} ({info['abi']}) at the entry's base slot"),
                ]
                cand.evidence = [{"kind": "write_effect", "function": wsig, "effect": e}
                                 for e in w.write_effects if e["variable"] == R]
                cand.depth = 1
                cand.assumptions = [ADVERSARY, UNAUTHORIZED, f"the adversary is not the victim ({VICTIM})",
                                    f"initial state: {VICTIM} creates record {RECORD_KEY} through {_sig(cg)}",
                                    f"the record is observed through its first member {info['member']}"]
                params = {"records": R, "member": info["member"], "abi": info["abi"],
                          "size_bytes": info["size_bytes"], "key": RECORD_KEY, "victim": VICTIM,
                          "focus_functions": [wsig]}
                setup = [{"caller": VICTIM, "function": _sig(cg), "args": cargs,
                          "value": VICTIM_FUNDING if cg.payable else "0"}]
                cand.property = self._property(cand, kind="accounting", params=params,
                                               target={"functions": [wsig]}, depth=1, setup=setup)
                self._add(cand)

    # ---- U8: value counted once ------------------------------------------------------------------
    def value_counted_once(self, _base: list[Candidate]) -> None:
        from eth_abi import encode as abi_encode

        for F in self.entries:
            sd = self._v3(F).get("self_delegatecall") or []
            if not F.signature or not F.payable or not any(x.get("in_loop") for x in sd):
                continue
            ptypes = [p.type for p in F.params]
            if ptypes not in (["bytes[]"], ["bytes[]", "bool"]):
                continue
            for P in self.entries:
                if P is F or not P.signature or not P.payable or P.guarded:
                    continue
                e = next((x for x in P.write_effects if x["op"] == "rmw" and x.get("operator") == "+"
                          and x.get("operand") == "msg.value" and [str(k) for k in (x.get("keys") or [])] ==
                          ["msg.sender"]), None)
                if e is None:
                    continue
                lk = self._balance_ledger(e["variable"])
                if lk is None or lk[1] != "single":
                    continue
                pargs = self._setup_args(P, {})
                if pargs is None or any(isinstance(a, str) for a in pargs):
                    continue  # concrete payload: numbers and booleans only
                inner = bytes.fromhex(P.selector[2:]) + abi_encode([p.type for p in P.params], pargs)
                vals = [[inner, inner]] + ([True] if len(ptypes) == 2 else [])
                payload = F.selector[2:] + abi_encode(ptypes, vals).hex()
                L = e["variable"]
                sig = _sig(F)
                cand = Candidate(
                    id=_cid("asset_consistency", "value_counted_once", f"{sig}:{_sig(P)}:{L}"),
                    family="asset_consistency", template="value_counted_once", relation=None, status=PROPOSED,
                    title=f"{sig} with two {_sig(P)} calls credits {L}[caller] by at most the ether sent",
                    rationale=f"{sig} is payable and delegatecalls the contract itself in a loop "
                              f"({[x.get('line') for x in sd]}); {_sig(P)} credits {L}[msg.sender] by msg.value "
                              f"({e.get('expression')}); in a delegatecall msg.value is the outer call's value",
                    functions=[sig], variables=[L])
                cand.applicability = [
                    _cond("payable_self_delegatecall_loop", True, f"{sig}"),
                    _cond("credit_by_msg_value", True, f"{_sig(P)}: {e.get('expression')}"),
                ]
                cand.evidence = [{"kind": "self_delegatecall", "function": sig, "sites": sd},
                                 {"kind": "write_effect", "function": _sig(P), "effect": e}]
                cand.depth = 1
                cand.assumptions = [ADVERSARY, ANY_CALLER,
                                    f"the batch is [{_sig(P)}, {_sig(P)}] with typical arguments {pargs}"]
                params = {"ledger": L, "batch_function": sig, "inner_function": _sig(P), "payload": payload}
                cand.property = self._property(cand, kind="accounting", params=params,
                                               target={"sequence": [f"payload:{sig}:{payload}"]},
                                               caller_unauthorized=False, deployer_caller=True)
                self._add(cand)

    # ---- U9: ether paid to the authority is not taken by the caller -------------------------------
    def ether_to_authority(self, base: list[Candidate]) -> None:
        """Ether paid to a stored address the caller cannot set (an authority, or an address written only by the
        constructor or by guarded functions) is not taken by the caller."""
        addr = set(self._addr_scalars())
        fixed = {v for v in addr if all(f.guarded for f in self.c.functions
                                        if not f.is_constructor and v in (f.state_writes or []))}
        safe = (set(self.c.authority_variables()) & addr) | fixed
        payees = set()
        for f in self.c.functions:
            for ec in f.external_calls:
                if ec.sends_value and ec.destination_kind == "storage" and ec.destination in safe:
                    payees.add(ec.destination)
            payees |= set(self._v3(f).get("eth_payees") or []) & safe
        if not payees:
            return
        for cand in base:
            if cand.template != "ether_outflow_bounded" or cand.status == REJECTED or not cand.property:
                continue
            cand.property["params"] = dict(cand.property.get("params") or {}, authority_payees=sorted(payees))
            cand.assumptions.append(f"ether paid to the authority address(es) {sorted(payees)} is not taken by the "
                                    "caller (rules v3)")

    # ---- static tier: predictable randomness -----------------------------------------------------
    def static_randomness(self, _base: list[Candidate]) -> None:
        for f in self.c.functions:
            bt = self._v3(f).get("block_taint") or {}
            if not bt.get("sources"):
                continue
            sinks = [k for k in ("to_condition", "to_index", "to_payment") if bt.get(k)]
            if not sinks or not (bt.get("mixed") or "blockhash" in (bt.get("sources") or [])):
                continue  # a plain time or block-number check is not randomness
            if not (f.state_writes or f.sends_eth or f.external_calls):
                continue
            self.static.append({
                "tier": "static", "template": "predictable_randomness", "family": "randomness",
                "function": _sig(f) if f.signature or f.is_fallback or f.is_receive else f.name,
                "name": f.name, "sources": bt.get("sources"), "sinks": sinks, "lines": bt.get("lines"),
                "statement": f"block data {bt.get('sources')} reaches {', '.join(s[3:] for s in sinks)} in {f.name}: "
                             "a miner or a contract calling in the same block can predict or steer the outcome"})

    # ---- false-alarm fix: the adversary is not a stored address -------------------------------------
    def stored_address_assumptions(self, cands: list[Candidate]) -> None:
        addrs = self._addr_scalars()
        if not addrs:
            return
        for cand in cands:
            p = cand.property
            if not p or not (p.get("assumptions") or {}).get("caller_unauthorized"):
                continue
            if (p.get("assumptions") or {}).get("callers", "single") != "single":
                continue
            extra = list(p["assumptions"].get("extra") or [])
            for v in addrs:
                clause = f"caller != pre.{v}"
                if clause not in extra:
                    extra.append(clause)
            p["assumptions"] = dict(p["assumptions"], extra=extra)
            note = f"the adversary is none of the addresses stored in {addrs} at the start (rules v3)"
            if note not in cand.assumptions:
                cand.assumptions.append(note)


def infer_candidates(c, sdg: dict) -> list[Candidate]:
    """Deterministic: the same facts always yield the same candidates in the same order."""
    env_v3.register(c)
    return InferenceV3(c, sdg).run()
