"""Deterministic, evidence-grounded property inference (Phase 2).

Every candidate is derived from Slither facts and the Semantic Dependency Graph only — no
vulnerability labels, no names-as-evidence, no LLM. A candidate records:

* ``applicability``: each condition the inference rule requires, evaluated with details. A
  candidate whose conditions fail is kept with status ``rejected_not_applicable`` and the reason,
  so near-misses are visible (e.g. a toggle is not idempotent by construction);
* ``evidence``: the SDG edges / write effects / guards / authorization predicates it relies on;
* ``assumptions``: the adversary and environment assumptions the property is checked under;
* ``property``: an ``patchwarden.property/1`` spec the Phase 1.1 Halmos pipeline checks unchanged.

Families
  authorization_integrity  authority variables cannot be changed by unauthorized callers
  asset_consistency        bounded ether outflow; ledger credited by exactly msg.value;
                           account isolation (relational); equivalent credit operations (relational)
  single_use               a function that sets a boolean marker succeeds at most once per key
  state_transition         per-step allowed transitions; terminal states are absorbing
  idempotency              repeating an assignment-only operation changes nothing (relational)

Relations are never assumed to apply universally: each rule states its applicability conditions,
and every generated property is an *inferred hypothesis* (origin ``inferred_from_code``,
validation ``unreviewed``) until explicit validation evidence is attached.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

from patchwarden.analysis.facts import ContractFacts, FunctionFacts
from patchwarden.analysis.hypotheses import derive
from patchwarden.analysis.sdg import edges_of, fn_id

CANDIDATE_SCHEMA = "patchwarden.candidate/1"
FAMILY_ORDER = ["authorization_integrity", "asset_consistency", "single_use", "state_transition", "idempotency"]
PROPOSED = "proposed"  # applicability_status "applicable"
def synthesize_value(abi: str):
    """A typical concrete value for a constructor parameter type (Phase 3, task 5); None if the
    type is not synthesized. Addresses are the deployer (the usual owner/admin argument)."""
    import re as _re

    if abi.endswith("[]") and abi.count("[") == 1:
        e = synthesize_value(abi[:-2])
        return None if e is None or isinstance(e, list) or abi[:-2] in ("string", "bytes") else [e]
    if abi == "address":
        return "@deployer"
    if abi == "bool":
        return False
    m = _re.fullmatch(r"u?int(\d*)", abi)
    if m:
        bits = int(m.group(1) or "256")
        return 18 if bits == 8 else 1000 if bits <= 32 else 10 ** 18
    if _re.fullmatch(r"bytes([1-9]|[12][0-9]|3[0-2])", abi):
        return "0x01"
    if abi == "string":
        return "patchwarden"
    return None


UNRESOLVED = "unresolved"  # rule fired, but code evidence neither confirms nor refutes applicability
REJECTED = "rejected_not_applicable"
CHECKABLE = (PROPOSED, UNRESOLVED)
DELEGATE = "@user2"
VICTIM = "@user1"
VICTIM_FUNDING = "1 ether"


@dataclass
class Candidate:
    id: str
    family: str
    template: str
    relation: str | None
    title: str
    status: str
    rationale: str
    applicability: list[dict] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)  # entry points the property is about
    variables: list[str] = field(default_factory=list)  # state the property observes
    security_relevant: bool = True
    depth: int = 1
    property: dict | None = None
    rejection_reason: str | None = None
    applicability_status: str = "applicable"  # applicable | unresolved | rejected
    applicability_reason: str | None = None
    schema: str = CANDIDATE_SCHEMA

    def as_dict(self) -> dict:
        return asdict(self)


def _cond(name: str, holds, detail: str) -> dict:
    """holds: True / False / None (unresolved: the code evidence cannot decide the condition)."""
    return {"condition": name, "holds": None if holds is None else bool(holds), "detail": detail}


def _sig(f: FunctionFacts) -> str:
    if f.is_fallback:
        return "fallback"
    if f.is_receive:
        return "receive"
    return f.signature


def _cid(family: str, template: str, key: str) -> str:
    short = hashlib.sha256(key.encode()).hexdigest()[:8]
    return f"{family}.{template}.{short}"


ADVERSARY = ("EOA adversary: externally owned accounts only, no adversary contract code; each "
             "transaction is mined in its own block on the pinned environment schedule")
UNAUTHORIZED = "the adversary is not authorized by any authorization predicate of the contract in the pre-state"
ANY_CALLER = "the caller is unrestricted (functional relation): any account, including the deployer"


class Inference:
    def __init__(self, c: ContractFacts, sdg: dict):
        self.c = c
        self.sdg = sdg
        self.vars = sdg["summaries"]["variables"]
        self.funcs = sdg["summaries"]["functions"]
        self.entries = [f for f in c.mutating_entry_points() if f.signature or f.is_fallback or f.is_receive]
        self.hyp_ids = derive(c)
        self.out: list[Candidate] = []

    # ---- helpers ------------------------------------------------------------------------
    def _supported(self, f: FunctionFacts) -> bool:
        return f.abi_supported or f.is_fallback or f.is_receive

    def _hyp_refs(self, variables: list[str], functions: list[str]) -> list[str]:
        out = []
        for h in self.hyp_ids:
            if set(h.variables) & set(variables) or set(h.functions) & set(functions):
                out.append(h.id)
        return out

    def _constructor_args(self) -> tuple[list | None, str | None]:
        """Typed defaults for a constructor's parameters (Phase 3). Returns (tokens, note); tokens is
        None when a parameter type cannot be synthesized (the property then stays unsupported)."""
        params = self.c.constructor_params
        if not params:
            return [], None
        toks, shown = [], []
        for prm in params:
            tok = synthesize_value(prm.type)
            if tok is None:
                return None, f"constructor parameter {prm.name} of type {prm.type} cannot be synthesized"
            toks.append(tok)
            shown.append(f"{prm.name}={tok}")
        return toks, ("deployment: constructor arguments synthesized from their types (" + ", ".join(shown)
                      + "); a typical configuration, not the production one")

    def _property(self, cand: Candidate, *, kind: str, params: dict, target: dict | None = None,
                  caller_unauthorized: bool = True, callers: str = "single", depth: int | None = None,
                  setup: list[dict] | None = None, deployer_caller: bool = False, hyps: list[str] | None = None) -> dict:
        spec: dict[str, Any] = {
            "schema": "patchwarden.property/1", "id": cand.id, "title": cand.title, "kind": kind,
            "template": cand.template, "target": {"contract": self.c.name, **(target or {})}, "params": params,
            "assumptions": {"attacker_model": "eoa", "caller_unauthorized": caller_unauthorized,
                            "authorization_from_analysis": True, "callers": callers,
                            "caller_may_be_deployer": deployer_caller},
            "bounds": {"loop": 3, **({"sequence_depth": depth} if depth and not (target or {}).get("sequence")
                                     else {})},
            "non_vacuity": [{"id": "last_step_success", "kind": "last_step_success", "required": False},
                            {"id": "sequence_executable", "kind": "sequence_executable", "required": False}],
            "evidence": {"source": "static_analysis", "requirement_basis": "inferred_from_code",
                         "justification": "Inferred from code (not an independently established requirement): "
                                          + cand.rationale,
                         "derived_from_hypotheses": hyps or [],
                         "details": {"candidate_id": cand.id, "family": cand.family, "relation": cand.relation,
                                     "applicability": cand.applicability, "evidence": cand.evidence}},
        }
        if setup:
            spec["initial_state"] = {"setup_calls": setup}
        toks, note = self._constructor_args()
        if toks:
            spec["deployment"] = {"constructor_args": toks}
        if note and note not in cand.assumptions:
            cand.assumptions.append(note)
        return spec

    def _add(self, cand: Candidate) -> None:
        failed = [a for a in cand.applicability if a["holds"] is False]
        open_ = [a for a in cand.applicability if a["holds"] is None]
        if failed:
            cand.status, cand.applicability_status = REJECTED, "rejected"
            cand.rejection_reason = "; ".join(f"{a['condition']}: {a['detail']}" for a in failed)
            cand.applicability_reason = cand.rejection_reason
            cand.property = None
        elif open_:
            cand.status, cand.applicability_status = UNRESOLVED, "unresolved"
            cand.applicability_reason = "unresolved: " + "; ".join(f"{a['condition']}: {a['detail']}" for a in open_)
        else:
            cand.applicability_status = "applicable"
            cand.applicability_reason = "all applicability conditions hold: " + ", ".join(
                a["condition"] for a in cand.applicability)
        self.out.append(cand)

    def _grant_function(self, mapping: str, style: str):
        """An entry point by which an account authorizes another (``mapping[msg.sender] = x`` for
        operators, ``mapping[msg.sender][x] = y`` for allowances) and setup arguments that make
        DELEGATE authorized for at least the victim's funding."""
        for f in self.entries:
            for e in f.write_effects:
                if e["variable"] != mapping or e["op"] != "assign":
                    continue
                names = [p.name for p in f.params]
                if style == "operator" and e["keys"] == ["msg.sender"] and (e.get("value") or "").startswith("param:"):
                    who = e["value"][6:]
                    if names == [who]:
                        return f, [DELEGATE]
                if style == "allowance" and len(e["keys"]) == 2 and e["keys"][0] == "msg.sender" \
                        and e["keys"][1].startswith("param:") and (e.get("value") or "").startswith("param:"):
                    spender, amount = e["keys"][1][6:], e["value"][6:]
                    if sorted(names) == sorted([spender, amount]):
                        return f, [DELEGATE if n == spender else VICTIM_FUNDING for n in names]
        return None, []

    def _credit_effect(self, f: FunctionFacts, ledger: str | None = None) -> dict | None:
        for e in f.write_effects:
            if (e["op"] == "rmw" and e.get("operator") == "+" and e["keys"] == ["msg.sender"]
                    and (ledger is None or e["variable"] == ledger)):
                return e
        return None

    def _ledgers(self) -> list[str]:
        out = []
        for v in self.c.state_vars:
            if v.is_mapping and v.key_abis == ["address"] and (v.value_abi or "").startswith("uint") and v.observable:
                out.append(v.name)
        return out

    def _funding_function(self, ledger: str) -> FunctionFacts | None:
        """A parameter-less payable entry point crediting ledger[msg.sender] by msg.value (used to give
        the victim account a balance in the initial state)."""
        for f in self.entries:
            e = self._credit_effect(f, ledger)
            if f.payable and not f.params and e and e.get("operand") == "msg.value":
                return f
        return None

    def _depth_for(self, functions: list[FunctionFacts]) -> int:
        return 2 if any(self.funcs.get(fn_id(f), {}).get("needs_prior_transaction") for f in functions) else 1

    def _authorization_polarity(self, v: str) -> tuple[bool, str]:
        """A per-caller mapping guarded only by "entry must be unset" (``require(!m[msg.sender])``)
        is a one-time marker, not an authorization list: the caller is *expected* to set it."""
        sv = self.c.var(v)
        if sv is None or not sv.is_mapping:
            return True, "scalar authority variable"
        guards = [g for f in self.entries for g in f.guard_comparisons
                  if g["variable"] == v and g["keys"] == ["msg.sender"]]
        positive = [g for g in guards if (g["op"] == "==" and g["other"] == "constant:true")
                    or (g["op"] == "!=" and g["other"] in ("constant:false", "constant:0"))
                    or (g["op"] in (">", ">=") and g["other"].startswith("constant:"))]
        if guards and not positive:
            return False, (f"every guard on {v}[msg.sender] requires the entry to be unset/false "
                           f"({sorted({g['op'] + ' ' + g['other'] for g in guards})}): a one-time marker, "
                           "not an authorization list")
        return True, ("guard requires the entry to be set" if positive else
                      "no guard comparison found (predicate from a condition or modifier definition)")

    # ---- family 1: authorization integrity ---------------------------------------------------
    def authorization(self) -> None:
        for v in self.c.authority_variables():
            sv = self.c.var(v)
            preds = [p for p in self.c.authority_predicates() if p.variable == v]
            vs = self.vars.get(v, {})
            writers = [f for f in self.entries if v in f.state_writes]
            cand = Candidate(
                id=_cid("authorization_integrity", "authority_integrity", v), family="authorization_integrity",
                template="authority_integrity", relation=None, status=PROPOSED,
                title=f"{v} cannot be changed by an unauthorized caller",
                rationale=f"{v} is read by authorization predicate(s) "
                          f"{sorted({p.expression or p.kind for p in preds})}, so it controls who may act; "
                          f"writers: {[fn_id(f)[3:] for f in writers] or 'constructor only'}",
                functions=[_sig(f) for f in writers], variables=[v])
            polarity_ok, polarity_detail = self._authorization_polarity(v)
            cand.applicability = [
                _cond("read_by_authorization_predicate", bool(preds), f"{len(preds)} predicate(s)"),
                _cond("observable_storage", sv is not None and sv.observable,
                      "slot and value type known" if sv is not None and sv.observable else "not observable"),
                _cond("authorization_polarity", polarity_ok, polarity_detail),
            ]
            cand.evidence = (
                [{"kind": "auth_predicate", "predicate": p.kind, "principal": p.principal, "variable": p.variable,
                  "via": p.via, "expression": p.expression, "lines": p.lines} for p in preds]
                + [{"kind": "sdg_edge", "edge": e} for f in writers for e in edges_of(self.sdg, "writes", fn_id(f),
                                                                                      f"var:{v}")]
                + [{"kind": "sdg_edge", "edge": e} for f in writers for e in edges_of(self.sdg, "enables",
                                                                                      dst=fn_id(f))])
            cand.depth = self._depth_for(writers)
            cand.assumptions = [ADVERSARY, UNAUTHORIZED,
                                f"sequences of up to {cand.depth} transaction(s) from the deployed state"]
            cand.property = self._property(cand, kind="access_control", params={"variable": v}, depth=cand.depth,
                                           hyps=self._hyp_refs([v], [_sig(f) for f in writers]))
            self._add(cand)

    # ---- family 2: asset / balance consistency ---------------------------------------------
    def assets(self) -> None:
        senders = [f for f in self.entries if f.sends_eth]
        ledgers = self._ledgers()
        credited = {L: [f for f in self.entries if f.payable and self._credit_effect(f, L)] for L in ledgers}
        main_ledger = next((L for L in ledgers if credited[L]), None)
        # (a) bounded ether outflow
        if senders:
            funding = self._funding_function(main_ledger) if main_ledger else None
            cand = Candidate(
                id=_cid("asset_consistency", "ether_outflow_bounded", main_ledger or "-"), family="asset_consistency",
                template="ether_outflow_bounded", relation=None, status=PROPOSED,
                title="an unauthorized caller cannot withdraw more ether than its ledger entitlement",
                rationale=f"entry point(s) {[_sig(f) for f in senders]} send ether"
                          + (f"; per-account ledger {main_ledger} is credited by msg.value" if main_ledger else
                             "; no per-account ledger found (entitlement 0)"),
                functions=[_sig(f) for f in senders], variables=[main_ledger] if main_ledger else [])
            cand.applicability = [_cond("sends_ether", True, f"{len(senders)} sending entry point(s)")]
            cand.evidence = [{"kind": "sdg_edge", "edge": e} for f in senders
                             for e in edges_of(self.sdg, "interacts", fn_id(f)) if e.get("sends_value")]
            if main_ledger:
                cand.evidence += [{"kind": "write_effect", "function": _sig(f), "effect": self._credit_effect(f, main_ledger)}
                                  for f in credited[main_ledger]]
            setup = [{"caller": VICTIM, "function": _sig(funding), "value": VICTIM_FUNDING}] if funding else []
            cand.depth = self._depth_for(senders)
            cand.assumptions = [ADVERSARY, UNAUTHORIZED]
            if setup:
                cand.assumptions.append(f"initial state: another account ({VICTIM}) deposited {VICTIM_FUNDING} via "
                                        f"{_sig(funding)}")
            cand.property = self._property(cand, kind="accounting", params={"ledger": main_ledger} if main_ledger else {},
                                           depth=cand.depth, setup=setup,
                                           hyps=self._hyp_refs([main_ledger] if main_ledger else [],
                                                               [_sig(f) for f in senders]))
            self._add(cand)
        for L in ledgers:
            # (b) ledger credited by exactly msg.value (functional)
            for f in credited[L]:
                eff = self._credit_effect(f, L)
                cand = Candidate(
                    id=_cid("asset_consistency", "ledger_credit", f"{L}:{_sig(f)}"), family="asset_consistency",
                    template="ledger_credit", relation=None, status=PROPOSED, security_relevant=False,
                    title=f"{_sig(f)} credits exactly msg.value to {L}[msg.sender]",
                    rationale=f"{_sig(f)} is payable and updates {L}[msg.sender] with '+' "
                              f"(operand {eff.get('operand')})", functions=[_sig(f)], variables=[L])
                cand.applicability = [
                    _cond("payable_credit_of_caller_entry", True, f"{L}[msg.sender] += ..."),
                    _cond("credit_operand_is_msg_value", eff.get("operand") == "msg.value",
                          f"operand is {eff.get('operand')!r}"),
                    _cond("no_ether_sent", not f.sends_eth, "function also sends ether" if f.sends_eth else "none"),
                ]
                cand.evidence = [{"kind": "write_effect", "function": _sig(f), "effect": eff}]
                cand.assumptions = [ADVERSARY, ANY_CALLER]
                cand.property = self._property(cand, kind="accounting", params={"ledger": L},
                                               target={"sequence": [_sig(f)]}, caller_unauthorized=False,
                                               deployer_caller=True)
                self._add(cand)
            # (c) account isolation (relational)
            decreases = [(f, e) for f in self.entries for e in f.write_effects
                         if e["variable"] == L and e["op"] in ("rmw", "delete") and e.get("operator") in ("-", None)]
            if decreases:
                funding = self._funding_function(L)
                cross = [(f, e) for f, e in decreases if e["keys"] and e["keys"][0] != "msg.sender"]
                exclusions, auth_ev, grants, unresolved_keys, unauthorized = [], [], [], [], []
                for f, e in cross:
                    key = e["keys"][0]
                    if not key.startswith("param:"):
                        unresolved_keys.append(f"{_sig(f)} debits {L}[{key}]")
                        continue
                    found = False
                    for g in f.guard_comparisons:
                        # authorization granted BY the debited account: M[account][msg.sender] (allowance)
                        # or M[account] == msg.sender (operator). Guards keyed by msg.sender are grants by
                        # the caller and do not authorize anything on the account's behalf.
                        if g["keys"] == [key, "msg.sender"] and g["op"] in (">=", ">"):
                            ex, style = f"pre.{g['variable']}[victim][caller] == 0", "allowance"
                        elif g["keys"] == [key] and g["op"] == "==" and g["other"] == "msg.sender":
                            ex, style = f"pre.{g['variable']}[victim] != caller", "operator"
                        else:
                            continue
                        found = True
                        if ex not in exclusions:
                            exclusions.append(ex)
                            auth_ev.append({"kind": "guard", "function": _sig(f), "guard": g,
                                            "authorization": style})
                            gf, args = self._grant_function(g["variable"], style)
                            if gf is not None:
                                grants.append({"caller": VICTIM, "function": _sig(gf), "args": args, "value": "0"})
                    if not found:
                        unauthorized.append(_sig(f))
                cand = Candidate(
                    id=_cid("asset_consistency", "account_isolation", L), family="asset_consistency",
                    template="account_isolation", relation="independent_account_isolation", status=PROPOSED,
                    title=f"transactions by other accounts never decrease {L}[{VICTIM}]",
                    rationale=f"{L} is a per-account ledger decreased by "
                              f"{sorted({_sig(f) for f, _ in decreases})}"
                              + (f"; key(s) {sorted({e['keys'][0] for _, e in cross})} are not msg.sender"
                                 if cross else "; every decrease is keyed by msg.sender")
                              + (f"; cross-account decreases authorized by the debited account are excluded "
                                 f"({exclusions})" if exclusions else "")
                              + (f"; unauthorized cross-account decrease(s) in {sorted(set(unauthorized))}"
                                 if unauthorized else ""),
                    functions=sorted({_sig(f) for f, _ in decreases}), variables=[L])
                cand.applicability = [
                    _cond("ledger_decreased_somewhere", True, f"{len(decreases)} decrease effect(s)"),
                    _cond("victim_can_be_funded", funding is not None,
                          f"via {_sig(funding)}" if funding else "no parameter-less payable credit function to fund "
                                                                  "a second account in the initial state"),
                    _cond("cross_account_keys_resolved", None if unresolved_keys else True,
                          f"debited account is computed, not a parameter: {unresolved_keys}" if unresolved_keys else
                          "every cross-account decrease is keyed by a parameter"),
                ]
                cand.evidence = [{"kind": "write_effect", "function": _sig(f), "effect": e} for f, e in decreases] \
                    + auth_ev
                cand.depth = self._depth_for([f for f, _ in decreases])
                cand.assumptions = [ADVERSARY, UNAUTHORIZED, f"the adversary is not {VICTIM}",
                                    f"initial state: {VICTIM} deposited {VICTIM_FUNDING}"
                                    + (f" via {_sig(funding)}" if funding else "")]
                if exclusions:
                    cand.assumptions.append(f"accounts {VICTIM} authorized are excluded as adversaries ({exclusions})")
                for gr in grants:
                    cand.assumptions.append(f"initial state: {VICTIM} authorized {DELEGATE} via {gr['function']} "
                                            "(an authorized delegate exists and may act)")
                setup = ([{"caller": VICTIM, "function": _sig(funding), "value": VICTIM_FUNDING}] if funding else []) \
                    + grants
                params = {"ledger": L, "victim": VICTIM, "relation": "no_decrease"}
                if exclusions:
                    params["exclude"] = exclusions
                cand.property = self._property(cand, kind="accounting", params=params, depth=cand.depth, setup=setup)
                self._add(cand)
            # (d) equivalent credit operations (relational)
            cr = credited[L]
            for i in range(len(cr)):
                for j in range(i + 1, len(cr)):
                    f, g = cr[i], cr[j]
                    cand = Candidate(
                        id=_cid("asset_consistency", "equivalent_operations", f"{L}:{_sig(f)}:{_sig(g)}"),
                        family="asset_consistency", template="equivalent_operations",
                        relation="equivalent_operation_behaviour", status=PROPOSED, security_relevant=False,
                        title=f"{_sig(f)} and {_sig(g)} credit {L}[msg.sender] identically",
                        rationale=f"both {_sig(f)} and {_sig(g)} are payable credit operations on {L}[msg.sender]",
                        functions=[_sig(f), _sig(g)], variables=[L])
                    cand.applicability = [
                        _cond("both_credit_same_ledger_of_caller", True, f"{L}[msg.sender] += ... in both"),
                        _cond("same_parameter_types", [p.type for p in f.params] == [p.type for p in g.params],
                              f"{[p.type for p in f.params]} vs {[p.type for p in g.params]}"),
                        _cond("no_ether_sent", not (f.sends_eth or g.sends_eth), "pure credit operations"),
                    ]
                    cand.evidence = [{"kind": "write_effect", "function": _sig(x), "effect": self._credit_effect(x, L)}
                                     for x in (f, g)]
                    cand.assumptions = [ADVERSARY, ANY_CALLER, "two distinct accounts with equal starting balances "
                                                               "send the same value"]
                    cand.property = self._property(cand, kind="accounting", params={"ledger": L},
                                                   target={"sequence": [_sig(f), _sig(g)]}, caller_unauthorized=False,
                                                   callers="per_step", deployer_caller=True)
                    self._add(cand)

    # ---- family 3: single-use operations ----------------------------------------------------
    def single_use(self) -> None:
        for f in self.entries:
            for e in f.write_effects:
                sv = self.c.var(e["variable"])
                if sv is None or e["op"] != "assign":
                    continue
                key = e["keys"][0] if e["keys"] else None
                per_key = key in ("msg.sender",) or (key or "").startswith("param:")
                if not (per_key or not e["keys"]):
                    continue
                is_bool = (sv.value_abi == "bool")
                marker_like = (e.get("value") or "").startswith(("env:", "constant:"))
                if not is_bool and not (key == "msg.sender" and marker_like):
                    continue  # near-misses: per-caller markers holding a block value or constant
                guarded = [g for g in f.guard_comparisons if g["variable"] == sv.name]
                cand = Candidate(
                    id=_cid("single_use", "single_use", f"{_sig(f)}:{sv.name}"), family="single_use",
                    template="single_use", relation=None, status=PROPOSED,
                    title=f"{_sig(f)} succeeds at most once per "
                          + ("caller" if key == "msg.sender" else (key[6:] if key else "contract")),
                    rationale=f"{_sig(f)} sets marker {sv.name}{'[' + key + ']' if key else ''} := {e.get('value')}"
                              + (f"; it checks the marker in a guard ({guarded[0]['expression']})" if guarded else
                                 "; the marker is not checked by the function itself"),
                    functions=[_sig(f)], variables=[sv.name])
                writes_back = any(x["variable"] == sv.name and x is not e for x in f.write_effects)
                checks = [(ff, g) for ff in self.entries for g in ff.guard_comparisons if g["variable"] == sv.name]
                unset = [(ff, g) for ff, g in checks if (g["op"] == "==" and g["other"] in ("constant:false", "constant:0"))
                         or (g["op"] == "!=" and g["other"] == "constant:true")]
                if unset:
                    intent = (True, "a guard requires the marker to be unset (a 'not yet done' check) in "
                                    + str(sorted({_sig(ff) for ff, _ in unset})))
                elif checks:
                    intent = (None, "the marker is only required to be set elsewhere (a precondition), never checked "
                                    "as 'not yet done': repeating the call may be intended")
                else:
                    intent = (None, "the marker is never checked by any guard: the code does not show that repeating "
                                    "the call is forbidden (legitimately repeated operations look the same)")
                cand.applicability = [
                    _cond("boolean_marker", is_bool, f"value type {sv.value_abi}"),
                    _cond("marker_set_to_true", e.get("value") == "constant:true", f"assigned {e.get('value')}"),
                    _cond("marker_not_reset_by_same_function", not writes_back,
                          "the function writes the marker more than once" if writes_back else "single write"),
                    _cond("single_use_intent_evidenced", *intent),
                ]
                cand.evidence = [{"kind": "write_effect", "function": _sig(f), "effect": e}] + [
                    {"kind": "guard", "function": _sig(f), "guard": g} for g in guarded] + [
                    {"kind": "sdg_edge", "edge": x} for x in edges_of(self.sdg, "enables", fn_id(f), fn_id(f))]
                same = [key[6:]] if key and key.startswith("param:") else []
                cand.depth = 2
                cand.assumptions = [ADVERSARY, ANY_CALLER, "the same caller calls twice"
                                    + (f" with the same {same[0]}" if same else "")]
                cand.property = self._property(cand, kind="state_transition", params={"same_args": same},
                                               target={"sequence": [_sig(f), _sig(f)]}, caller_unauthorized=False,
                                               deployer_caller=True)
                self._add(cand)

    # ---- family 4: state-transition correctness -------------------------------------------
    def state_machines(self) -> None:
        for sv in self.c.state_vars:
            if sv.is_mapping or not sv.observable or sv.constant or not (sv.value_abi or "").startswith("uint"):
                continue
            guards = [(f, g) for f in self.entries for g in f.guard_comparisons
                      if g["variable"] == sv.name and not g["keys"] and g["op"] == "=="
                      and g["other"].startswith("constant:")]
            writes = [(f, e) for f in self.entries for e in f.write_effects
                      if e["variable"] == sv.name and not e["keys"]]
            if not guards or not writes:
                continue
            const_writes = [(f, e) for f, e in writes if e["op"] == "assign" and (e.get("value") or "").startswith("constant:")]
            nonconst = [(f, e) for f, e in writes if (f, e) not in const_writes]
            ctor_init = next((int(e["value"].split(":", 1)[1]) for f in self.c.functions if f.is_constructor
                              for e in f.write_effects if e["variable"] == sv.name and e["op"] == "assign"
                              and (e.get("value") or "").startswith("constant:")), 0)
            guarded_tr, unguarded = set(), []
            for f, e in const_writes:
                w = int(e["value"].split(":", 1)[1])
                gs = [int(g["other"].split(":", 1)[1]) for ff, g in guards if ff is f]
                if gs:
                    guarded_tr.update((g, w) for g in gs)
                else:
                    unguarded.append((f, w))
            required = {int(g["other"].split(":", 1)[1]) for _, g in guards}
            written = {int(e["value"].split(":", 1)[1]) for _, e in const_writes}
            values = sorted(written | required | {ctor_init})
            # Phase 2.1: a writer that assigns the initial value is a workflow restart; its edges are
            # valid transitions, and states it can restart from are not terminal.
            restart_from: dict[int, list[str]] = {}
            for f, e in const_writes:
                if int(e["value"].split(":", 1)[1]) != ctor_init:
                    continue
                gs = [int(g["other"].split(":", 1)[1]) for ff, g in guards if ff is f]
                for x in (gs or values):
                    if x != ctor_init:
                        restart_from.setdefault(x, []).append(_sig(f))
            restart_edges = {(x, ctor_init) for x in restart_from}
            restarters = {fn for v in restart_from.values() for fn in v}
            unguarded = [(f, w) for f, w in unguarded if not (w == ctor_init and _sig(f) in restarters)]
            linear = bool(guarded_tr) and all(w == g + 1 for g, w in guarded_tr - restart_edges)
            ordered = bool(sv.enum_values) and len(sv.enum_values) >= 3
            allowed = set(guarded_tr) | restart_edges
            generalised = []
            if linear and ordered:
                for f, w in unguarded:
                    if w - 1 >= 0:
                        allowed.add((w - 1, w))
                        generalised.append(f"{_sig(f)}: {w - 1}->{w} (predecessor in declaration order)")
            names = sv.enum_values
            fmt = (lambda x: f"{x}({names[x]})" if names and x < len(names) else str(x))
            base_app = [
                _cond("guarded_transition_exists", bool(guarded_tr),
                      f"{sorted(guarded_tr)}" if guarded_tr else "no function both guards and assigns the variable"),
                _cond("only_constant_assignments", not nonconst,
                      "assigned from inputs/expressions by " + str(sorted({_sig(f) for f, _ in nonconst}))
                      if nonconst else "every assignment is a constant"),
            ]
            ev = ([{"kind": "guard", "function": _sig(f), "guard": g} for f, g in guards]
                  + [{"kind": "write_effect", "function": _sig(f), "effect": e} for f, e in writes]
                  + ([{"kind": "enum", "variable": sv.name, "members": names}] if names else []))
            fns = sorted({_sig(f) for f, _ in writes})
            # (a) per-step allowed transitions
            cand = Candidate(
                id=_cid("state_transition", "step_transitions", sv.name), family="state_transition",
                template="step_transitions", relation=None, status=PROPOSED,
                title=f"{sv.name} only changes along {sorted(fmt(a) + '->' + fmt(b) for a, b in allowed)}",
                rationale=f"guarded transitions {sorted(guarded_tr)} observed"
                          + (f"; workflow restart edge(s) {sorted(restart_edges)} by {sorted(restarters)} are valid "
                             "transitions" if restart_edges else "")
                          + (f"; linear progression generalised to unguarded writer(s): {generalised}" if generalised
                             else (f"; unguarded writer(s) {[_sig(f) for f, _ in unguarded]} are hypothesised "
                                   "not to be valid transitions" if unguarded else "")),
                functions=fns, variables=[sv.name], depth=2)
            cand.applicability = list(base_app)
            cand.evidence = ev
            cand.assumptions = [ADVERSARY, UNAUTHORIZED, f"initial value {fmt(ctor_init)}",
                                "sequences of up to 2 transactions from the deployed state"]
            cand.property = self._property(cand, kind="state_transition",
                                           params={"variable": sv.name, "allowed": sorted([list(t) for t in allowed])},
                                           depth=2)
            self._add(cand)
            # (b) terminal states are absorbing
            looks_terminal = sorted(written - required - {ctor_init})
            terminal = [t for t in looks_terminal if t not in restart_from]
            cand = Candidate(
                id=_cid("state_transition", "terminal_absorbing", sv.name), family="state_transition",
                template="terminal_absorbing", relation=None, status=PROPOSED,
                title=f"once {sv.name} reaches {[fmt(t) for t in terminal]} it never changes",
                rationale=f"value(s) {[fmt(t) for t in terminal]} are assigned but no guard requires them, so no "
                          "function is meant to run from them",
                functions=fns, variables=[sv.name], depth=2)
            cand.applicability = base_app + [
                _cond("terminal_values_exist", bool(looks_terminal),
                      f"{looks_terminal}" if looks_terminal else "every assigned value is required by some guard"),
                _cond("no_valid_restart_from_terminal", bool(terminal) or not looks_terminal,
                      "valid workflow restart: " + "; ".join(f"{fmt(t)} -> {fmt(ctor_init)} via {restart_from[t]}"
                                                             for t in looks_terminal if t in restart_from)
                      if looks_terminal and not terminal else
                      (f"restartable value(s) {[fmt(t) for t in looks_terminal if t in restart_from]} excluded"
                       if restart_from else "no restart path"))]
            cand.evidence = ev
            cand.assumptions = [ADVERSARY, UNAUTHORIZED, "sequences of up to 2 transactions from the deployed state"]
            cand.property = self._property(cand, kind="state_transition",
                                           params={"variable": sv.name, "terminal": terminal}, depth=2)
            self._add(cand)

    # ---- family 5: idempotency (relational) ---------------------------------------------------
    def idempotency(self) -> None:
        for f in self.entries:
            if not f.write_effects or not f.signature:
                continue
            assigned, excluded = [], []
            for e in f.write_effects:
                sv = self.c.var(e["variable"])
                val = e.get("value") or ""
                ok_value = e["op"] == "assign" and (val.startswith("param:") or val.startswith("constant:")
                                                     or val == "msg.sender")
                key = e["keys"][0] if e["keys"] else None
                ok_key = key is None or key == "msg.sender" or key.startswith("param:")
                if ok_value and ok_key and sv is not None and sv.observable and len(e["keys"]) <= 1:
                    path = sv.name if key is None else f"{sv.name}[{'caller' if key == 'msg.sender' else 's0.' + key[6:]}]"
                    if path not in assigned:
                        assigned.append(path)
                else:
                    why = {"toggle": "x = !x flips the value on every call", "rmw": f"read-modify-write "
                           f"({e.get('operator')} {e.get('operand')}) accumulates on every call",
                           "delete": "delete"}.get(e["op"], f"assigned {val or 'a computed value'}")
                    excluded.append(f"{e['variable']}: {why}")
            dynamic = any(p.type in ("bytes", "string") for p in f.params)
            cand = Candidate(
                id=_cid("idempotency", "idempotent", _sig(f)), family="idempotency", template="idempotent",
                relation="idempotency", status=PROPOSED, security_relevant=False,
                title=f"repeating {_sig(f)} with the same inputs changes nothing",
                rationale=f"{_sig(f)} assigns {assigned or 'nothing observable'} from its inputs/constants"
                          + (f"; excluded from the relation: {excluded}" if excluded else ""),
                functions=[_sig(f)], variables=sorted({a.split('[')[0] for a in assigned}))
            cand.applicability = [
                _cond("assigns_from_inputs", bool(assigned),
                      f"{assigned}" if assigned else "no observable assignment from inputs/constants; "
                                                     + ("; ".join(excluded) or "no writes")),
                _cond("no_external_effects", not (f.sends_eth or f.external_calls),
                      "sends ether / calls out" if (f.sends_eth or f.external_calls) else "none"),
                _cond("fixed_size_arguments", not dynamic, "dynamic-size argument" if dynamic else "ok"),
            ]
            cand.evidence = [{"kind": "write_effect", "function": _sig(f), "effect": e} for e in f.write_effects]
            cand.assumptions = [ADVERSARY, ANY_CALLER, "the same caller repeats the call with identical inputs"]
            cand.property = self._property(cand, kind="function_contract", params={"observe": assigned},
                                           target={"sequence": [_sig(f), _sig(f)]}, caller_unauthorized=False,
                                           deployer_caller=True)
            self._add(cand)

    def _solc_minor(self) -> tuple[int, int] | None:
        import re as _re

        v = self.c.solc_version or ""
        m = _re.search(r"(\d+)\.(\d+)", v)
        return (int(m.group(1)), int(m.group(2))) if m else None

    def _wrapping_arithmetic(self, effect: dict | None = None):
        """(holds, detail): can this update wrap instead of reverting? (Phase 3.1: decided per update)

        * solc < 0.8: yes, integer arithmetic wraps;
        * solc >= 0.8: only inside an ``unchecked { }`` block (Slither scope), else the operation reverts
          on overflow/underflow and the template is not applicable;
        * unknown compiler version: undecided."""
        mv = self._solc_minor()
        if mv is None:
            return None, "compiler version unknown: cannot establish whether arithmetic wraps"
        if mv < (0, 8):
            return True, f"solc {mv[0]}.{mv[1]} < 0.8: unchecked integer arithmetic wraps on overflow/underflow"
        if effect is not None and effect.get("unchecked") is True:
            return True, f"solc {mv[0]}.{mv[1]} >= 0.8 but the update is inside an unchecked block: it wraps"
        if effect is not None and effect.get("unchecked") is False:
            return False, (f"solc {mv[0]}.{mv[1]} >= 0.8 and the update is checked: an overflow/underflow reverts "
                           "instead of wrapping")
        return None, (f"solc {mv[0]}.{mv[1]} >= 0.8: checked unless inside an unchecked block, which was not "
                      "determined; applicability undecided")

    def _entry_key(self, f, sv, keys: list) -> tuple[str | None, str | None]:
        """How a mapping entry is addressed: ("caller", None) for m[msg.sender], ("param", name) for
        m[<parameter of the entry function>] (possibly through internal helpers), else (None, why)."""
        if not keys:
            return ("scalar", None) if not sv.is_mapping else (None, "mapping written without a resolved key")
        if not sv.is_mapping or len(keys) != 1 or len(sv.key_abis) != 1:
            return None, "nested or multi-key entry"
        k = str(keys[0])
        if k == "msg.sender":
            return "caller", None
        if k.startswith("param:"):
            name = k[6:]
            prm = next((x for x in f.params if x.name == name), None)
            if prm is None:
                return None, f"key {k} is not a parameter of {_sig(f)}"
            if prm.type != sv.key_abis[0]:
                return None, f"key parameter {name} ({prm.type}) does not match the key type {sv.key_abis[0]}"
            return "param", name
        return None, f"key {k} is neither the caller nor a parameter"

    def _mono_effects(self, f):
        """Read-modify-write effects that should move an observable uint entry monotonically: ``+=``/``-=``
        with a caller-supplied amount, and ``*=`` with a caller-supplied multiplier (Phase 3.1). The entry
        may be a scalar, ``m[msg.sender]`` or ``m[<parameter>]``, including updates made inside internal
        helpers whose parameters are bound to the entry function's arguments. Updates through a local copy
        of the entry (``b = m[k]; m[k] = b - v``) count as read-modify-write. SafeMath-style updates are
        library calls, not read-modify-write, and are not matched."""
        out = []
        for e in f.write_effects:
            if e["op"] != "rmw" or e.get("operator") not in ("+", "-", "*"):
                continue
            sv = self.c.var(e["variable"])
            if sv is None or not sv.observable or not (sv.value_abi or "").startswith("uint"):
                continue
            how, _why = self._entry_key(f, sv, e.get("keys") or [])
            if how is None:
                continue
            if not str(e.get("operand") or "").startswith("param:"):
                continue
            if e["operator"] == "*" and not any(x.name == str(e["operand"])[6:] and x.type.startswith("uint")
                                                for x in f.params):
                continue
            out.append((e, how, _why))
        return out

    def arithmetic(self) -> None:
        for f in self.entries:
            if not self._supported(f) or f.sends_eth or f.external_calls:
                continue
            seen: set = set()
            for e, how, key_param in self._mono_effects(f):
                sv = self.c.var(e["variable"])
                ident = (sv.name, tuple(e.get("keys") or []), e["operator"])
                if ident in seen:
                    continue
                seen.add(ident)
                others = [x for x in f.write_effects if x is not e and x["variable"] == e["variable"]
                          and (x.get("keys") or []) == (e.get("keys") or [])
                          and not (x.get("op") == e.get("op") and x.get("operator") == e.get("operator")
                                   and x.get("line") == e.get("line"))]
                direction = "decrease" if e["operator"] == "-" else "increase"
                entry = (f"{sv.name}[msg.sender]" if how == "caller" else f"{sv.name}[{key_param}]" if how == "param"
                         else sv.name)
                op_word = {"+": "addition", "-": "subtraction", "*": "multiplication"}[e["operator"]]
                cand = Candidate(
                    id=_cid("arithmetic", "no_wraparound", f"{_sig(f)}:{entry}:{e['operator']}"),
                    family="arithmetic", template="no_wraparound", relation=None, status=PROPOSED,
                    title=f"{_sig(f)} does not wrap {entry} around ({op_word})",
                    rationale=f"{_sig(f)} updates {entry} by '{e['operator']}' with a caller-supplied operand "
                              f"({e.get('operand')}); integer arithmetic that wraps instead of reverting breaks "
                              f"the update's monotonicity",
                    functions=[_sig(f)], variables=[sv.name])
                wrap_ok, wrap_detail = self._wrapping_arithmetic(e)
                cand.applicability = [
                    _cond("direct_balance_arithmetic", True,
                          f"{e['operator']}= on {entry} ({e.get('expression')}; via {e.get('via')}"
                          + (", through a local copy" if e.get("through_local") else "") + ")"),
                    _cond("operand_is_caller_controlled", True, f"operand from {e.get('operand')}"),
                    _cond("single_update_of_the_entry", not others,
                          "the entry is written more than once" if others else "one monotonic update"),
                    _cond("wrapping_arithmetic_possible", wrap_ok, wrap_detail),
                ]
                cand.evidence = [{"kind": "write_effect", "function": _sig(f), "effect": e}]
                cand.assumptions = [ADVERSARY, ANY_CALLER, wrap_detail,
                                    "no SafeMath/overflow guard mediates this update (direct arithmetic)",
                                    "measured around the LAST call of the sequence: earlier calls (to any "
                                    "function) may set up the state the last update needs"]
                params = {"variable": sv.name, "keyed": how == "caller", "direction": direction,
                          "operator": e["operator"]}
                if how == "param":
                    params["key_param"] = key_param
                if e["operator"] == "*":
                    params["min_operand_param"] = str(e["operand"])[6:]
                    cand.assumptions.append(f"the multiplier {params['min_operand_param']} is at least 1 (a zero "
                                            "multiplier legitimately decreases the entry)")
                cand.depth = 2
                cand.property = self._property(cand, kind="function_contract", params=params,
                                               target={"sequence": [_sig(f), _sig(f)]}, caller_unauthorized=False,
                                               deployer_caller=True)
                self._add(cand)

    def conservation(self) -> None:
        for f in self.entries:
            if not self._supported(f) or f.sends_eth or f.external_calls:
                continue
            debit = credit = None
            for e in f.write_effects:
                if e["op"] != "rmw" or e.get("operator") not in ("+", "-"):
                    continue
                sv = self.c.var(e["variable"])
                if sv is None or not sv.observable or not sv.is_mapping or sv.key_abis != ["address"]                         or not (sv.value_abi or "").startswith("uint"):
                    continue
                keys = e.get("keys") or []
                if e["operator"] == "-" and keys == ["msg.sender"]:
                    debit = e
                elif e["operator"] == "+" and len(keys) == 1 and str(keys[0]).startswith("param:"):
                    credit = e
            if not (debit and credit and debit["variable"] == credit["variable"]):
                continue
            recipient = credit["keys"][0][6:]
            if recipient not in [prm.name for prm in f.params]:
                continue
            sv = self.c.var(debit["variable"])
            cand = Candidate(
                id=_cid("asset_consistency", "transfer_conservation", f"{_sig(f)}:{sv.name}"),
                family="asset_consistency", template="transfer_conservation", relation="conserves_total",
                status=PROPOSED,
                title=f"{_sig(f)} conserves the total of {sv.name} across sender and recipient",
                rationale=f"{_sig(f)} debits {sv.name}[msg.sender] and credits {sv.name}[{recipient}]; a correct "
                          "transfer moves value without creating or destroying it",
                functions=[_sig(f)], variables=[sv.name])
            cand.applicability = [
                _cond("single_balance_mapping", True, f"{sv.name}: address -> {sv.value_abi}"),
                _cond("debits_sender_credits_recipient", True,
                      f"-{sv.name}[msg.sender] ({debit.get('expression')}); +{sv.name}[{recipient}]"),
                _cond("recipient_is_a_parameter", True, f"recipient key is parameter {recipient}"),
            ]
            cand.evidence = [{"kind": "write_effect", "function": _sig(f), "effect": debit},
                             {"kind": "write_effect", "function": _sig(f), "effect": credit}]
            cand.assumptions = [ADVERSARY, ANY_CALLER, f"the recipient {recipient} is a different account from the caller",
                                "value conservation is a functional requirement of a transfer (direct arithmetic; "
                                "a wrapping or mismatched update breaks it)"]
            cand.property = self._property(cand, kind="accounting",
                                           params={"ledger": sv.name, "recipient_param": recipient},
                                           target={"sequence": [_sig(f)]}, caller_unauthorized=False,
                                           deployer_caller=True)
            self._add(cand)

    def run(self) -> list[Candidate]:
        self.authorization()
        self.assets()
        self.arithmetic()
        self.conservation()
        self.single_use()
        self.state_machines()
        self.idempotency()
        seen: set[str] = set()
        uniq = []
        for cand in self.out:
            if cand.id not in seen:
                seen.add(cand.id)
                uniq.append(cand)
        return uniq


def infer_candidates(c: ContractFacts, sdg: dict) -> list[Candidate]:
    """Deterministic: the same facts always yield the same candidates in the same order."""
    return Inference(c, sdg).run()
