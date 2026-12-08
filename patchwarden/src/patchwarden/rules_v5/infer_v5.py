"""Rules v5 inference: every v4 candidate first (unchanged), then the widened arithmetic candidates A1-A3.

A v5 candidate whose id a v4 candidate already has is dropped (the ids follow v1's and v3's schemes, so a v5
candidate never repeats a v4 check, including a check v4 rejected).

A1/A2  ``no_wraparound`` (v1's template, unchanged): a read-modify-write update ``x op= y`` (also ``x = x op y`` and
       an update through a local copy, also inside internal helpers) of an observable uint entry (a scalar,
       ``m[msg.sender]`` or ``m[<parameter>]``) keeps the entry monotone over the last call of a sequence; a
       wraparound reverses it. v1 required a caller-supplied parameter as the operand and skipped every function
       that sends ether or calls out.
       A1: any operand for ``+`` and ``-`` (``msg.value``, a constant, a stored value, a computed value: the
       template compares the entry before and after the call and never reads the operand), and a literal constant
       of at least 1 for ``*`` (a multiplier that may be 0 decreases the entry legitimately, so any other
       multiplier stays v1's: a parameter, with the assumption that it is at least 1).
       A2: functions that send ether or call out. In the model their callees are externally owned accounts or the
       neutral environment stub (rules v3), which never call back, so re-entrancy stays outside the model as in
       every other check; a call that reverts makes the run unsuccessful, which is never a violation. Functions
       that can self-destruct stay excluded.
       v1's other applicability conditions apply unchanged (the entry is updated once by the function; the
       arithmetic can wrap: solc < 0.8 or an ``unchecked`` block).
A3     ``no_overflow_expr`` (v3's template, extended to ``-``): ``a - b`` that can wrap, whose operands are caller
       inputs, msg.value, stored scalars (v4's resolution of a scalar assigned earlier in the same call) or
       constants, at least one of them a caller input, and whose result is stored, paid or passed to an internal
       call: a successful last call does not wrap it (``a >= b``). An update of a stored scalar on the same line is
       left to ``no_wraparound``, as v3 does for ``+`` and ``*``.

No contract, function or variable name and no label is used as evidence; every candidate records its applicability
conditions, as in v1-v4.
"""

from __future__ import annotations

from typing import Any

from patchwarden.analysis.facts import FunctionFacts
from patchwarden.discovery.infer import ADVERSARY, ANY_CALLER, PROPOSED, Candidate, _cid, _cond, _sig
from patchwarden.logging_utils import get_logger
from patchwarden.rules_v3 import env_v3
from patchwarden.rules_v3.infer_v3 import _bits
from patchwarden.rules_v4.infer_v4 import InferenceV4

log = get_logger("rules_v5")
NEW_IDS: dict[str, list[str]] = {}  # this process: contract name -> ids of the v5 candidates, in order
STASH: dict[str, dict] = {}  # this process: contract name -> {"new": [{id, rule, status}], "rule_errors": [...]}
_ORIG: dict[str, Any] = {}

_OP_WORD = {"+": "addition", "-": "subtraction", "*": "multiplication"}


def _operand_word(k: str) -> str:
    if k.startswith("param:"):
        return f"the caller-supplied parameter {k[6:]}"
    if k == "msg.value":
        return "the ether sent with the call (msg.value)"
    if k.startswith("constant:"):
        return f"the constant {k[9:]}"
    if k.startswith("storage:"):
        return f"the stored value {k[8:]}"
    if k == "expr":
        return "a computed value"
    return f"an operand of provenance {k or 'unknown'}"


class InferenceV5(InferenceV4):
    """v4 inference, then the v5 rules."""

    def run(self) -> list[Candidate]:
        from patchwarden.rules_v3 import infer_v3

        out = super().run()
        self.out = []
        self.v5_rule: dict[str, str] = {}
        for name, rule in (("A1_A2_no_wraparound_widened", self.no_wraparound_widened),
                           ("A3_no_overflow_expr_subtraction", self.no_underflow_expr)):
            try:
                rule(out)
            except Exception as exc:  # logged, never hidden; the v4 candidates stay valid
                self.rule_errors.append({"rule": name, "error": f"{type(exc).__name__}: {exc}"[:300]})
                log.warning("rules v5: rule %s failed on %s: %s", name, self.c.name, exc)
        seen = {c.id for c in out}
        new: list[Candidate] = []
        for cand in self.out:
            if cand.id not in seen:
                seen.add(cand.id)
                new.append(cand)
        NEW_IDS[self.c.name] = [c.id for c in new]
        STASH[self.c.name] = {"new": [{"id": c.id, "template": c.template, "rule": self.v5_rule.get(c.id),
                                       "status": c.status, "functions": list(c.functions)} for c in new],
                              "dropped_as_v4_duplicates": len(self.out) - len(new),
                              "rule_errors": [e for e in self.rule_errors if str(e.get("rule", "")).startswith("A")]}
        if self.c.name in infer_v3.STASH:  # v3 copied its rule errors before the v5 rules ran
            infer_v3.STASH[self.c.name]["rule_errors"] = list(self.rule_errors)
        return out + new

    def _v5(self, f: FunctionFacts) -> dict:
        return getattr(f, "v5", None) or {}

    # ---- A1/A2: no_wraparound with any operand, also in functions that send ether or call out ----------------
    def no_wraparound_widened(self, _base: list[Candidate]) -> None:
        for f in self.entries:
            if not self._supported(f) or f.selfdestruct:
                continue
            ext = bool(f.sends_eth or f.external_calls)
            seen: set = set()
            for e in f.write_effects:
                if e["op"] != "rmw" or e.get("operator") not in ("+", "-", "*"):
                    continue
                sv = self.c.var(e["variable"])
                if sv is None or not sv.observable or not (sv.value_abi or "").startswith("uint"):
                    continue
                how, key_param = self._entry_key(f, sv, e.get("keys") or [])
                if how is None:
                    continue
                operand = str(e.get("operand") or "")
                param_operand = operand.startswith("param:")
                mult = None
                if e["operator"] == "*":
                    if param_operand and any(x.name == operand[6:] and x.type.startswith("uint") for x in f.params):
                        mult = operand[6:]
                    elif not (operand.startswith("constant:") and operand[9:].isdigit() and int(operand[9:]) >= 1):
                        continue  # a multiplier that may be 0 (or is not known to be at least 1)
                rules = [r for r, on in (("A1", not param_operand), ("A2", ext)) if on]
                if not rules:
                    continue  # v1's own pattern: v1 proposed (or rejected) this check already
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
                sig = _sig(f)
                cand = Candidate(
                    id=_cid("arithmetic", "no_wraparound", f"{sig}:{entry}:{e['operator']}"),
                    family="arithmetic", template="no_wraparound", relation=None, status=PROPOSED,
                    title=f"{sig} does not wrap {entry} around ({_OP_WORD[e['operator']]})",
                    rationale=f"{sig} updates {entry} by '{e['operator']}' with {_operand_word(operand)}; integer "
                              f"arithmetic that wraps instead of reverting breaks the update's monotonicity "
                              f"(rules v5 {'+'.join(rules)})",
                    functions=[sig], variables=[sv.name])
                wrap_ok, wrap_detail = self._wrapping_arithmetic(e)
                cand.applicability = [
                    _cond("direct_balance_arithmetic", True,
                          f"{e['operator']}= on {entry} ({e.get('expression')}; via {e.get('via')}"
                          + (", through a local copy" if e.get("through_local") else "") + ")"),
                    _cond("operand_provenance", True,
                          f"operand from {operand or 'unknown'} ({_operand_word(operand)}); the template compares "
                          "the entry before and after the call and does not read the operand"
                          + ("; the multiplier is assumed to be at least 1" if mult else "")),
                    _cond("single_update_of_the_entry", not others,
                          "the entry is written more than once" if others else "one monotonic update"),
                    _cond("wrapping_arithmetic_possible", wrap_ok, wrap_detail),
                ]
                if ext:
                    cand.applicability.append(_cond(
                        "external_effects_modeled", True,
                        "the function sends ether or calls out; in the model the callee is an externally owned "
                        "account or the neutral environment stub, neither of which calls back"))
                cand.evidence = [{"kind": "write_effect", "function": sig, "effect": e}]
                cand.assumptions = [ADVERSARY, ANY_CALLER, wrap_detail,
                                    "no SafeMath/overflow guard mediates this update (direct arithmetic)",
                                    "measured around the LAST call of the sequence: earlier calls (to any "
                                    "function) may set up the state the last update needs"]
                if ext:
                    cand.assumptions.append("ether and calls the function sends reach externally owned accounts or "
                                            "the neutral environment stub (rules v3), which never call back: "
                                            "re-entrancy is outside the model")
                params = {"variable": sv.name, "keyed": how == "caller", "direction": direction,
                          "operator": e["operator"]}
                if how == "param":
                    params["key_param"] = key_param
                if mult:
                    params["min_operand_param"] = mult
                    cand.assumptions.append(f"the multiplier {mult} is at least 1 (a zero multiplier legitimately "
                                            "decreases the entry)")
                cand.depth = 2
                cand.property = self._property(cand, kind="function_contract", params=params,
                                               target={"sequence": [sig, sig]}, caller_unauthorized=False,
                                               deployer_caller=True)
                self.v5_rule[cand.id] = "+".join(rules)
                self._add(cand)

    # ---- A3: subtraction in expressions --------------------------------------------------------------------
    def no_underflow_expr(self, _base: list[Candidate]) -> None:
        mv = self._solc_minor()
        for f in self.entries:
            if not self._supported(f):
                continue
            seen = set()
            for a in self._v5(f).get("arith_sub") or []:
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
                # an update ``x -= y`` of a stored scalar is no_wraparound's (not duplicated here)
                stored = [k[8:] for k in (a["left"], a["right"]) if k.startswith("storage:")]
                if any(e["variable"] in stored and e["op"] == "rmw" and e.get("operator") == "-"
                       and e.get("line") == a.get("line") for e in f.write_effects):
                    continue
                ident = ("-", L, R)
                if ident in seen:
                    continue
                seen.add(ident)
                sig = _sig(f)
                expr = a.get("expression") or f"{a['left']} - {a['right']}"
                cand = Candidate(
                    id=_cid("arithmetic", "no_overflow_expr", f"{sig}:-:{a['left']}:{a['right']}"),
                    family="arithmetic", template="no_overflow_expr", relation=None, status=PROPOSED,
                    title=f"{sig}: {a['left']} - {a['right']} does not underflow uint{bits}",
                    rationale=f"{sig} computes {a['left']} - {a['right']} without underflow checking (line "
                              f"{a.get('line')}: {expr}) and the result is {sorted(sinks)}; at least one operand is "
                              "a caller input (rules v5 A3)",
                    functions=[sig], variables=stored)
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
                params = {"op": "-", "left": L, "right": R, "bits": bits, "function": sig,
                          "expression": expr[:200]}
                cand.property = self._property(cand, kind="function_contract", params=params,
                                               target={"sequence": [sig]}, caller_unauthorized=False,
                                               deployer_caller=True)
                self.v5_rule[cand.id] = "A3"
                self._add(cand)


def infer_candidates(c, sdg: dict) -> list[Candidate]:
    """Deterministic: the same facts always yield the same candidates in the same order."""
    env_v3.register(c)
    return InferenceV5(c, sdg).run()


# ------------------------------------------------------------------------------------------ the subtraction template
def _t_no_overflow_expr(self, p, reg, points, il) -> dict:
    """``op == "-"``: a successful last call does not wrap ``a - b`` (``a >= b``); any other operator: v4's
    builder (v3's ``+`` / ``*`` with v4's probes)."""
    if p.params.get("op") != "-":
        return _ORIG["builder"](self, p, reg, points, il)
    from patchwarden.errors import PropertyError
    from patchwarden.properties.dsl import DslContext, compile_expr
    from patchwarden.rules_v3 import templates_v3 as T

    lc = T._last_call(self, p, points)
    if lc is None:
        return T._unsupported("no_overflow_expr: the last call must be the measured function")
    last, before, after = lc
    bits = int(p.params.get("bits") or 256)
    ctx = DslContext(points, il, reg, max_point=after)
    try:
        a = compile_expr(p.params["left"].replace("{L}", str(last)).replace("{P}", str(before)), ctx)
        b = compile_expr(p.params["right"].replace("{L}", str(last)).replace("{P}", str(before)), ctx)
    except (KeyError, PropertyError) as exc:
        return T._unsupported(f"no_overflow_expr operands cannot be observed: {exc}")
    return {"assertion": f"!ok{last} || (uint256({a}) >= uint256({b}))",
            "default_covers": ["assumptions_satisfiable", "last_step_success"],
            "notes": [f"a successful {p.params.get('function')} does not wrap {p.params.get('expression')} "
                      f"(uint{bits} subtraction: the left operand is at least the right one)"]}


def install() -> None:
    from patchwarden.properties.templates import TemplateCompiler

    if _ORIG:
        return
    _ORIG["builder"] = TemplateCompiler.__dict__.get("_t_no_overflow_expr")  # v4's builder
    TemplateCompiler._t_no_overflow_expr = _t_no_overflow_expr


def uninstall() -> None:
    from patchwarden.properties.templates import TemplateCompiler

    if not _ORIG:
        return
    TemplateCompiler._t_no_overflow_expr = _ORIG.pop("builder")
    NEW_IDS.clear()
    STASH.clear()
