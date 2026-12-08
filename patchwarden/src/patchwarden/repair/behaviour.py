"""Behaviour-preservation probes (Phase 4.1, Task 4): conservative, differential and concrete.

Function liveness (the ``functionality`` stage: every function that could return successfully before still can,
for SOME caller, in the bounded symbolic model) is not behavioural preservation: a patch can keep every function
alive and still block the owner, reject valid arguments, or change what a legitimate call does. This module runs
concrete probes with the patch-validation harness (:mod:`patchwarden.repair.patch_replay`) on the ORIGINAL and on the
PATCHED contract, from the same deployment and setup, and compares them. Obligations:

``authorized_calls``   every public/external state-changing function with elementary parameters, called once by the
                       deployer (the deployment's privileged account) with benign arguments (addresses = the
                       deployer itself, numbers = 1, true, empty bytes): a call that succeeded on the original must
                       still succeed;
``parameter_ranges``   the same calls with boundary values (0 and the type's maximum/minimum; false): values the
                       original accepted should still be accepted;
``state_updates``      for probes that succeed on both sides: equal storage words of the original's state variables
                       (value slots, and mapping entries keyed by the probe principals), and equal property
                       observations for the witness variants;
``asset_consistency``  equal ETH balances (target, deployer, witness principals) and balance-like mapping entries;
``witness_variants``   the violated property's own call sequence with the caller replaced by each principal (the
                       deployer, the witness's callers and address arguments) and numeric inputs at boundary values,
                       judged ON THE ORIGINAL by the property, assumption by assumption: a variant that is out of
                       the property's scope ONLY because its caller is an authorized principal (a false assumption
                       that mentions the caller, e.g. ``!(owner == caller)`` or ``caller != account``, with every
                       argument assumption true) must behave identically on the patched contract; a variant that
                       violates the property is expected to change (that is the fix); a variant excluded only by
                       the adversary model (``caller != DEPLOYER``: the deployer is trusted, not authorized), by an
                       argument assumption, or by the environment, and a variant inside the property's scope that
                       satisfies it, are reported, not judged (the property is usually weaker than the intended
                       requirement, e.g. it constrains ``owner`` but not ``pendingOwner``).

Verdicts are conservative. FAIL only when a check the PATCH introduced (:func:`patch_replay.attribute_revert`) blocks a
benign authorized call that succeeded on the original. Every other difference is UNKNOWN (``difference``): the intended
behaviour is not specified, so a difference may be the fix. An obligation that cannot be checked is UNKNOWN with
``unsupported: true``. Stage: FAIL if an obligation fails; UNKNOWN if an obligation found an unjudged difference; PASS
if every checked obligation passed (unsupported ones are listed); SKIPPED if nothing could be checked. A PASS is
evidence on a few concrete probes, NOT functional equivalence (Phase 5).
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from patchwarden.repair import patch_replay as PR

BEHAVIOUR_SCHEMA = "patchwarden.behaviour_preservation/1"
OBLIGATIONS = ["authorized_calls", "parameter_ranges", "state_updates", "asset_consistency", "witness_variants"]
_BALANCE_LIKE = re.compile(r"balance|deposit|credit|share|stake|fund|owed|claim", re.I)
GRANTEE = "0x00000000000000000000000000000000000a11ce"  # a fresh account the deployer grants a role/authority to
_ORIGINAL_CACHE: dict[str, dict] = {}


@dataclass
class ProbeMeta:
    name: str
    kind: str  # authorized_call | parameter_range | witness_variant
    function: str | None
    description: str
    functions: list[str] = field(default_factory=list)  # per call/step function signature
    assumption_kinds: list[str] = field(default_factory=list)  # witness variants: env | adversary_model | caller | argument


def assumption_kinds(plan) -> list[str]:
    """Kind of each assumption, in the harness order (environment first, then the property's): ``env``;
    ``adversary_model`` (``<caller> != DEPLOYER``: the deployer is excluded as a trusted party, not as an authorized
    one); ``caller`` (mentions a caller: an authorization or protected-principal exclusion, e.g. the caller is not
    the owner / not the account); ``argument`` (anything else)."""
    callers = list(plan.caller_locals)
    out = ["env"] * len(plan.env_assumptions_sol)
    for a in plan.assumptions_sol:
        t = " ".join(a.split()).strip()
        while t.startswith("(") and t.endswith(")") and t.count("(") == t.count(")"):
            t = t[1:-1].strip()
        if any(re.fullmatch(rf"{re.escape(c)}\s*!=\s*DEPLOYER|DEPLOYER\s*!=\s*{re.escape(c)}", t) for c in callers):
            out.append("adversary_model")
        elif any(re.search(rf"\b{re.escape(c)}\b", a) for c in callers):
            out.append("caller")
        else:
            out.append("argument")
    return out


def variant_scope(ev: dict, kinds: list[str]) -> str:
    """Classify a witness variant on the ORIGINAL: ``violating``, ``in_scope_permitted``, ``authorized`` (out of
    scope only through caller assumptions: must be preserved), ``adversary_model_excluded``, ``argument_excluded``,
    ``invalid_environment`` or ``unknown`` (per-assumption values missing)."""
    if ev.get("assumptions_hold") is True:
        return "violating" if ev.get("property_holds") is False else "in_scope_permitted"
    vals = [ev.get(f"assume.{j}") for j in range(len(kinds))]
    if not kinds or any(v is None for v in vals):
        return "unknown"
    false = [k for k, v in zip(kinds, vals) if v is False]
    if "env" in false:
        return "invalid_environment"
    if "argument" in false:
        return "argument_excluded"
    if "caller" in false:
        return "authorized"
    return "adversary_model_excluded"


# ------------------------------------------------------------------------------------------ values
def _bits(abi: str, prefix: str) -> int:
    rest = abi[len(prefix):]
    return int(rest) if rest else 256


def benign_value(abi: str, deployer_hex: str):
    if abi == "address":
        return deployer_hex
    if abi == "bool":
        return True
    if re.fullmatch(r"u?int\d*", abi):
        return 1
    m = re.fullmatch(r"bytes(\d+)", abi)
    if m:
        return "0x" + "00" * (int(m.group(1)) - 1) + "01"
    if abi in ("bytes", "string"):
        return "0x"
    return None


def boundary_values(abi: str) -> list:
    if re.fullmatch(r"uint\d*", abi):
        return [0, 2 ** _bits(abi, "uint") - 1]
    if re.fullmatch(r"int\d*", abi):
        b = _bits(abi, "int")
        return [0, -(2 ** (b - 1)), 2 ** (b - 1) - 1]
    if abi == "bool":
        return [False]
    return []


def _elementary(abi: str) -> bool:
    return benign_value(abi, "0x0") is not None


def _calldata(selector: str, types: list[str], values: list) -> str:
    from patchwarden.properties.harness import literal

    args = ", ".join(literal(t, v) for t, v in zip(types, values))
    return f"abi.encodeWithSelector(bytes4({selector}){', ' + args if args else ''})"


def _sol_addr(hexaddr: str) -> str:
    return f"address(uint160({int(hexaddr, 16)}))"


# ------------------------------------------------------------------------------------------ probes
def principals(witness: dict) -> list[tuple[str, str]]:
    """(name, hex address) of the accounts probes act as / observe: the deployer, the witness callers and the
    witness's EOA address arguments."""
    dep = (witness.get("deployment") or {}).get("deployer_addr")
    out: list[tuple[str, str]] = []
    seen: set[int] = set()

    def add(name, h):
        try:
            v = int(h, 16)
        except (TypeError, ValueError):
            return
        if v and v not in seen:
            seen.add(v)
            out.append((name, "0x" + f"{v:040x}"))
    add("deployer", dep)
    for i, st in enumerate(witness.get("steps") or []):
        add(f"caller{i}", st.get("caller"))
        for a in st.get("args") or []:
            if a.get("abi_type") == "address" and isinstance(a.get("value"), str):
                add(f"{a.get('local') or a.get('name')}", a.get("value"))
    return out


def build_probes(contract, plan, witness: dict, *, max_functions: int = 24, max_ranges: int = 24,
                 max_variants: int = 10) -> tuple[list[PR.ReplayCase], list[ProbeMeta], list[str]]:
    """(cases, metadata, unsupported notes) for the probes of the ORIGINAL contract's interface."""
    from patchwarden.properties.harness import input_leaves

    prs = principals(witness)
    dep = prs[0][1] if prs and prs[0][0] == "deployer" else None
    cases: list[PR.ReplayCase] = []
    meta: list[ProbeMeta] = []
    unsupported: list[str] = []
    if dep is None:
        unsupported.append("the witness records no deployer address: no authorized-call probes")
    fns = [f for f in contract.functions if f.signature and f.visibility in ("public", "external")
           and not f.is_constructor and not f.is_fallback and not f.is_receive and not f.is_view]
    if dep is not None:
        n_auth = n_rng = 0
        for f in fns:
            types = [p.type for p in f.params]
            if not all(_elementary(t) for t in types) or not f.selector:
                unsupported.append(f"{f.signature}: parameter types {types} are not supported by the probes")
                continue
            if n_auth >= max_functions:
                unsupported.append(f"{f.signature}: probe limit ({max_functions} functions) reached")
                continue
            base = [benign_value(t, dep) for t in types]
            n_auth += 1
            name = f"auth{n_auth}"
            cases.append(PR.ReplayCase(name=name, leaves={}, calls=[PR.RawCall("DEPLOYER", _calldata(f.selector, types, base))]))
            meta.append(ProbeMeta(name, "authorized_call", f.signature, f"deployer calls {f.signature} with benign "
                                  f"arguments {base}", [f.signature]))
            for j, t in enumerate(types):
                for b in boundary_values(t):
                    if n_rng >= max_ranges:
                        break
                    vals = list(base)
                    vals[j] = b
                    n_rng += 1
                    nm = f"range{n_rng}"
                    cases.append(PR.ReplayCase(name=nm, leaves={},
                                               calls=[PR.RawCall("DEPLOYER", _calldata(f.selector, types, vals))]))
                    meta.append(ProbeMeta(nm, "parameter_range", f.signature, f"deployer calls {f.signature} with "
                                          f"{f.params[j].name or 'arg' + str(j)} = {b}", [f.signature]))
        # authorized hand-offs: the deployer calls f(..., GRANTEE, ...) where f writes a variable that guards g
        # (an equality or mapping authorization check on msg.sender), then GRANTEE calls g: e.g. proposeOwner(X)
        # then acceptOwnership() by X, or addMinter(X) then mint(...) by X
        n_hand = 0
        for g in fns:
            auth_vars = {a.variable for a in (g.authorization or []) if a.principal == "msg.sender"}
            gtypes = [p.type for p in g.params]
            if not auth_vars or not all(_elementary(t) for t in gtypes) or not g.selector:
                continue
            for f in fns:
                ftypes = [p.type for p in f.params]
                if f is g or not (auth_vars & set(f.state_writes or [])) or "address" not in ftypes or \
                        not all(_elementary(t) for t in ftypes) or not f.selector or n_hand >= 6:
                    continue
                fv = [GRANTEE if t == "address" else benign_value(t, dep) for t in ftypes]
                gv = [benign_value(t, GRANTEE) for t in gtypes]
                n_hand += 1
                nm = f"handoff{n_hand}"
                cases.append(PR.ReplayCase(name=nm, leaves={}, calls=[
                    PR.RawCall("DEPLOYER", _calldata(f.selector, ftypes, fv)),
                    PR.RawCall(_sol_addr(GRANTEE), _calldata(g.selector, gtypes, gv))]))
                meta.append(ProbeMeta(nm, "authorized_call", g.signature, f"deployer calls {f.signature} with "
                                      f"{fv}, then that account calls {g.signature}", [f.signature, g.signature]))
        if not fns:
            unsupported.append("the contract has no public state-changing function to probe")
    # witness variants: the property's own sequence, judged by the property on the original
    leaves = dict(witness.get("leaves") or {})
    try:
        lv = {lf.name: lf.abi for lf in input_leaves(plan)}
    except Exception as exc:  # unsupported plan inputs
        lv = None
        unsupported.append(f"witness variants: plan inputs unsupported ({str(exc)[:120]})")
    if lv is not None and leaves:
        callers = list(plan.caller_locals)
        steps_fns = [st.function.signature if st.function else None for st in plan.steps]
        variants: list[tuple[str, dict]] = []
        for pname, ph in prs:
            v = dict(leaves)
            for c in callers:
                v[c] = ph
            variants.append((f"caller = {pname}", v))
        for leaf, abi in lv.items():
            if leaf in callers or not re.fullmatch(r"u?int\d*", abi) or leaf not in leaves:
                continue
            for b in [0, 1, *boundary_values(abi)[1:]]:
                v = dict(variants[0][1]) if variants else dict(leaves)
                v[leaf] = b
                variants.append((f"caller = {prs[0][0] if prs else 'witness'}, {leaf} = {b}", v))
        seen = set()
        k = 0
        kinds = assumption_kinds(plan)
        for desc, v in variants:
            key = json.dumps(v, sort_keys=True, default=str)
            if key in seen or v == leaves:
                continue
            seen.add(key)
            if k >= max_variants:
                unsupported.append(f"witness variants: limit ({max_variants}) reached")
                break
            k += 1
            nm = f"variant{k}"
            cases.append(PR.ReplayCase(name=nm, leaves=v))
            meta.append(ProbeMeta(nm, "witness_variant", None, f"witness sequence with {desc}", steps_fns, kinds))
    return cases, meta, unsupported


def snapshot_spec(contract, prs: list[tuple[str, str]]) -> tuple[PR.SnapshotSpec, list, list[str]]:
    """Storage words and accounts to compare, the layout signature, and notes on what is not covered."""
    slots: list[tuple[str, str]] = []
    notes: list[str] = []
    seen_slots: set[int] = set()
    layout = []
    for v in contract.state_vars:
        if v.constant or v.immutable or v.slot is None:
            continue
        layout.append([v.name, v.type, v.slot, v.offset])
        if v.is_mapping:
            if len(v.key_abis) == 1 and v.key_abis[0] == "address":
                for pname, ph in prs:
                    slots.append((f"{v.name}[{pname}]", f"keccak256(abi.encode({_sol_addr(ph)}, uint256({v.slot})))"))
            else:
                notes.append(f"{v.name}: {v.type} entries are not compared")
            continue
        if v.slot not in seen_slots:
            seen_slots.add(v.slot)
            slots.append((f"slot{v.slot}", f"bytes32(uint256({v.slot}))"))
        if not re.fullmatch(r"(u?int\d*|address|bool|bytes\d+|enum .*|contract .*|[A-Za-z_]\w*)", v.type):
            notes.append(f"{v.name}: only the first storage word of {v.type} is compared")
    accounts = [("target", "target"), *[(p, _sol_addr(h)) for p, h in prs]]
    return PR.SnapshotSpec(slots=slots, accounts=accounts), layout, notes


# ------------------------------------------------------------------------------------------ judging (pure)
def _calls_of(ev: dict, meta: ProbeMeta) -> list[dict]:
    return PR.case_raw_calls(ev) if meta.kind != "witness_variant" else PR.case_steps(ev)


def _snap(ev: dict, prefix: str) -> dict:
    return {k[len(prefix):]: v for k, v in ev.items() if k.startswith(prefix)}


def judge_probes(meta: list[ProbeMeta], orig: dict, patched: dict, info, *, layout_same: bool,
                 balance_like: list[str] | None = None, unsupported: list[str] | None = None) -> dict:
    """Obligation verdicts from the evidence of both sides ({case name: evidence dict or None})."""
    bl = balance_like or []
    per: list[dict] = []
    narrowed_fail, narrowed_auth_unknown, narrowed_ranges, narrowed_variants = [], [], [], []
    narrowed_variants_fail = []
    state_diffs, asset_diffs, not_run = [], [], []
    compared_state = compared_assets = 0
    scopes: dict[str, int] = {}
    in_scope_changes = []
    for m in meta:
        o, p = orig.get(m.name), patched.get(m.name)
        row = {"probe": m.name, "kind": m.kind, "function": m.function, "description": m.description}
        if o is None or p is None:
            row["result"] = "not_run"
            not_run.append(m.name)
            per.append(row)
            continue
        oc, pc = _calls_of(o, m), _calls_of(p, m)
        row["original"] = [c["ok"] for c in oc]
        row["patched"] = [c["ok"] for c in pc]
        scope = None
        if m.kind == "witness_variant":
            scope = variant_scope(o, m.assumption_kinds)
            scopes[scope] = scopes.get(scope, 0) + 1
            row["scope_on_original"] = scope
        narrowed = [(i, c) for i, (c0, c) in enumerate(zip(oc, pc)) if c0["ok"] is True and c["ok"] is False]
        if narrowed:
            i, c = narrowed[0]
            fn = m.functions[i] if i < len(m.functions) else m.function
            justified, why = PR.attribute_revert(fn, c.get("revert") or {}, info)
            item = {"probe": m.name, "description": m.description, "call": i, "function": fn,
                    "revert": c.get("revert"), "by_patch_check": justified, "attribution": why}
            row["narrowed"] = item
            if m.kind == "authorized_call":
                (narrowed_fail if justified else narrowed_auth_unknown).append(item)
            elif m.kind == "parameter_range":
                narrowed_ranges.append(item)
            elif scope == "authorized":
                (narrowed_variants_fail if justified else narrowed_variants).append(item)
            elif scope != "violating":
                in_scope_changes.append({**item, "scope_on_original": scope})
        same_pattern = [c["ok"] for c in oc] == [c["ok"] for c in pc]
        if m.kind == "witness_variant" and scope != "authorized":
            row["result"] = "expected_to_change" if scope == "violating" else "not_judged"
            per.append(row)
            continue
        if same_pattern:
            so, sp = _snap(o, "snap.post."), _snap(p, "snap.post.")
            eo, ep = _snap(o, "eth.post."), _snap(p, "eth.post.")
            if layout_same and so:
                compared_state += 1
                d = {k: [so.get(k), sp.get(k)] for k in sorted(set(so) | set(sp)) if so.get(k) != sp.get(k)}
                if m.kind == "witness_variant":
                    obs_o = {k: v for k, v in o.items() if "@" in k}
                    obs_p = {k: v for k, v in p.items() if "@" in k}
                    d.update({k: [obs_o.get(k), obs_p.get(k)] for k in sorted(set(obs_o) | set(obs_p))
                              if obs_o.get(k) != obs_p.get(k)})
                if d:
                    state_diffs.append({"probe": m.name, "description": m.description, "differences": d})
                    row["state_differs"] = d
                ad = {k: v for k, v in d.items() if any(k.startswith(b + "[") for b in bl)}
            else:
                ad = {}
            compared_assets += 1
            ad.update({f"eth:{k}": [eo.get(k), ep.get(k)] for k in sorted(set(eo) | set(ep)) if eo.get(k) != ep.get(k)})
            if ad:
                asset_diffs.append({"probe": m.name, "description": m.description, "differences": ad})
                row["assets_differ"] = ad
        row["result"] = "narrowed" if narrowed else ("same" if same_pattern else "different_outcomes")
        if not narrowed and not same_pattern:
            (narrowed_variants if m.kind == "witness_variant" else narrowed_auth_unknown).append(
                {"probe": m.name, "description": m.description, "original": row["original"], "patched": row["patched"],
                 "by_patch_check": False, "attribution": "outcomes differ (a call that reverted before now succeeds)"})
        per.append(row)

    def ob(status, summary, unsupported_=False, **kw):
        return {"status": status, "summary": summary, "unsupported": unsupported_, **kw}

    n_auth = sum(1 for m in meta if m.kind == "authorized_call" and m.name not in not_run)
    n_rng = sum(1 for m in meta if m.kind == "parameter_range" and m.name not in not_run)
    obs: dict = {}
    if not n_auth:
        obs["authorized_calls"] = ob("UNKNOWN", "no authorized-call probe could be run", True)
    elif narrowed_fail:
        obs["authorized_calls"] = ob("FAIL", f"{len(narrowed_fail)} benign authorized call(s) that succeeded on the "
                                     "original are blocked by a check the patch introduced: " +
                                     "; ".join(x["description"] for x in narrowed_fail)[:400], narrowed=narrowed_fail)
    elif narrowed_auth_unknown:
        obs["authorized_calls"] = ob("UNKNOWN", f"{len(narrowed_auth_unknown)} authorized call(s) behave differently "
                                     "(not attributable to a check the patch introduced): " +
                                     "; ".join(x["description"] for x in narrowed_auth_unknown)[:400],
                                     narrowed=narrowed_auth_unknown, difference=True)
    else:
        obs["authorized_calls"] = ob("PASS", f"{n_auth} authorized call probe(s): every call that succeeded on the "
                                     "original still succeeds")
    if not n_rng:
        obs["parameter_ranges"] = ob("UNKNOWN", "no numeric/bool parameter to probe", True)
    elif narrowed_ranges:
        obs["parameter_ranges"] = ob("UNKNOWN", f"{len(narrowed_ranges)} boundary value(s) accepted by the original are "
                                     "rejected after the patch (the valid range is not specified, so this is flagged, "
                                     "not judged): " + "; ".join(x["description"] for x in narrowed_ranges)[:400],
                                     narrowed=narrowed_ranges, difference=True)
    else:
        obs["parameter_ranges"] = ob("PASS", f"{n_rng} boundary-value probe(s): every value accepted on the original "
                                     "is still accepted")
    if not layout_same:
        obs["state_updates"] = ob("UNKNOWN", "the patch changed the storage layout; storage is not compared", True)
    elif not compared_state:
        obs["state_updates"] = ob("UNKNOWN", "no probe with comparable storage succeeded on both sides", True)
    elif state_diffs:
        obs["state_updates"] = ob("UNKNOWN", f"{len(state_diffs)} probe(s) leave different storage or observations "
                                  "(may be the intended fix; flagged): " +
                                  "; ".join(x["description"] for x in state_diffs)[:400], differences=state_diffs,
                                  difference=True)
    else:
        obs["state_updates"] = ob("PASS", f"{compared_state} probe(s) leave identical storage on both sides")
    if not compared_assets:
        obs["asset_consistency"] = ob("UNKNOWN", "no probe ran with the same outcomes on both sides", True)
    elif asset_diffs:
        obs["asset_consistency"] = ob("UNKNOWN", f"{len(asset_diffs)} probe(s) move assets differently (flagged): " +
                                      "; ".join(x["description"] for x in asset_diffs)[:400], differences=asset_diffs,
                                      difference=True)
    else:
        obs["asset_consistency"] = ob("PASS", f"{compared_assets} probe(s): equal ETH balances of the target and the "
                                      "principals" + (f" and equal {', '.join(bl)} entries" if bl and layout_same else ""))
    n_auth_var = scopes.get("authorized", 0)
    others = ", ".join(f"{v} {k}" for k, v in sorted(scopes.items()) if k != "authorized") or "none"
    if not n_auth_var:
        obs["witness_variants"] = ob("UNKNOWN", f"{sum(scopes.values())} variant(s) ran, none out of the property's "
                                     f"scope through an authorized caller ({others}): nothing to preserve was "
                                     "identified", True, scopes=scopes, not_judged_changes=in_scope_changes)
    elif narrowed_variants_fail:
        obs["witness_variants"] = ob("FAIL", f"{len(narrowed_variants_fail)} variant(s) by an authorized caller that "
                                     "succeeded on the original are blocked by a check the patch introduced: " +
                                     "; ".join(x["description"] for x in narrowed_variants_fail)[:400],
                                     narrowed=narrowed_variants_fail, scopes=scopes,
                                     not_judged_changes=in_scope_changes)
    elif narrowed_variants:
        obs["witness_variants"] = ob("UNKNOWN", f"{len(narrowed_variants)} variant(s) by an authorized caller behave "
                                     "differently (flagged): " +
                                     "; ".join(x["description"] for x in narrowed_variants)[:400],
                                     narrowed=narrowed_variants, difference=True, scopes=scopes,
                                     not_judged_changes=in_scope_changes)
    else:
        obs["witness_variants"] = ob("PASS", f"{n_auth_var} variant(s) by an authorized caller behave identically "
                                     f"(not judged or expected to change: {others})", scopes=scopes,
                                     not_judged_changes=in_scope_changes)
    if any(o["status"] == "FAIL" for o in obs.values()):
        status = "FAIL"
    elif any(o.get("difference") for o in obs.values()):
        status = "UNKNOWN"
    elif any(o["status"] == "PASS" for o in obs.values()):
        status = "PASS"
    else:
        status = "SKIPPED"
    checked = [k for k, o in obs.items() if not o["unsupported"]]
    uns = [k for k, o in obs.items() if o["unsupported"]]
    summary = {"FAIL": "the patch blocks legitimate behaviour: " + "; ".join(o["summary"] for o in obs.values()
                                                                          if o["status"] == "FAIL")[:500],
               "UNKNOWN": "behaviour differs from the original on probes the property does not judge: " +
                          "; ".join(k for k, o in obs.items() if o.get("difference")),
               "PASS": f"no difference on {len(checked)} checked obligation(s) ({', '.join(checked)})" +
                       (f"; UNKNOWN (unsupported): {', '.join(uns)}" if uns else "") +
                       " -- concrete probes, not functional equivalence",
               "SKIPPED": "no behaviour obligation could be checked: " + "; ".join(o["summary"] for o in obs.values())[:300]
               }[status]
    return {"schema": BEHAVIOUR_SCHEMA, "status": status, "summary": summary, "obligations": obs, "probes": per,
            "not_run": not_run, "unsupported_notes": list(unsupported or []),
            "note": "conservative differential probes on concrete inputs; not functional equivalence (Phase 5)"}


# ------------------------------------------------------------------------------------------ execution
def _digest(cases: list[PR.ReplayCase], plan_id: str) -> str:
    return hashlib.sha256(json.dumps([plan_id, [asdict(c) for c in cases]], sort_keys=True, default=str).encode()
                          ).hexdigest()[:24]


def run_behaviour(cfg, workdir: Path, task, original_contract, patched_contract, original_plan, patched_plan, spec,
                  patched_text: str, info, timeout_s: float = 300) -> dict:
    """Build the probes from the ORIGINAL interface, run them on both sides and judge them."""
    t0 = time.monotonic()
    w = task.witness
    cases, meta, unsupported = build_probes(original_contract, original_plan, w)
    if not cases:
        return {"schema": BEHAVIOUR_SCHEMA, "status": "SKIPPED", "summary": "no probe could be built: " +
                "; ".join(unsupported)[:300], "obligations": {}, "probes": [], "unsupported_notes": unsupported,
                "wall_s": round(time.monotonic() - t0, 2)}
    prs = principals(w)
    if any(m.name.startswith("handoff") for m in meta):
        prs = prs + [("grantee", GRANTEE)]
    snap_o, layout_o, notes_o = snapshot_spec(original_contract, prs)
    snap_p, layout_p, _ = snapshot_spec(patched_contract, prs)
    layout_same = layout_o == layout_p
    balance_like = [v.name for v in original_contract.state_vars if v.is_mapping and _BALANCE_LIKE.search(v.name)]

    def with_snap(cs, snap):
        return [PR.ReplayCase(**{**c.__dict__, "snapshot": snap}) for c in cs]
    src_key = f"src/{task.source_file}"
    co = with_snap(cases, snap_o)
    key = f"{task.source_sha256}:{_digest(co, original_plan.property_id)}"
    cached = _ORIGINAL_CACHE.get(key)
    if cached is None:
        ro = PR.run_suite(cfg, Path(workdir) / "original", {src_key: task.source_text}, spec, original_plan, co,
                          task.source_file, timeout_s)
        cached = {"evidence": ro.evidence, "ok_run": ro.ok_run, "tests": ro.tests, "problems": ro.problems,
                  "stderr_tail": ro.stderr_tail[-600:], "wall_s": ro.wall_s}
        if ro.ok_run:
            _ORIGINAL_CACHE[key] = cached
        cached = {**cached, "cached": False}
    else:
        cached = {**cached, "cached": True}
    rp = PR.run_suite(cfg, Path(workdir) / "patched", {src_key: patched_text}, spec, patched_plan,
                      with_snap(cases, snap_p), task.source_file, timeout_s)
    ev_o = {n: (e if (cached["tests"].get(f"test_{n}") or {}).get("status") == "Success" else None)
            for n, e in cached["evidence"].items()}
    ev_p = {n: (e if (rp.tests.get(f"test_{n}") or {}).get("status") == "Success" else None)
            for n, e in rp.evidence.items()}
    res = judge_probes(meta, ev_o, ev_p, info, layout_same=layout_same, balance_like=balance_like,
                       unsupported=unsupported + notes_o)
    if not cached["ok_run"] or not rp.ok_run:
        res["harness"] = {"original_ok": cached["ok_run"], "patched_ok": rp.ok_run,
                          "original_stderr": cached["stderr_tail"], "patched_stderr": rp.stderr_tail[-600:]}
        if res["status"] in ("PASS", "SKIPPED") and res["not_run"]:
            res["status"] = "UNKNOWN"
            res["summary"] = (f"{len(res['not_run'])} probe(s) did not run ({'original' if not cached['ok_run'] else 'patched'}"
                              " harness failed); " + res["summary"])
    res.update(layout_same=layout_same, original_cached=cached["cached"], probes_built=len(cases),
               wall_s=round(time.monotonic() - t0, 2), test_file=rp.test_file)
    return res
