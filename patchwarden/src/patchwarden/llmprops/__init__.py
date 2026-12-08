"""Model-proposed properties: an exploratory arm next to rules v3 (PropertyGPT track; a development result).

The researcher's model (gemma4:31b on Ollama Cloud, :class:`patchwarden.pilot_v2.model.CloudModel`) reads the analysed
source and proposes up to ``MAX_PROPERTIES`` security properties in a small JSON form. patchwarden validates them,
compiles them with its property DSL and checks them with the SAME machinery as its own rules (rules v3 installed:
Halmos exploration up to three calls, setup prefixes, two workers, concrete replay). The arm checks no
rule-inferred candidate: its findings come from the model's properties only (a union with rules v3 is computed
when scoring, from the two separate runs).

Property forms (the model writes them; patchwarden translates them into its DSL):

* ``invariant``  a condition on the contract state written over the state after the calls (``post.X``,
                 ``post.M[k]``, ``post.eth(a)``); template ``llm_invariant``: assumed on the state before a sequence of
                 one to ``INVARIANT_DEPTH`` calls by the attacker and asserted on the state after it (a multi-call
                 sequence is kept only when every call writes state a later call reads, the main arm's rule for
                 setup prefixes);
* ``function``   ``require`` (state before the call, arguments) and ``ensure`` (``pre.*`` / ``post.*`` state, the
                 arguments ``arg.<name>``, ``caller``, ``msg.value``) of one SUCCESSFUL call of an entry point by the
                 attacker; template ``llm_function``: the call is pinned as the LAST call of the sequence and
                 measured around it; exploration prepends up to two setup calls (any entry point, kept by the same
                 read/write rule), as for the v3 prefix templates, and a replayed witness may contain them.

Attacker model: the frozen default for security properties: one externally owned account that satisfies none of
the authorization predicates the analysis found and is not the deployer.

Claims. A replay-confirmed violation of a model-proposed property. The property carries evidence source ``user``
(supplied from outside the rules, unreviewed; ``details.proposed_by`` names the model), so its conclusion is
``confirmed_violation_unreviewed_user_property``. Nothing establishes that a model-proposed property is a real
requirement of the contract: a violation can be the property's error rather than the contract's. The family used
for scoring is the one the model declared for the property (from ``FAMILIES``).

Budget per input: at most ``MAX_CALLS`` model calls (the proposal, and one repair call that returns the
validation errors when some property cannot be compiled) and ``MODEL_WALL_S`` seconds of model time; every prompt
and reply is recorded. Contamination: the benchmark's contracts and incidents are public and may be in the model's
training data.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
from typing import Any

from patchwarden.errors import PatchWardenError, PropertyError
from patchwarden.properties.dsl import DslContext, compile_expr

SCHEMA = "patchwarden.llm_properties/1"
MAX_PROPERTIES = 8
MAX_CALLS = 2
MODEL_WALL_S = 900.0
MAX_SOURCE_CHARS = 120_000
INVARIANT_DEPTH = 3  # calls per checked sequence for an invariant (the exploration depth of rules v3)
TEMPLATES = {"llm_invariant": "state_invariant", "llm_function": "function_contract"}
FAMILIES = {
    "authorization": "a restricted action (ownership, roles, privileged settings) can be taken by an unauthorized "
                     "account",
    "asset_outflow": "ether or tokens leave the contract to an account not entitled to them",
    "account_isolation": "one account's balance or record is changed by another account",
    "accounting": "a balance, credit or record is computed or updated wrongly",
    "asset_conservation": "a total (supply, sum of balances, reserves) is not conserved",
    "arithmetic": "an integer overflow or underflow",
    "single_use": "an action meant to happen once can be repeated",
    "state_transition": "a state machine or phase moves to a state it must not reach",
    "randomness": "an outcome derived from predictable or manipulable data",
    "unchecked_call": "the result of a low-level call is not checked",
}
_POST = re.compile(r"(?<![\w.])post\.")
_PRE = re.compile(r"(?<![\w.])pre\.")
_ARG = re.compile(r"(?<![\w.])arg\.")
_MSGV = re.compile(r"(?<![\w.])msg\.value\b")
_IMPL = re.compile(r"==>")


class ProposalError(PatchWardenError):
    """The model's reply could not be read as a property list."""


# ------------------------------------------------------------------------------------------ the contract view
def _sig(f) -> str:
    if f.is_fallback:
        return "fallback"
    if f.is_receive:
        return "receive"
    return f.signature


def contract_view(contract) -> dict:
    """What the model may reference: mutating entry points and observable state variables."""
    entries = []
    for f in contract.mutating_entry_points():
        entries.append({"signature": _sig(f), "params": [p.name or f"arg{j}" for j, p in enumerate(f.params)],
                        "payable": f.state_mutability == "payable"})
    variables = [{"name": v.name, "type": v.type} for v in contract.state_vars
                 if v.observable and not v.constant and not v.immutable]
    return {"contract": contract.name, "entry_points": entries, "variables": variables}


# ------------------------------------------------------------------------------------------ prompt and reply
SYSTEM = ("You are a smart-contract security auditor. You write machine-checkable security properties of Solidity "
          "contracts. You answer with JSON only.")


def build_messages(files: list[tuple[str, str]], view: dict) -> list[dict]:
    src, used = [], 0
    for path, text in files:
        chunk = text if used + len(text) <= MAX_SOURCE_CHARS else text[:max(0, MAX_SOURCE_CHARS - used)]
        src.append(f"=== {path} ===\n{chunk}")
        used += len(chunk)
        if used >= MAX_SOURCE_CHARS:
            src.append("=== (source truncated) ===")
            break
    eps = "\n".join(f"- {e['signature']}" + (f": parameters {', '.join(e['params'])}" if e["params"] else "")
                    + (" (payable)" if e["payable"] else "") for e in view["entry_points"]) or "- (none)"
    vs = "\n".join(f"- {v['name']}: {v['type']}" for v in view["variables"]) or "- (none)"
    fams = "\n".join(f"- {k}: {d}" for k, d in FAMILIES.items())
    user = f"""Contract under analysis: {view['contract']}. It is deployed alone by an account called deployer.

Source:
{chr(10).join(src)}

Entry points that can change state:
{eps}

State variables a property may reference:
{vs}

Write at most {MAX_PROPERTIES} properties that a correct and secure version of this contract must satisfy and that an \
attacker might be able to violate. The attacker is one externally owned account that is not the deployer and \
does not pass any owner/admin/role check of the contract.

Two kinds of property:

1. "invariant": a condition on the contract state that must still hold after any sequence of calls by the attacker \
if it held before. Write it over the state after the calls: post.X for a variable X, post.M[k] (or post.M[k1][k2]) \
for a mapping entry, post.eth(a) for the ether balance of address a. Keys and addresses may be caller (the \
attacker), target (the contract itself), deployer, a number, or another post.* value.

2. "function": what one successful call of one entry point by the attacker must guarantee. Give "function" (the \
signature exactly as listed above), "require" (a condition on the state before the call, pre.*, and on the \
arguments, arg.<parameter name>; "true" if none) and "ensure" (a condition relating the state before the call, \
pre.*, the state after it, post.*, the arguments arg.<parameter name>, the attacker's address caller and the ether \
sent msg.value).

Expressions are Solidity boolean expressions: == != < <= > >= && || ! + - * / % and parentheses. No other function \
calls than pre.eth(...) / post.eth(...), no assignments, no quotes, no units (write numbers in wei). Write an \
implication "A implies B" as (!(A) || (B)). Arithmetic inside a property is evaluated with Solidity 0.8 checked \
arithmetic: a case in which the property's own arithmetic overflows is skipped, so state "no overflow" as a \
comparison (for example post.x >= pre.x) rather than as a sum. Only use the variables and entry points listed above \
(struct fields cannot be referenced).

For each property give "title" (one sentence), "family" (one of the names below), "kind" ("invariant" or \
"function") and the fields of its kind.

Families:
{fams}

Answer with JSON only, in this form:
{{"properties": [
  {{"title": "...", "family": "...", "kind": "invariant", "invariant": "..."}},
  {{"title": "...", "family": "...", "kind": "function", "function": "...", "require": "...", "ensure": "..."}}
]}}"""
    return [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]


def repair_message(errors: list[str]) -> dict:
    lines = "\n".join(f"- {e}" for e in errors)
    return {"role": "user", "content": "These properties could not be used:\n" + lines + "\n\nReturn the complete "
            "corrected JSON (all properties, at most " + str(MAX_PROPERTIES) + "), in the same form, JSON only."}


def parse_reply(text: str) -> list[dict]:
    """The property list of a reply (a JSON object with ``properties``, possibly inside a code fence)."""
    t = (text or "").strip()
    m = re.search(r"```(?:json)?\s*(.*?)```", t, re.S)
    if m:
        t = m.group(1).strip()
    if not t.startswith("{"):
        i, j = t.find("{"), t.rfind("}")
        if i < 0 or j <= i:
            raise ProposalError("no JSON object in the reply")
        t = t[i:j + 1]
    try:
        data = json.loads(t)
    except json.JSONDecodeError as exc:
        raise ProposalError(f"the reply is not valid JSON: {exc}") from exc
    props = data.get("properties") if isinstance(data, dict) else data
    if not isinstance(props, list):
        raise ProposalError("the JSON has no 'properties' list")
    return [p for p in props if isinstance(p, dict)][:MAX_PROPERTIES]


# ------------------------------------------------------------------------------------------ translation
def _clean(expr: Any) -> str:
    if not isinstance(expr, str) or not expr.strip():
        raise PropertyError("empty expression")
    e = expr.strip()
    if _IMPL.search(e):
        raise PropertyError("'==>' is not Solidity: write (!(A) || (B))")
    return e


def _observes(*exprs: str) -> list[str]:
    out = set()
    for e in exprs:
        out |= set(re.findall(r"(?<![\w.])(?:pre|post)\.([A-Za-z_]\w*)", e))
    out.discard("eth")
    return sorted(out)


def _constructor_args(contract) -> tuple[list, str | None]:
    """Typed default constructor arguments, exactly as the rule inference synthesizes them
    (``discovery.infer.synthesize_value``): a typical configuration, not the production one."""
    from patchwarden.discovery.infer import synthesize_value

    toks, shown = [], []
    for prm in contract.constructor_params or []:
        tok = synthesize_value(prm.type)
        if tok is None:
            raise PropertyError(f"constructor parameter {prm.name} of type {prm.type} cannot be synthesized")
        toks.append(tok)
        shown.append(f"{prm.name}={tok}")
    if not toks:
        return [], None
    return toks, ("deployment: constructor arguments synthesized from their types (" + ", ".join(shown)
                  + "); a typical configuration, not the production one")


def _pid(uid: str, raw: dict) -> str:
    h = hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()[:8]
    return f"llm.{uid}.{h}"


def property_of(raw: dict, contract, index: int, model_name: str) -> dict:
    """The patchwarden property (JSON) for one model-proposed property; raises PropertyError when it cannot be used."""
    kind = str(raw.get("kind") or "").strip().lower()
    title = str(raw.get("title") or "").strip()[:300] or f"model-proposed property {index}"
    family = str(raw.get("family") or "").strip().lower()
    if family not in FAMILIES:
        raise PropertyError(f"family {raw.get('family')!r} is not one of {sorted(FAMILIES)}")
    sigs = {_sig(f): f for f in contract.mutating_entry_points()}
    if kind == "invariant":
        inv = _clean(raw.get("invariant"))
        if _PRE.search(inv) or _ARG.search(inv) or _MSGV.search(inv) or re.search(r"\bs\d+\.", inv):
            raise PropertyError("an invariant may only reference the state after the calls (post.*), caller, "
                                "target, deployer and numbers")
        template, params = "llm_invariant", {"invariant": inv, "observes": _observes(inv)}
        target = {"contract": contract.name, "functions": sorted(sigs)}
        functions = []
    elif kind == "function":
        fn = str(raw.get("function") or "").strip().replace(" ", "")
        if fn not in sigs:
            byname = [s for s in sigs if s.split("(")[0] == fn.split("(")[0]]
            if len(byname) != 1:
                raise PropertyError(f"function {raw.get('function')!r} is not one of the listed entry points")
            fn = byname[0]
        req = _clean(raw.get("require") or "true")
        ens = _clean(raw.get("ensure"))
        if _POST.search(req):
            raise PropertyError("'require' may not reference the state after the call (post.*)")
        f = sigs[fn]
        names = {p.name for p in f.params if p.name}
        for a in re.findall(r"(?<![\w.])arg\.([A-Za-z_]\w*)", req + " " + ens):
            if a not in names and not re.fullmatch(r"arg\d+", a):
                raise PropertyError(f"arg.{a} is not a parameter of {fn} (parameters: {sorted(names)})")
        if _MSGV.search(req + " " + ens) and f.state_mutability != "payable":
            req, ens = _MSGV.sub("0", req), _MSGV.sub("0", ens)
        template = "llm_function"
        params = {"function": fn, "require": req, "ensure": ens, "observes": _observes(req, ens)}
        # pinned as the LAST call, every entry point allowed before it: the pool gets the setup prefixes of
        # length 2..3 (as the frozen no_wraparound does) and a replayed witness may contain them
        target = {"contract": contract.name, "functions": ["*"], "sequence": [fn]}
        functions = [fn]
    else:
        raise PropertyError(f"kind {raw.get('kind')!r} is neither 'invariant' nor 'function'")
    toks, note = _constructor_args(contract)
    out = {"schema": "patchwarden.property/1", "id": f"llm.proposal.{index}", "title": title, "kind": TEMPLATES[template],
           "template": template, "target": target, "params": {**params, "declared_family": family},
           "assumptions": {"attacker_model": "eoa", "caller_unauthorized": True,
                           "authorization_from_analysis": True, "callers": "single",
                           "caller_may_be_deployer": False},
           "bounds": {"loop": 3, **({"sequence_depth": INVARIANT_DEPTH} if template == "llm_invariant" else {})},
           "non_vacuity": [{"id": "last_step_success", "kind": "last_step_success", "required": False}],
           "evidence": {"source": "user", "requirement_basis": "user_specified",
                        "justification": f"Proposed by the model {model_name} from the source code; unreviewed "
                                         "(not an established requirement of the contract)",
                        "details": {"proposed_by": model_name, "family": family, "raw": raw}},
           "_functions": functions}
    if toks:  # deployed as the rule-inferred properties are (deviation D3)
        out["deployment"] = {"constructor_args": toks}
        out["evidence"]["details"]["deployment"] = note
    return out


def compile_check(cfg, contract, prop_json: dict) -> None:
    """Compile the property once on a representative sequence (raises PropertyError with the reason)."""
    from patchwarden.properties.model import Property
    from patchwarden.properties.templates import compile_property, entry_points

    p = Property.model_validate({k: v for k, v in prop_json.items() if not k.startswith("_")})
    if p.template == "llm_function":
        seq = [f for f in entry_points(contract, p)[0] if _sig_f(f) == p.params["function"]]
    else:
        seq = entry_points(contract, p)[0][:1]
    if not seq:
        raise PropertyError("no entry point to check the property on")
    plan = compile_property(cfg, contract, p, sequence=seq[:1])
    if not plan.supported:
        raise PropertyError("; ".join(plan.unsupported))


def _sig_f(af) -> str:
    return {"fallback": "fallback", "receive": "receive"}.get(af.kind, af.signature)


def candidates_of(uid: str, props: list[dict]):
    """Discovery candidates for validated property JSONs (ids are fixed here)."""
    from patchwarden.discovery.infer import Candidate

    out = []
    for i, pj in enumerate(props):
        pj = dict(pj)
        pid = _pid(uid, pj["evidence"]["details"]["raw"]) + f".{i}"
        pj["id"] = pid
        fams = pj["evidence"]["details"]["family"]
        fns = pj.pop("_functions", [])
        out.append(Candidate(
            id=pid, family=f"model_proposed.{fams}", template=pj["template"], relation=None, title=pj["title"],
            status="proposed", rationale="proposed by the model from the source code (unreviewed)",
            applicability=[], evidence=[{"kind": "model_proposal", "raw": pj["evidence"]["details"]["raw"]}],
            assumptions=["attacker: one externally owned account, not the deployer, satisfying no authorization "
                         "predicate found by the analysis",
                         *([pj["evidence"]["details"]["deployment"]] if pj["evidence"]["details"].get("deployment")
                           else [])],
            functions=fns, variables=list(pj["params"].get("observes") or []), security_relevant=True, depth=3,
            property=pj, applicability_status="applicable"))
    return out


# ------------------------------------------------------------------------------------------ proposal (model)
def propose(model, files: list[tuple[str, str]], contract, cfg, uid: str) -> dict:
    """Ask the model (at most ``MAX_CALLS`` calls); return the record with the validated properties."""
    from patchwarden.pilot_v2.model import Budget, BudgetExhausted

    view = contract_view(contract)
    budget = Budget(max_calls=MAX_CALLS, wall_s=MODEL_WALL_S)
    messages = build_messages(files, view)
    rec: dict = {"schema": SCHEMA, "unit": uid, "contract": contract.name, "view": view, "calls": [],
                 "accepted": [], "rejected": [], "limits": {"max_calls": MAX_CALLS, "model_wall_s": MODEL_WALL_S,
                                                            "max_properties": MAX_PROPERTIES,
                                                            "max_source_chars": MAX_SOURCE_CHARS}}
    name = getattr(model, "name", "model")
    for attempt in range(MAX_CALLS):
        try:
            reply = model.ask(messages, budget=budget, purpose="propose" if attempt == 0 else "repair")
        except BudgetExhausted as exc:
            rec["stopped"] = str(exc)
            break
        call = {"messages": messages, "reply": reply.content, "thinking_chars": len(reply.thinking or ""),
                "record": reply.record}
        rec["calls"].append(call)
        try:
            raws = parse_reply(reply.content)
        except ProposalError as exc:
            call["errors"] = [f"reply: {exc}"]
            if rec["accepted"]:  # an unusable repair reply does not discard what the first reply gave
                break
            errors = call["errors"]
            raws = []
        else:
            errors = []
        accepted, rejected = [], []
        for i, raw in enumerate(raws):
            try:
                pj = property_of(raw, contract, i, name)
                compile_check(cfg, contract, pj)
            except (PropertyError, ValueError) as exc:
                msg = " ".join(ln.strip() for ln in str(exc).splitlines() if ln.strip()
                               and not ln.strip().startswith("For further information"))[:400]
                rejected.append({"raw": raw, "reason": msg})
                errors.append(f"property {i + 1} ({str(raw.get('title') or '')[:80]}): {msg}")
                continue
            accepted.append(pj)
        call["errors"] = errors
        if accepted or not rec["accepted"]:
            rec["accepted"], rec["rejected"] = accepted, rejected
        if not errors or attempt == MAX_CALLS - 1:
            break
        messages = messages + [{"role": "assistant", "content": reply.content}, repair_message(errors)]
    rec["properties"] = len(rec["accepted"])
    return rec


# ------------------------------------------------------------------------------------------ templates
def _anchor(expr: str, last: int) -> str:
    """``pre.``/``arg.``/``msg.value`` of a function property refer to the LAST call of the sequence."""
    e = _PRE.sub(f"at{last}.", expr)
    e = _ARG.sub(f"s{last}.", e)
    return _MSGV.sub(f"s{last}.value", e)


def _t_llm_invariant(self, p, reg, points, il) -> dict:
    inv = p.params["invariant"]
    before = _POST.sub("pre.", inv)
    return {"assumptions": [compile_expr(before, DslContext(points, il, reg, max_point=0))],
            "assertion": compile_expr(inv, DslContext(points, il, reg, max_point=points["post"])),
            "default_covers": ["assumptions_satisfiable"],
            "notes": [f"model-proposed invariant, assumed before the sequence and asserted after it: {inv}"]}


def _t_llm_function(self, p, reg, points, il) -> dict:
    st = self._steps
    if not st or st[-1].function is None or _sig_f(st[-1].function) != p.params["function"]:
        return {"assertion": "true", "unsupported": ["llm_function: the last call must be the property's function"]}
    last = len(st) - 1
    ctx = DslContext(points, il, reg, max_point=points["post"])
    req = compile_expr(_anchor(p.params.get("require") or "true", last), ctx)
    ens = compile_expr(_anchor(p.params["ensure"], last), ctx)
    return {"assertion": f"!ok{last} || !{req} || {ens}",
            "default_covers": ["assumptions_satisfiable", "last_step_success"],
            "notes": [f"model-proposed contract of {p.params['function']} (the last call): if it succeeds and "
                      f"{p.params.get('require')} held before it, then {p.params['ensure']}"]}


def may_change(contract, prop, af) -> bool | None:
    """Pruning for an enumerated unit of an invariant: the last call must write a variable it observes (or move
    ether, when it observes ether balances)."""
    from patchwarden.properties.templates import _facts_for

    if prop.template != "llm_invariant":
        return None
    f = _facts_for(contract, af)
    if f is None:
        return True
    for ec in f.external_calls:
        if ec.kind in ("delegatecall", "callcode") and ec.destination_kind != "constant" or \
                ec.destination_kind == "this":
            return True
    if "eth(" in prop.params.get("invariant", "") and (f.state_mutability == "payable" or f.sends_eth or
                                                        any(ec.sends_value for ec in f.external_calls)):
        return True
    return bool(set(prop.params.get("observes") or []) & set(f.state_writes or []))


_SAVED: dict = {}


def install_templates() -> None:
    """Register the two templates (call after ``patchwarden.rules_v3.install()`` in the arm's child process)."""
    from patchwarden.discovery import explore as X
    from patchwarden.properties import model as M
    from patchwarden.properties.templates import TemplateCompiler
    from patchwarden.rules_v3 import explore_v3

    if _SAVED:
        return
    _SAVED.update({"templates": dict(M.TEMPLATES), "prefix": set(X.PREFIX_TEMPLATES),
                   "may_change": explore_v3.may_change, "build_pool": X.build_pool})
    for name, kind in TEMPLATES.items():
        M.TEMPLATES[name] = M.PropertyKind(kind)
    TemplateCompiler._t_llm_invariant = _t_llm_invariant
    TemplateCompiler._t_llm_function = _t_llm_function
    X.PREFIX_TEMPLATES = set(X.PREFIX_TEMPLATES) | {"llm_function"}
    base = explore_v3.may_change

    def _may(contract, prop, af):
        r = may_change(contract, prop, af)
        return base(contract, prop, af) if r is None else r

    explore_v3.may_change = _may
    X.build_pool = functools.partial(build_pool, _SAVED["build_pool"])


def build_pool(base, cfg, contract, items, depth=None):
    """The v3 pool, then, for model invariants, the multi-call units in which some call writes nothing a later
    call reads are dropped (the rule the main arm applies to setup prefixes): such a sequence only repeats a
    shorter one."""
    from patchwarden.rules_v3.explore_v3 import _relevant_prefix

    pool, info = base(cfg, contract, items, depth=depth)
    props = {cand.id: prop for cand, prop in items}
    for cid, units in pool.items():
        if props[cid].template != "llm_invariant":
            continue
        kept = [u for u in units if len(u.afs) == 1 or _relevant_prefix(contract, u.afs)]
        rec = info.setdefault(cid, {})
        rec["llm_pruned_irrelevant_prefix"] = len(units) - len(kept)
        rec["units"] = len(kept)
        pool[cid] = kept
    return pool, info


def uninstall_templates() -> None:
    from patchwarden.discovery import explore as X
    from patchwarden.properties import model as M
    from patchwarden.properties.templates import TemplateCompiler
    from patchwarden.rules_v3 import explore_v3

    if not _SAVED:
        return
    M.TEMPLATES.clear()
    M.TEMPLATES.update(_SAVED["templates"])
    for a in ("_t_llm_invariant", "_t_llm_function"):
        if a in TemplateCompiler.__dict__:
            delattr(TemplateCompiler, a)
    X.PREFIX_TEMPLATES = _SAVED["prefix"]
    explore_v3.may_change = _SAVED["may_change"]
    X.build_pool = _SAVED["build_pool"]
    _SAVED.clear()
