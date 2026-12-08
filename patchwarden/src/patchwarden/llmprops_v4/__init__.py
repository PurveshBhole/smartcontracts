"""Model-proposed properties, v4: retrieval from PropertyGPT's knowledge base, a wider property language and
PropertyGPT's revision budget (PropertyGPT track; an EXPLORATORY development arm next to rules v4).

What changes from the v3 arm (:mod:`patchwarden.llmprops`), each a PropertyGPT ingredient the v3 arm lacked:

* retrieval. PropertyGPT shows its model existing properties similar to the code (its knowledge base: 622 Certora
  properties from audits, :mod:`.kb`). Here a lexical search (BM25 over identifier words) shortlists ``SHORTLIST``
  of them for the analysed contract and the MODEL chooses at most ``MAX_EXAMPLES`` (call ``select``, the
  researcher's choice: retrieval by the language model, no embedding model). The chosen properties, with
  PropertyGPT's descriptions of what their functions do and what they verify, are shown as reference examples when
  the model writes the properties (call ``propose``). A selection reply that cannot be read falls back to the
  first ``MAX_EXAMPLES`` of the shortlist (recorded). Without retrieval (the ablation arm) the same prompt has no
  reference section and there is no ``select`` call.
* revision. PropertyGPT revises a property up to 9 times with the compiler's errors. Here up to ``MAX_REPAIRS``
  repair calls return the validation and compilation errors of the rejected properties; the model returns
  corrected versions of those properties; accepted properties are kept from round to round (v3: one repair call).
* more properties: at most ``MAX_PROPERTIES`` (v3: 8; PropertyGPT generated about 16 per incident).
* a wider language (:mod:`.views`): view-function calls ``pre.f(...)``/``post.f(...)`` (Certora properties read
  contracts through view functions; constants and immutables become readable through their getters), and a third
  kind, ``transition`` (Certora's parametric rule): what EVERY successful call of any entry point by the attacker
  must guarantee, written over the state before and after that call.

Checking is unchanged in kind: the same machinery and limits as the main arm (rules v4 installed), only the
accepted model-proposed properties, replay-confirmed violations only. Templates:

* ``llm4_invariant``   assumed before and asserted after sequences of one to ``INVARIANT_DEPTH`` attacker calls;
* ``llm4_function``    the function pinned as the last call, measured around it, up to two setup calls before it;
* ``llm4_transition``  measured around the LAST call of sequences of one to ``TRANSITION_DEPTH`` attacker calls
                       (any entry point last; an earlier call is kept only when it writes state a later call reads).

Claims, attacker model, families, the unreviewed status of a model-proposed property and the contamination caveat are
the v3 arm's (see :mod:`patchwarden.llmprops`).
"""

from __future__ import annotations

import functools
import json
import re
from typing import Any

from patchwarden import llmprops as L3
from patchwarden.errors import PropertyError
from patchwarden.properties.dsl import DslContext

from . import kb as KB
from . import views as V

SCHEMA = "patchwarden.llm_properties_v4/1"
MAX_PROPERTIES = 16
MAX_REPAIRS = 9
SHORTLIST = 40
MAX_EXAMPLES = 6
SHORTLIST_RULE_CHARS = 1200
EXAMPLE_RULE_CHARS = 4000
MODEL_WALL_S = 2400.0
MAX_SOURCE_CHARS = L3.MAX_SOURCE_CHARS
INVARIANT_DEPTH = 3
TRANSITION_DEPTH = 2
TEMPLATES = {"llm4_invariant": "state_invariant", "llm4_function": "function_contract",
             "llm4_transition": "state_transition"}
FAMILIES = L3.FAMILIES
ProposalError = L3.ProposalError
views_of = V.views_of
_POST, _PRE, _ARG, _MSGV = L3._POST, L3._PRE, L3._ARG, L3._MSGV


def limits() -> dict:
    return {"max_calls": 2 + MAX_REPAIRS, "max_repairs": MAX_REPAIRS, "model_wall_s": MODEL_WALL_S,
            "max_properties": MAX_PROPERTIES, "max_source_chars": MAX_SOURCE_CHARS, "shortlist": SHORTLIST,
            "max_examples": MAX_EXAMPLES, "shortlist_rule_chars": SHORTLIST_RULE_CHARS,
            "example_rule_chars": EXAMPLE_RULE_CHARS, "invariant_depth": INVARIANT_DEPTH,
            "transition_depth": TRANSITION_DEPTH}


# ------------------------------------------------------------------------------------------ the contract view
def contract_view(contract, views: list[V.View] | None = None) -> dict:
    base = L3.contract_view(contract)
    vs = V.views_of(contract) if views is None else views
    return {**base, "views": [v.shown() for v in vs]}


def _source(files: list[tuple[str, str]]) -> str:
    src, used = [], 0
    for path, text in files:
        chunk = text if used + len(text) <= MAX_SOURCE_CHARS else text[:max(0, MAX_SOURCE_CHARS - used)]
        src.append(f"=== {path} ===\n{chunk}")
        used += len(chunk)
        if used >= MAX_SOURCE_CHARS:
            src.append("=== (source truncated) ===")
            break
    return "\n".join(src)


def _lists(view: dict) -> tuple[str, str, str]:
    eps = "\n".join(f"- {e['signature']}" + (f": parameters {', '.join(e['params'])}" if e["params"] else "")
                    + (" (payable)" if e["payable"] else "") for e in view["entry_points"]) or "- (none)"
    vs = "\n".join(f"- {v['name']}: {v['type']}" for v in view["variables"]) or "- (none)"
    fs = "\n".join(f"- {s}" for s in view.get("views") or []) or "- (none)"
    return eps, vs, fs


# ------------------------------------------------------------------------------------------ retrieval
def _card_text(i: int, card: dict) -> str:
    return (f"[{card['id']}] {card['name']} ({card['type']}, project {card['project']})\n"
            f"  what its functions do: {card['functionality'] or '(no description)'}\n"
            f"  what it verifies: {card['verifies'] or '(no description)'}\n"
            f"  CVL:\n" + "\n".join("    " + ln for ln in card["cvl"].splitlines()))


def selection_messages(files: list[tuple[str, str]], view: dict, shortlist: list[KB.Entry]) -> list[dict]:
    eps, _vs, _fs = _lists(view)
    cards = "\n\n".join(_card_text(i, e.card(SHORTLIST_RULE_CHARS)) for i, e in enumerate(shortlist))
    user = f"""Contract under analysis: {view['contract']}.

Source:
{_source(files)}

Entry points that can change state:
{eps}

Below are {len(shortlist)} candidate reference properties from a library of Certora (CVL) properties that auditors \
wrote for OTHER contracts. Choose at most {MAX_EXAMPLES} whose idea would most help to write security properties for \
the contract under analysis: the same kind of functionality (for example token balances and allowances, deposits \
and withdrawals, ownership and roles, auctions, swaps and reserves, loans) or the same kind of risk. Prefer \
different ideas over near-duplicates. Choose none if none applies.

{cards}

Answer with JSON only, in this form:
{{"selected": [{{"id": "kb000", "reason": "..."}}]}}"""
    return [{"role": "system", "content": L3.SYSTEM}, {"role": "user", "content": user}]


def _json_object(text: str) -> Any:
    t = (text or "").strip()
    m = re.search(r"```(?:json)?\s*(.*?)```", t, re.S)
    if m:
        t = m.group(1).strip()
    if not t.startswith(("{", "[")):
        i, j = t.find("{"), t.rfind("}")
        if i < 0 or j <= i:
            raise ProposalError("no JSON object in the reply")
        t = t[i:j + 1]
    try:
        return json.loads(t)
    except json.JSONDecodeError as exc:
        raise ProposalError(f"the reply is not valid JSON: {exc}") from exc


def parse_selection(text: str, allowed: list[str]) -> list[dict]:
    data = _json_object(text)
    sel = data.get("selected") if isinstance(data, dict) else data
    if not isinstance(sel, list):
        raise ProposalError("the JSON has no 'selected' list")
    out, seen = [], set()
    for s in sel:
        sid = str((s.get("id") if isinstance(s, dict) else s) or "").strip().strip("[]")
        if sid in allowed and sid not in seen:
            seen.add(sid)
            out.append({"id": sid, "reason": str(s.get("reason") or "")[:300] if isinstance(s, dict) else ""})
    return out[:MAX_EXAMPLES]


# ------------------------------------------------------------------------------------------ generation
def _examples_text(examples: list[KB.Entry]) -> str:
    if not examples:
        return ""
    parts = []
    for i, e in enumerate(examples, 1):
        c = e.card(EXAMPLE_RULE_CHARS)
        parts.append(f"--- reference {i}: {c['name']} ({c['type']}, project {c['project']}) ---\n"
                     f"What its functions do: {c['functionality'] or '(no description)'}\n"
                     f"What it verifies: {c['verifies'] or '(no description)'}\n{c['cvl']}")
    return ("Reference properties. These are Certora (CVL) properties that auditors wrote for OTHER contracts, "
            "selected because their ideas may apply here. They show what is worth checking, not the syntax to use: "
            "carry an idea over only where it fits this contract, in the forms below, with this contract's own "
            "names.\n\n" + "\n\n".join(parts) + "\n\n")


def build_messages(files: list[tuple[str, str]], view: dict, examples: list[KB.Entry]) -> list[dict]:
    eps, vs, fs = _lists(view)
    fams = "\n".join(f"- {k}: {d}" for k, d in FAMILIES.items())
    user = f"""Contract under analysis: {view['contract']}. It is deployed alone by an account called deployer.

Source:
{_source(files)}

Entry points that can change state:
{eps}

State variables a property may reference:
{vs}

View functions a property may call (they read the contract without changing it):
{fs}

{_examples_text(examples)}Write at most {MAX_PROPERTIES} properties that a correct and secure version of this \
contract must satisfy and that an attacker might be able to violate. The attacker is one externally owned account \
that is not the deployer and does not pass any owner/admin/role check of the contract.

Three kinds of property:

1. "invariant": a condition on the contract state that must still hold after any sequence of calls by the attacker \
if it held before. Write it over the state after the calls: post.X for a variable X, post.M[k] (or post.M[k1][k2]) \
for a mapping entry, post.eth(a) for the ether balance of address a, post.f(...) for a listed view function. Keys, \
arguments and addresses may be caller (the attacker), target (the contract itself), deployer, a number, or another \
post.* value.

2. "function": what one successful call of one entry point by the attacker must guarantee. Give "function" (the \
signature exactly as listed above), "require" (a condition on the state before the call, pre.*, and on the \
arguments, arg.<parameter name>; "true" if none) and "ensure" (a condition relating the state before the call, \
pre.*, the state after it, post.*, the arguments arg.<parameter name>, the attacker's address caller and the ether \
sent msg.value).

3. "transition": what every successful call of ANY entry point by the attacker must guarantee (for example: a value \
never decreases, or an entry of another account is never changed). Give "require" (a condition on the state before \
the call, pre.*; "true" if none) and "ensure" (a condition relating pre.* and post.*, caller and msg.value; no \
arguments).

In every kind, pre.X / post.X read a state variable before / after, and pre.f(...) / post.f(...) call a listed view \
function before / after.

Expressions are Solidity boolean expressions: == != < <= > >= && || ! + - * / % and parentheses. No other function \
calls than the listed view functions and pre.eth(...) / post.eth(...), no assignments, no quotes, no units (write \
numbers in wei). Write an implication "A implies B" as (!(A) || (B)). Arithmetic inside a property is evaluated with \
Solidity 0.8 checked arithmetic: a case in which the property's own arithmetic overflows is skipped, so state "no \
overflow" as a comparison (for example post.x >= pre.x) rather than as a sum. Only use the variables, view functions \
and entry points listed above (struct fields cannot be referenced).

For each property give "title" (one sentence), "family" (one of the names below), "kind" ("invariant", "function" \
or "transition") and the fields of its kind.

Families:
{fams}

Answer with JSON only, in this form:
{{"properties": [
  {{"title": "...", "family": "...", "kind": "invariant", "invariant": "..."}},
  {{"title": "...", "family": "...", "kind": "function", "function": "...", "require": "...", "ensure": "..."}},
  {{"title": "...", "family": "...", "kind": "transition", "require": "...", "ensure": "..."}}
]}}"""
    return [{"role": "system", "content": L3.SYSTEM}, {"role": "user", "content": user}]


def repair_message(rejected: list[dict], room: int) -> dict:
    lines = []
    for r in rejected:
        lines.append(f"- property \"{str(r['raw'].get('title') or '')[:120]}\": {r['reason']}\n  "
                     + json.dumps(r["raw"], ensure_ascii=False)[:1500])
    return {"role": "user", "content": "These properties could not be used:\n" + "\n".join(lines) + "\n\nReturn "
            f"corrected versions of these properties only (at most {room}; leave out a property that cannot be "
            "written in this language; do not repeat the properties that were accepted), JSON only, in the same "
            "form: {\"properties\": [...]}."}


def unreadable_message(error: str) -> dict:
    return {"role": "user", "content": f"The reply could not be read ({error}). Return the properties as JSON only, "
            "in the form given: {\"properties\": [...]}."}


def parse_properties(text: str) -> list[dict]:
    data = _json_object(text)
    props = data.get("properties") if isinstance(data, dict) else data
    if not isinstance(props, list):
        raise ProposalError("the JSON has no 'properties' list")
    return [p for p in props if isinstance(p, dict)][:MAX_PROPERTIES]


# ------------------------------------------------------------------------------------------ translation
def _observes(views: list[V.View], *exprs: str) -> list[str]:
    out = set(L3._observes(*exprs))
    for e in exprs:
        out |= V.view_reads(e, views)
        for m in re.finditer(r"(?<![\w.])(?:pre|post)\.([A-Za-z_]\w*)\s*\(", e):
            out.discard(m.group(1))
    return sorted(out)


def property_of(raw: dict, contract, index: int, model_name: str, views: list[V.View]) -> dict:
    """The patchwarden property (JSON) for one model-proposed property; raises PropertyError when it cannot be used."""
    kind = str(raw.get("kind") or "").strip().lower()
    title = str(raw.get("title") or "").strip()[:300] or f"model-proposed property {index}"
    family = str(raw.get("family") or "").strip().lower()
    if family not in FAMILIES:
        raise PropertyError(f"family {raw.get('family')!r} is not one of {sorted(FAMILIES)}")
    sigs = {L3._sig(f): f for f in contract.mutating_entry_points()}
    if not sigs:
        raise PropertyError("the contract has no entry point that can change state")
    bounds: dict = {"loop": 3}
    if kind == "invariant":
        inv = L3._clean(raw.get("invariant"))
        if _PRE.search(inv) or _ARG.search(inv) or _MSGV.search(inv) or re.search(r"\bs\d+\.", inv):
            raise PropertyError("an invariant may only reference the state after the calls (post.*), caller, "
                                "target, deployer and numbers")
        template, params = "llm4_invariant", {"invariant": inv, "observes": _observes(views, inv)}
        target = {"contract": contract.name, "functions": sorted(sigs)}
        functions: list[str] = []
        bounds["sequence_depth"] = INVARIANT_DEPTH
    elif kind == "function":
        fn = str(raw.get("function") or "").strip().replace(" ", "")
        if fn not in sigs:
            byname = [s for s in sigs if s.split("(")[0] == fn.split("(")[0]]
            if len(byname) != 1:
                raise PropertyError(f"function {raw.get('function')!r} is not one of the listed entry points")
            fn = byname[0]
        req = L3._clean(raw.get("require") or "true")
        ens = L3._clean(raw.get("ensure"))
        if _POST.search(req):
            raise PropertyError("'require' may not reference the state after the call (post.*)")
        f = sigs[fn]
        names = {p.name for p in f.params if p.name}
        for a in re.findall(r"(?<![\w.])arg\.([A-Za-z_]\w*)", req + " " + ens):
            if a not in names and not re.fullmatch(r"arg\d+", a):
                raise PropertyError(f"arg.{a} is not a parameter of {fn} (parameters: {sorted(names)})")
        if _MSGV.search(req + " " + ens) and f.state_mutability != "payable":
            req, ens = _MSGV.sub("0", req), _MSGV.sub("0", ens)
        template = "llm4_function"
        params = {"function": fn, "require": req, "ensure": ens, "observes": _observes(views, req, ens)}
        target = {"contract": contract.name, "functions": ["*"], "sequence": [fn]}
        functions = [fn]
    elif kind == "transition":
        req = L3._clean(raw.get("require") or "true")
        ens = L3._clean(raw.get("ensure"))
        if _POST.search(req):
            raise PropertyError("'require' may not reference the state after the call (post.*)")
        if _ARG.search(req + " " + ens) or re.search(r"\bs\d+\.", req + " " + ens):
            raise PropertyError("a transition holds for every entry point: it may not reference arguments (arg.*)")
        template = "llm4_transition"
        params = {"require": req, "ensure": ens, "observes": _observes(views, req, ens)}
        target = {"contract": contract.name, "functions": sorted(sigs)}
        functions = []
        bounds["sequence_depth"] = TRANSITION_DEPTH
    else:
        raise PropertyError(f"kind {raw.get('kind')!r} is not 'invariant', 'function' or 'transition'")
    toks, note = L3._constructor_args(contract)
    out = {"schema": "patchwarden.property/1", "id": f"llm4.proposal.{index}", "title": title,
           "kind": TEMPLATES[template], "template": template, "target": target,
           "params": {**params, "declared_family": family},
           "assumptions": {"attacker_model": "eoa", "caller_unauthorized": True,
                           "authorization_from_analysis": True, "callers": "single",
                           "caller_may_be_deployer": False},
           "bounds": bounds,
           "non_vacuity": [{"id": "last_step_success", "kind": "last_step_success", "required": False}],
           "evidence": {"source": "user", "requirement_basis": "user_specified",
                        "justification": f"Proposed by the model {model_name} from the source code; unreviewed "
                                         "(not an established requirement of the contract)",
                        "details": {"proposed_by": model_name, "family": family, "raw": raw}},
           "_functions": functions}
    if toks:  # deployed as the rule-inferred properties are (v3 deviation D3)
        out["deployment"] = {"constructor_args": toks}
        out["evidence"]["details"]["deployment"] = note
    return out


def compile_check(cfg, contract, prop_json: dict) -> None:
    """Compile the property once on a representative sequence (raises PropertyError with the reason)."""
    from patchwarden.properties.model import Property
    from patchwarden.properties.templates import compile_property, entry_points

    p = Property.model_validate({k: v for k, v in prop_json.items() if not k.startswith("_")})
    if p.template == "llm4_function":
        seq = [f for f in entry_points(contract, p)[0] if L3._sig_f(f) == p.params["function"]]
    else:
        seq = entry_points(contract, p)[0][:1]
    if not seq:
        raise PropertyError("no entry point to check the property on")
    plan = compile_property(cfg, contract, p, sequence=seq[:1])
    if not plan.supported:
        raise PropertyError("; ".join(plan.unsupported))


def _key(pj: dict) -> tuple:
    p = pj["params"]
    norm = lambda s: re.sub(r"\s+", "", str(s or ""))  # noqa: E731
    return (pj["template"], p.get("function"), norm(p.get("invariant")), norm(p.get("require")),
            norm(p.get("ensure")))


def candidates_of(uid: str, props: list[dict]):
    """Discovery candidates for validated property JSONs (ids are fixed here)."""
    from patchwarden.discovery.infer import Candidate

    out = []
    for i, pj in enumerate(props):
        pj = json.loads(json.dumps(pj))
        pid = "llm4." + L3._pid(uid, pj["evidence"]["details"]["raw"])[4:] + f".{i}"
        pj["id"] = pid
        fam = pj["evidence"]["details"]["family"]
        fns = pj.pop("_functions", [])
        out.append(Candidate(
            id=pid, family=f"model_proposed.{fam}", template=pj["template"], relation=None, title=pj["title"],
            status="proposed", rationale="proposed by the model from the source code (unreviewed)",
            applicability=[], evidence=[{"kind": "model_proposal", "raw": pj["evidence"]["details"]["raw"]}],
            assumptions=["attacker: one externally owned account, not the deployer, satisfying no authorization "
                         "predicate found by the analysis",
                         *([pj["evidence"]["details"]["deployment"]] if pj["evidence"]["details"].get("deployment")
                           else [])],
            functions=fns, variables=list(pj["params"].get("observes") or []), security_relevant=True,
            depth=pj["bounds"].get("sequence_depth") or 3, property=pj, applicability_status="applicable"))
    return out


# ------------------------------------------------------------------------------------------ proposal (model)
def _msg(exc: Exception) -> str:
    return " ".join(ln.strip() for ln in str(exc).splitlines() if ln.strip()
                    and not ln.strip().startswith("For further information"))[:400]


def _call(model, messages, budget, purpose: str, rec: dict):
    from patchwarden.pilot_v2.model import BudgetExhausted

    try:
        reply = model.ask(messages, budget=budget, purpose=purpose)
    except BudgetExhausted as exc:
        rec["stopped"] = str(exc)
        return None, None
    call = {"purpose": purpose, "messages": messages, "reply": reply.content,
            "thinking_chars": len(reply.thinking or ""), "record": reply.record}
    rec["calls"].append(call)
    return reply, call


def propose(model, files: list[tuple[str, str]], contract, cfg, uid: str,
            index: KB.Index | None = None) -> dict:
    """Ask the model (selection when ``index`` is given, then proposal and up to ``MAX_REPAIRS`` repairs); return
    the record with the validated properties. ``index=None``: no retrieval (the ablation arm)."""
    from patchwarden.pilot_v2.model import Budget

    views = V.views_of(contract)
    view = contract_view(contract, views)
    budget = Budget(max_calls=2 + MAX_REPAIRS, wall_s=MODEL_WALL_S)
    name = getattr(model, "name", "model")
    rec: dict = {"schema": SCHEMA, "unit": uid, "contract": contract.name, "view": view, "calls": [],
                 "accepted": [], "rejected": [], "duplicates": 0, "limits": limits(),
                 "retrieval": None}
    examples: list[KB.Entry] = []
    if index is not None:
        query = KB.contract_query(contract)
        short = index.search(query, SHORTLIST)
        ret = {"query_words": sorted(set(query)), "shortlist": [{"id": e.id, "name": e.name, "score": s}
                                                                for e, s in short]}
        rec["retrieval"] = ret
        reply, call = _call(model, selection_messages(files, view, [e for e, _ in short]), budget, "select", rec)
        if reply is None:
            rec["properties"] = 0
            return rec
        try:
            ret["selected"] = parse_selection(reply.content, [e.id for e, _ in short])
            ret["source"] = "model"
        except ProposalError as exc:
            call["errors"] = [f"selection reply: {exc}"]
            ret["selected"] = [{"id": e.id, "reason": "fallback: the selection reply could not be read"}
                               for e, _ in short[:MAX_EXAMPLES]]
            ret["source"] = "fallback_lexical"
        by_id = {e.id: e for e, _ in short}
        examples = [by_id[s["id"]] for s in ret["selected"]]
    messages = build_messages(files, view, examples)
    accepted: list[dict] = []
    keys: set = set()
    seen = 0
    for rnd in range(1 + MAX_REPAIRS):
        reply, call = _call(model, messages, budget, "propose" if rnd == 0 else "repair", rec)
        if reply is None:
            break
        call["round"] = rnd
        try:
            raws = parse_properties(reply.content)
        except ProposalError as exc:
            call["errors"] = [f"reply: {exc}"]
            messages = messages + [{"role": "assistant", "content": reply.content}, unreadable_message(str(exc))]
            continue
        rejected = []
        for raw in raws:
            if len(accepted) >= MAX_PROPERTIES:
                break
            try:
                pj = property_of(raw, contract, seen, name, views)
                compile_check(cfg, contract, pj)
            except (PropertyError, ValueError) as exc:
                rejected.append({"raw": raw, "reason": _msg(exc), "round": rnd})
                continue
            finally:
                seen += 1
            if _key(pj) in keys:
                rec["duplicates"] += 1
                continue
            keys.add(_key(pj))
            pj["evidence"]["details"]["round"] = rnd
            accepted.append(pj)
        call["accepted"] = len(accepted)
        call["errors"] = [f"{str(r['raw'].get('title') or '')[:80]}: {r['reason']}" for r in rejected]
        rec["rejected"] = rejected  # the rejections still standing after the last round
        if not rejected or len(accepted) >= MAX_PROPERTIES:
            break
        messages = messages + [{"role": "assistant", "content": reply.content},
                               repair_message(rejected, MAX_PROPERTIES - len(accepted))]
    rec["accepted"] = accepted
    rec["properties"] = len(accepted)
    rec["budget"] = budget.as_dict()
    return rec


# ------------------------------------------------------------------------------------------ templates
_VIEWS: dict[int, tuple[Any, list[V.View]]] = {}


def _views(contract) -> list[V.View]:
    """The contract's readable functions (computed once per contract object of this process)."""
    hit = _VIEWS.get(id(contract))
    if hit is None or hit[0] is not contract:
        hit = (contract, V.views_of(contract))
        _VIEWS[id(contract)] = hit
    return hit[1]


def _t_llm4_invariant(self, p, reg, points, il) -> dict:
    vs = _views(self.c)
    inv = p.params["invariant"]
    before = _POST.sub("pre.", inv)
    return {"assumptions": [V.compile_v4(before, DslContext(points, il, reg, max_point=0), vs)],
            "assertion": V.compile_v4(inv, DslContext(points, il, reg, max_point=points["post"]), vs),
            "default_covers": ["assumptions_satisfiable"],
            "notes": [f"model-proposed invariant, assumed before the sequence and asserted after it: {inv}"]}


def _last(self, what: str):
    st = self._steps
    if not st or st[-1].function is None:
        return None, {"assertion": "true", "unsupported": [f"{what}: the sequence has no concrete last call"]}
    return len(st) - 1, None


def _t_llm4_function(self, p, reg, points, il) -> dict:
    st = self._steps
    if not st or st[-1].function is None or L3._sig_f(st[-1].function) != p.params["function"]:
        return {"assertion": "true", "unsupported": ["llm4_function: the last call must be the property's function"]}
    last = len(st) - 1
    vs = _views(self.c)
    ctx = DslContext(points, il, reg, max_point=points["post"])
    req = V.compile_v4(L3._anchor(p.params.get("require") or "true", last), ctx, vs)
    ens = V.compile_v4(L3._anchor(p.params["ensure"], last), ctx, vs)
    return {"assertion": f"!ok{last} || !{req} || {ens}",
            "default_covers": ["assumptions_satisfiable", "last_step_success"],
            "notes": [f"model-proposed contract of {p.params['function']} (the last call): if it succeeds and "
                      f"{p.params.get('require')} held before it, then {p.params['ensure']}"]}


def _t_llm4_transition(self, p, reg, points, il) -> dict:
    last, bad = _last(self, "llm4_transition")
    if bad:
        return bad
    vs = _views(self.c)
    ctx = DslContext(points, il, reg, max_point=points["post"])
    anchor = lambda e: L3._anchor(e, last)  # noqa: E731  (pre. and msg.value of the LAST call)
    req = V.compile_v4(anchor(p.params.get("require") or "true"), ctx, vs)
    ens = V.compile_v4(anchor(p.params["ensure"]), ctx, vs)
    return {"assertion": f"!ok{last} || !{req} || {ens}",
            "default_covers": ["assumptions_satisfiable", "last_step_success"],
            "notes": [f"model-proposed transition, measured around the last call: if it succeeds and "
                      f"{p.params.get('require')} held before it, then {p.params['ensure']}"]}


def may_change(contract, prop, af) -> bool | None:
    """Pruning for enumerated units of invariants and transitions: the last call must write a variable the
    property observes (directly or through a view function it calls), or move ether when ether balances are
    observed. A view function whose reads are unknown observes everything (no pruning)."""
    from patchwarden.properties.templates import _facts_for

    if prop.template not in ("llm4_invariant", "llm4_transition"):
        return None
    f = _facts_for(contract, af)
    if f is None:
        return True
    for ec in f.external_calls:
        if ec.kind in ("delegatecall", "callcode") and ec.destination_kind != "constant" or \
                ec.destination_kind == "this":
            return True
    text = " ".join(str(prop.params.get(k) or "") for k in ("invariant", "require", "ensure"))
    if "eth(" in text and (f.state_mutability == "payable" or f.sends_eth or
                           any(ec.sends_value for ec in f.external_calls)):
        return True
    vs = _views(contract)
    for m in V._VIEW_START.finditer(text):
        if m.group(2) != "eth" and not any(v.name == m.group(2) and (v.reads or v.getter) for v in vs):
            return True  # a view whose reads are unknown
    return bool(set(prop.params.get("observes") or []) & set(f.state_writes or []))


_SAVED: dict = {}


def install_templates() -> None:
    """Register the three templates and the view-call capture (call after ``patchwarden.rules_v4.install()`` in the
    arm's child process)."""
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
    TemplateCompiler._t_llm4_invariant = _t_llm4_invariant
    TemplateCompiler._t_llm4_function = _t_llm4_function
    TemplateCompiler._t_llm4_transition = _t_llm4_transition
    X.PREFIX_TEMPLATES = set(X.PREFIX_TEMPLATES) | {"llm4_function"}
    base = explore_v3.may_change

    def _may(contract, prop, af):
        r = may_change(contract, prop, af)
        return base(contract, prop, af) if r is None else r

    explore_v3.may_change = _may
    X.build_pool = functools.partial(build_pool, _SAVED["build_pool"])
    V.install()


def build_pool(base, cfg, contract, items, depth=None):
    """The rules-v4 pool, then, for model invariants and transitions, the multi-call units in which some call writes
    nothing a later call reads are dropped (the main arm's rule for setup prefixes): such a sequence only repeats a
    shorter one."""
    from patchwarden.rules_v3.explore_v3 import _relevant_prefix

    pool, info = base(cfg, contract, items, depth=depth)
    props = {cand.id: prop for cand, prop in items}
    for cid, units in pool.items():
        if props[cid].template not in ("llm4_invariant", "llm4_transition"):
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
    V.uninstall()
    M.TEMPLATES.clear()
    M.TEMPLATES.update(_SAVED["templates"])
    for a in ("_t_llm4_invariant", "_t_llm4_function", "_t_llm4_transition"):
        if a in TemplateCompiler.__dict__:
            delattr(TemplateCompiler, a)
    X.PREFIX_TEMPLATES = _SAVED["prefix"]
    explore_v3.may_change = _SAVED["may_change"]
    X.build_pool = _SAVED["build_pool"]
    _VIEWS.clear()
    _SAVED.clear()
