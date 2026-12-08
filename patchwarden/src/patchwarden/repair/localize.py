"""Neuro-symbolic fault localization (Phase 4, Task 2).

:class:`FaultLocalizer` ranks the source regions most likely to cause a confirmed property violation. It
uses only blind evidence: the violated requirement (property spec), the complete witness (ordered
transactions with callers and arguments), the state the independent Anvil replay observed before and after
the sequence, Slither facts (per-function storage write effects with value provenance, authorization
predicates, guard comparisons, internal calls, source lines) and the Semantic Dependency Graph
(``enables`` / ``data_flow`` / ``guarded_by`` edges). Benchmark labels and reference fixes are never read.

**Counterexample-guided backward slicing** (mode ``combined``). Start from the variables the property
observes and the variables whose observed value changed on replay. Walk the witness steps from the last to
the first; in each executed function, every storage write to a relevant variable joins the slice, and its
data sources join the relevant set (``storage:x`` values and read-modify-write operands, plus mapping keys
and parameters, which are attacker inputs in the witness). The guards of each sliced function
(authorization predicates and storage comparisons in ``require``) are recorded. ``enables`` and
``data_flow`` edges between the executed functions give the transaction dependencies. Writers of relevant
variables that the witness did not execute are added with a lower weight.

**Candidates.** One per (function, fault class): ``missing_authorization_guard``,
``incorrect_state_update``, ``accounting_update``, ``arithmetic_overflow``, ``missing_state_check``.
Each carries its anchor (file, contract, function, line range, byte range, region hash), the relevant
statements and dependencies, the witness steps that executed it, the reasons, a score and the per-feature
values behind the score.

**The ranking is heuristic.** The weights in :data:`WEIGHTS` were set by hand on development examples; the
score is not a probability and the top candidate is not guaranteed to be the root cause.

Modes (for ablation, Task 9): ``none`` (no localization; the whole contract is editable), ``static``
(property + static facts only, no witness), ``counterexample`` (witness + replay only, no static slicing or
SDG), ``combined`` (both), ``combined_rerank`` (combined, then optionally reranked by the selected SLM; the
heuristic score is kept next to the model's rank).
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from patchwarden.analysis.facts import ContractFacts, FunctionFacts

LOCALIZATION_SCHEMA = "patchwarden.fault_localization/1"
MODES = ("none", "static", "counterexample", "combined", "combined_rerank")

FAMILY = {"authority_integrity": "access_control", "account_isolation": "accounting",
          "no_wraparound": "arithmetic",
          "step_transitions": "state_transition", "terminal_absorbing": "state_transition",
          "single_use": "state_transition",
          "ledger_credit": "accounting", "transfer_conservation": "accounting",
          "equivalent_operations": "accounting", "ether_outflow_bounded": "accounting",
          "idempotent": "relational"}
CLASS_FOR_FAMILY = {"access_control": "missing_authorization_guard", "accounting": "accounting_update",
                    "arithmetic": "arithmetic_overflow", "state_transition": "missing_state_check",
                    "relational": "incorrect_state_update"}
# Hand-set (development examples only); see the module docstring. They sum to 1.
WEIGHTS = {"template_match": 0.25, "unguarded": 0.20, "attacker_input": 0.15, "in_witness": 0.15,
           "sibling_guarded": 0.10, "enables_violation": 0.05, "slice_distance": 0.07, "step_proximity": 0.03}
ATTACKER_KINDS = ("param:", "msg.sender", "msg.value", "tx.origin")


@dataclass
class Region:
    file: str
    contract: str
    function: str
    start_line: int
    end_line: int
    byte_start: int
    byte_end: int
    sha256: str
    text: str

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class FaultCandidate:
    id: str
    fault_class: str
    file: str
    contract: str
    function: str
    function_region: Region  # where edits are allowed for this candidate
    focus_lines: list[int]  # the statements the evidence points at
    statements: list[dict] = field(default_factory=list)
    guards: list[dict] = field(default_factory=list)
    dependencies: list[dict] = field(default_factory=list)
    cex_steps: list[int] = field(default_factory=list)
    rationale: list[str] = field(default_factory=list)
    features: dict = field(default_factory=dict)
    score: float = 0.0
    rank: int = 0
    heuristic: bool = True
    rerank: dict | None = None
    context: dict = field(default_factory=dict)  # callers, callees, modifiers, storage reads/writes

    def anchor(self) -> dict:
        r = self.function_region
        return {"file": r.file, "contract": r.contract, "function": r.function, "lines": [r.start_line, r.end_line],
                "src": f"{r.byte_start}:{r.byte_end - r.byte_start}", "region_sha256": r.sha256}

    def as_dict(self) -> dict:
        d = asdict(self)
        d["anchor"] = self.anchor()
        return d


@dataclass
class Localization:
    schema: str
    mode: str
    contract: str
    file: str
    property_id: str
    template: str
    family: str
    violated_variables: list[str]
    relevant_variables: list[str]
    slice: list[dict]
    transaction_dependencies: list[dict]
    candidates: list[FaultCandidate]
    allowed_regions: list[Region]
    notes: list[str]
    runtime_s: float = 0.0
    heuristic_ranking: bool = True
    contract_context: dict = field(default_factory=dict)  # state variables, pragma, imports

    def top(self, k: int) -> list[FaultCandidate]:
        return self.candidates[:k]

    def as_dict(self) -> dict:
        d = {k: v for k, v in asdict(self).items() if k not in ("candidates", "allowed_regions")}
        d["candidates"] = [c.as_dict() for c in self.candidates]
        d["allowed_regions"] = [r.as_dict() for r in self.allowed_regions]
        return d


# ------------------------------------------------------------------------------------------ helpers
_OBS = re.compile(r"^(pre|post)\.([A-Za-z_][A-Za-z0-9_]*)")


def observed_changes(pre: dict, post: dict) -> dict[str, dict]:
    """Variables observed by the replay and whether their value changed: {var: {pre, post, changed}}."""
    def by_var(state: dict) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in (state or {}).items():
            m = _OBS.match(str(k))
            if m:
                out.setdefault(m.group(2), v)
        return out
    a, b = by_var(pre), by_var(post)
    return {v: {"pre": a.get(v), "post": b.get(v), "changed": (v in a and v in b and a[v] != b[v])}
            for v in sorted(set(a) | set(b))}


def property_variables(task) -> list[str]:
    p = task.requirement.get("params") or {}
    out = []
    for k in ("variable", "ledger", "observe"):
        if isinstance(p.get(k), str):
            out.append(p[k])
    if isinstance(p.get("variables"), list):
        out += [v for v in p["variables"] if isinstance(v, str)]
    out += [v for v in task.candidate_variables if isinstance(v, str)]
    return sorted(dict.fromkeys(out))


class _Source:
    def __init__(self, text: str):
        self.text = text
        self.lines = text.split("\n")
        self.offsets = [0]
        for ln in self.lines:
            self.offsets.append(self.offsets[-1] + len(ln.encode("utf-8")) + 1)

    def region(self, file: str, contract: str, function: str, a: int, b: int) -> Region:
        a, b = max(1, a), min(len(self.lines), b)
        text = "\n".join(self.lines[a - 1:b])
        return Region(file=file, contract=contract, function=function, start_line=a, end_line=b,
                      byte_start=self.offsets[a - 1], byte_end=self.offsets[b] - 1,
                      sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(), text=text)

    def line(self, n: int) -> str:
        return self.lines[n - 1].strip() if 1 <= n <= len(self.lines) else ""


def _sig(f: FunctionFacts) -> str:
    if f.is_constructor:
        return "constructor"
    if f.is_fallback:
        return "fallback"
    if f.is_receive:
        return "receive"
    return f.signature or f.name


def _is_attacker_kind(kind: Any) -> bool:
    return isinstance(kind, str) and kind.startswith(ATTACKER_KINDS)


class FaultLocalizer:
    def __init__(self, contract: ContractFacts, sdg: dict, source_text: str, file: str, mode: str = "combined",
                 max_candidates: int = 8):
        if mode not in MODES:
            raise ValueError(f"unknown localization mode {mode!r} (choose from {MODES})")
        self.c = contract
        self.sdg = sdg or {"edges": []}
        self.src = _Source(source_text)
        self.file = file
        self.mode = mode
        self.max_candidates = max_candidates
        self.fns = {_sig(f): f for f in contract.functions}

    # ---------------------------------------------------------------- public
    def localize(self, task, reranker=None) -> Localization:
        t0 = time.monotonic()
        template = task.requirement.get("template") or ""
        family = FAMILY.get(template, "other")
        notes = ["the ranking is heuristic (hand-set weights); a high score is not evidence of the root cause"]
        pvars = property_variables(task)
        if self.mode == "none":
            loc = self._result(task, template, family, pvars, pvars, [], [], [], notes +
                               ["mode none: no localization; the whole contract is editable"], t0)
            loc.allowed_regions = [self.src.region(self.file, self.c.name, "*", min(self.c.lines), max(self.c.lines))]
            loc.contract_context = self._contract_context()
            return loc
        steps = [s.get("function") for s in task.witness.get("steps") or []] if self.mode != "static" else []
        changes = observed_changes(task.replay.pre_state, task.replay.post_state) if self.mode != "static" else {}
        violated = sorted(dict.fromkeys(pvars + [v for v, ch in changes.items() if ch["changed"]]))
        if self.mode == "counterexample":
            cands, slice_nodes, deps, relevant = self._counterexample_only(task, steps, changes, family)
        else:
            cands, slice_nodes, deps, relevant = self._slice(task, steps, violated, family,
                                                             use_witness=self.mode != "static")
        cands.sort(key=lambda c: (-c.score, c.function_region.start_line, c.fault_class))
        cands = cands[: self.max_candidates]
        for i, c in enumerate(cands, 1):
            c.rank, c.id = i, f"L{i}"
        loc = self._result(task, template, family, violated, relevant, slice_nodes, deps, cands, notes, t0)
        if self.mode == "combined_rerank" and reranker is not None and cands:
            reranker(loc)  # records the model's ranking on each candidate and re-sorts (see patch.rerank)
        loc.allowed_regions = self._allowed(loc.candidates)
        for c in loc.candidates:
            c.context = self._fn_context(c.function)
        loc.contract_context = self._contract_context()
        loc.runtime_s = round(time.monotonic() - t0, 3)
        return loc

    # ---------------------------------------------------------------- internals
    def _result(self, task, template, family, violated, relevant, slice_nodes, deps, cands, notes, t0) -> Localization:
        return Localization(schema=LOCALIZATION_SCHEMA, mode=self.mode, contract=self.c.name, file=self.file,
                            property_id=task.requirement.get("id") or task.candidate_id, template=template,
                            family=family, violated_variables=list(violated), relevant_variables=sorted(relevant),
                            slice=slice_nodes, transaction_dependencies=deps, candidates=cands, allowed_regions=[],
                            notes=notes, runtime_s=round(time.monotonic() - t0, 3))

    def _allowed(self, cands: list[FaultCandidate], k: int = 3) -> list[Region]:
        seen, out = set(), []
        for c in cands[:k]:
            key = (c.function_region.start_line, c.function_region.end_line)
            if key not in seen:
                seen.add(key)
                out.append(c.function_region)
        return out

    def _fn_region(self, f: FunctionFacts) -> Region:
        lines = f.lines or [0]
        return self.src.region(self.file, self.c.name, _sig(f), min(lines), max(lines))

    def _owner_of_line(self, line: int | None, default: FunctionFacts) -> FunctionFacts:
        if line is None:
            return default
        best = None
        for f in self.c.functions:
            if f.lines and min(f.lines) <= line <= max(f.lines):
                if best is None or (max(f.lines) - min(f.lines)) < (max(best.lines) - min(best.lines)):
                    best = f
        return best or default

    def _fn_context(self, fname: str) -> dict:
        f = self.fns.get(fname)
        if f is None:
            return {}
        def short(x: str) -> str:
            return x.split(".")[-1]
        called_by = sorted(_sig(g) for g in self.c.functions
                           if any(short(ic).split("(")[0] == f.name for ic in g.internal_calls or []))
        return {"callers": called_by, "callees": sorted({short(x) for x in f.internal_calls or []}),
                "modifiers": list(f.modifiers or []), "reads": sorted(set(f.state_reads or [])),
                "writes": sorted(set(f.state_writes or [])), "visibility": f.visibility,
                "mutability": f.state_mutability}

    def _contract_context(self) -> dict:
        code = "\n".join(self.src.lines)
        return {"state_variables": [{"name": v.name, "type": v.type, "visibility": v.visibility,
                                     "constant": v.constant, "immutable": v.immutable} for v in self.c.state_vars],
                "pragma": re.findall(r"pragma\s+[^;]+;", code), "imports": re.findall(r"\bimport\s+[^;]+;", code),
                "inheritance": list(self.c.inheritance or []),
                "modifiers_used": sorted({m for f in self.c.functions for m in f.modifiers or []})}

    def _edges(self, kind: str) -> list[dict]:
        return [e for e in self.sdg.get("edges") or [] if e.get("kind") == kind]

    def _guards(self, f: FunctionFacts, relevant: set[str]) -> list[dict]:
        g = [{"kind": "authorization", "variable": a.variable, "principal": a.principal, "via": a.via,
              "expression": a.expression, "lines": a.lines} for a in f.authorization]
        g += [{"kind": "comparison", "variable": x.get("variable"), "op": x.get("op"), "other": x.get("other"),
               "line": x.get("line"), "expression": x.get("expression")}
              for x in f.guard_comparisons if x.get("variable") in relevant]
        return g

    def _guarded_principal_vars(self) -> set[str]:
        """Variables that authorization predicates compare the caller against anywhere in the contract."""
        return {a.variable for f in self.c.functions for a in f.authorization}

    def _slice(self, task, steps: list[str], violated: list[str], family: str, use_witness: bool):
        relevant: set[str] = set(violated)
        depth: dict[str, int] = {v: 0 for v in violated}
        slice_nodes: list[dict] = []
        writes: dict[tuple[str, int], dict] = {}  # (function, line) -> write node
        executed: dict[str, list[int]] = {}
        for i, s in enumerate(steps):
            executed.setdefault(s, []).append(i)
        order = list(reversed(range(len(steps)))) if use_witness else []
        visited_fns = [(steps[i], i) for i in order]
        if not use_witness:  # static: every writer of a relevant variable, iterated to a fixed point
            visited_fns = [(name, None) for name in self.fns]
        changed = True
        rounds = 0
        while changed and rounds < 4:
            changed, rounds = False, rounds + 1
            for name, step in visited_fns:
                f = self.fns.get(name)
                if f is None:
                    continue
                for w in f.write_effects:
                    var = w.get("variable")
                    if var not in relevant:
                        continue
                    owner = self._owner_of_line(w.get("line"), f)
                    key = (_sig(owner), w.get("line") or 0)
                    node = writes.get(key)
                    if node is None:
                        node = {"kind": "write", "function": _sig(owner), "entry": name, "line": w.get("line"),
                                "variable": var, "keys": w.get("keys") or [], "op": w.get("op"),
                                "operator": w.get("operator"), "operand": w.get("operand"), "value": w.get("value"),
                                "unchecked": bool(w.get("unchecked")), "expression": w.get("expression"),
                                "code": self.src.line(w.get("line") or 0), "steps": [], "distance": depth.get(var, 0)}
                        writes[key] = node
                        slice_nodes.append(node)
                    if step is not None and step not in node["steps"]:
                        node["steps"].append(step)
                    for src_kind in (w.get("value"), w.get("operand")):
                        if isinstance(src_kind, str) and src_kind.startswith("storage:"):
                            sv = src_kind.split(":", 1)[1]
                            if sv not in relevant:
                                relevant.add(sv)
                                depth[sv] = depth.get(var, 0) + 1
                                changed = True
            if use_witness:
                break  # a single backward pass over the steps (later writers were visited first)
        if use_witness:  # second backward pass: data sources found late can be written by EARLIER steps
            for i in reversed(range(len(steps))):
                f = self.fns.get(steps[i])
                if f is None:
                    continue
                for w in f.write_effects:
                    var = w.get("variable")
                    if var in relevant:
                        owner = self._owner_of_line(w.get("line"), f)
                        key = (_sig(owner), w.get("line") or 0)
                        if key not in writes:
                            node = {"kind": "write", "function": _sig(owner), "entry": steps[i], "line": w.get("line"),
                                    "variable": var, "keys": w.get("keys") or [], "op": w.get("op"),
                                    "operator": w.get("operator"), "operand": w.get("operand"), "value": w.get("value"),
                                    "unchecked": bool(w.get("unchecked")), "expression": w.get("expression"),
                                    "code": self.src.line(w.get("line") or 0), "steps": [i],
                                    "distance": depth.get(var, 0)}
                            writes[key] = node
                            slice_nodes.append(node)
                        elif i not in writes[key]["steps"]:
                            writes[key]["steps"].append(i)
            # writers the witness did not execute (lower weight: in_witness = 0)
            for name, f in self.fns.items():
                if name in executed or f.is_constructor:
                    continue
                for w in f.write_effects:
                    if w.get("variable") in relevant:
                        owner = self._owner_of_line(w.get("line"), f)
                        key = (_sig(owner), w.get("line") or 0)
                        if key not in writes:
                            node = {"kind": "write", "function": _sig(owner), "entry": name, "line": w.get("line"),
                                    "variable": w.get("variable"), "keys": w.get("keys") or [], "op": w.get("op"),
                                    "operator": w.get("operator"), "operand": w.get("operand"),
                                    "value": w.get("value"), "unchecked": bool(w.get("unchecked")),
                                    "expression": w.get("expression"), "code": self.src.line(w.get("line") or 0),
                                    "steps": [], "distance": depth.get(w.get("variable"), 0)}
                            writes[key] = node
                            slice_nodes.append(node)
        # transaction dependencies among executed functions (SDG)
        deps = []
        if use_witness:
            for e in self._edges("enables") + self._edges("data_flow"):
                a, b = e["src"].removeprefix("fn:"), e["dst"].removeprefix("fn:")
                ia, ib = executed.get(a), executed.get(b)
                if ia and ib and min(ia) < max(ib) and (set(e.get("variables") or []) & relevant):
                    deps.append({"kind": "transaction", "edge": e["kind"], "from": a, "to": b,
                                 "variables": sorted(set(e.get("variables") or []) & relevant),
                                 "steps": [min(ia), max(ib)]})
        cands = self._candidates_from_slice(task, slice_nodes, relevant, family, steps, executed, deps)
        return cands, slice_nodes, deps, relevant

    def _candidates_from_slice(self, task, slice_nodes, relevant, family, steps, executed, deps):
        last = len(steps) - 1
        principals = self._guarded_principal_vars()
        violating_fn = steps[-1] if steps else None
        enables_violation = {d["from"] for d in deps if d["to"] == violating_fn}
        by_fn: dict[str, list[dict]] = {}
        for n in slice_nodes:
            by_fn.setdefault(n["function"], []).append(n)
        cands: list[FaultCandidate] = []
        for fname, nodes in by_fn.items():
            f = self.fns.get(fname) or self.fns.get(nodes[0]["entry"])
            if f is None or f.is_constructor:
                continue
            entry = self.fns.get(nodes[0]["entry"], f)
            guards = self._guards(entry, relevant)
            has_auth = bool(entry.authorization)
            guards_on_relevant = [g for g in guards if g["kind"] == "comparison"]
            attacker = any(_is_attacker_kind(n["value"]) or _is_attacker_kind(n["operand"]) or
                           any(_is_attacker_kind(k) for k in n["keys"]) for n in nodes)
            stepset = sorted({s for n in nodes for s in n["steps"]})
            in_witness = 1.0 if stepset else 0.0
            prox = (1.0 / (1 + (last - max(stepset)))) if stepset else 0.0
            dist = min(n["distance"] for n in nodes)
            sibling = 1.0 if (not has_auth and principals and any(
                g.authorization for g in self.c.functions if _sig(g) != _sig(entry) and not g.is_constructor)) else 0.0
            arith = [n for n in nodes if n["op"] == "rmw" and n["operator"] in ("+", "-", "*")]
            classes: list[str] = []
            if not has_auth and (attacker or family == "access_control"):
                classes.append("missing_authorization_guard")
            if family == "state_transition" and not guards_on_relevant:
                classes.append("missing_state_check")
            if family == "arithmetic" and arith:
                classes.append("arithmetic_overflow")
            if family == "accounting":
                classes.append("accounting_update")
            classes.append("incorrect_state_update")
            for cls in dict.fromkeys(classes):
                match = 1.0 if CLASS_FOR_FAMILY.get(family) == cls else (0.5 if cls == "incorrect_state_update" else 0.0)
                if cls == "missing_authorization_guard":
                    unguarded = 0.0 if has_auth else 1.0
                elif cls == "missing_state_check":
                    unguarded = 0.0 if guards_on_relevant else 1.0
                else:
                    unguarded = 0.0
                feats = {"template_match": match, "unguarded": unguarded, "attacker_input": 1.0 if attacker else 0.0,
                         "in_witness": in_witness, "sibling_guarded": sibling if cls == "missing_authorization_guard" else 0.0,
                         "enables_violation": 1.0 if (_sig(entry) in enables_violation or fname in enables_violation) else 0.0,
                         "slice_distance": round(1.0 / (1 + dist), 4), "step_proximity": round(prox, 4)}
                if self.mode == "static":
                    feats["in_witness"] = feats["step_proximity"] = feats["enables_violation"] = 0.0
                score = round(sum(WEIGHTS[k] * v for k, v in feats.items()), 4)
                focus = sorted({n["line"] for n in nodes if n["line"]})
                if cls == "arithmetic_overflow":
                    focus = sorted({n["line"] for n in arith if n["line"]}) or focus
                why = self._why(cls, entry, nodes, guards, attacker, stepset, dist, sibling, family)
                cands.append(FaultCandidate(
                    id="", fault_class=cls, file=self.file, contract=self.c.name, function=fname,
                    function_region=self._fn_region(f), focus_lines=focus,
                    statements=[{k: n[k] for k in ("line", "code", "variable", "keys", "op", "operator", "operand",
                                                   "value", "unchecked", "expression", "steps", "distance")}
                                for n in nodes],
                    guards=guards, dependencies=[d for d in deps if fname in (d["from"], d["to"])],
                    cex_steps=stepset, rationale=why, features=feats, score=score))
        return cands

    def _why(self, cls, f, nodes, guards, attacker, stepset, dist, sibling, family) -> list[str]:
        out = []
        vars_ = sorted({n["variable"] for n in nodes})
        lines = sorted({n["line"] for n in nodes if n["line"]})
        if stepset:
            out.append(f"executed in witness step(s) {stepset} and writes {', '.join(vars_)} (line(s) {lines}), "
                       f"which the violated observation depends on (slice distance {dist})")
        else:
            out.append(f"writes {', '.join(vars_)} (line(s) {lines}) that the property depends on (not executed by "
                       "the witness)")
        if attacker:
            out.append("the written value or key comes from caller-controlled input (parameters, msg.sender or "
                       "msg.value), which the witness's attacker supplied")
        if cls == "missing_authorization_guard":
            out.append("no authorization predicate guards this function" +
                       ("; other state-changing functions do check the caller (inconsistent guarding)" if sibling else ""))
        if cls == "missing_state_check":
            out.append("no require/guard compares the state variable(s) this function writes")
        if cls == "arithmetic_overflow":
            out.append("read-modify-write arithmetic on the observed variable (wraps below solc 0.8 or in unchecked)")
        if cls == "accounting_update":
            out.append("updates a ledger the conservation/credit property constrains (wrong account, amount or "
                       "missing sufficiency check)")
        if guards:
            exprs = dict.fromkeys(g.get("expression") or f"{g['variable']} {g.get('op')} {g.get('other')}" for g in guards)
            out.append("existing guards: " + "; ".join(exprs)[:300])
        return out

    def _counterexample_only(self, task, steps, changes, family):
        """Witness + replay only: the functions the witness executed, later steps first, with their direct writes
        of variables the replay observed changing. No data-dependency slicing, guard analysis or SDG."""
        changed = {v for v, ch in changes.items() if ch["changed"]} or set(property_variables(task))
        cands, nodes_all = [], []
        last = len(steps) - 1
        seen = set()
        for i in reversed(range(len(steps))):
            name = steps[i]
            f = self.fns.get(name)
            if f is None or name in seen:
                continue
            seen.add(name)
            nodes = [{"line": w.get("line"), "code": self.src.line(w.get("line") or 0), "variable": w.get("variable"),
                      "keys": w.get("keys") or [], "op": w.get("op"), "operator": w.get("operator"),
                      "operand": w.get("operand"), "value": w.get("value"), "unchecked": bool(w.get("unchecked")),
                      "expression": w.get("expression"), "steps": [j for j, s in enumerate(steps) if s == name],
                      "distance": 0} for w in f.write_effects]
            hits = [n for n in nodes if n["variable"] in changed]
            nodes_all += hits
            prox = 1.0 / (1 + (last - i))
            feats = {"step_proximity": round(prox, 4), "writes_observed_change": 1.0 if hits else 0.0}
            score = round(0.6 * feats["writes_observed_change"] + 0.4 * prox, 4)
            cands.append(FaultCandidate(
                id="", fault_class="incorrect_state_update" if hits else "executed_function", file=self.file,
                contract=self.c.name, function=name, function_region=self._fn_region(f),
                focus_lines=sorted({n["line"] for n in hits if n["line"]}) or [min(f.lines or [0])],
                statements=hits or nodes, cex_steps=[j for j, s in enumerate(steps) if s == name],
                rationale=[f"executed by witness step(s) {[j for j, s in enumerate(steps) if s == name]}",
                           ("writes " + ", ".join(sorted({n['variable'] for n in hits})) + ", observed changed on replay")
                           if hits else "does not write a variable observed changed on replay"],
                features=feats, score=score))
        return cands, nodes_all, [], changed
