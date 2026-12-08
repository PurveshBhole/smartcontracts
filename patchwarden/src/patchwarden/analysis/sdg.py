"""Semantic Dependency Graph (SDG), built from Slither facts (no new analysis engine).

Nodes
  ``fn:<name>``    functions (entry points, internal functions, constructor, fallback/receive)
  ``var:<name>``   storage variables (type, slot, mapping keys, enum members)
  ``auth:<k>``     authorization predicates (``msg.sender == owner``, ``admins[msg.sender]``)
  ``ext:<fn>#i``   external interactions (call/transfer/send/delegatecall/high-level)
  ``env:<name>``   block/transaction environment inputs

Edges
  ``calls``          fn -> fn       internal call
  ``reads``          fn -> var      state read (``in_guard``: read inside a condition)
  ``writes``         fn -> var      state write, with the write effects (key/value provenance)
  ``guard_compares`` fn -> var      storage comparison inside require/assert (op + other side)
  ``guarded_by``     fn -> auth     authorization check guarding the function
  ``auth_reads``     auth -> var    variable an authorization predicate depends on
  ``interacts``      fn -> ext      external interaction (``sends_value``)
  ``reads_env``      fn -> env      environment dependency
  ``enables``        fn -> fn       state-transition dependency: the source writes a variable the
                                    target reads in a guard (the source can change whether the
                                    target is executable)
  ``data_flow``      fn -> fn       the source writes a variable the target reads outside guards

``summaries`` give per-variable writers/readers/guard-readers and per-function enablers; they are
derived only from the edges above, so every inferred property can cite the edges it relies on.
"""

from __future__ import annotations

from typing import Any

from patchwarden.analysis.facts import ContractFacts, FunctionFacts
from patchwarden.util.jsonio import read_json, write_json

SDG_SCHEMA = "patchwarden.sdg/1"


def fn_id(f: FunctionFacts) -> str:
    if f.is_constructor:
        return "fn:constructor"
    if f.is_fallback:
        return "fn:fallback()"
    if f.is_receive:
        return "fn:receive()"
    return f"fn:{f.signature or f.name}"


def fn_label(f: FunctionFacts) -> str:
    return fn_id(f)[3:]


def _canonical_tail(name: str) -> str:
    """'Contract.f(uint256)' -> 'f(uint256)'."""
    return name.split(".", 1)[1] if "." in name.split("(", 1)[0] else name


def build_sdg(c: ContractFacts) -> dict:
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def node(nid: str, kind: str, **attrs: Any) -> str:
        nodes.setdefault(nid, {"id": nid, "kind": kind, **attrs})
        return nid

    def edge(src: str, dst: str, kind: str, **attrs: Any) -> None:
        edges.append({"src": src, "dst": dst, "kind": kind, **attrs})

    for v in c.state_vars:
        if v.constant:
            continue
        node(f"var:{v.name}", "state", name=v.name, type=v.type, slot=v.slot, mapping=v.is_mapping,
             key_abis=v.key_abis, value_abi=v.value_abi, enum_values=v.enum_values, observable=v.observable,
             immutable=v.immutable)
    by_tail = {}
    for f in c.functions:
        fid = node(fn_id(f), "function", name=f.name, signature=f.signature, entry_point=f.is_entry_point,
                   constructor=f.is_constructor, fallback=f.is_fallback, receive=f.is_receive,
                   mutability=f.state_mutability, payable=f.payable, guarded=f.guarded, modifiers=f.modifiers,
                   sends_eth=f.sends_eth, selfdestruct=f.selfdestruct, lines=f.lines,
                   params=[{"name": p.name, "type": p.type} for p in f.params])
        if f.signature:
            by_tail[f.signature] = fid
        by_tail.setdefault(f.name, fid)
    for f in c.functions:
        fid = fn_id(f)
        for ic in f.internal_calls:
            tail = _canonical_tail(ic)
            dst = by_tail.get(tail) or by_tail.get(tail.split("(", 1)[0])
            if dst and dst != fid:
                edge(fid, dst, "calls")
        guard_vars = set(f.conditions_read_vars) | {g["variable"] for g in f.guard_comparisons}
        for v in f.state_reads:
            if f"var:{v}" in nodes:
                edge(fid, f"var:{v}", "reads", in_guard=v in guard_vars)
        for v in f.state_writes:
            if f"var:{v}" in nodes:
                effs = [e for e in f.write_effects if e["variable"] == v]
                edge(fid, f"var:{v}", "writes", effects=effs, direct=v in f.direct_state_writes)
        for g in f.guard_comparisons:
            if f"var:{g['variable']}" in nodes:
                edge(fid, f"var:{g['variable']}", "guard_compares",
                     **{k: g.get(k) for k in ("keys", "op", "other", "via", "line", "expression")})
        for p in f.authorization:
            aid = node(f"auth:{p.kind}:{p.principal}:{p.variable}", "auth", predicate_kind=p.kind,
                       principal=p.principal, variable=p.variable, expression=p.expression)
            edge(fid, aid, "guarded_by", via=p.via, lines=p.lines)
            if f"var:{p.variable}" in nodes:
                edge(aid, f"var:{p.variable}", "auth_reads")
        for i, ec in enumerate(f.external_calls):
            eid = node(f"ext:{fn_label(f)}#{i}", "external", call_kind=ec.kind, destination=ec.destination,
                       destination_kind=ec.destination_kind, sends_value=ec.sends_value,
                       forwards_all_gas=ec.forwards_all_gas, expression=ec.expression)
            edge(fid, eid, "interacts", sends_value=ec.sends_value)
        for env in f.env_reads:
            edge(fid, node(f"env:{env}", "env", name=env), "reads_env")
    for p in c.authority_candidates:  # predicates in modifiers not applied anywhere still matter
        aid = node(f"auth:{p.kind}:{p.principal}:{p.variable}", "auth", predicate_kind=p.kind,
                   principal=p.principal, variable=p.variable, expression=p.expression)
        if f"var:{p.variable}" in nodes and not any(e["src"] == aid and e["kind"] == "auth_reads" for e in edges):
            edge(aid, f"var:{p.variable}", "auth_reads")

    # state-transition dependencies between entry points (including the constructor as a writer)
    actors = [f for f in c.functions if f.is_entry_point or f.is_constructor]
    for a in actors:
        writes = set(a.state_writes)
        for b in actors:
            if b.is_constructor or a is b and not a.is_entry_point:
                continue
            guard_vars = set(b.conditions_read_vars) | {g["variable"] for g in b.guard_comparisons}
            enabling = sorted(writes & guard_vars)
            flowing = sorted((writes & set(b.state_reads)) - set(enabling))
            if enabling:
                edge(fn_id(a), fn_id(b), "enables", variables=enabling)
            if flowing:
                edge(fn_id(a), fn_id(b), "data_flow", variables=flowing)

    return {"schema": SDG_SCHEMA, "contract": c.name, "solc_version": c.solc_version,
            "nodes": sorted(nodes.values(), key=lambda n: n["id"]), "edges": edges,
            "summaries": _summaries(c, edges)}


def _summaries(c: ContractFacts, edges: list[dict]) -> dict:
    entry = {fn_id(f): f for f in c.functions if f.is_entry_point and not f.is_constructor}
    variables: dict[str, dict] = {}
    for v in c.state_vars:
        if v.constant:
            continue
        vid = f"var:{v.name}"
        writers = sorted({e["src"] for e in edges if e["kind"] == "writes" and e["dst"] == vid})
        variables[v.name] = {
            "writers": writers,
            "entry_writers": [w for w in writers if w in entry],
            "unguarded_entry_writers": [w for w in writers if w in entry and not entry[w].guarded],
            "constructor_writes": "fn:constructor" in writers,
            "readers": sorted({e["src"] for e in edges if e["kind"] == "reads" and e["dst"] == vid}),
            "guard_readers": sorted({e["src"] for e in edges if e["kind"] in ("reads", "guard_compares")
                                     and e["dst"] == vid and (e["kind"] == "guard_compares" or e.get("in_guard"))}),
            "auth_predicates": sorted({e["src"] for e in edges if e["kind"] == "auth_reads" and e["dst"] == vid}),
            "write_effects": [eff for e in edges if e["kind"] == "writes" and e["dst"] == vid
                              for eff in e.get("effects", [])],
        }
    functions: dict[str, dict] = {}
    for fid, f in entry.items():
        enablers = sorted({e["src"] for e in edges if e["kind"] == "enables" and e["dst"] == fid})
        functions[fid] = {
            "guarded": f.guarded,
            "payable": f.payable,
            "sends_eth": f.sends_eth,
            "writes": sorted(f.state_writes),
            "guard_variables": sorted(set(f.conditions_read_vars) | {g["variable"] for g in f.guard_comparisons}),
            "enabled_by": enablers,
            # a guard on state that only another entry point can establish => the function's
            # interesting behaviour needs a prior transaction (depth >= 2)
            "needs_prior_transaction": bool([x for x in enablers if x not in ("fn:constructor", fid)]),
            "external_interactions": [e["dst"] for e in edges if e["kind"] == "interacts" and e["src"] == fid],
        }
    return {"variables": variables, "functions": functions}


def write_sdg(sdg: dict, path) -> None:
    write_json(path, sdg)


def read_sdg(path) -> dict:
    sdg = read_json(path)
    if sdg.get("schema") != SDG_SCHEMA:
        raise ValueError(f"not an SDG file ({sdg.get('schema')!r})")
    return sdg


def edges_of(sdg: dict, kind: str, src: str | None = None, dst: str | None = None) -> list[dict]:
    return [e for e in sdg["edges"] if e["kind"] == kind and (src is None or e["src"] == src)
            and (dst is None or e["dst"] == dst)]
