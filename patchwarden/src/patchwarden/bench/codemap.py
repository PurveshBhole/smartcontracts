"""Evaluation-side code map of a benchmark case (Phase 3, task 1).

The root-cause matcher needs *where* things happen in the source: function spans and header lines,
storage writes, value transfers and guard reads, each with its line. The map is computed by the
evaluator from the case's source (blind view: same line numbers as the benchmark file, no labels),
independently of any tool's own artifacts, so findings of every tool and every framework version
are located with the same map."""

from __future__ import annotations

from pathlib import Path

from patchwarden.config import Config
from patchwarden.util.jsonio import read_json, write_json

CODEMAP_SCHEMA = "patchwarden.codemap/1"
SPECIAL = {"<fallback>": "fallback", "<receive>": "receive", "fallback()": "fallback", "receive()": "receive"}


def norm_fn(name: str) -> str:
    return SPECIAL.get(name, name)


def _fn_key(f) -> str:
    if f.is_fallback:
        return "fallback"
    if f.is_receive:
        return "receive"
    if f.is_constructor:
        return "constructor"
    return f.signature or f.name


def contract_map(c) -> dict:
    fns = {}
    for f in c.functions:
        lines = sorted(f.lines or [])
        fns[_fn_key(f)] = {
            "name": f.name, "entry_point": bool(f.is_entry_point), "constructor": bool(f.is_constructor),
            "span": [lines[0], lines[-1]] if lines else None, "header": lines[0] if lines else None,
            "lines": lines,
            "writes": [{"variable": e.get("variable"), "line": e.get("line"), "op": e.get("op"),
                        "operator": e.get("operator"), "expression": e.get("expression"), "via": e.get("via")}
                       for e in f.write_effects],
            "transfers": [{"kind": ec.kind, "line": (ec.lines or [None])[0], "lines": list(ec.lines or []),
                           "expression": ec.expression}
                          for ec in f.external_calls if ec.sends_value],
            "calls": [{"kind": ec.kind, "line": (ec.lines or [None])[0], "destination_kind": ec.destination_kind,
                       "expression": ec.expression} for ec in f.external_calls],
            "guards": [{"variable": g.get("variable"), "line": g.get("line"), "expression": g.get("expression")}
                       for g in f.guard_comparisons],
            "reads": sorted(set(f.state_reads)), "condition_reads": sorted(set(f.conditions_read_vars)),
            "auth_vars": sorted({a.variable for a in f.authorization if a.variable}),
        }
    return {"kind": c.kind, "deployable": c.deployable, "lines": [min(c.lines), max(c.lines)] if c.lines else None,
            "inheritance": list(c.inheritance), "functions": fns}


def build_codemap(cfg: Config, task_id: str, cache_dir: Path | None = None) -> dict:
    """Code map of every contract in the case (evaluation-side; uses the blind view only)."""
    from patchwarden.datasets.registry import resolve_task
    from patchwarden.pipeline import _open_view, slither_analyze

    cache = Path(cache_dir) / f"{task_id}.json" if cache_dir else None
    if cache and cache.is_file():
        return read_json(cache)
    task_dir = resolve_task(cfg, task_id)
    view = _open_view(cfg, task_dir, "blind")
    record, facts = slither_analyze(cfg, view, None)
    out = {"schema": CODEMAP_SCHEMA, "task_id": task_id, "status": record.get("status"),
           "error": record.get("error"), "contracts": {c.name: contract_map(c) for c in facts}}
    if cache:
        write_json(cache, out)
    return out


def function_of_line(cmap_contract: dict, line: int) -> str | None:
    """Innermost function whose span contains the line (shortest span wins)."""
    best, size = None, None
    for key, f in cmap_contract["functions"].items():
        sp = f.get("span")
        if sp and sp[0] <= line <= sp[1] and (size is None or sp[1] - sp[0] < size):
            best, size = key, sp[1] - sp[0]
    return best


def labeled_functions(cmap_contract: dict, lines: list[int]) -> list[str]:
    out = []
    for ln in lines:
        f = function_of_line(cmap_contract, ln)
        if f and f not in out:
            out.append(f)
    return out


def header_functions(cmap_contract: dict, lines: list[int]) -> list[str]:
    """Functions whose header (first) line is one of the labeled lines."""
    return [k for k, f in cmap_contract["functions"].items() if f.get("header") in set(lines)]


def effect_sites(cmap_contract: dict, steps: list[str], observed: list[str], ether: bool) -> list[dict]:
    """Source sites that produce a violation's observed effect along a witness.

    * direct: in every executed step, writes to an observed variable and (for ether properties)
      value transfers;
    * enabling: writes in an earlier step to a variable that a guard of a later step reads (the
      causal chain by which an earlier transaction makes a later effect possible).
    Each site records the line, the function containing the line and the witness step."""
    fns = cmap_contract["functions"]
    steps = [norm_fn(s) for s in steps]
    sites: list[dict] = []

    def add(line, step, role, kind, expr, variable=None):
        if line is None:
            return
        cont = function_of_line(cmap_contract, line) or step
        site = {"line": line, "function": cont, "step_function": step, "role": role, "kind": kind,
                "expression": expr, "variable": variable}
        if site not in sites:
            sites.append(site)

    for i, s in enumerate(steps):
        f = fns.get(s)
        if f is None:
            continue
        for w in f["writes"]:
            if w["variable"] in observed:
                add(w["line"], s, "direct", "write", w["expression"], w["variable"])
        if ether:
            for t in f["transfers"]:
                add(t["line"], s, "direct", "transfer", t["expression"])
        later_guard_vars = set()
        for s2 in steps[i + 1:]:
            g = fns.get(s2)
            if g:
                later_guard_vars |= {x["variable"] for x in g["guards"]} | set(g.get("auth_vars") or []) \
                    | set(g.get("condition_reads") or [])
        for w in f["writes"]:
            if w["variable"] in later_guard_vars and w["variable"] not in observed:
                add(w["line"], s, "enabling", "write", w["expression"], w["variable"])
    return sites
