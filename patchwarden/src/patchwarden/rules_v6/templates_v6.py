"""Rules v6: the ``no_wrap_probe`` template and the seeded inputs of the possible-wrap tier.

* ``TemplateCompiler`` of a contract with probe facts also knows synthetic scalars at the probe slots of the
  instrumented copy (:mod:`.probe`): ``aegisWraps`` (every site), ``aegisWrapsPossible`` (the sites the
  possible-wrap tier counts) and ``aegisSite<N>`` (site N's own slot). They exist only in that copy; nothing else
  reads them. With ``params.observe_sites`` (set by the replay only) the replay also reads the site slots of the
  measured function, which names the site that wrapped.
* ``_t_no_wrap_probe``: ``!ok<last> || counter after the last call == counter before it`` (``params.counter``:
  ``all`` or ``possible``). With ``params.seeds`` (possible-wrap tier only) the listed stored values get symbolic
  starting values before the sequence: each seed is an input leaf ``seed<k>`` (a witness records its value) and the
  harness and the replay both write it with ``vm.store`` right after the inputs are created, so the concrete
  replay starts from exactly the state the solver chose.
* ``input_leaves`` / ``render_inputs`` (harness, witness extraction and the Foundry replay): the seed leaves and
  their stores are appended for plans that carry seeds; every other plan renders exactly as before.
"""

from __future__ import annotations

from typing import Any

from patchwarden.errors import PropertyError

SYN_ALL = "aegisWraps"
SYN_POSSIBLE = "aegisWrapsPossible"
SYN_SITE = "aegisSite"  # + site id: the site's own slot (set to 1 once it wrapped)
MAX_SITE_OBS = 40
MAX_SEEDS = 8
_ORIG: dict[str, Any] = {}


def _syn_vars(n_sites: int) -> dict:
    from patchwarden.analysis.facts import StateVar

    from .probe import SLOT_ALL, SLOT_POSSIBLE, SLOT_SITE_BASE

    slots = [(SYN_ALL, SLOT_ALL), (SYN_POSSIBLE, SLOT_POSSIBLE)]
    slots += [(f"{SYN_SITE}{i}", SLOT_SITE_BASE + i) for i in range(n_sites)]
    return {n: StateVar(name=n, type="uint256", visibility="internal", slot=s, offset=0, size_bytes=32,
                        declared_in="<rules v6 probe copy>", value_abi="uint256") for n, s in slots}


def tc_init(self, cfg, contract) -> None:
    _ORIG["init"](self, cfg, contract)
    v6 = getattr(contract, "v6", None)
    if v6:
        for n, v in _syn_vars(len(v6.get("sites") or [])).items():
            self.layout.setdefault(n, v)


def tc_compile(self, p, *a, **kw):
    self._v6_seeds = None
    plan = _ORIG["compile"](self, p, *a, **kw)
    seeds = getattr(self, "_v6_seeds", None)
    plan.v6_seeds = seeds or None
    return plan


def _key_expr(key: dict, last: int, f_params: list[str]) -> tuple[str, str] | None:
    """(DSL expression, ABI type) of a seed key."""
    k = key.get("kind")
    if k == "caller":
        return f"s{last}.caller", "address"
    if k == "param":
        j = int(key["index"])
        if j >= len(f_params):
            return None
        return f"s{last}.arg{j}", f_params[j]
    if k == "const":
        return str(key["value"]), ""
    return None


def _seed_specs(self, seeds: list[dict], last: int, ctx) -> list[dict]:
    """Solidity pieces of each seed: the slot expression and how to write a value of the variable's type there."""
    from patchwarden.properties.dsl import compile_expr

    st = self._steps[last]
    f_params = list(st.function.param_types) if st.function is not None else []
    out = []
    for sd in seeds[:MAX_SEEDS]:
        sv = self.layout.get(sd.get("var") or "")
        if sv is None or not sv.observable or not (sv.value_abi or "").startswith("uint"):
            continue
        keys = sd.get("keys") or []
        if len(keys) != len(sv.key_abis):
            continue
        cur = f"uint256({sv.slot})"
        ok = True
        for key, kabi in zip(keys, sv.key_abis):
            ke = _key_expr(key, last, f_params)
            if ke is None:
                ok = False
                break
            dsl, _t = ke
            try:
                expr = compile_expr(dsl, ctx) if not dsl.lstrip("-").isdigit() else dsl
            except PropertyError:
                ok = False
                break
            if kabi in ("bytes", "string"):
                ok = False
                break
            cur = f"uint256(keccak256(abi.encode({kabi}({expr}), {cur})))"
        if not ok:
            continue
        bits = int(sv.value_abi[4:] or 256) if sv.value_abi != "uint" else 256
        size = sv.size_bytes or 32
        out.append({"leaf": f"seed{len(out)}", "abi": f"uint{bits}", "slot": f"bytes32({cur})",
                    "offset": int(sv.offset or 0) if not sv.key_abis else 0, "size": size if not sv.key_abis else 32,
                    "var": sv.name, "keys": keys})
    return out


def _t_no_wrap_probe(self, p, reg, points, il) -> dict:
    from patchwarden.properties.dsl import DslContext, compile_expr
    from patchwarden.rules_v3 import templates_v3 as T3

    lc = T3._last_call(self, p, points)
    if lc is None:
        return T3._unsupported("no_wrap_probe: the last call must be the measured function")
    last, before, after = lc
    var = SYN_POSSIBLE if p.params.get("counter") == "possible" else SYN_ALL
    if var not in self.layout:
        return T3._unsupported("no_wrap_probe: the contract has no probe facts")
    ctx = DslContext(points, il, reg, max_point=after)
    try:
        a = compile_expr(f"at{before}.{var}", ctx)
        b = compile_expr(f"at{after}.{var}", ctx)
    except (KeyError, PropertyError) as exc:
        return T3._unsupported(f"no_wrap_probe counter cannot be observed: {exc}")
    if p.params.get("observe_sites"):  # replay only: the replay test keeps observations in storage
        for sid in list(p.params.get("sites") or [])[:MAX_SITE_OBS]:
            if f"{SYN_SITE}{sid}" in self.layout:
                compile_expr(f"at{after}.{SYN_SITE}{sid}", ctx)
    seeds = p.params.get("seeds") or []
    if seeds:
        self._v6_seeds = _seed_specs(self, seeds, last, DslContext(points, il, reg, max_point=0))
    return {"assertion": f"!ok{last} || ({b} == {a})",
            "default_covers": ["assumptions_satisfiable", "last_step_success"],
            "notes": [f"a successful {p.params.get('function')} wraps none of its {len(p.params.get('sites') or [])} "
                      "unchecked operation(s)" + (" from the seeded starting values" if seeds else "")]}


# ------------------------------------------------------------------------------------------------ seeded inputs
def input_leaves(plan):
    from patchwarden.properties.harness import Leaf

    leaves = _ORIG["input_leaves"](plan)
    for sd in getattr(plan, "v6_seeds", None) or []:
        leaves.append(Leaf(sd["leaf"], sd["abi"]))
    return leaves


def _store_line(sd: dict) -> str:
    off, size = int(sd["offset"]), int(sd["size"])
    val = f"uint256({sd['leaf']})"
    if off == 0 and size == 32:
        return f"vm.store(target, {sd['slot']}, bytes32({val}));"
    mask = (1 << (8 * size)) - 1
    keep = ((1 << 256) - 1) ^ (mask << (8 * off))
    return (f"vm.store(target, {sd['slot']}, bytes32((uint256(vm.load(target, {sd['slot']})) & {keep}) | "
            f"(({val} & {mask}) << {8 * off})));")


def render_inputs(plan, leaf_values=None, indent: str = "        ", declare: bool = True) -> list[str]:
    lines = _ORIG["render_inputs"](plan, leaf_values, indent, declare)
    seeds = getattr(plan, "v6_seeds", None) or []
    if seeds:
        lines += [indent + "// rules v6 possible-wrap tier: seeded starting values"]
        lines += [indent + _store_line(sd) for sd in seeds]
    return lines


def install() -> None:
    from patchwarden.properties import harness as Hm
    from patchwarden.properties.templates import TemplateCompiler
    from patchwarden.replay import foundry_replay as FR
    from patchwarden.symbolic import witness as W

    if _ORIG:
        return
    _ORIG.update({"init": TemplateCompiler.__dict__["__init__"], "compile": TemplateCompiler.__dict__["compile"],
                  "input_leaves": Hm.input_leaves, "render_inputs": Hm.render_inputs,
                  "w_input_leaves": W.input_leaves, "fr_render_inputs": FR.render_inputs})
    TemplateCompiler.__init__ = tc_init
    TemplateCompiler.compile = tc_compile
    TemplateCompiler._t_no_wrap_probe = _t_no_wrap_probe
    Hm.input_leaves = input_leaves
    Hm.render_inputs = render_inputs
    W.input_leaves = input_leaves
    FR.render_inputs = render_inputs


def uninstall() -> None:
    from patchwarden.properties import harness as Hm
    from patchwarden.properties.templates import TemplateCompiler
    from patchwarden.replay import foundry_replay as FR
    from patchwarden.symbolic import witness as W

    if not _ORIG:
        return
    TemplateCompiler.__init__ = _ORIG["init"]
    TemplateCompiler.compile = _ORIG["compile"]
    del TemplateCompiler._t_no_wrap_probe
    Hm.input_leaves = _ORIG["input_leaves"]
    Hm.render_inputs = _ORIG["render_inputs"]
    W.input_leaves = _ORIG["w_input_leaves"]
    FR.render_inputs = _ORIG["fr_render_inputs"]
    _ORIG.clear()
