"""View-function calls in model-proposed properties (the v4 property language).

PropertyGPT's properties (Certora CVL) mostly read a contract through its view functions (``balanceOf(e, user)``,
``totalSupply()``); the v3 arm could only name storage variables, so such properties could not be written. v4 adds

    pre.f(a, ...) / post.f(a, ...) / at<k>.f(a, ...)

for a view or pure entry point ``f`` of the analysed contract (or the getter of a public state variable, which also
reaches constants and immutables, which have no storage slot) whose parameters are elementary (at most three) and
which returns ONE elementary value. Arguments are expressions of the same language (``caller``, ``target``,
``deployer``, numbers, ``arg.<name>``, other observations). The harness reads such a value with a ``staticcall``
from the test contract at that point of the sequence, through a free function added to the harness file (one
expression, no extra stack slots in the check function, which is often close to solc's stack limit):

    function aegisView(address t, bytes memory cd) view returns (bytes memory r) {
        bool ok;
        (ok, r) = t.staticcall(cd);
        require(ok && r.length >= 32);   // a path on which the view reverts is not checked
    }
    value = abi.decode(aegisView(target, abi.encodeWithSelector(bytes4(<selector>), args...)), (<type>));

A run on which a view call reverts is excluded (as a Certora call without ``@withrevert``), in the symbolic check
and in the concrete replay alike (the replay renders the same capture code and the same file header). The
observation kind is ``view``; the frozen kinds (storage, raw, eth) are rendered by the frozen code, unchanged.
:func:`install` patches the capture function and the file header of the harness and of the Foundry replay in ONE
process (the arm's child process).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from patchwarden.errors import PropertyError
from patchwarden.properties.dsl import ALLOWED_WORDS, DslContext, _matching, compile_expr

MAX_VIEW_PARAMS = 3
_ELEM = re.compile(r"^(?:u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|"
                   r"200|208|216|224|232|240|248|256)?|address|bool|bytes(?:[1-9]|[12]\d|3[0-2]))$")
_VIEW_START = re.compile(r"(?<![\w.])(pre|post|before|after|at\d+)\.([A-Za-z_]\w*)\s*\(")
_ORIG: dict[str, Any] = {}


def elementary(abi: str | None) -> bool:
    return bool(abi) and bool(_ELEM.match(abi))


def _canon(abi: str) -> str:
    return {"uint": "uint256", "int": "int256"}.get(abi, abi)


def selector(signature: str) -> str:
    try:
        from eth_utils import keccak

        digest = keccak(text=signature)
    except ImportError:  # pragma: no cover - either library is present in the toolchain
        from Crypto.Hash import keccak as K

        digest = K.new(digest_bits=256, data=signature.encode()).digest()
    return "0x" + digest[:4].hex()


@dataclass(frozen=True)
class View:
    name: str
    signature: str
    param_names: tuple[str, ...]
    param_abis: tuple[str, ...]
    returns: str
    reads: tuple[str, ...]  # state variables the function reads (pruning)
    getter: bool

    def shown(self) -> str:
        ps = ", ".join(f"{t} {n}" for t, n in zip(self.param_abis, self.param_names))
        return f"{self.name}({ps}) returns {self.returns}" + (" [public variable]" if self.getter else "")


def views_of(contract) -> list[View]:
    """The readable functions of the analysed contract (deterministic order: functions, then getters)."""
    out: list[View] = []
    sigs: set[str] = set()
    for f in contract.functions:
        if f.is_constructor or f.is_fallback or f.is_receive or not f.is_entry_point or not f.is_view:
            continue
        rets = (getattr(f, "v4", None) or {}).get("returns") or []
        if len(rets) != 1 or not elementary(rets[0]) or not f.abi_supported:
            continue
        abis = tuple(_canon(p.type) for p in f.params)
        if len(abis) > MAX_VIEW_PARAMS or not all(elementary(a) for a in abis) or f.signature in sigs:
            continue
        sigs.add(f.signature)
        out.append(View(f.name, f.signature, tuple(p.name or f"arg{j}" for j, p in enumerate(f.params)), abis,
                        _canon(rets[0]), tuple(sorted(set(f.state_reads or []))), False))
    for v in contract.state_vars:
        if v.visibility != "public" or not elementary(v.value_abi) or "[" in (v.type or ""):
            continue
        keys = tuple(_canon(k) for k in v.key_abis)
        if len(keys) > MAX_VIEW_PARAMS or not all(elementary(k) for k in keys):
            continue
        sig = f"{v.name}({','.join(keys)})"
        if sig in sigs:
            continue
        sigs.add(sig)
        out.append(View(v.name, sig, tuple(f"key{j}" for j in range(len(keys))), keys, _canon(v.value_abi),
                        (v.name,), True))
    return out


def _split_args(text: str) -> list[str]:
    if not text.strip():
        return []
    out, depth, cur = [], 0, []
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur))
    if any(not a.strip() for a in out):
        raise PropertyError(f"empty argument in a view call: ({text})")
    return out


def _pick(views: list[View], name: str, nargs: int) -> View:
    same = [v for v in views if v.name == name]
    if not same:
        known = sorted({v.name for v in views})
        raise PropertyError(f"{name}(...) is not a readable view function of the contract (readable: {known})")
    fit = [v for v in same if len(v.param_abis) == nargs]
    if len(fit) != 1:
        raise PropertyError(f"{name}(...) with {nargs} argument(s): " + ("no such overload" if not fit else
                            "ambiguous overloads") + f" (known: {[v.signature for v in same]})")
    return fit[0]


def compile_v4(expr: str, ctx: DslContext, views: list[View]) -> str:
    """Replace the view calls of ``expr`` by observation locals, then compile with the frozen DSL compiler."""
    if not isinstance(expr, str) or not expr.strip():
        raise PropertyError("empty expression")
    out: list[str] = []
    i = 0
    while True:
        m = _VIEW_START.search(expr, i)
        if not m:
            out.append(expr[i:])
            break
        if m.group(2) == "eth":  # the frozen language; its argument is scanned like any other text
            out.append(expr[i:m.end()])
            i = m.end()
            continue
        out.append(expr[i:m.start()])
        word = m.group(1)
        if word not in ctx.points:
            raise PropertyError(f"'{word}.' is not available in this context (available: {sorted(ctx.points)})")
        point = ctx.points[word]
        if ctx.max_point is not None and point > ctx.max_point:
            raise PropertyError(f"'{word}.' cannot be used here (this part may only reference the state before)")
        open_idx = m.end() - 1
        close_idx = _matching(expr, open_idx, "(", ")")
        args = _split_args(expr[open_idx + 1:close_idx])
        v = _pick(views, m.group(2), len(args))
        sub = DslContext(ctx.points, ctx.names, ctx.registry, point, ctx.extra_allowed)
        compiled = [f"{abi}({compile_v4(a, sub, views)})" for a, abi in zip(args, v.param_abis)]
        reg = ctx.registry
        key = ("view", point, v.signature, tuple(compiled))
        if key not in reg._by_key:
            reg._by_key[key] = reg._new(point=point, kind="view", var=v.signature, keys=compiled,
                                        sol_type=v.returns, address_expr=None, text=expr[m.start():close_idx + 1],
                                        slot=None, offset=None, size_bytes=None, key_abis=list(v.param_abis))
        out.append(reg._by_key[key].local)
        i = close_idx + 1
    sol = compile_expr("".join(out), ctx)
    _check_calls(sol, expr)
    return sol


# After compilation the only calls left may be type conversions (``uint256(x)``, ``address(x)``, ``type(T).max``):
# view calls became observation locals and ``pre.eth(..)`` a balance observation. Anything else, e.g. a call on an
# argument (``arg.owner()``), would compile to Solidity that does not build, so it is rejected here, where the model
# gets the error back in its repair round.
_CALLABLE = {w for w in ALLOWED_WORDS if w not in ("true", "false", "max", "min", "wei", "gwei", "ether")}
_CALL = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\(")
_BAD_CALL = re.compile(r"(?<![\w.])((?:arg|s\d+)\.[A-Za-z_]\w*)\s*\(")


def _check_calls(sol: str, expr: str) -> None:
    for m in _CALL.finditer(sol):
        if m.group(1) not in _CALLABLE:
            bad = _BAD_CALL.search(expr)
            # a function property's arguments are anchored to its last step (arg.x -> sK.x) before compilation;
            # the model wrote arg.x
            what = (f"'{re.sub(r'^s[0-9]+[.]', 'arg.', bad.group(1))}(...)'" if bad
                    else f"the call of '{m.group(1)}' (compiled: {sol})")
            raise PropertyError(f"{what} is not callable: arguments and stored values are not functions; only the "
                                f"contract's view functions (pre.f(...), post.f(...)), pre.eth(...)/post.eth(...) "
                                f"and type conversions such as uint256(...) can be called")


def view_reads(expr: str, views: list[View]) -> set[str]:
    """State variables read by the view functions an expression calls (for pruning)."""
    out: set[str] = set()
    for m in _VIEW_START.finditer(expr or ""):
        for v in views:
            if v.name == m.group(2):
                out |= set(v.reads)
    return out


def calls_views(expr: str) -> bool:
    return any(m.group(2) != "eth" for m in _VIEW_START.finditer(expr or ""))


# ------------------------------------------------------------------------------------------------ capture
VIEW_FN = "aegisView"
# appended to the frozen file header (a str.format template: braces doubled)
FREE_FUNCTION = f"""
function {VIEW_FN}(address t, bytes memory cd) view returns (bytes memory r) {{{{
    bool ok;
    (ok, r) = t.staticcall(cd);
    require(ok && r.length >= 32, "patchwarden: view call failed");
}}}}
"""


def capture(obs, declare: bool = True) -> list[str]:
    if obs.kind != "view":
        return _ORIG["harness"](obs, declare)
    args = "".join(f", {k}" for k in obs.keys)
    value = (f"abi.decode({VIEW_FN}(target, abi.encodeWithSelector(bytes4({selector(obs.var)}){args})), "
             f"({obs.sol_type}))")
    return [f"{obs.sol_type + ' ' if declare else ''}{obs.local} = {value};"]


def install() -> None:
    from patchwarden.properties import harness as Hm
    from patchwarden.replay import foundry_replay as FR

    if _ORIG:
        return
    _ORIG.update({"harness": Hm.capture, "harness_alias": Hm._capture, "replay": FR.capture,
                  "header_hm": Hm.HEADER, "header_fr": FR.HEADER})
    Hm.capture = capture
    Hm._capture = capture
    FR.capture = capture
    Hm.HEADER = Hm.HEADER + FREE_FUNCTION
    FR.HEADER = FR.HEADER + FREE_FUNCTION


def uninstall() -> None:
    from patchwarden.properties import harness as Hm
    from patchwarden.replay import foundry_replay as FR

    if not _ORIG:
        return
    Hm.capture = _ORIG["harness"]
    Hm._capture = _ORIG["harness_alias"]
    FR.capture = _ORIG["replay"]
    Hm.HEADER = _ORIG["header_hm"]
    FR.HEADER = _ORIG["header_fr"]
    _ORIG.clear()
