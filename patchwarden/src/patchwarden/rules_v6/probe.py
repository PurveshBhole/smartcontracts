"""Rules v6: wrap probes (an instrumented copy of the analysed source that counts arithmetic wraps).

Sites (:func:`extract_sites`, from Slither, recorded in the contract facts as ``ContractFacts.v6``): every unchecked
``+``, ``-`` and ``*`` on unsigned integers (solc < 0.8, or inside ``unchecked``) in code an entry point of the
analysed contract can execute: its functions and modifiers (inherited ones included), the internal functions they
call and the library functions they call, transitively. Constructors and state-variable initialisers are not sites
(they run once, at deployment). Operations whose operands are both literals are not sites (folded by the compiler).
A postfix ``x++`` / ``x--`` whose value is used (``id = n++``) is not instrumented (recorded as skipped).

The copy (:func:`instrument`) replaces each site by a call to a helper ``__aegW<N>`` inserted into the contract,
library or base contract that declares the site. The helper returns exactly the value the original operation returns
(the same wrapping operation on the same types) and, without branching, adds 1 to a counter slot when the operation
wrapped: ``ALL`` for every site and ``POSSIBLE`` for the sites the possible-wrap tier counts; it also sets the site's
own slot (``SITE + N``), so a replay can name the site that wrapped. These slots are far from every slot Solidity
allocates. Nothing else changes: a wrap followed by a revert leaves no trace (the counter write is rolled back), so
a wrap the contract itself rejects (SafeMath, ``require(c >= a)``) is never counted. Additions and subtractions are
counted exactly. A multiplication of types wider than 64 bits is counted when the wrap is CERTAIN from the operands'
sizes (``floor(log2 a) + floor(log2 b) >= bits``, decided by comparisons with constants): an exact test needs the
solver to multiply or divide two unknown 256-bit values, which timed out even on a one-line function. The probe can
therefore miss a multiplication whose product lies just above the maximum, but never counts a wrap that did not
happen.

The copy also blanks out ``view``, ``pure`` and ``constant`` in every function header of the file (the helpers write
storage, which compilers reject in pure functions, and from 0.5 in view functions; the harness and the replay call
the target with ``CALL``, so the keywords change nothing at run time). Each keyword becomes as many spaces, so every
source offset is kept.

When the compiler rejects the copy although it accepts the original (the helper calls can need more stack slots than
the operations they replace: "Stack too deep"), :func:`failing_function` names the function or modifier that holds
the error and :func:`sites_of_function` its sites; the copy is then rebuilt without those sites (their operations stay
as written, uncounted). See ``explore_v6.build_copy``.
"""

from __future__ import annotations

import re
from typing import Any

SLOT_ALL = 0xc503c84922e73472c0959628c6cf72e30b91291d26a02ec97f703ea9ee3180a7  # keccak256("patchwarden.v6.wraps.all")
SLOT_POSSIBLE = 0xb2dc587a9d3860bdd86bb25902bd1479deb4c212d300d77e2a8a29ac5f256604  # "...wraps.possible"
SLOT_SITE_BASE = 0xe24eba204193d3700a37d8c0628bb8a425f3d267d2b17394f50e28bb0f0dd488  # "...wraps.site" (+ N)
MAX_SITES = 400
HELPER = "__aegW"
# A location the copy may evaluate twice (``x op= y`` becomes ``x = h(x, y)``; ``++x`` becomes ``(x = h(x, 1))``):
# identifiers, member access and index expressions (one level of nested index) without calls, assignments or
# increments inside.
_IDX = r"\[(?:(?!\+\+|--)[^\[\]()=;]|\[(?:(?!\+\+|--)[^\[\]()=;])*\])*\]"
SIMPLE_LVALUE = re.compile(r"[A-Za-z_$][\w$]*(\s*(\.\s*[A-Za-z_$][\w$]*|" + _IDX + r"))*")


def _minor(solc_version: str | None) -> int | None:
    m = re.match(r"0\.(\d+)\.", str(solc_version or ""))
    return int(m.group(1)) if m else None


def _uint_bits(t: Any) -> int | None:
    s = str(t)
    if s == "uint":
        return 256
    m = re.fullmatch(r"uint(\d+)", s)
    return int(m.group(1)) if m else None


def _src(obj: Any) -> tuple[int, int] | None:
    sm = getattr(obj, "source_mapping", None)
    if sm is None:
        return None
    try:
        s, n = int(sm.start), int(sm.length)
    except Exception:
        return None
    return (s, s + n) if n > 0 else None


def _reachable(entry: Any) -> list[Any]:
    """Functions and modifiers ``entry`` can execute: itself, its modifiers, internal and library callees
    (transitively)."""
    seen: dict[int, Any] = {}
    todo = [entry]
    while todo:
        fn = todo.pop()
        if fn is None or id(fn) in seen:
            continue
        seen[id(fn)] = fn
        todo += list(getattr(fn, "modifiers", None) or [])
        for ic in getattr(fn, "internal_calls", None) or []:
            todo.append(getattr(ic, "function", ic))
        for lc in getattr(fn, "library_calls", None) or []:
            todo.append(getattr(lc, "function", None))
    return [f for f in seen.values() if hasattr(f, "nodes")]


def _stored_var(v: Any) -> str | None:
    from slither.core.variables.state_variable import StateVariable
    from slither.slithir.variables import ReferenceVariable

    if isinstance(v, StateVariable):
        return None if (v.is_constant or getattr(v, "is_immutable", False)) else v.name
    if isinstance(v, ReferenceVariable):
        o = getattr(v, "points_to_origin", None)
        return o.name if isinstance(o, StateVariable) else None
    return None


def _sites_of(fn: Any, legacy: bool, text: bytes) -> tuple[list[dict], list[dict]]:
    """(sites, skipped) of one function or modifier body."""
    from slither.core.expressions import (
        AssignmentOperation,
        BinaryOperation,
        UnaryOperation,
    )
    from slither.slithir.operations import Binary, BinaryType
    from slither.slithir.variables import Constant

    from patchwarden.rules_v3 import facts_v3 as F3

    ops = {BinaryType.ADDITION: "+", BinaryType.SUBTRACTION: "-", BinaryType.MULTIPLICATION: "*"}
    prov = F3._Prov(fn)
    sites, skipped, seen = [], [], set()
    owner = getattr(fn, "contract_declarer", None) or getattr(fn, "contract", None)
    where = {"contract": getattr(owner, "name", None), "function": getattr(fn, "full_name", None) or fn.name,
             "library": bool(getattr(owner, "is_library", False))}
    for node in fn.nodes:
        checked = (not legacy) and bool(getattr(getattr(node, "scope", None), "is_checked", True))
        for ir in node.irs:
            prov.note(ir)
            if not isinstance(ir, Binary) or ir.type not in ops:
                continue
            e = ir.expression
            rng = _src(e)
            base = {**where, "op": ops[ir.type], "line": (F3._lines(node) or [None])[0],
                    "expression": text[rng[0]:rng[1]].decode("utf-8", "replace")[:160] if rng else str(e)[:160]}
            bits = _uint_bits(getattr(ir.lvalue, "type", None))
            if checked:
                continue
            if bits is None:
                skipped.append({**base, "reason": f"not an unsigned integer ({getattr(ir.lvalue, 'type', None)})"})
                continue
            if rng is None:
                skipped.append({**base, "reason": "no source location"})
                continue
            if isinstance(e, BinaryOperation):
                holes = [_src(e.expression_left), _src(e.expression_right)]
                form = "binary"
            elif isinstance(e, AssignmentOperation):
                holes = [_src(e.expression_left), _src(e.expression_right)]
                form = "assign"
                lv = text[holes[0][0]:holes[0][1]].decode("utf-8", "replace") if holes[0] else ""
                if not SIMPLE_LVALUE.fullmatch(lv.strip()):
                    skipped.append({**base, "reason": "compound assignment to a complex location"})
                    continue
            elif isinstance(e, UnaryOperation):
                pre = bool(getattr(e, "is_prefix", False))
                holes = [_src(e.expression)]
                if not pre and node.expression is not e:
                    skipped.append({**base, "reason": "postfix increment/decrement whose value is used"})
                    continue
                lv = text[holes[0][0]:holes[0][1]].decode("utf-8", "replace") if holes[0] else ""
                if not SIMPLE_LVALUE.fullmatch(lv.strip()):
                    skipped.append({**base, "reason": "increment/decrement of a complex location"})
                    continue
                form = "pre" if pre else "post_stmt"
            else:
                skipped.append({**base, "reason": f"expression form {type(e).__name__}"})
                continue
            if any(h is None for h in holes) or any(not (rng[0] <= h[0] < h[1] <= rng[1]) for h in holes) or \
                    (len(holes) == 2 and holes[0][1] > holes[1][0]):
                skipped.append({**base, "reason": "operand locations do not nest"})
                continue
            key = (rng, form)
            if key in seen:
                continue
            seen.add(key)
            if isinstance(ir.variable_left, Constant) and isinstance(ir.variable_right, Constant):
                continue  # folded by the compiler
            # provenance as rules v3 records it, except that a local is never a constant (v3's straight-line
            # approximation records a loop counter initialised to 0 as the constant 0)
            left, right = (k if not (k.startswith("constant:") and not isinstance(v, Constant)) else "local"
                           for k, v in ((prov.kind(ir.variable_left), ir.variable_left),
                                        (prov.kind(ir.variable_right), ir.variable_right)))
            sites.append({**base, "form": form, "bits": bits, "start": rng[0], "end": rng[1],
                          "holes": [list(h) for h in holes], "left": left, "right": right,
                          "stored": _stored_var(ir.variable_left) or _stored_var(ir.variable_right)})
    return sites, skipped


def _seed_reads(entry: Any, reach: list[Any]) -> dict:
    """Stored values ``entry`` reads that the possible-wrap tier may seed: unsigned scalars read by any function it
    can execute, and mapping entries read in its own body under keys the harness can name (the caller, one of its
    parameters, a literal)."""
    from slither.core.declarations import SolidityVariableComposed
    from slither.core.variables.state_variable import StateVariable
    from slither.slithir.operations import Index
    from slither.slithir.variables import Constant, ReferenceVariable

    scalars: list[str] = []
    for g in reach:
        for v in getattr(g, "state_variables_read", None) or []:
            if isinstance(v, StateVariable) and not v.is_constant and not getattr(v, "is_immutable", False) \
                    and _uint_bits(getattr(v, "type", None)) and v.name not in scalars:
                scalars.append(v.name)
    params = {id(p): j for j, p in enumerate(getattr(entry, "parameters", None) or [])}
    chains: dict[int, tuple[str, list[dict]]] = {}
    entries: list[dict] = []
    for node in getattr(entry, "nodes", None) or []:
        for ir in node.irs:
            if not isinstance(ir, Index) or not isinstance(ir.lvalue, ReferenceVariable):
                continue
            base, keys = None, None
            left = ir.variable_left
            if isinstance(left, StateVariable) and not left.is_constant:
                base, keys = left.name, []
            elif id(left) in chains:
                base, keys = chains[id(left)][0], list(chains[id(left)][1])
            if base is None:
                continue
            k = ir.variable_right
            if isinstance(k, SolidityVariableComposed) and str(k.name) == "msg.sender":
                key = {"kind": "caller"}
            elif id(k) in params:
                key = {"kind": "param", "index": params[id(k)]}
            elif isinstance(k, Constant) and str(k.value).lstrip("-").isdigit():
                key = {"kind": "const", "value": str(k.value)}
            else:
                continue
            chains[id(ir.lvalue)] = (base, keys + [key])
            e = {"var": base, "keys": keys + [key]}
            if e not in entries:
                entries.append(e)
    return {"scalars": scalars[:24], "entries": entries[:24]}


def extract_sites(c: Any, all_contracts: list, solc_version: str | None) -> dict:
    """The ``v6`` fact of contract ``c`` (see the module docstring). ``functions`` maps the index of each entry
    point in ``[f for f in c.functions if not f.is_shadowed]`` to the ids of the sites it can execute."""
    mv = _minor(solc_version)
    legacy = mv is not None and mv < 8
    path = getattr(getattr(getattr(c, "source_mapping", None), "filename", None), "absolute", None)
    text = b""
    if path:
        try:
            with open(path, "rb") as fh:
                text = fh.read()
        except OSError:
            text = b""
    by_fn: dict[int, list[int]] = {}
    reads: dict[int, dict] = {}
    body_sites: dict[int, list[dict]] = {}
    all_sites: list[dict] = []
    skipped: list[dict] = []
    seen_rng: dict[tuple, int] = {}
    fns = [f for f in c.functions if not f.is_shadowed]
    for i, f in enumerate(fns):
        if f.is_constructor or not getattr(f, "is_implemented", True):
            continue
        if f.visibility not in ("public", "external") and not getattr(f, "is_fallback", False) \
                and not getattr(f, "is_receive", False):
            continue
        ids = []
        for g in _reachable(f):
            if getattr(g, "is_constructor", False):
                continue
            if id(g) not in body_sites:
                s, sk = _sites_of(g, legacy, text)
                body_sites[id(g)] = s
                skipped += sk
            for s in body_sites[id(g)]:
                k = (s["start"], s["end"], s["form"])
                if k not in seen_rng:
                    if len(all_sites) >= MAX_SITES:
                        continue
                    seen_rng[k] = len(all_sites)
                    all_sites.append(dict(s, id=len(all_sites)))
                ids.append(seen_rng[k])
        by_fn[i] = sorted(set(ids))
        try:
            reads[i] = _seed_reads(f, _reachable(f))
        except Exception as exc:  # additive: the tier then seeds nothing for this function
            reads[i] = {"scalars": [], "entries": [], "error": f"{type(exc).__name__}: {exc}"[:200]}
    decl_ends = {}
    headers = []
    for oc in all_contracts:
        r = _src(oc)
        if r is not None:
            decl_ends[oc.name] = r[1]
        for f in list(getattr(oc, "functions_declared", None) or []):
            fr = _src(f)
            if fr is not None:
                headers.append(list(fr))
    uniq_skipped = {(s.get("contract"), s.get("function"), s.get("line"), s.get("reason")): s for s in skipped}
    return {"schema": "patchwarden.rules_v6.sites/1", "solc_minor": mv, "file": path, "file_len": len(text),
            "sites": all_sites, "functions": by_fn, "reads": reads, "skipped": list(uniq_skipped.values())[:200],
            "contract_ends": decl_ends, "function_ranges": headers}


# ------------------------------------------------------------------------------------------------ the copy
def _helper(n: int, op: str, bits: int, possible: bool) -> str:
    t = f"uint{bits}"
    mx = (1 << bits) - 1
    if op == "+":
        cond = "bool w = r < a;" if bits == 256 else f"bool w = uint256(a) + uint256(b) > {mx};"
    elif op == "-":
        cond = "bool w = b > a;"
    elif bits <= 64:
        cond = f"bool w = uint256(a) * uint256(b) > {mx};"
    else:
        # A CERTAIN wrap: floor(log2 a) + floor(log2 b) >= bits, decided with comparisons against constants only (an
        # exact test needs a symbolic multiplication or division of two unknowns, which the solver cannot decide in
        # time even for a one-line function). Products in [2^bits, 2^(bits+1)) whose operands' floor-log sum is
        # bits-1 are not counted: the probe may miss such a wrap but never counts one that did not happen.
        x, y = ("a", "b") if bits == 256 else (f"and(a, {hex(mx)})", f"and(b, {hex(mx)})")
        cond = (f"bool w; assembly {{ let x := {x} let y := {y} let p := 2 "
                f"for {{ let k := 1 }} lt(k, {bits}) {{ k := add(k, 1) }} {{ "
                f"let q := div({hex(1 << (bits - 1))}, div(p, 2)) w := or(w, and(iszero(lt(x, p)), iszero(lt(y, q)))) "
                "p := mul(p, 2) } }")
    stores = [f"sstore({hex(SLOT_ALL)}, add(sload({hex(SLOT_ALL)}), w))"]
    if possible:
        stores.append(f"sstore({hex(SLOT_POSSIBLE)}, add(sload({hex(SLOT_POSSIBLE)}), w))")
    site = hex(SLOT_SITE_BASE + n)
    stores.append(f"sstore({site}, or(sload({site}), w))")
    return (f"    function {HELPER}{n}({t} a, {t} b) internal returns ({t} r) {{ r = a {op} b; {cond} "
            f"assembly {{ {' '.join(stores)} }} }}\n")


def _rewrite(text: bytes, sites: list[dict], lo: int, hi: int) -> bytes:
    """``text[lo:hi]`` with every site inside it replaced (sites may nest: operands are rewritten first)."""
    inner = sorted((s for s in sites if lo <= s["start"] and s["end"] <= hi), key=lambda s: (s["start"], -s["end"]))
    out, pos, top_end = [], lo, -1
    for s in inner:
        if s["start"] < top_end:  # nested in a site already handled at this level
            continue
        out.append(text[pos:s["start"]])
        out.append(_site_text(text, sites, s))
        pos = top_end = s["end"]
    out.append(text[pos:hi])
    return b"".join(out)


def _site_text(text: bytes, sites: list[dict], s: dict) -> bytes:
    rest = [x for x in sites if x is not s]
    h = [_rewrite(text, rest, a, b) for a, b in s["holes"]]
    name = f"{HELPER}{s['id']}".encode()
    if s["form"] == "binary":
        return name + b"(" + h[0] + b", " + h[1] + b")"
    if s["form"] == "assign":
        return h[0] + b" = " + name + b"(" + h[0] + b", " + h[1] + b")"
    if s["form"] == "pre":
        return b"(" + h[0] + b" = " + name + b"(" + h[0] + b", 1))"
    return h[0] + b" = " + name + b"(" + h[0] + b", 1)"  # post_stmt


def _strip_mutability(text: bytes, ranges: list[list[int]]) -> bytes:
    """Blank out ``view`` / ``pure`` / ``constant`` in the header of every function in ``ranges`` (each keyword is
    replaced by as many spaces, so every source offset stays valid)."""
    edits = []
    for a, b in ranges:
        seg = text[a:b]
        depth, end = 0, len(seg)
        started = False
        for i, ch in enumerate(seg):
            c = chr(ch)
            if c == "(":
                depth += 1
                started = True
            elif c == ")":
                depth -= 1
            elif depth == 0 and started and c in "{;":
                end = i
                break
        head = seg[:end].decode("utf-8", "replace")
        new = re.sub(r"\b(view|pure|constant)\b", lambda m: " " * len(m.group(0)), head)
        if new != head:
            edits.append((a, a + end, new.encode()))
    out, pos = [], 0
    for a, e, new in sorted(edits):
        if a < pos:
            continue
        out += [text[pos:a], new]
        pos = e
    out.append(text[pos:])
    return b"".join(out)


def instrument(text: bytes, v6: dict, possible_ids: set[int], strip: bool | None = None) -> tuple[str, dict]:
    """The instrumented copy of ``text`` and a record of what was changed."""
    sites = list(v6.get("sites") or [])
    strip = True if strip is None else strip
    if strip:
        text = _strip_mutability(text, v6.get("function_ranges") or [])
    body = _rewrite(text, sites, 0, len(text))
    # helpers go before the closing brace of each declaring contract; the insertion point in the rewritten text is
    # the length of the rewritten prefix up to that brace
    by_contract: dict[str, list[dict]] = {}
    for s in sites:
        by_contract.setdefault(s["contract"], []).append(s)
    ends = v6.get("contract_ends") or {}
    inserts = []
    for cname, ss in by_contract.items():
        e = ends.get(cname)
        if e is None or text[e - 1:e] != b"}":
            raise ValueError(f"cannot locate the end of {cname}")
        new_pos = len(_rewrite(text, sites, 0, e - 1))
        helpers = "".join(_helper(s["id"], s["op"], s["bits"], s["id"] in possible_ids) for s in ss)
        inserts.append((new_pos, ("\n    // patchwarden rules v6 wrap probes (test copy only)\n" + helpers).encode()))
    out, pos = [], 0
    for p, ins in sorted(inserts):
        out += [body[pos:p], ins]
        pos = p
    out.append(body[pos:])
    return b"".join(out).decode("utf-8", "replace"), {"sites": len(sites), "stripped_mutability": bool(strip),
                                                      "possible_sites": len(possible_ids)}


# ------------------------------------------------------------------------------------------------ compile fallback
_LOC_INLINE = re.compile(r"([^\s:]*\.sol):(\d+):\d+:\s*([A-Za-z ]*?)(?=:)")  # solc < 0.5: "T.sol:14:77: TypeError:"
_LOC_ARROW = re.compile(r"^\s*-->\s*([^\s:]*\.sol):(\d+):\d+:", re.M)  # solc >= 0.5: " --> T.sol:14:77:"
_DIAG_HEAD = re.compile(r"^([A-Za-z]+)(?: \(\d+\))?:", re.M)  # "Error (2271): ...", "Warning (2072): ..."
_FN_HEAD = re.compile(r"^\s*(?:function\s+([A-Za-z_$][\w$]*)|function\s*\(|modifier\s+([A-Za-z_$][\w$]*)|"
                      r"(fallback|receive|constructor)\s*\()")
_UNIT_HEAD = re.compile(r"^\s*(?:abstract\s+)?(?:contract|library|interface)\s+[A-Za-z_$]")


def _error_lines(build_error: str, file: str | None) -> list[int]:
    """Line numbers of the compiler ERRORS (not warnings) located in a ``.sol`` file of ``build_error``, in the order
    printed (only those in a file named like ``file`` when it is given)."""
    want = file.replace("\\", "/").rsplit("/", 1)[-1] if file else None
    found = []
    for m in _LOC_INLINE.finditer(build_error):
        if m.group(3).strip().lower().endswith("error"):  # "TypeError", forge's "CompilerError", solc's "Compiler error"
            found.append((m.start(), m.group(1), int(m.group(2))))
    for m in _LOC_ARROW.finditer(build_error):
        heads = list(_DIAG_HEAD.finditer(build_error, 0, m.start()))
        if heads and heads[-1].group(1) not in ("Warning", "Info", "Note"):
            found.append((m.start(), m.group(1), int(m.group(2))))
    return [ln for _pos, f, ln in sorted(found) if want is None or f.rsplit("/", 1)[-1] == want]


def _body_end(text: str, start: int) -> int | None:
    """Offset of the ``}`` closing the body of the declaration that starts at ``start`` (the ``;`` of a declaration
    without a body); comments and string literals are skipped. None when it does not close."""
    depth = paren = 0
    i, n, opened = start, len(text), False
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if c == "(":
            paren += 1
        elif c == ")":
            paren -= 1
        elif c == "{":
            depth += 1
            opened = True
        elif c == "}":
            depth -= 1
            if opened and depth == 0:
                return i
        elif c == ";" and not opened and paren == 0:
            return i
        i += 1
    return None


def failing_function(copy_text: str | bytes, build_error: str, file: str | None = None) -> str | None:
    """The name of the function or modifier of ``copy_text`` (the copy the compiler rejected) whose body holds the
    FIRST error of ``build_error`` (a helper's name when the error is inside a helper; ``fallback`` / ``receive`` for
    those). None when the first error has no location in the file or lies outside every function and modifier."""
    text = copy_text.decode("utf-8", "replace") if isinstance(copy_text, bytes) else copy_text
    lines = text.split("\n")
    errs = _error_lines(build_error or "", file)
    if not errs or not (1 <= errs[0] <= len(lines)):
        return None
    ln = errs[0] - 1
    starts = [0]
    for s in lines[:-1]:
        starts.append(starts[-1] + len(s) + 1)
    for i in range(ln, -1, -1):  # the nearest enclosing declaration upwards; never past a contract header
        if _UNIT_HEAD.match(lines[i]):
            return None
        m = _FN_HEAD.match(lines[i])
        if not m:
            continue
        end = _body_end(text, starts[i])
        if end is not None and end >= starts[ln]:
            return m.group(1) or m.group(2) or m.group(3) or "fallback"
    return None


def sites_of_function(sites: list[dict], name: str) -> set[int]:
    """Ids of the sites in function or modifier ``name`` (every overload, in every contract), or the one site of
    helper ``name``."""
    if name.startswith(HELPER) and name[len(HELPER):].isdigit():
        n = int(name[len(HELPER):])
        return {s["id"] for s in sites if s["id"] == n}
    if name == "fallback":
        names = {"fallback", ""}  # Slither names the legacy unnamed fallback "fallback"
    else:
        names = {name}
    return {s["id"] for s in sites if str(s.get("function") or "").split("(", 1)[0] in names}
