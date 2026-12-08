"""The verifier's own view of a candidate patch: hashes and a source diff computed from the two texts.

The verifier never reads a patch proposal (its anchors, explanations or claimed locations): the changed
functions are derived from a line diff of the ORIGINAL and PATCHED sources mapped onto each side's Slither facts.
"""

from __future__ import annotations

import difflib
import hashlib
import re


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _ranges(facts) -> list[tuple[str, int, int]]:
    out = []
    for f in getattr(facts, "functions", []) or []:
        if f.lines:
            out.append((f.signature or ("constructor" if f.is_constructor else f.name), min(f.lines), max(f.lines)))
    return out


def diff(original: str, patched: str, original_facts=None, patched_facts=None) -> dict:
    a, b = original.splitlines(), patched.splitlines()
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    ch_o, ch_p, hunks = set(), set(), []
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            continue
        lo = list(range(i1 + 1, i2 + 1)) or [min(i1 + 1, max(1, len(a)))]  # insertion point for pure inserts
        lp = list(range(j1 + 1, j2 + 1)) or [min(j1 + 1, max(1, len(b)))]
        ch_o.update(lo if op != "insert" else [])
        ch_p.update(lp if op != "delete" else [])
        hunks.append({"op": op, "original_lines": [i1 + 1, i2], "patched_lines": [j1 + 1, j2],
                      "removed": a[i1:i2], "added": b[j1:j2],
                      "insert_after_original_line": i1 if op == "insert" else None})
    ro, rp = _ranges(original_facts), _ranges(patched_facts)
    fns = set()
    for n, x, y in ro:
        if any(x <= ln <= y for ln in ch_o) or any(h["op"] == "insert" and x <= (h["insert_after_original_line"] or 0) < y
                                                   for h in hunks):
            fns.add(n)
    for n, x, y in rp:
        if any(x <= ln <= y for ln in ch_p):
            fns.add(n)
    # a hunk is inside a function if its original lines (or insertion point) lie in an ORIGINAL function, or its
    # patched lines lie in a PATCHED function (each side only when its facts are given)
    scope = []
    for h in hunks:
        o_lines = list(range(h["original_lines"][0], h["original_lines"][1] + 1)) if h["op"] != "insert" else \
            [h["insert_after_original_line"] or 0, (h["insert_after_original_line"] or 0) + 1]
        p_lines = list(range(h["patched_lines"][0], h["patched_lines"][1] + 1))
        inside_o = bool(ro) and all(any(x <= ln <= y for _n, x, y in ro) for ln in o_lines if ln) if h["op"] != "insert" \
            else bool(ro) and any(x <= o_lines[0] and o_lines[1] <= y for _n, x, y in ro)
        inside_p = bool(rp) and all(any(x <= ln <= y for _n, x, y in rp) for ln in p_lines)
        if not (inside_o or inside_p):
            scope.append(f"{h['op']}@original:{h['original_lines'][0]}")
    text_changes = [x for h in hunks for x in h["removed"] + h["added"]]
    variables = set()
    for facts in (original_facts, patched_facts):
        for f in getattr(facts, "functions", []) or []:
            if (f.signature or f.name) in fns:
                variables.update(w.get("variable") for w in f.write_effects or [] if w.get("variable"))
    unified = "".join(difflib.unified_diff([x + "\n" for x in a], [x + "\n" for x in b], "original", "patched", n=2))
    return {"original_sha256": sha256_text(original), "patched_sha256": sha256_text(patched),
            "identical": original == patched, "hunks": hunks, "lines_added": sum(len(h["added"]) for h in hunks),
            "lines_removed": sum(len(h["removed"]) for h in hunks), "functions_changed": sorted(fns),
            "variables_written_by_changed_functions": sorted(v for v in variables if v),
            "contract_scope_changed": bool(scope), "scope_hunks": scope[:40],
            "pragma_or_imports_changed": any(re.match(r"\s*(pragma|import)\b", x) for x in text_changes),
            "unified_diff": unified[:20000]}
