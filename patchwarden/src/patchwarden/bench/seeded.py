"""Seeded faults for the Phase 3.1 held-out set (mutation-based, line-preserving).

Natural, unused, in-scope vulnerable contracts are not available locally (every SmartBugs-curated
access-control and arithmetic contract was used in Phases 1-3), so the held-out set pairs each
independent benign control with **seeded faults** produced by a fixed set of operators. Operators were
fixed before any run, are applied mechanically to every eligible site, and a fixed seed picks at most
``PER_OPERATOR`` sites per (control, operator). Every edit preserves line numbers (a removed statement
becomes an empty line, a removed modifier is deleted from its header line), so labels point at lines of
the mutant itself.

Operators (fault family -> benchmark category):

* ``auth_modifier``   remove an access-control modifier (``onlyOwner``, ``onlyRole(...)``) from a
                      state-changing public/external function -> ``access_control``; label: the header.
* ``pause_modifier``  remove ``whenNotPaused`` / ``whenPaused`` -> ``state_transition``; label: header.
* ``state_require``   blank a one-line ``require(state() == State.X, ...)`` -> ``state_transition``;
                      label: the containing function's header.
* ``balance_check``   blank a one-line sufficiency check ``require(<a> >= <b>, ...)`` that guards a
                      subtraction inside the ``unchecked`` block that follows -> ``arithmetic``; label:
                      the subtraction statement that can now wrap.

A mutant is a *candidate* seeded fault: whether removing the check is a genuine defect (and not an
equivalent or harmless change) is decided by a pre-run label review recorded with each label.
"""

from __future__ import annotations

import hashlib
import random
import re

PER_OPERATOR = 2
SEED = 31
AUTH_MODS = re.compile(r"\s+(onlyOwner|onlyRole\([^)]*\))(?=[\s{])")
PAUSE_MODS = re.compile(r"\s+(whenNotPaused|whenPaused)(?=[\s{])")
STATE_REQ = re.compile(r"^\s*require\(\s*state\(\)\s*==\s*State\.\w+.*\);\s*$")
BAL_REQ = re.compile(r"^\s*require\(\s*(\w+)\s*>=\s*(\w+)\s*,.*\);\s*$")


def _header_end(lines: list[str], i: int) -> int:
    """Index of the line that ends the function header starting at line i (the '{' or ';')."""
    j = i
    while j < len(lines) and "{" not in lines[j] and ";" not in lines[j]:
        j += 1
    return j


def _function_headers(lines: list[str]) -> list[tuple[int, int]]:
    out = []
    for i, ln in enumerate(lines):
        if re.match(r"^\s*function\s+\w+", ln):
            out.append((i, _header_end(lines, i)))
    return out


def _containing_header(lines: list[str], i: int) -> int | None:
    for j in range(i, -1, -1):
        if re.match(r"^\s*function\s+\w+", lines[j]):
            return j
        if re.match(r"^\s*(contract|abstract contract|library|interface)\s", lines[j]):
            return None
    return None


def _state_changing(header: str) -> bool:
    return (" view" not in header and " pure" not in header and
            (" external" in header or " public" in header))


def sites(source: str) -> list[dict]:
    """Every eligible mutation site (operator, 1-based line, label line, removed text)."""
    lines = source.splitlines()
    out: list[dict] = []
    for start, end in _function_headers(lines):
        header = " ".join(lines[start:end + 1])
        if not _state_changing(header):
            continue
        name = re.match(r"^\s*function\s+(\w+)", lines[start]).group(1)
        for k in range(start, end + 1):
            for rx, op, cat in ((AUTH_MODS, "auth_modifier", "access_control"),
                                (PAUSE_MODS, "pause_modifier", "state_transition")):
                for m in rx.finditer(lines[k]):
                    out.append({"operator": op, "category": cat, "line": k + 1, "label_line": start + 1,
                                "function": name, "removed": m.group(1).strip()})
    for i, ln in enumerate(lines):
        if STATE_REQ.match(ln):
            h = _containing_header(lines, i)
            if h is not None and _state_changing(" ".join(lines[h:_header_end(lines, h) + 1])):
                out.append({"operator": "state_require", "category": "state_transition", "line": i + 1,
                            "label_line": h + 1, "function": re.match(r"^\s*function\s+(\w+)", lines[h]).group(1),
                            "removed": ln.strip()})
        m = BAL_REQ.match(ln)
        if m:
            a, b = m.group(1), m.group(2)
            # the guarded subtraction must follow inside an unchecked block within a few lines
            for j in range(i + 1, min(i + 6, len(lines))):
                if "unchecked" in lines[j]:
                    for k in range(j, min(j + 5, len(lines))):
                        if re.search(rf"\b{re.escape(a)}\s*-\s*{re.escape(b)}\b", lines[k]):
                            h = _containing_header(lines, i)
                            out.append({"operator": "balance_check", "category": "arithmetic", "line": i + 1,
                                        "label_line": k + 1,
                                        "function": re.match(r"^\s*function\s+(\w+)", lines[h]).group(1) if h is not None else None,
                                        "removed": ln.strip()})
                            break
                    break
    return out


def apply(source: str, site: dict) -> str:
    lines = source.splitlines()
    i = site["line"] - 1
    if site["operator"] in ("auth_modifier", "pause_modifier"):
        rx = AUTH_MODS if site["operator"] == "auth_modifier" else PAUSE_MODS
        new, n = rx.subn("", lines[i], count=1)
        if n != 1:
            raise ValueError(f"modifier not found at line {site['line']}")
        lines[i] = new
    else:
        lines[i] = ""
    return "\n".join(lines) + ("\n" if source.endswith("\n") else "")


def choose(control: str, all_sites: list[dict], per_operator: int = PER_OPERATOR, seed: int = SEED) -> list[dict]:
    """Deterministic choice of at most ``per_operator`` sites per operator for one control."""
    out = []
    for op in sorted({s["operator"] for s in all_sites}):
        cands = sorted([s for s in all_sites if s["operator"] == op], key=lambda s: (s["line"], s["removed"]))
        k = int(hashlib.sha1(f"{seed}:{control}:{op}".encode()).hexdigest()[:8], 16)
        rnd = random.Random(k)
        out += sorted(rnd.sample(cands, min(per_operator, len(cands))), key=lambda s: s["line"])
    return out
