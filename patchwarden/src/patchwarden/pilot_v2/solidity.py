"""Small Solidity text utilities for the pilot: code-block extraction, pragma, function spans, patch size."""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass

_FENCE = re.compile(r"```[ \t]*([A-Za-z0-9_+-]*)[ \t]*\r?\n(.*?)\r?\n[ \t]*```", re.S)
_THINK = re.compile(r"<think>.*?</think>", re.S | re.I)


def code_blocks(text: str) -> list[tuple[str, str]]:
    """Every complete fenced block as (language, body). An unterminated final fence (a cut-off reply) is ignored."""
    return [(m.group(1).lower(), m.group(2)) for m in _FENCE.finditer(_THINK.sub("", text or ""))]


def _is_contract_file(body: str) -> bool:
    return bool(re.search(r"^\s*(contract|library|interface)\s+\w+", body, re.M)) and body.count("{") >= 1 and \
        body.count("{") == body.count("}")


def extract_contract(text: str) -> str | None:
    """The fixed contract file in a reply: the last complete Solidity block that defines a contract. Braces must be
    balanced (a reply cut off inside the block is rejected)."""
    blocks = [b for lang, b in code_blocks(text) if lang in ("solidity", "sol", "") and _is_contract_file(b)]
    return blocks[-1].strip() + "\n" if blocks else None


def extract_test(text: str) -> str | None:
    """A Foundry test file in a reply: the last complete Solidity block that imports forge-std or extends Test."""
    blocks = [b for lang, b in code_blocks(text) if lang in ("solidity", "sol", "") and _is_contract_file(b)
              and ("forge-std" in b or re.search(r"\bis\s+Test\b", b))]
    return blocks[-1].strip() + "\n" if blocks else None


def pragma_of(source: str) -> str | None:
    m = re.search(r"pragma\s+solidity\s+([^;]+);", _strip_comments(source))
    return m.group(1).strip() if m else None


def _strip_comments(src: str, keep_strings: bool = False) -> str:
    """Comments (and, unless ``keep_strings``, string contents) replaced by spaces; line structure and offsets
    are kept."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            if keep_strings:
                out.append(src[i:j])
            else:
                out.append(c + re.sub(r"[^\n]", " ", src[i + 1:j - 1]) + (src[j - 1] if j - 1 > i else ""))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


@dataclass(frozen=True)
class Span:
    name: str      # function name; "fallback" for an unnamed function, "constructor" for constructor(...)
    contract: str
    start: int     # 1-based line of the declaration
    end: int       # 1-based line of the closing brace (the ';' line for a declaration without a body)
    has_body: bool = True
    body_open: int = -1  # character offset of the body's opening brace (-1 without a body)

    def as_dict(self) -> dict:
        return {"name": self.name, "contract": self.contract, "start": self.start, "end": self.end}


def function_spans(source: str) -> list[Span]:
    """Functions, constructors and modifiers with their line ranges (comment- and string-aware brace matching)."""
    clean = _strip_comments(source)
    line_at = _line_index(clean)
    contracts = [(m.start(), m.group(2)) for m in re.finditer(r"\b(contract|library|interface)\s+(\w+)", clean)]
    spans = []
    for m in re.finditer(r"\b(function\s*(\w*)\s*\(|constructor\s*\(|modifier\s+(\w+))", clean):
        if m.group(0).startswith("function"):
            name = m.group(2) or "fallback"
        elif m.group(0).startswith("constructor"):
            name = "constructor"
        else:
            name = m.group(3)
        owner = ""
        for pos, cname in contracts:
            if pos < m.start():
                owner = cname
        j = m.end()
        depth_paren = 1 if m.group(0).endswith("(") else 0
        while j < len(clean):
            ch = clean[j]
            if ch == "(":
                depth_paren += 1
            elif ch == ")":
                depth_paren -= 1
            elif depth_paren <= 0 and ch in "{;":
                break
            j += 1
        if j >= len(clean) or clean[j] == ";":
            spans.append(Span(name, owner, line_at(m.start()), line_at(min(j, len(clean) - 1)), has_body=False))
            continue
        depth, k = 0, j
        while k < len(clean):
            if clean[k] == "{":
                depth += 1
            elif clean[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        spans.append(Span(name, owner, line_at(m.start()), line_at(min(k, len(clean) - 1)), body_open=j))
    return spans


def _line_index(text: str):
    starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]

    def line_at(pos: int) -> int:
        lo, hi = 0, len(starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1
    return line_at


def _norm_lines(text: str) -> list[str]:
    return [ln.rstrip() for ln in text.replace("\r\n", "\n").strip("\n").split("\n")]


def changed_lines(original: str, patched: str) -> int:
    """Added plus removed lines of a line diff (trailing whitespace and leading/trailing blank lines ignored)."""
    n = 0
    for ln in difflib.unified_diff(_norm_lines(original), _norm_lines(patched), lineterm="", n=0):
        if ln.startswith(("+++", "---", "@@")):
            continue
        if ln.startswith(("+", "-")):
            n += 1
    return n


def unified_diff(original: str, patched: str, name: str, context: int = 2) -> str:
    return "\n".join(difflib.unified_diff(_norm_lines(original), _norm_lines(patched), fromfile=f"a/{name}",
                                          tofile=f"b/{name}", lineterm="", n=context))


def test_function_bodies(source: str, prefix: str) -> str:
    """The text of every function in ``source`` whose name starts with ``prefix``."""
    lines = source.split("\n")
    return "\n".join("\n".join(lines[s.start - 1:s.end]) for s in function_spans(source) if s.name.startswith(prefix))


def test_names(source: str, prefix: str = "test") -> list[str]:
    return [s.name for s in function_spans(source) if s.name.startswith(prefix)]
