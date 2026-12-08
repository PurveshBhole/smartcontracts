"""Source sanitization for blind mode.

Dataset sources frequently embed ground truth in comments (e.g. SmartBugs-curated's
``// <yes> <report> ACCESS_CONTROL`` markers, ``@vulnerable_at_lines`` headers, prose such as
"This function should be protected", and commented-out fixed versions). Blind mode therefore
removes *all* comments.

Comment characters are replaced with spaces and newlines are preserved, so line and column
positions are unchanged (analysis locations stay valid) and the code's semantics are
unchanged. String literals (including ``hex"..."`` / ``unicode"..."``) are left untouched.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Tokens that must never appear in a blind-mode detector input.
DEFAULT_FORBIDDEN_MARKERS = (
    "<yes>",
    "<report>",
    "@vulnerable_at_lines",
)


@dataclass
class SanitizeResult:
    text: str
    comments_removed: int
    chars_blanked: int


def strip_comments(source: str) -> SanitizeResult:
    out: list[str] = []
    i = 0
    n = len(source)
    removed = 0
    blanked = 0
    in_str: str | None = None
    while i < n:
        c = source[i]
        if in_str is not None:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if c == in_str:
                in_str = None
            elif c == "\n":
                # Unterminated string literal on this line: Solidity does not allow
                # multi-line strings, so stop treating the rest as a string.
                in_str = None
            i += 1
            continue
        if c in ('"', "'"):
            in_str = c
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and source[i + 1] == "/":
            removed += 1
            j = source.find("\n", i)
            j = n if j == -1 else j
            out.append(" " * (j - i))
            blanked += j - i
            i = j
            continue
        if c == "/" and i + 1 < n and source[i + 1] == "*":
            removed += 1
            j = source.find("*/", i + 2)
            j = n if j == -1 else j + 2
            segment = source[i:j]
            out.append("".join("\n" if ch == "\n" else " " for ch in segment))
            blanked += len(segment)
            i = j
            continue
        out.append(c)
        i += 1
    return SanitizeResult("".join(out), removed, blanked)


def strip_trailing_whitespace(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.split("\n"))


def leakage_scan(text: str, forbidden: tuple[str, ...] | list[str] = DEFAULT_FORBIDDEN_MARKERS,
                 extra_terms: list[str] | None = None) -> list[str]:
    """Return forbidden markers / terms still present in ``text`` (case-sensitive; ``extra_terms``
    use whole-word matching, e.g. the upper-case category token of a SmartBugs marker)."""
    hits = [m for m in forbidden if m in text]
    for term in extra_terms or []:
        if term and re.search(rf"(?<![A-Za-z0-9_]){re.escape(term)}(?![A-Za-z0-9_])", text):
            hits.append(term)
    return hits


def sanitize_for_blind(source: str) -> SanitizeResult:
    res = strip_comments(source)
    return SanitizeResult(strip_trailing_whitespace(res.text), res.comments_removed, res.chars_blanked)
