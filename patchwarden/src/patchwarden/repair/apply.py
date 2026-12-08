"""Anchored application of a :class:`~patchwarden.repair.patch.PatchProposal` (Phase 4, Task 4, checks 1-2).

For every edit:

1. the file must be one of the task's allowed files (a bare file name; no paths);
2. ``original_sha256``, when given, must match the given original text;
3. the original text is located by *this code*, never from the model's line numbers: exact occurrences
   first, then a whitespace-insensitive match; only occurrences lying entirely inside an allowed region
   count; several matches are disambiguated by the anchored function's region and then by the line hint;
   an unlocatable or still ambiguous original rejects the patch;
4. edits must not overlap.

Then a static policy runs on the patched text: the ``pragma`` lines and imports are unchanged, and no
``selfdestruct``, ``delegatecall``, ``callcode``, inline ``assembly`` or ``tx.origin`` use is introduced.
The result carries the unified diff, the patch size, and a normalized hash (comments and whitespace removed)
for duplicate detection.
"""

from __future__ import annotations

import difflib
import hashlib
import re
from dataclasses import asdict, dataclass, field

from patchwarden.datasets.sanitize import strip_comments

FORBIDDEN_NEW = {"selfdestruct": r"\bselfdestruct\s*\(", "suicide": r"\bsuicide\s*\(",
                 "delegatecall": r"\.delegatecall\s*\(", "callcode": r"\.callcode\s*\(",
                 "inline assembly": r"\bassembly\s*\{", "tx.origin": r"\btx\.origin\b"}


@dataclass
class AppliedEdit:
    index: int
    location_id: str
    function: str
    matched_by: str  # "exact" | "whitespace"
    start_line: int
    end_line: int
    byte_start: int
    byte_end: int
    original: str
    replacement: str
    explanation: str


@dataclass
class ApplyResult:
    ok: bool
    patched_text: str | None
    edits: list[AppliedEdit] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    policy_violations: list[str] = field(default_factory=list)
    diff: str = ""
    size: dict = field(default_factory=dict)
    normalized_sha256: str | None = None

    def as_dict(self) -> dict:
        d = asdict(self)
        d.pop("patched_text", None)
        return d


def normalized(text: str) -> str:
    """Comments, whitespace and the contents of string literals (e.g. require messages) removed: two patches with
    the same normalized text are treated as duplicates."""
    code = strip_comments(text).text
    code = re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', code)
    code = re.sub(r"'(?:[^'\\\n]|\\.)*'", "''", code)
    return re.sub(r"\s+", "", code)


def normalized_sha256(text: str) -> str:
    return hashlib.sha256(normalized(text).encode()).hexdigest()


def _line_of(text: str, byte_index: int) -> int:
    return text.count("\n", 0, byte_index) + 1


def _ws_pattern(original: str) -> re.Pattern:
    toks = original.split()
    return re.compile(r"\s*".join(re.escape(t) for t in toks)) if toks else re.compile(r"(?!x)x")


def _occurrences(text: str, original: str) -> list[tuple[int, int, str]]:
    out = []
    start = 0
    while True:
        i = text.find(original, start)
        if i < 0:
            break
        out.append((i, i + len(original), "exact"))
        start = i + 1
    if not out:
        out = [(m.start(), m.end(), "whitespace") for m in _ws_pattern(original).finditer(text)]
    return out


def apply_proposal(proposal, source_text: str, allowed_files: list[str], allowed_regions: list) -> ApplyResult:
    """Apply ``proposal`` to ``source_text`` (character offsets; regions carry line ranges)."""
    res = ApplyResult(ok=False, patched_text=None)
    text = source_text
    line_starts = [0]
    for ln in text.split("\n"):
        line_starts.append(line_starts[-1] + len(ln) + 1)

    def char_range(region) -> tuple[int, int]:
        return line_starts[region.start_line - 1], line_starts[min(region.end_line, len(line_starts) - 1)]

    regions = [(r, *char_range(r)) for r in allowed_regions]
    chosen: list[tuple[int, int, int, str, object]] = []
    for i, e in enumerate(proposal.edits):
        if e.file not in allowed_files or "/" in e.file or "\\" in e.file:
            res.errors.append(f"edit {i + 1}: file {e.file!r} is not editable (allowed: {allowed_files})")
            continue
        if e.original_sha256 and hashlib.sha256(e.original.encode()).hexdigest() != e.original_sha256.lower():
            res.errors.append(f"edit {i + 1}: original_sha256 does not match the original text given")
            continue
        occ = [(a, b, how) for a, b, how in _occurrences(text, e.original)
               if any(ra <= a and b <= rb for _, ra, rb in regions)]
        if not occ:
            where = "anywhere in the file" if not _occurrences(text, e.original) else "inside the allowed regions"
            res.errors.append(f"edit {i + 1}: the original text was not found {where}: {e.original[:160]!r}")
            continue
        if len(occ) > 1:
            fn = [(a, b, how) for a, b, how in occ for r, ra, rb in regions
                  if r.function == e.anchor.function and ra <= a and b <= rb]
            if fn:
                occ = fn
        if len(occ) > 1 and e.anchor.start_line:
            occ.sort(key=lambda o: abs(_line_of(text, o[0]) - e.anchor.start_line))
            if abs(_line_of(text, occ[0][0]) - e.anchor.start_line) == abs(_line_of(text, occ[1][0]) - e.anchor.start_line):
                res.errors.append(f"edit {i + 1}: the original text is ambiguous ({len(occ)} matches)")
                continue
            occ = occ[:1]
        if len(occ) > 1:
            res.errors.append(f"edit {i + 1}: the original text is ambiguous ({len(occ)} matches in allowed regions); "
                              "include more surrounding lines")
            continue
        a, b, how = occ[0]
        chosen.append((a, b, i, how, e))
    chosen.sort()
    for (a1, b1, i1, _, _), (a2, b2, i2, _, _) in zip(chosen, chosen[1:]):
        if a2 < b1:
            res.errors.append(f"edits {i1 + 1} and {i2 + 1} overlap")
    if res.errors:
        return res
    patched = text
    for a, b, i, how, e in sorted(chosen, reverse=True):
        patched = patched[:a] + e.replacement + patched[b:]
    for a, b, i, how, e in chosen:
        res.edits.append(AppliedEdit(index=i + 1, location_id=e.location_id, function=e.anchor.function,
                                     matched_by=how, start_line=_line_of(text, a), end_line=_line_of(text, max(a, b - 1)),
                                     byte_start=a, byte_end=b, original=text[a:b], replacement=e.replacement,
                                     explanation=e.explanation))
    res.policy_violations = policy_check(text, patched)
    if res.policy_violations:
        res.errors += [f"policy: {v}" for v in res.policy_violations]
        return res
    if normalized(patched) == normalized(text):
        res.errors.append("the patch changes no code (only whitespace or comments)")
        return res
    res.ok = True
    res.patched_text = patched
    res.diff = "".join(difflib.unified_diff(text.splitlines(keepends=True), patched.splitlines(keepends=True),
                                            "a/original", "b/patched"))
    added = sum(1 for ln in res.diff.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in res.diff.splitlines() if ln.startswith("-") and not ln.startswith("---"))
    res.size = {"edits": len(chosen), "lines_added": added, "lines_removed": removed,
                "chars_original": sum(b - a for a, b, *_ in chosen),
                "chars_replacement": sum(len(e.replacement) for *_, e in chosen)}
    res.normalized_sha256 = normalized_sha256(patched)
    return res


def policy_check(before: str, after: str) -> list[str]:
    b_code, a_code = strip_comments(before).text, strip_comments(after).text
    out = []
    prag = lambda s: sorted(re.findall(r"pragma\s+[^;]+;", s))  # noqa: E731
    if prag(b_code) != prag(a_code):
        out.append("pragma directives changed (the compiler version is fixed by the task)")
    imp = lambda s: sorted(re.findall(r"\bimport\s+[^;]+;", s))  # noqa: E731
    if imp(b_code) != imp(a_code):
        out.append("import directives changed")
    for name, pat in FORBIDDEN_NEW.items():
        if len(re.findall(pat, a_code)) > len(re.findall(pat, b_code)):
            out.append(f"introduces {name}")
    return out
