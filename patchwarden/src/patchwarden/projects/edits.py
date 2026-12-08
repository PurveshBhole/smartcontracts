"""Changes to a project as SEARCH/REPLACE edit blocks.

A model reply lists one block per change:

    FILE: src/Vault.sol
    <<<<<<< SEARCH
    lines copied exactly from the current file
    =======
    the new lines
    >>>>>>> REPLACE

Blocks are applied in order (a later block sees the earlier ones' result). A SEARCH text must occur exactly once in
its file: first as an exact substring, otherwise line by line ignoring trailing whitespace. Application is atomic:
if any block fails, nothing is changed and every failure is reported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_BLOCK = re.compile(
    r"^[ \t]*(?:FILE|File|file|PATH|Path)[ \t]*:[ \t]*`?(?P<path>[^\n`]+?)`?[ \t]*\n"
    r"(?:[ \t]*```[\w-]*[ \t]*\n)?"
    r"[ \t]*<{5,9}[ \t]*SEARCH[ \t]*\n(?P<search>.*?)\n?[ \t]*={5,9}[ \t]*\n(?P<replace>.*?)\n?[ \t]*>{5,9}[ \t]*REPLACE",
    re.S | re.M)


@dataclass(frozen=True)
class Edit:
    path: str
    search: str
    replace: str


def parse_edits(text: str) -> list[Edit]:
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S | re.I)
    out = []
    for m in _BLOCK.finditer(text):
        path = m.group("path").strip().strip("'\"")
        if path.startswith("./"):
            path = path[2:]
        out.append(Edit(path=path, search=m.group("search"), replace=m.group("replace")))
    return out


def _norm(line: str) -> str:
    return line.rstrip()


def _apply_one(content: str, e: Edit) -> tuple[str | None, str]:
    if not e.search.strip():
        return None, "the SEARCH part is empty"
    n = content.count(e.search)
    if n == 1:
        return content.replace(e.search, e.replace, 1), ""
    if n > 1:
        return None, f"the SEARCH text occurs {n} times; include more lines to make it unique"
    lines = content.split("\n")
    want = [_norm(x) for x in e.search.split("\n")]
    while want and not want[-1]:
        want.pop()
    while want and not want[0]:
        want.pop(0)
    if not want:
        return None, "the SEARCH part is empty"
    hits = [i for i in range(len(lines) - len(want) + 1) if [_norm(x) for x in lines[i:i + len(want)]] == want]
    if len(hits) == 1:
        i = hits[0]
        repl = e.replace.split("\n")
        return "\n".join(lines[:i] + repl + lines[i + len(want):]), ""
    if len(hits) > 1:
        return None, f"the SEARCH lines occur {len(hits)} times; include more lines to make them unique"
    return None, "the SEARCH lines were not found in the file (copy them exactly, including indentation)"


def apply_edits(edits: list[Edit], read) -> tuple[dict[str, str], list[str]]:
    """Apply ``edits`` to files read with ``read(path) -> str | None``. Returns (new contents by path, errors)."""
    files: dict[str, str] = {}
    errors: list[str] = []
    if not edits:
        return {}, ["the reply contains no edit blocks"]
    for i, e in enumerate(edits, 1):
        if e.path not in files:
            cur = read(e.path)
            if cur is None:
                errors.append(f"block {i} ({e.path}): no such file in the project")
                continue
            files[e.path] = cur
        new, err = _apply_one(files[e.path], e)
        if err:
            errors.append(f"block {i} ({e.path}): {err}")
        else:
            files[e.path] = new
    return ({} if errors else files), errors


def changed_line_count(before: dict[str, str], after: dict[str, str]) -> int:
    import difflib
    n = 0
    for path, new in after.items():
        old = before.get(path, "")
        for ln in difflib.unified_diff(old.split("\n"), new.split("\n"), lineterm="", n=0):
            if ln.startswith(("+++", "---", "@@")):
                continue
            if ln.startswith(("+", "-")) and ln[1:].strip():
                n += 1
    return n


def render_diff(before: dict[str, str], after: dict[str, str], context: int = 2, max_chars: int = 3000) -> str:
    import difflib
    parts = []
    for path in sorted(after):
        parts.append("\n".join(difflib.unified_diff(before.get(path, "").split("\n"), after[path].split("\n"),
                                                    fromfile=f"a/{path}", tofile=f"b/{path}", lineterm="",
                                                    n=context)))
    return "\n".join(parts)[:max_chars]
