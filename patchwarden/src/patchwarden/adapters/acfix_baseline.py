"""ACFix's published patches, integrated into the case's verified target file by the pre-registered mechanical rule
(bench/acfix/protocol.json, "baselines.integration"), so that they can be graded like any other submission.

ACFix publishes code fragments (``results*/<row>_<name>.json``, field ``patch``), not files. The rule:

1. strip the code fences; split the fragment into top-level items (brace- and comment-aware);
2. if it holds a function or a modifier, it is read as contract members: a function replaces the same-named function
   of the contract holding the vulnerable function (same parameter count when overloaded), else is added to that
   contract; a modifier replaces the same-named modifier there, else is added before the vulnerable function; state
   variables, constants, events, structs, enums, errors and using-directives are added at the end of that contract;
3. otherwise it is read as statements: if they reuse at least half of the vulnerable function's body lines
   (whitespace removed), they replace the body, otherwise they are inserted at the start of the body;
4. a fragment that yields nothing, or whose result does not compile with the deployed compiler, is BUILD_FAIL.
"""

from __future__ import annotations

import glob
import json
import re
from pathlib import Path

from patchwarden.adapters import acfix_harness as H
from patchwarden.pilot_v2.solidity import _strip_comments as _blank
from patchwarden.pilot_v2.solidity import function_spans

SOURCES = {"acfix_gpt4": "results", "vanilla_gpt4": "results_baseline", "acfix_gpt35": "results_3.5",
           "acfix_llama3": "results_llama3", "acfix_mistral": "results_mistral"}
MEMBER_KEYWORDS = ("function", "modifier", "event", "struct", "enum", "error", "using", "constructor", "fallback",
                   "receive")
STATEMENT_START = re.compile(r"^(if|for|while|do|require|assert|revert|emit|return|unchecked|delete|try|_\s*;|\{|"
                             r"[A-Za-z_][\w.\[\]()]*\s*(=|\+=|-=|\*=|/=|\+\+|--|\())")
DECL = re.compile(r"^(mapping\s*\(.*\)|[A-Za-z_][\w.]*(\s*\[[^\]]*\])*)(\s+(public|private|internal|constant|"
                  r"immutable|override|payable))*\s+[A-Za-z_]\w*\s*(=.*)?;$", re.S)


def load_patch(source: str, row: int) -> str | None:
    hits = glob.glob(str(H.acfix_repo() / SOURCES[source] / f"{row}_*.json"))
    if not hits:
        return None
    return json.loads(Path(hits[0]).read_text()).get("patch")


def strip_fences(text: str) -> str:
    blocks = re.findall(r"```[a-zA-Z]*\n(.*?)```", text, re.S)
    return "\n".join(blocks) if blocks else text


def _strip_comments(s: str) -> str:
    out, i, n = [], 0, len(s)
    while i < n:
        if s.startswith("//", i):
            j = s.find("\n", i)
            i = n if j < 0 else j
        elif s.startswith("/*", i):
            j = s.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif s[i] in "\"'":
            q, j = s[i], i + 1
            while j < n and s[j] != q:
                j += 2 if s[j] == "\\" else 1
            out.append(s[i:j + 1])
            i = j + 1
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def split_items(fragment: str) -> list[str]:
    """Top-level items: a braced item ends at its matching brace, any other at the ';' at depth 0."""
    s = _strip_comments(fragment)
    items, i, n = [], 0, len(s)
    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        start, depth_p, j = i, 0, i
        while j < n:
            ch = s[j]
            if ch in "\"'":
                q = ch
                j += 1
                while j < n and s[j] != q:
                    j += 2 if s[j] == "\\" else 1
            elif ch == "(":
                depth_p += 1
            elif ch == ")":
                depth_p -= 1
            elif ch == ";" and depth_p <= 0:
                j += 1
                break
            elif ch == "{" and depth_p <= 0:
                depth_b, j = 1, j + 1
                while j < n and depth_b:
                    if s[j] == "{":
                        depth_b += 1
                    elif s[j] == "}":
                        depth_b -= 1
                    j += 1
                # `if (...) {...} else {...}` continues
                k = j
                while k < n and s[k].isspace():
                    k += 1
                if s.startswith("else", k):
                    j = k
                    continue
                break
            j += 1
        items.append(s[start:j].strip())
        i = j
    return [x for x in items if x]


def kind(item: str) -> str:
    head = re.split(r"[\s(]", item, maxsplit=1)[0]
    if head in MEMBER_KEYWORDS:
        return head
    flat = " ".join(item.split())
    if DECL.match(flat) and not STATEMENT_START.match(flat):
        return "variable"
    return "statement"


def _norm(line: str) -> str:
    return re.sub(r"\s+", "", line)


def _contract_spans(text: str) -> list[tuple[str, int, int]]:
    """(name, offset of the opening brace, offset of the closing brace) for each contract/library."""
    clean = _blank(text)
    out = []
    for m in re.finditer(r"\b(?:abstract\s+)?(?:contract|library)\s+(\w+)[^{;]*\{", clean):
        depth, j = 1, m.end()
        while j < len(clean) and depth:
            if clean[j] == "{":
                depth += 1
            elif clean[j] == "}":
                depth -= 1
            j += 1
        out.append((m.group(1), m.end() - 1, j - 1))
    return out


def _line_offsets(text: str) -> list[int]:
    offs, pos = [], 0
    for line in text.split("\n"):
        offs.append(pos)
        pos += len(line) + 1
    return offs


def _params(decl: str) -> int:
    m = re.search(r"\((.*?)\)", decl, re.S)
    inner = (m.group(1) if m else "").strip()
    if not inner:
        return 0
    depth, n = 0, 1
    for ch in inner:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            n += 1
    return n


def _doc_start(lines: list[str], decl_line: int) -> int:
    """1-based first line of the doc comment directly above a declaration (the declaration line if none)."""
    i = decl_line - 1
    while i >= 1:
        t = lines[i - 1].strip()
        if t.endswith("*/"):                       # a block comment: go up to its opening
            while i >= 1 and "/*" not in lines[i - 1]:
                i -= 1
            i -= 1
            continue
        if t.startswith("///"):
            i -= 1
            continue
        break
    return i + 1


def contract_level_names(sources: dict[str, str]) -> set[str]:
    """Names of state variables, functions and modifiers declared at contract level in any source unit."""
    names: set[str] = set()
    for text in sources.values():
        clean = _blank(text)
        depth, stmt = 0, []
        for ch in clean:
            if ch == "{":
                if depth == 1:
                    head = "".join(stmt)
                    m = re.search(r"\b(?:function|modifier)\s+(\w+)", head)
                    if m:
                        names.add(m.group(1))
                    stmt = []
                depth += 1
                continue
            if ch == "}":
                depth -= 1
                if depth == 1:
                    stmt = []
                continue
            if depth == 1:
                if ch == ";":
                    head = " ".join("".join(stmt).split())
                    m = re.search(r"\b(?:function|modifier)\s+(\w+)", head)
                    if m:
                        names.add(m.group(1))
                    elif not re.match(r"^(using|event|error|import|pragma)\b", head):
                        mv = re.search(r"([A-Za-z_]\w*)\s*(=.*)?$", head)
                        if mv:
                            names.add(mv.group(1))
                    stmt = []
                else:
                    stmt.append(ch)
    return names


def _declared_name(item: str, k: str) -> str:
    if k in ("function", "modifier", "event", "struct", "enum", "error"):
        m = re.match(r"\w+\s+(\w+)", item)
        return m.group(1) if m else ""
    if k == "variable":
        m = re.search(r"([A-Za-z_]\w*)\s*(=[^;]*)?;\s*$", " ".join(item.split()))
        return m.group(1) if m else ""
    return ""


def integrate(text: str, fragment_raw: str, function: str, contract_hint: str = "",
              sources: dict[str, str] | None = None) -> tuple[str | None, dict]:
    info: dict = {"mode": None, "actions": []}
    fragment = strip_fences(fragment_raw or "")
    items = split_items(fragment)
    if not items:
        info["error"] = "empty fragment"
        return None, info
    kinds = [kind(x) for x in items]
    info["items"] = kinds
    spans = [s for s in function_spans(text) if s.has_body]
    vuln = [s for s in spans if s.name == function]
    if contract_hint:
        vuln = [s for s in vuln if s.contract == contract_hint] or vuln
    if not vuln:
        info["error"] = f"vulnerable function {function} not found"
        return None, info
    v = vuln[0]
    target_contract = v.contract
    offs = _line_offsets(text)
    cspan = next((c for c in _contract_spans(text) if c[0] == target_contract), None)
    if cspan is None:
        info["error"] = f"contract {target_contract} not found"
        return None, info
    if any(k in ("function", "modifier", "constructor", "fallback", "receive") for k in kinds):
        info["mode"] = "members"
        edits: list[tuple[int, int, str]] = []          # (start, end, replacement) on the original text
        appended: list[str] = []
        before_vuln: list[str] = []
        known = contract_level_names(sources or {"t": text})
        lines = text.split("\n")
        for item, k in zip(items, kinds):
            if k == "statement":
                info["actions"].append("dropped a statement outside any function")
                continue
            name = _declared_name(item, k)
            local = [sp for sp in spans if sp.contract == target_contract and sp.name == name]
            if k in ("modifier", "variable", "event", "struct", "enum", "error") and name and name in known and \
                    not (k == "modifier" and local):
                info["actions"].append(f"kept the existing {name} (already declared)")
                continue
            if k in ("function", "modifier"):
                m = re.match(r"(?:function|modifier)\s+(\w+)", item)
                name = m.group(1) if m else ""
                cands = [s for s in spans if s.contract == target_contract and s.name == name]
                if k == "function" and len(cands) > 1:
                    cands = [s for s in cands if _params(text[offs[s.start - 1]:]) == _params(item)] or cands
                if cands:
                    s = cands[0]
                    a = offs[_doc_start(lines, s.start) - 1]
                    z = offs[s.end - 1] + len(text.split("\n")[s.end - 1])
                    edits.append((a, z, item))
                    info["actions"].append(f"replaced {k} {name}")
                elif k == "modifier":
                    before_vuln.append(item)
                    info["actions"].append(f"added modifier {name} before {function}")
                else:
                    appended.append(item)
                    info["actions"].append(f"added function {name}")
            else:
                appended.append(item)
                info["actions"].append(f"added {k}")
        if before_vuln:                           # before the vulnerable function and its doc comment
            a = offs[_doc_start(lines, v.start) - 1]
            prefix = "\n".join(before_vuln) + "\n\n"
            for i_, (ea, ez, rep) in enumerate(edits):
                if ea == a:                           # the vulnerable function itself is replaced: one edit
                    edits[i_] = (ea, ez, prefix + rep)
                    break
            else:
                edits.append((a, a, prefix))
        if appended:
            edits.append((cspan[2], cspan[2], "\n" + "\n\n".join(appended) + "\n"))
        out = text
        for a, z, rep in sorted(edits, key=lambda e: e[0], reverse=True):
            out = out[:a] + rep + out[z:]
        return out, info
    # statements
    info["mode"] = "statements"
    body_open = v.body_open
    depth, j = 1, body_open + 1
    while j < len(text) and depth:
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
        j += 1
    body_close = j - 1
    body_lines = [_norm(x) for x in text[body_open + 1:body_close].split("\n") if _norm(x)]
    frag_lines = {_norm(x) for x in fragment.split("\n") if _norm(x)}
    reused = sum(1 for x in body_lines if x in frag_lines)
    info["body_lines"], info["reused"] = len(body_lines), reused
    stmts = "\n".join(items)
    if body_lines and reused * 2 >= len(body_lines):
        info["actions"].append("replaced the body")
        return text[:body_open + 1] + "\n" + stmts + "\n" + text[body_close:], info
    used = set(re.findall(r"[A-Za-z_]\w*", fragment))
    body = text[body_open + 1:body_close]
    clean_body = _blank(body)
    at, depth_b, depth_p, start = 0, 0, 0, 0
    for i, ch in enumerate(clean_body):
        if ch == "{":
            depth_b += 1
        elif ch == "}":
            depth_b -= 1
            if depth_b == 0:
                start = i + 1
        elif ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p -= 1
        elif ch == ";" and depth_b == 0 and depth_p == 0:
            stmt = " ".join(clean_body[start:i].split())
            m = re.match(r"^\(?[\w.\[\]]+(?:\s+(?:memory|storage|calldata|payable))?\s+(\w+)\s*(?:=|$)", stmt)
            m2 = re.match(r"^\((.*)\)\s*=", stmt)
            names = {m.group(1)} if m and not stmt.startswith(("return", "emit", "require", "delete")) else set()
            if m2:
                names |= set(re.findall(r"(\w+)\s*(?:,|$)", m2.group(1)))
            if names & used:
                at = i + 1
            start = i + 1
    if at:
        info["actions"].append("inserted after the last local declaration it uses")
        pos = body_open + 1 + at
        return text[:pos] + "\n" + stmts + "\n" + text[pos:], info
    info["actions"].append("inserted at the start of the body")
    return text[:body_open + 1] + "\n" + stmts + "\n" + text[body_open + 1:], info
