"""PropertyGPT's knowledge base: 622 Certora CVL properties, with PropertyGPT's own natural-language descriptions.

Source (third-party data, never copied into this repository): the PropertyGPT artifact repository at commit
``KB_COMMIT``, two files of ``rule_classification/category_of_spec/``:

* ``combied_output_train_all_with_functionality.csv``  one row per property: the CVL text (``RuleContent``), its
  type (rule / invariant), the methods it calls, the Solidity bodies of the functions it is about, the project and
  ``Funcitonality`` (sic), PropertyGPT's description of what those functions do;
* ``combied_output_train_all_with_functionality_responses.csv``  532 rows: a CVL text and ``Response``,
  PropertyGPT's description of what the property verifies (joined on the exact CVL text).

The files are read as data (CSV, never executed). Entry ids are ``kb000``..``kb621`` in file order.

Candidate search is lexical (BM25 over identifier words, deterministic; no embedding model): the query is the
analysed contract's function, parameter and state-variable names; a document is a property's name, methods,
descriptions and function bodies. It only shortlists: the model chooses the examples it uses from the shortlist
(:mod:`patchwarden.llmprops_v4`).
"""

from __future__ import annotations

import csv
import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

KB_COMMIT = "24a80982a6d3d69ad70a114490847d4cccc0609e"
KB_FILES = {"properties": "rule_classification/category_of_spec/combied_output_train_all_with_functionality.csv",
            "descriptions": "rule_classification/category_of_spec/combied_output_train_all_with_functionality_responses.csv"}
K1, B = 1.2, 0.75
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PARTS = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
STOP = {
    # English
    "the", "and", "for", "that", "this", "with", "from", "are", "not", "its", "into", "when", "then", "than", "has",
    "have", "was", "were", "will", "can", "does", "should", "must", "only", "any", "all", "each", "after", "before",
    "both", "same", "also", "which", "whether", "while", "where", "there", "their", "these", "those", "such", "given",
    "being", "been", "other", "between", "ensure", "ensures", "ensuring", "verify", "verifies", "check", "checks",
    "rule", "function", "functions", "specified", "using", "used", "use", "returns", "return", "value", "values",
    # Solidity / CVL keywords
    "uint", "uint256", "uint128", "uint64", "uint32", "uint8", "int", "int256", "address", "bool", "bytes",
    "bytes32", "string", "memory", "calldata", "storage", "public", "external", "internal", "private", "view",
    "pure", "payable", "override", "virtual", "returns", "require", "assert", "emit", "event", "modifier", "msg",
    "sender", "env", "method", "invariant", "filtered", "preserved", "ghost", "hook", "sstore", "sload", "mathint",
    "lastreverted", "withrevert", "true", "false", "else", "new", "contract", "library", "interface", "struct",
    "mapping", "unchecked", "assume", "satisfy", "definition", "methods", "envfree", "currentcontract", "calldataarg",
    "args", "arg", "selector", "sig", "block", "timestamp", "number", "length", "type", "max", "min", "this",
}


@dataclass(frozen=True)
class Entry:
    id: str
    name: str
    type: str            # "rule" | "invariant"
    project: str
    methods: tuple[str, ...]
    rule: str            # the CVL text
    functionality: str   # PropertyGPT's description of the functions the property is about
    verifies: str        # PropertyGPT's description of what the property verifies ("" when it has none)
    function_bodies: str

    def card(self, rule_chars: int | None = None) -> dict:
        rule = self.rule if rule_chars is None or len(self.rule) <= rule_chars else \
            self.rule[:rule_chars] + "\n    ... (truncated)"
        return {"id": self.id, "name": self.name, "type": self.type, "project": self.project,
                "functionality": self.functionality, "verifies": self.verifies, "cvl": rule}


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def files(repo: Path) -> dict[str, Path]:
    return {k: Path(repo) / v for k, v in KB_FILES.items()}


def fingerprint(repo: Path) -> dict:
    return {"commit": KB_COMMIT, "files": {KB_FILES[k]: _sha(p) for k, p in files(repo).items()}}


def _rows(p: Path) -> list[dict]:
    csv.field_size_limit(1 << 30)
    with p.open(newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def _norm(s: str) -> str:
    return " ".join((s or "").split())


def load(repo: Path) -> list[Entry]:
    f = files(repo)
    verifies: dict[str, str] = {}
    for r in _rows(f["descriptions"]):
        verifies.setdefault(_norm(r.get("RuleContent") or ""), _norm(r.get("Response") or ""))
    out = []
    for i, r in enumerate(_rows(f["properties"])):
        func = _norm(r.get("Funcitonality") or "")
        if func.lower().startswith("functionality:"):
            func = func[len("functionality:"):].strip()
        out.append(Entry(id=f"kb{i:03d}", name=(r.get("Name") or "").strip(), type=(r.get("Type") or "").strip(),
                         project=(r.get("Project") or "").strip(),
                         methods=tuple(m.strip() for m in (r.get("MethodsInRule") or "").split("|") if m.strip()),
                         rule=(r.get("RuleContent") or "").strip(), functionality=func,
                         verifies=verifies.get(_norm(r.get("RuleContent") or ""), ""),
                         function_bodies=r.get("FunctionBodies") or ""))
    return out


def words(text: str) -> list[str]:
    """Identifier words: identifiers split at camelCase and underscores, lower-cased, without stop words."""
    out = []
    for ident in _IDENT.findall(text or ""):
        for part in _PARTS.findall(ident):
            w = part.lower()
            if len(w) >= 3 and w not in STOP and not w.isdigit():
                out.append(w)
    return out


def document(e: Entry) -> list[str]:
    return words(" ".join([e.name, *e.methods, e.functionality, e.verifies, e.function_bodies]))


class Index:
    """BM25 (k1 = 1.2, b = 0.75) over :func:`document`; ties are broken by entry id (deterministic)."""

    def __init__(self, entries: list[Entry]):
        self.entries = entries
        self.docs = [Counter(document(e)) for e in entries]
        self.lens = [sum(d.values()) for d in self.docs]
        self.avg = sum(self.lens) / max(1, len(self.lens))
        df: Counter = Counter()
        for d in self.docs:
            df.update(d.keys())
        n = len(self.docs)
        self.idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}

    def scores(self, query: list[str]) -> list[float]:
        q = set(query)
        out = []
        for d, ln in zip(self.docs, self.lens):
            s = 0.0
            for w in q:
                tf = d.get(w)
                if tf:
                    s += self.idf[w] * tf * (K1 + 1) / (tf + K1 * (1 - B + B * ln / self.avg))
            out.append(s)
        return out

    def search(self, query: list[str], n: int, exclude_projects: set[str] = frozenset()) -> list[tuple[Entry, float]]:
        ranked = sorted(((e, s) for e, s in zip(self.entries, self.scores(query)) if e.project not in exclude_projects),
                        key=lambda x: (-x[1], x[0].id))
        return [(e, round(s, 4)) for e, s in ranked[:n]]


def contract_query(contract) -> list[str]:
    """The query for an analysed contract: its name, its functions' names and parameter names, its state
    variables' names."""
    parts = [contract.name]
    for f in contract.functions:
        if f.is_constructor:
            continue
        parts.append(f.name)
        parts += [p.name for p in f.params if p.name]
    parts += [v.name for v in contract.state_vars]
    return words(" ".join(parts))
