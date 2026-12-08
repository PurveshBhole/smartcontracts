"""Pilot case inputs: the original contract, the report every model-based arm receives, and the compiler rule.

Every arm sees exactly the contract source as sb-heists ships it (read from the pinned revision) and, for the
model-based arms, the same report: the category and the ``@vulnerable_at_lines`` of the file header. The exploit
tests, their attacker contracts and the functional checks are never read here.
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SB = ROOT / "data" / "datasets" / "sb-heists"
SUB = "smartbugs-curated/0.4.x"
GRADER_SOLC = ("0.4.24", "0.4.25", "0.5.0")  # sb-heists hardhat.config.js, optimizer on, 200 runs
CATEGORY_TEXT = {"access_control": "access control", "arithmetic": "arithmetic (integer overflow or underflow)",
                 "reentrancy": "reentrancy", "unchecked_low_level_calls": "unchecked low-level call return value"}
from patchwarden.pilot_v2.categories_extra import CATEGORY_TEXT as _EXTRA_TEXT  # noqa: E402

CATEGORY_TEXT.update({k: v for k, v in _EXTRA_TEXT.items() if k not in CATEGORY_TEXT})


@dataclass(frozen=True)
class Case:
    key: str           # e.g. reentrancy__etherstore
    path: str          # <category>/<file>.sol inside contracts/dataset
    category: str
    source: str
    vulnerable_lines: tuple[int, ...]
    solc: str
    contract_sha256: str

    @property
    def file_name(self) -> str:
        return self.path.split("/")[-1]

    def report(self) -> str:
        lines = ", ".join(str(n) for n in self.vulnerable_lines) or "not given"
        return (f"Vulnerability report for {self.file_name}\n"
                f"- category: {CATEGORY_TEXT.get(self.category, self.category)}\n"
                f"- vulnerable line(s): {lines}\n"
                "Fix this vulnerability with the smallest change. Legitimate users must still be able to use the "
                "contract as intended.")


def solc_for(pragma: str | None) -> str:
    """The grader's rule: the highest configured compiler (0.4.24, 0.4.25, 0.5.0) that satisfies the pragma."""
    p = (pragma or "").replace(" ", "")
    def ok(v: str) -> bool:
        if not p:
            return True
        maj = lambda s: tuple(int(x) for x in s.split("."))  # noqa: E731
        if p.startswith("^"):
            base = maj(p[1:])
            return maj(v) >= base and maj(v)[:2] == base[:2]
        if p.startswith(">="):
            lo = maj(re.split(r"<", p[2:])[0])
            hi = re.search(r"<(=?)([\d.]+)", p)
            if hi:
                return maj(v) >= lo and (maj(v) <= maj(hi.group(2)) if hi.group(1) else maj(v) < maj(hi.group(2)))
            return maj(v) >= lo
        return v == p
    fits = [v for v in GRADER_SOLC if ok(v)]
    if not fits:
        raise ValueError(f"no grader compiler satisfies pragma {pragma!r}")
    return fits[-1]


def git_show(rev: str, rel: str) -> bytes:
    return subprocess.run(["git", "-C", str(SB), "show", f"{rev}:{rel}"], capture_output=True, check=True).stdout


def load_cases(cases_file: Path | None = None) -> list[Case]:
    spec = json.loads((cases_file or ROOT / "bench" / "pilot_v2" / "cases.json").read_text())
    out = []
    import hashlib

    for c in spec["cases"]:
        raw = git_show(spec["revision"], f"{SUB}/contracts/dataset/{c['path']}")
        if hashlib.sha256(raw).hexdigest() != c["contract_sha256"]:
            raise ValueError(f"{c['path']}: source differs from the pre-registered hash")
        out.append(Case(key=c["path"][:-4].replace("/", "__"), path=c["path"], category=c["category"],
                        source=raw.decode("utf-8"), vulnerable_lines=tuple(c["vulnerable_lines"]),
                        solc=solc_for(c["pragma"]), contract_sha256=c["contract_sha256"]))
    return out


def main_contract(case: Case) -> str:
    """The last contract defined in the file (used only as the grader's required --main-contract label)."""
    names = re.findall(r"^\s*contract\s+(\w+)", case.source, flags=re.M)
    return names[-1] if names else "Unknown"
