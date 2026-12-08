"""Solidity ``pragma solidity`` parsing and compiler-version selection.

Solidity version pragmas follow npm-semver range syntax: comparator sets separated by
whitespace (AND) and ``||`` (OR); operators ``^ ~ >= <= > < =``; partial versions
(``0.4`` / ``0.4.x``) and hyphen ranges (``0.4.0 - 0.5.0``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering
from typing import Iterable

PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_VERSION_RE = re.compile(r"^v?(\d+|x|X|\*)(?:\.(\d+|x|X|\*))?(?:\.(\d+|x|X|\*))?$")


@total_ordering
@dataclass(frozen=True)
class Version:
    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, text: str) -> "Version":
        text = text.strip().split("+")[0]
        m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)$", text)
        if not m:
            raise ValueError(f"not a full version: {text!r}")
        return cls(int(m.group(1)), int(m.group(2)), int(m.group(3)))

    def __lt__(self, other: "Version") -> bool:
        return (self.major, self.minor, self.patch) < (other.major, other.minor, other.patch)

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


@dataclass(frozen=True)
class Comparator:
    op: str  # one of >=, <=, >, <, =
    version: Version

    def test(self, v: Version) -> bool:
        if self.op == ">=":
            return v >= self.version
        if self.op == "<=":
            return v <= self.version
        if self.op == ">":
            return v > self.version
        if self.op == "<":
            return v < self.version
        return v == self.version

    def __str__(self) -> str:
        return f"{self.op}{self.version}"


class PragmaError(ValueError):
    pass


def _parse_partial(text: str) -> tuple[int | None, int | None, int | None]:
    m = _VERSION_RE.match(text.strip())
    if not m:
        raise PragmaError(f"invalid version in pragma: {text!r}")

    def conv(g: str | None) -> int | None:
        if g is None or g in ("x", "X", "*"):
            return None
        return int(g)

    return conv(m.group(1)), conv(m.group(2)), conv(m.group(3))


def _expand(op: str, text: str) -> list[Comparator]:
    major, minor, patch = _parse_partial(text)
    if major is None:
        return []  # "*" matches everything
    if op == "^":
        lo = Version(major, minor or 0, patch or 0)
        if major > 0 or minor is None:
            hi = Version(major + 1, 0, 0)
        elif minor > 0 or patch is None:
            hi = Version(0, minor + 1, 0)
        else:
            hi = Version(0, 0, patch + 1)
        return [Comparator(">=", lo), Comparator("<", hi)]
    if op == "~":
        lo = Version(major, minor or 0, patch or 0)
        hi = Version(major + 1, 0, 0) if minor is None else Version(major, minor + 1, 0)
        return [Comparator(">=", lo), Comparator("<", hi)]
    if minor is None or patch is None:
        # Partial version: X-range semantics.
        lo = Version(major, minor or 0, 0)
        hi = Version(major + 1, 0, 0) if minor is None else Version(major, minor + 1, 0)
        if op in ("", "="):
            return [Comparator(">=", lo), Comparator("<", hi)]
        if op == ">=":
            return [Comparator(">=", lo)]
        if op == ">":
            return [Comparator(">=", hi)]
        if op == "<":
            return [Comparator("<", lo)]
        if op == "<=":
            return [Comparator("<", hi)]
    v = Version(major, minor, patch)  # type: ignore[arg-type]
    return [Comparator("=" if op in ("", "=") else op, v)]


@dataclass(frozen=True)
class VersionRange:
    """Disjunction (``||``) of conjunctions of comparators."""

    alternatives: tuple[tuple[Comparator, ...], ...]
    text: str

    def test(self, v: Version) -> bool:
        return any(all(c.test(v) for c in conj) for conj in self.alternatives)

    def __str__(self) -> str:
        return self.text


def parse_range(text: str) -> VersionRange:
    text = text.strip()
    if not text:
        raise PragmaError("empty version range")
    alternatives = []
    for alt in text.split("||"):
        alt = alt.strip()
        comps: list[Comparator] = []
        hyphen = re.match(r"^(\S+)\s+-\s+(\S+)$", alt)
        if hyphen:
            comps += _expand(">=", hyphen.group(1))
            hi_major, hi_minor, hi_patch = _parse_partial(hyphen.group(2))
            if hi_minor is None or hi_patch is None:
                comps += _expand("<=", hyphen.group(2))
            else:
                comps.append(Comparator("<=", Version(hi_major, hi_minor, hi_patch)))  # type: ignore[arg-type]
        else:
            # Normalise "> = 0.4" / ">= 0.4" spacing variants.
            tokens = re.findall(r"(\^|~|>=|<=|>|<|=)?\s*(v?[0-9xX*]+(?:\.[0-9xX*]+){0,2})", alt)
            if not tokens:
                raise PragmaError(f"cannot parse version range: {alt!r}")
            for op, ver in tokens:
                comps += _expand(op or "", ver)
        alternatives.append(tuple(comps))
    return VersionRange(tuple(alternatives), text)


def extract_pragmas(source: str) -> list[str]:
    """All ``pragma solidity`` constraint strings in a source file (comments are not
    stripped here; callers that need that should sanitize first)."""
    return [m.group(1).strip() for m in PRAGMA_RE.finditer(source)]


def satisfies_all(v: Version, ranges: Iterable[VersionRange]) -> bool:
    return all(r.test(v) for r in ranges)


def select_version(
    constraints: Iterable[str],
    candidates: Iterable[str | Version],
) -> Version | None:
    """Highest candidate version satisfying every constraint (None if none does)."""
    ranges = [parse_range(c) for c in constraints]
    versions = sorted({c if isinstance(c, Version) else Version.parse(str(c)) for c in candidates}, reverse=True)
    for v in versions:
        if satisfies_all(v, ranges):
            return v
    return None
