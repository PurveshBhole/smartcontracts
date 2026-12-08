"""Benchmark manifests with deduplication, revision groups and separate labels (Phase 3, task 2).

``manifest.json`` (``patchwarden.benchmark_manifest/1``) is the ONLY file a tool runner reads: case
ids, task ids, dataset paths, source hashes, groups and split — no labels. ``labels.json``
(``patchwarden.benchmark_labels/1``) holds the labels with their source and justification and is read
only by the scorer.

* exact duplicates: identical comment- and whitespace-normalised source (sha256);
* near duplicates: Jaccard similarity >= 0.9 over token 5-shingles;
* revisions: the same benchmark file in different compiler-version trees (``0.4.x`` / ``0.8.x``);
* duplicates and revisions share a ``group_id``; a group is in the DEV split if any member was
  used during development (``DEV_REGISTRY``), so related revisions never leak into TEST.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

MANIFEST_SCHEMA = "patchwarden.benchmark_manifest/1"
LABELS_SCHEMA = "patchwarden.benchmark_labels/1"
NEAR_DUP = 0.9

# Every benchmark contract used for development, tests or demos in Phases 1-2.1 (dataset-relative
# category/file). Their groups (duplicates and revisions) are DEV; they never enter a TEST split.
DEV_REGISTRY = {
    # Phase 1 / 1.1
    "access_control/unprotected0.sol", "access_control/wallet_04_confused_sign.sol",
    "access_control/multiowned_vulnerable.sol", "access_control/simple_suicide.sol", "access_control/phishable.sol",
    # Phase 2.1 external validation set (labels seen; now development data)
    "access_control/FibonacciBalance.sol", "access_control/arbitrary_location_write_simple.sol",
    "access_control/incorrect_constructor_name1.sol", "access_control/incorrect_constructor_name2.sol",
    "access_control/incorrect_constructor_name3.sol", "access_control/mapping_write.sol",
    "access_control/mycontract.sol", "access_control/parity_wallet_bug_2.sol", "access_control/proxy.sol",
    "access_control/rubixi.sol", "access_control/wallet_02_refund_nosub.sol",
    "access_control/wallet_03_wrong_constructor.sol", "arithmetic/BECToken.sol", "arithmetic/insecure_transfer.sol",
    "reentrancy/0x01f8c4e3fa3edeb29e514cba738d87ce8c091d3f.sol",
    "unchecked_low_level_calls/0x07f7ecb66d788ab01dc93b9b71a88401de7d0f2e.sol",
    # Phase 3 planning: arithmetic contracts whose source was inspected while designing the new
    # templates (declared development data so they never enter a TEST split).
    "arithmetic/integer_overflow_benign_1.sol", "arithmetic/integer_overflow_add.sol",
    "arithmetic/integer_overflow_multitx_onefunc_feasible.sol", "arithmetic/token.sol",
}

_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+|==|!=|<=|>=|&&|\|\||\+\+|--|[^\sA-Za-z0-9_]")


def normalize(source: str) -> str:
    return " ".join(_COMMENT.sub(" ", source).split())


def norm_hash(source: str) -> str:
    return hashlib.sha256(normalize(source).encode()).hexdigest()


def shingles(source: str, k: int = 5) -> set[tuple]:
    toks = _TOKEN.findall(_COMMENT.sub(" ", source))
    return {tuple(toks[i:i + k]) for i in range(max(0, len(toks) - k + 1))}


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a or b else 1.0


def rel_key(dataset_path: str) -> str:
    """category/file (the identity used across compiler-version trees)."""
    parts = dataset_path.split("/")
    return "/".join(parts[-2:])


def group_cases(cases: list[dict], sources: dict[str, str]) -> list[dict]:
    """Assign ``group_id`` and ``duplicate_of`` in place (union-find over exact duplicates,
    near duplicates and revisions)."""
    parent = {c["case_id"]: c["case_id"] for c in cases}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b, why):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)
        links.append({"a": a, "b": b, "relation": why})

    links: list[dict] = []
    by_hash: dict[str, str] = {}
    by_rel: dict[str, str] = {}
    sh = {c["case_id"]: shingles(sources[c["case_id"]]) for c in cases}
    for c in cases:
        h = c["normalized_sha256"]
        if h in by_hash:
            c["duplicate_of"] = by_hash[h]
            union(c["case_id"], by_hash[h], "exact_duplicate")
        else:
            by_hash[h] = c["case_id"]
        if c.get("revision_key"):
            if c["revision_key"] in by_rel:
                union(c["case_id"], by_rel[c["revision_key"]], "revision")
            else:
                by_rel[c["revision_key"]] = c["case_id"]
    ids = [c["case_id"] for c in cases]
    for i, a in enumerate(ids):
        for b in ids[i + 1:]:
            if find(a) != find(b) and jaccard(sh[a], sh[b]) >= NEAR_DUP:
                union(a, b, "near_duplicate")
    for c in cases:
        c["group_id"] = "g:" + find(c["case_id"])
    return links


def assign_splits(cases: list[dict]) -> None:
    dev_groups = {c["group_id"] for c in cases if c.get("revision_key") in DEV_REGISTRY or c.get("forced_split") == "dev"}
    for c in cases:
        c["split"] = "dev" if c["group_id"] in dev_groups else "test"


def source_sha(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
