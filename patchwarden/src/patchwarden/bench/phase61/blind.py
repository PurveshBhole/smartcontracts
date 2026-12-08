"""The strictly blind detector-input projection (Phase 6.1, Task 4).

``bench/phase6_1/detector_inputs.v1.json`` (``patchwarden.phase61_detector_inputs/1``) is the ONLY benchmark artifact a
detection adapter's input is built from. Per opaque input id it holds the source files (relative path and sha256),
the entry file, the compiler settings and the deployment candidates, and nothing else. There are no case ids,
dataset names, splits, subsets, revision groups, repair eligibility, compatibility flags, labels, reference fixes or
evaluation annotations, and the inputs are listed in id order, so grouping reveals nothing either.

Everything an evaluator needs lives on the evaluation side: ``bench/phase6_1/evaluation_index.v1.json``
(``patchwarden.phase61_evaluation_index/1``) maps each case to its input id, split, subset, dataset, revision group and
repair eligibility. The frozen Phase 6 benchmark is unchanged.

A detection adapter receives a :class:`BlindInput`: an immutable object (frozen, ``__slots__``) built from the
projection and the hash-verified materialized files, whose only fields are the allowed ones.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from pathlib import Path

PROJECTION_SCHEMA = "patchwarden.phase61_detector_inputs/1"
INDEX_SCHEMA = "patchwarden.phase61_evaluation_index/1"
ALLOWED_INPUT_FIELDS = ("blind_id", "kind", "files", "entry_file", "compiler", "contract_candidates")
ALLOWED_COMPILER_FIELDS = ("version", "optimizer", "optimizer_runs", "evm_version")
# keys that would carry ground truth, evaluation metadata or provenance into a detector input
FORBIDDEN_KEYS = frozenset({
    "label", "labels", "category", "categories", "families", "family", "lines", "functions", "vulnerable",
    "vulnerable_lines", "repair_eligible", "eligible", "compatibility", "line_labels", "split", "subset", "dataset",
    "case_id", "task_id", "group_id", "label_source", "findings", "vulnerabilities", "reference", "reference_fix",
    "reference_fixes", "patch", "patches", "statement", "exploit", "exploit_available", "exploit_tests", "variant",
    "benign_for", "annotations", "severity", "cwe", "title", "description", "ground_truth", "guidance", "screening",
    "origin", "repository", "revision", "commit", "url", "path_in_dataset", "original"})
PROVENANCE_WORDS = ("sb-heists", "smartbugs", "forge", "evmbench", "phase2", "p2x", "sbh-", "frg-", "evm-", "ctl-",
                    "lex-", "bx-", "h31-", "heldout", "controls", "bench-external", "vulnerable", "corrected",
                    "benign", "dataset")


class LeakageError(Exception):
    pass


def project(materialization: dict) -> dict:
    """The blind projection of every VERIFIED single-file or project input (pure)."""
    inputs = {}
    for rec in (materialization.get("cases") or {}).values():
        if rec.get("status") != "VERIFIED" or rec.get("kind") not in ("single_file", "project"):
            continue
        inputs[rec["blind_id"]] = {
            "blind_id": rec["blind_id"], "kind": rec["kind"],
            "files": [{"path": f["path"], "sha256": f["sha256"]} for f in rec["files"]],
            "entry_file": rec.get("entry_file"),
            "compiler": {k: (rec.get("compiler") or {}).get(k) for k in ALLOWED_COMPILER_FIELDS},
            "contract_candidates": list(rec.get("contract_candidates") or [])}
    return {"schema": PROJECTION_SCHEMA, "version": 1, "allowed_fields": list(ALLOWED_INPUT_FIELDS),
            "allowed_compiler_fields": list(ALLOWED_COMPILER_FIELDS),
            "note": "detector inputs only: no case ids, provenance, splits, eligibility, labels or annotations",
            "inputs": dict(sorted(inputs.items()))}


def evaluation_index(manifest: dict, materialization: dict) -> dict:
    """Evaluation-side metadata per case (never given to a detector)."""
    mat = materialization.get("cases") or {}
    out = {}
    for c in manifest["cases"]:
        m = mat.get(c["case_id"]) or {}
        out[c["case_id"]] = {"blind_id": m.get("blind_id"), "materialized": m.get("status") == "VERIFIED",
                             "materialization_kind": m.get("kind"), "split": c["split"], "subset": c["subset"],
                             "dataset": c["dataset"], "group_id": c.get("group_id"),
                             "repair_eligible": bool(c.get("repair_eligible"))}
    return {"schema": INDEX_SCHEMA, "version": 1, "warning": "EVALUATION SIDE: never give to a detector",
            "cases": out}


def check_blind(projection: dict, case_ids=(), extra_forbidden_values=()) -> None:
    """Refuse a projection that carries anything but the allowed fields: a forbidden key at any depth, an input
    with other fields, a case id, or a provenance word in any string value."""
    bad = []
    ids = set(case_ids) | set(extra_forbidden_values)

    def walk(x, where):
        if isinstance(x, dict):
            for k, v in x.items():
                if k in FORBIDDEN_KEYS:
                    bad.append(f"forbidden key {where}{k}")
                if k == "contract_candidates":  # identifiers of the source itself, which every tool reads anyway
                    if any(c in ids for c in v or []):
                        bad.append(f"case id at {where}{k}")
                    continue
                walk(v, f"{where}{k}.")
        elif isinstance(x, list):
            for v in x:
                walk(v, where)
        elif isinstance(x, str):
            low = x.lower()
            if x in ids:
                bad.append(f"case id at {where[:-1]}")
            elif any(w in low for w in PROVENANCE_WORDS):
                bad.append(f"provenance word at {where[:-1]}: {x[:60]}")
    for bid, inp in (projection.get("inputs") or {}).items():
        if set(inp) != set(ALLOWED_INPUT_FIELDS):
            bad.append(f"{bid}: fields {sorted(set(inp) ^ set(ALLOWED_INPUT_FIELDS))} differ from the allowed set")
        if set(inp.get("compiler") or {}) - set(ALLOWED_COMPILER_FIELDS):
            bad.append(f"{bid}: compiler fields beyond the allowed set")
        if not bid.startswith("in-") or inp.get("blind_id") != bid:
            bad.append(f"{bid}: not an opaque input id")
        walk(inp, f"inputs.{bid}.")
    if bad:
        raise LeakageError("the detector-input projection is not blind: " + "; ".join(bad[:12]))


@dataclass(frozen=True, slots=True)
class BlindInput:
    """What a detection adapter receives. Immutable (``frozen``) and closed (``__slots__``: no other attribute can
    exist or be attached). ``task_dir`` is the materialized blind task directory: ``task.json`` (detector-safe) and
    ``src/`` (the verified sources), nothing else."""

    blind_id: str
    kind: str
    task_dir: str
    entry_file: str | None
    files: tuple
    compiler: tuple
    contract_candidates: tuple

    @classmethod
    def from_projection(cls, projection: dict, blind_id: str, materialized_root: str | Path) -> "BlindInput":
        from patchwarden.bench.phase61.materialize import verify_materialized

        inp = projection["inputs"][blind_id]
        tdir = Path(materialized_root) / blind_id
        probs = verify_materialized(tdir, {"files": inp["files"]})
        if probs:
            raise LeakageError(f"{blind_id}: the materialized input does not match the projection: {probs[:3]}")
        from patchwarden.bench.phase61.materialize import blind_original_json

        extra = sorted(p.name for p in tdir.iterdir() if p.name not in ("task.json", "src", "original.json"))
        if extra:
            raise LeakageError(f"{blind_id}: unexpected entries next to the input: {extra}")
        want = blind_original_json({"kind": inp["kind"], "blind_id": blind_id, "files": inp["files"],
                                    "entry_file": inp["entry_file"]})
        if (tdir / "original.json").is_file():
            import json as _json

            if _json.loads((tdir / "original.json").read_text()) != want:
                raise LeakageError(f"{blind_id}: original.json is not the blind self-reference")
        return cls(blind_id=blind_id, kind=inp["kind"], task_dir=str(tdir.resolve()), entry_file=inp["entry_file"],
                   files=tuple((f["path"], f["sha256"]) for f in inp["files"]),
                   compiler=tuple(sorted((k, inp["compiler"].get(k)) for k in ALLOWED_COMPILER_FIELDS)),
                   contract_candidates=tuple(inp["contract_candidates"]))

    def tool_inputs(self) -> dict:
        """The dict the Phase 6 adapters take, built from the blind fields only (``case_id`` and ``task_id`` are the
        opaque input id and the blind task directory)."""
        return {"case_id": self.blind_id, "task_id": self.task_dir, "source_dir": str(Path(self.task_dir) / "src"),
                "entry_file": self.entry_file, "files": len(self.files), "compiler": dict(self.compiler),
                "contract_candidates": list(self.contract_candidates)}


BLIND_INPUT_FIELDS = tuple(f.name for f in fields(BlindInput))
TOOL_INPUT_KEYS = ("case_id", "task_id", "source_dir", "entry_file", "files", "compiler", "contract_candidates")


LABEL_WORDS = ("benign", "vulnerable", "vuln", "safe", "fixed", "secure", "insecure", "buggy", "bug", "attack",
               "exploit", "overflow", "underflow", "reentran", "unchecked", "unprotected", "honeypot", "correct")


def scan_identifiers(projection: dict) -> dict:
    """Label-suggestive identifiers and file names that are part of the frozen code itself (e.g. a dataset contract
    named ``IntegerOverflowBenign1``). They are not removed (the sources are frozen and every tool reads the same
    code); they are listed so the residual leakage is visible (pure)."""
    out = {}
    for bid, inp in (projection.get("inputs") or {}).items():
        names = list(inp.get("contract_candidates") or []) + [f["path"] for f in inp.get("files") or []]
        hits = sorted({n for n in names for w in LABEL_WORDS if w in n.lower()})
        if hits:
            out[bid] = hits
    return out
