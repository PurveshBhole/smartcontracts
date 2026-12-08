"""Reproducible source materialization (Phase 6.1, Task 3).

Benchmark inputs are reconstructed from their pinned origins and verified against the frozen records BEFORE anything
is written or run:

* **dataset files at a pinned git revision** (sb-heists): the original file is read from the git object store at
  the pinned commit (never from the working tree), decoded exactly as at ingestion (UTF-8 with replacement,
  universal newlines), and its sha256 is compared with ``original.json``; the blind-mode sanitizer is applied and the
  result's sha256 is compared with ``task.json`` (the detector input), and the file list with the Phase 6 manifest's
  ``sources_sha256``;
* **authored files in this repository** (fixtures, controls, the Phase 3/3.1 benign sets): the original file under
  the dataset path configured in ``patchwarden.toml`` is verified against ``original.json`` the same way;
* **dataset projects at a pinned git revision** (FORGE-Curated): every ``.sol`` file under the project root at the
  pinned commit is listed and verified byte for byte against ``task.json``; a missing or extra file is a failure;
* **remote repositories pinned by commit** (EVMbench): the commit object id is the frozen record. The project is
  fetched without checkout and the commit and tree ids are recorded; the file hashes observed then are stored as
  separate first-observation metadata.

Fail closed: a missing repository, file or commit, a different revision, or any hash mismatch raises
:class:`MaterializationError`; nothing is written for that case. Files are written to a temporary directory that is
renamed into place only after every check passed, and they are re-hashed after writing. The frozen benchmark is
only read; the materialization metadata is a separate record.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

SCHEMA = "patchwarden.phase61_materialization/1"
BLIND_TASK_SCHEMA = "patchwarden.task/1"
SALT = "patchwarden-phase6.1-blind"
FORBIDDEN_MARKERS = ("<yes>", "<report>", "@vulnerable_at_lines")


class MaterializationError(Exception):
    """A frozen record cannot be reproduced exactly (fail closed)."""


def blind_id(case_id: str) -> str:
    """Opaque, deterministic input id (no dataset prefix, no case id)."""
    return "in-" + hashlib.sha256(f"{SALT}:{case_id}".encode()).hexdigest()[:12]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_text(t: str) -> str:
    return sha256_bytes(t.encode("utf-8"))


def sha_json(obj) -> str:
    """The Phase 6 canonical JSON hash (:func:`patchwarden.bench.phase6.benchmark.sha_json`), reused unchanged."""
    from patchwarden.bench.phase6.benchmark import sha_json as _sha_json

    return _sha_json(obj)


def universal_text(raw: bytes, errors: str = "replace") -> str:
    """Exactly ``Path.read_text(encoding="utf-8", errors=errors)``: UTF-8 decoding and universal newlines."""
    return io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8", errors=errors, newline=None).read()


# ------------------------------------------------------------------------------------------ git
def _git(repo: Path, *args: str, binary: bool = False, timeout: float = 120):
    try:
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MaterializationError(f"git {' '.join(args[:2])} failed in {repo}: {exc}") from exc
    if r.returncode != 0:
        raise MaterializationError(f"git {' '.join(args)} failed in {repo}: "
                                   f"{r.stderr.decode(errors='replace').strip()[:300]}")
    return r.stdout if binary else r.stdout.decode()


def verify_commit(repo: Path, rev: str) -> str:
    """The full commit id of ``rev`` in ``repo``; fails unless it equals the pinned id exactly."""
    if not (Path(repo) / ".git").exists() and not (Path(repo) / "HEAD").exists():
        raise MaterializationError(f"repository missing: {repo}")
    got = _git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}").strip()
    if got != rev:
        raise MaterializationError(f"{repo}: pinned revision {rev} resolves to {got or 'nothing'}")
    return got


def git_blob(repo: Path, rev: str, path: str) -> bytes:
    try:
        return _git(repo, "cat-file", "blob", f"{rev}:{path}", binary=True)
    except MaterializationError as exc:
        raise MaterializationError(f"missing at {rev[:12]}: {path} ({exc})") from exc


def git_ls(repo: Path, rev: str, root: str) -> list[str]:
    out = _git(repo, "ls-tree", "-r", "--name-only", rev, "--", root.rstrip("/") + "/")
    return [ln for ln in out.splitlines() if ln]


# ------------------------------------------------------------------------------------------ plans
def _rj(p: Path) -> dict:
    return json.loads(Path(p).read_text(encoding="utf-8"))


def dataset_root(root: Path, cfg_datasets: dict, name: str) -> tuple[str, Path]:
    """("git" | "repo", directory) of a dataset: a git clone under data/datasets, or a repository directory."""
    d = cfg_datasets.get(name) or {}
    if d.get("local_dir"):
        return "git", root / "data" / "datasets" / d["local_dir"]
    if d.get("path"):
        return "repo", root / d["path"]
    raise MaterializationError(f"dataset {name!r} has no configured origin in patchwarden.toml")


def _verify_manifest_files(case: dict, files: list[dict]) -> None:
    want = (case.get("inputs") or {}).get("sources_sha256")
    got = sha_json([(f.get("path"), f.get("sha256")) for f in files])
    if want and want != got:
        raise MaterializationError(f"{case['case_id']}: task files do not match the frozen manifest "
                                   f"(sources_sha256 {want[:12]} != {got[:12]})")


def materialize_single_file(root: Path, cfg_datasets: dict, case: dict) -> tuple[dict, dict[str, bytes]]:
    """(record, {relative path: bytes}) for a task whose detector input is one sanitized copy of one original."""
    from patchwarden.datasets.sanitize import sanitize_for_blind

    cid = case["case_id"]
    ds = case["dataset"]
    tdir = root / "data" / "tasks" / ds / case["task_id"]
    task, orig = _rj(tdir / "task.json"), _rj(tdir / "original.json")
    det = task["detector_source"]
    if det.get("location") != "task_dir" or len(det.get("files") or []) != 1:
        raise MaterializationError(f"{cid}: not a single-file task")
    _verify_manifest_files(case, det["files"])
    of = orig["files"][0]
    rev = (task.get("dataset") or {}).get("pinned_revision")
    kind, droot = dataset_root(root, cfg_datasets, ds)
    if rev:
        if kind != "git":
            raise MaterializationError(f"{cid}: pinned revision {rev} but dataset {ds} is not a git clone")
        verify_commit(droot, rev)
        raw = git_blob(droot, rev, of["path"])
        text = universal_text(raw, errors="replace")
        origin = {"kind": "git_revision", "repository": (task.get("dataset") or {}).get("url"),
                  "local_clone": str(droot.relative_to(root)), "revision": rev, "path": of["path"]}
    else:
        src = droot / of["path"]
        if not src.is_file():
            raise MaterializationError(f"{cid}: authored original missing: {src.relative_to(root)}")
        raw = src.read_bytes()
        try:
            text = universal_text(raw, errors="strict")
        except UnicodeDecodeError as exc:
            raise MaterializationError(f"{cid}: authored original is not UTF-8: {exc}") from exc
        origin = {"kind": "repository_file", "path": str(src.relative_to(root))}
    if sha256_text(text) != of["sha256"]:
        raise MaterializationError(f"{cid}: original {of['path']} sha256 {sha256_text(text)[:16]} != frozen "
                                   f"{of['sha256'][:16]}")
    sanitized = sanitize_for_blind(text).text
    want = det["files"][0]
    if sha256_text(sanitized) != want["sha256"]:
        raise MaterializationError(f"{cid}: sanitized input sha256 {sha256_text(sanitized)[:16]} != frozen "
                                   f"{want['sha256'][:16]}")
    hits = [m for m in FORBIDDEN_MARKERS if m in sanitized]
    if hits:
        raise MaterializationError(f"{cid}: label markers remain in the detector input: {hits}")
    rec = {"case_id": cid, "blind_id": blind_id(cid), "kind": "single_file", "origin": origin,
           "original": {"path": of["path"], "sha256": of["sha256"]},
           "transformation": "patchwarden.datasets.sanitize.sanitize_for_blind (comments blanked, line numbers kept, "
                             "trailing whitespace stripped), renamed to Target.sol",
           "files": [{"path": want["path"], "sha256": want["sha256"]}], "entry_file": det.get("entry_file"),
           "compiler": {k: (task.get("compiler") or {}).get(k) for k in ("version", "optimizer", "optimizer_runs",
                                                                       "evm_version")},
           "contract_candidates": list(task.get("deployment_candidates") or [])}
    return rec, {want["path"]: sanitized.encode("utf-8")}


def materialize_project(root: Path, cfg_datasets: dict, case: dict) -> tuple[dict, dict[str, bytes]]:
    """A FORGE-Curated project: every .sol file under the project root at the pinned commit, byte for byte."""
    cid = case["case_id"]
    tdir = root / "data" / "tasks" / case["dataset"] / case["task_id"]
    task = _rj(tdir / "task.json")
    det = task["detector_source"]
    rev = (task.get("dataset") or {}).get("pinned_revision")
    kind, droot = dataset_root(root, cfg_datasets, case["dataset"])
    if det.get("location") != "dataset" or not rev or kind != "git":
        raise MaterializationError(f"{cid}: not a pinned dataset project")
    verify_commit(droot, rev)
    want = {f["path"]: f["sha256"] for f in det["files"]}
    listed = [p for p in git_ls(droot, rev, det["root"]) if p.endswith(".sol")]
    rel = {p[len(det["root"].rstrip("/")) + 1:]: p for p in listed}
    missing, extra = sorted(set(want) - set(rel)), sorted(set(rel) - set(want))
    if missing or extra:
        raise MaterializationError(f"{cid}: project file set differs from the frozen record "
                                   f"(missing {missing[:3]}, extra {extra[:3]})")
    out = {}
    for r, full in sorted(rel.items()):
        b = git_blob(droot, rev, full)
        if sha256_bytes(b) != want[r]:
            raise MaterializationError(f"{cid}: {r} sha256 {sha256_bytes(b)[:16]} != frozen {want[r][:16]}")
        out[r] = b
    rec = {"case_id": cid, "blind_id": blind_id(cid), "kind": "project",
           "origin": {"kind": "git_revision", "repository": (task.get("dataset") or {}).get("url"),
                      "local_clone": str(droot.relative_to(root)), "revision": rev, "path": det["root"]},
           "transformation": "none (raw bytes of every .sol file under the project root)",
           "files": [{"path": r, "sha256": want[r]} for r in sorted(want)], "entry_file": None,
           "compiler": {k: (task.get("compiler") or {}).get(k) for k in ("version", "optimizer", "optimizer_runs",
                                                                       "evm_version")},
           "contract_candidates": list(task.get("deployment_candidates") or [])}
    return rec, out


def materialize_remote(case: dict, cache: Path, *, allow_network: bool) -> tuple[dict, dict[str, bytes]]:
    """An EVMbench repository pinned by commit. Fetched without checkout; the commit and tree ids are verified and
    recorded, and no source file is returned (multi-file projects are materialized by the screening stage)."""
    cid = case["case_id"]
    inp = case.get("inputs") or {}
    url, commit = inp.get("repository"), inp.get("commit")
    if not url or not commit:
        raise MaterializationError(f"{cid}: no pinned repository and commit")
    repo = cache / cid
    have = (repo / ".git").exists()
    if have:
        try:
            verify_commit(repo, commit)
        except MaterializationError:
            have = False
    if not have:
        if not allow_network:
            raise MaterializationError(f"{cid}: {url}@{commit[:12]} is not available locally (network fetch not "
                                       "allowed)")
        # exactly the pinned commit: a shallow, blob-less fetch by object id (blobs are fetched on demand)
        shutil.rmtree(repo, ignore_errors=True)
        repo.mkdir(parents=True)
        for args in (["init", "--quiet"], ["remote", "add", "origin", url],
                     ["fetch", "--quiet", "--depth", "1", "--filter=blob:none", "origin", commit]):
            r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=600)
            if r.returncode != 0:
                shutil.rmtree(repo, ignore_errors=True)
                raise MaterializationError(f"{cid}: cannot fetch {url}@{commit[:12]}: "
                                           f"{r.stderr.decode(errors='replace').strip()[:200]}")
        verify_commit(repo, commit)
    tree = _git(repo, "rev-parse", f"{commit}^{{tree}}").strip()
    files = [ln for ln in _git(repo, "ls-tree", "-r", "--name-only", commit).splitlines() if ln.endswith(".sol")]
    rec = {"case_id": cid, "blind_id": blind_id(cid), "kind": "remote_repository",
           "origin": {"kind": "git_commit", "repository": url, "revision": commit, "tree": tree},
           "transformation": "none", "sol_files_at_commit": len(files),
           "note": "the frozen record pins the commit object id; git verifies every object against it"}
    return rec, {}


# ------------------------------------------------------------------------------------------ writing
def blind_task_json(rec: dict) -> dict:
    """A detector-safe task manifest for the materialized input: no dataset name, labels, guidance or originals."""
    return {"schema": BLIND_TASK_SCHEMA, "task_id": rec["blind_id"],
            "dataset": {"name": "blind", "revision": None, "url": None, "pinned_revision": None},
            "language": "solidity",
            "detector_source": {"location": "task_dir", "root": "src", "files": rec["files"],
                                "entry_file": rec.get("entry_file"),
                                "sanitization": {"materialized": True}},
            "compiler": {"pragmas": [], "version": rec["compiler"].get("version"), "selection_rule": "frozen record",
                         "optimizer": bool(rec["compiler"].get("optimizer")),
                         "optimizer_runs": int(rec["compiler"].get("optimizer_runs") or 200),
                         "evm_version": rec["compiler"].get("evm_version"), "notes": []},
            "deployment_candidates": rec.get("contract_candidates") or [],
            "execution": {"framework": None, "build_config_available": False, "requirements": {}, "notes": []},
            "has_guidance": False}


def blind_original_json(rec: dict) -> dict | None:
    """For replay confirmation, a single-file blind input is its own original: the sanitized source (semantically the
    original without comments). No unsanitized source, whose comments may carry labels, is exposed."""
    if rec.get("kind") != "single_file":
        return None
    e = rec["entry_file"]
    return {"schema": "patchwarden.original_sources/1", "task_id": rec["blind_id"], "location": "task_dir", "root": "src",
            "files": rec["files"], "entry_file": e, "detector_path_map": {e: e}}


def write_case(out_root: Path, rec: dict, files: dict[str, bytes]) -> Path:
    """Write ``<out_root>/<blind id>/{task.json, src/...}`` atomically, then re-verify every hash on disk."""
    final = Path(out_root) / rec["blind_id"]
    tmp = Path(tempfile.mkdtemp(prefix=f".{rec['blind_id']}-", dir=out_root))
    try:
        for rel, data in files.items():
            p = tmp / "src" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        (tmp / "task.json").write_text(json.dumps(blind_task_json(rec), indent=1, sort_keys=True))
        orig = blind_original_json(rec)
        if orig is not None:
            (tmp / "original.json").write_text(json.dumps(orig, indent=1, sort_keys=True))
        for f in rec["files"]:
            if sha256_bytes((tmp / "src" / f["path"]).read_bytes()) != f["sha256"]:
                raise MaterializationError(f"{rec['case_id']}: written file {f['path']} does not hash as recorded")
        if final.exists():
            shutil.rmtree(final)
        os.replace(tmp, final)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return final


def verify_materialized(task_dir: Path, rec: dict) -> list[str]:
    """Problems with a materialized input right before execution (empty = exact): every recorded file present with
    its frozen sha256, and nothing else in the source tree."""
    problems = []
    src = Path(task_dir) / "src"
    present = {str(p.relative_to(src)) for p in src.rglob("*") if p.is_file()} if src.is_dir() else set()
    want = {f["path"]: f["sha256"] for f in rec.get("files") or []}
    for rel, h in want.items():
        p = src / rel
        if not p.is_file():
            problems.append(f"missing {rel}")
        elif sha256_bytes(p.read_bytes()) != h:
            problems.append(f"hash mismatch {rel}")
    problems += [f"unexpected file {x}" for x in sorted(present - set(want))]
    return problems


def utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
