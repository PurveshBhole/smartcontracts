"""Our project-level arms on the ACFix cases that have executable ground truth (see :mod:`acfix_harness`).

Input parity with ACFix: ACFix gives GPT-4 the vulnerable function, the dataset's description of the vulnerability
and, when its static analysis finds them, role-permission pairs; its pipeline analyses the whole contract. Our arms
get the contract's verified source (the file holding the vulnerable function, editable, and the files it imports, for
context), the vulnerable function's name, the dataset's description, and the vulnerability class ACFix's dataset
assigns to every case (access control). Neither side sees the exploit test, the legitimate transactions or the
grading. The report also states the deployment constraint the grading applies (the patched code replaces the
deployed code in place, keeping storage), as the CyberChainBench adapter does.

A Foundry project with the case's verified sources under ``src/`` backs the arms. ``build`` = the local forge build
(when the original builds locally) and the deployed contract's exact compiler and settings on the patched file, plus
an unchanged storage layout (when the compiler reports layouts, solc 0.5.13 and later).
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import posixpath
import re
import shutil
import tempfile
import time
from collections import deque
from pathlib import Path

from patchwarden.adapters import acfix_harness as H
from patchwarden.adapters.cyberchainbench import STORAGE_NOTE
from patchwarden.pilot_v2.model import Budget, CallLog, CloudModel, InfrastructureError
from patchwarden.pilot_v2.solidity import function_spans
from patchwarden.projects import arms as A
from patchwarden.projects import protocol
from patchwarden.projects.workspace import CommandResult, Project

AGENTS = {"patchwarden_direct": "direct", "patchwarden_compiler": "compiler", "patchwarden_v2": "v2"}
SCHEMA = "patchwarden.acfix_case/1"
SETTING = "none"
HINT_TYPE = "access-control"
ROOT = Path(__file__).resolve().parents[3]
IMPORT_RE = re.compile(r'import\s+(?:[^"\';]*?\s+from\s+)?["\']([^"\']+)["\']')
RESTART_NOTE = "The constructor and any initializer do not run again."


def csv_rows() -> list[dict]:
    with open(H.acfix_repo() / "data" / "Dataset - Benchmark.csv", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def test_note(version: str, unit: str, contract: str) -> str:
    if H._ver(version) >= (0, 6, 2):
        return (f"The project compiles with solc {version}: a Foundry test file needs a pragma that accepts it "
                f"(for example `pragma solidity ^{version};`); forge-std supports it.")
    return (f"The contracts compile with solc {version}, older than forge-std supports (0.6.2), so a test file cannot "
            f"import them: write the test for solc 0.8, deploy the contract with "
            f"`vm.deployCode(\"src/{unit}:{contract}\", abi.encode(<constructor arguments>))` and call it through an "
            f"interface declared in the test file.")


def build_report(case: dict, row: dict, bundle: H.Bundle) -> str:
    contract = (row.get("contract name") or "").strip() or bundle.contract
    lines = [f"ACFix benchmark case {case['row']} ({row['name'].strip()}): this contract, deployed on "
             f"{case['chain']}, was exploited in a historical incident.",
             "Vulnerability type: access-control",
             f"Vulnerable file: src/{bundle.target_path}",
             f"Vulnerable contract: {contract}",
             f"Vulnerable function: {row['function'].strip()}"]
    desc = " ".join((row.get("description") or "").split())
    if desc:
        lines.append(f"Description: {desc}")
    lines.append(STORAGE_NOTE + " " + RESTART_NOTE)
    note = test_note(bundle.version, bundle.unit, bundle.contract)
    if note:
        lines.append(note)
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------- the project
def _remappings(bundle: H.Bundle) -> list[tuple[str, str]]:
    out = []
    for r in ((bundle.std_input or {}).get("settings", {}).get("remappings") or []):
        r = r.split(":", 1)[-1]                         # drop a context prefix
        if "=" in r:
            a, b = r.split("=", 1)
            out.append((a, b))
    return out


def resolve_import(importer: str, path: str, units: set[str], remaps: list[tuple[str, str]]) -> str | None:
    if path.startswith("./") or path.startswith("../"):
        cand = posixpath.normpath(posixpath.join(posixpath.dirname(importer), path))
    else:
        cand = path
        for a, b in sorted(remaps, key=lambda x: -len(x[0])):
            if path.startswith(a):
                cand = b + path[len(a):]
                break
    return cand if cand in units else None


def shown_order(bundle: H.Bundle) -> list[str]:
    """The target unit, then the units it imports (breadth first)."""
    units, remaps = set(bundle.sources), _remappings(bundle)
    order, seen, queue = [], {bundle.target_path}, deque([bundle.target_path])
    while queue:
        cur = queue.popleft()
        order.append(cur)
        for m in IMPORT_RE.finditer(bundle.sources.get(cur, "")):
            dep = resolve_import(cur, m.group(1), units, remaps)
            if dep and dep not in seen:
                seen.add(dep)
                queue.append(dep)
    return order


def _safe(unit: str) -> str:
    return unit.lstrip("/")


class AcfixProject(Project):
    def __init__(self, root: Path, bundle: H.Bundle, *, forge_std: Path | None):
        super().__init__(root, root, offline=bool(os.environ.get("patchwarden_FORGE_OFFLINE")))
        self.bundle = bundle
        self.target_rel = f"src/{_safe(bundle.target_path)}"
        self.forge_std = forge_std
        self.local_ok: bool | None = None
        self.calibration: dict = {}
        self._layout = None

    def _exact(self, text: str) -> tuple[bool, str]:
        comp = H.compile_bundle(self.bundle, text)
        if not comp.ok:
            return False, (f"The deployed contract's compiler (solc {self.bundle.version}, the same settings) "
                           f"rejects the file:\n" + "\n".join(comp.errors)[:3000])
        moved = H.layout_changes(self._layout, comp.storage)
        if moved:
            return False, ("The storage layout changed, which would corrupt the deployed contract's storage: "
                           + "; ".join(moved[:10]))
        return True, ""

    def calibrate(self, timeout: float = 900) -> dict:
        b = super().build(timeout)
        self.local_ok = b.ok
        orig = H.compile_bundle(self.bundle)
        self._layout = orig.storage
        t0 = time.monotonic()
        ok, err = self._exact(self.read(self.target_rel) or "")
        self.calibration = {"local_build_ok": b.ok, "local_build_errors": b.errors[:1500], "local_build_s": b.wall_s,
                            "exact_compile_ok": ok, "exact_compile_errors": err[:1500],
                            "exact_compile_s": round(time.monotonic() - t0, 1), "solc": self.bundle.version,
                            "layout_checked": orig.storage is not None}
        return self.calibration

    def build(self, timeout: float = 900) -> CommandResult:
        t0 = time.monotonic()
        if self.local_ok:
            b = super().build(timeout)
            if not b.ok:
                return b
        ok, err = self._exact(self.read(self.target_rel) or "")
        wall = round(time.monotonic() - t0, 1)
        return CommandResult(True, wall_s=wall) if ok else CommandResult(False, errors=err, wall_s=wall)

    def property_supported(self) -> bool:
        return bool(self.local_ok) and self.forge_std is not None


def build_project(bundle: H.Bundle, work: Path, forge_std: Path | None) -> AcfixProject:
    (work / "src").mkdir(parents=True, exist_ok=True)
    (work / "test").mkdir(exist_ok=True)
    (work / "lib").mkdir(exist_ok=True)
    tops = set()
    for unit, text in bundle.sources.items():
        p = work / "src" / _safe(unit)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        if "/" in _safe(unit):
            tops.add(_safe(unit).split("/", 1)[0])
    if forge_std is not None:
        (work / "lib" / "forge-std").symlink_to(forge_std, target_is_directory=True)
    remaps = ["forge-std/=lib/forge-std/src/"]
    remaps += [f"{a}=src/{_safe(b)}" for a, b in _remappings(bundle)]
    remaps += [f"{t}/=src/{t}/" for t in sorted(tops)]
    opt = bundle.optimizer or {}
    # one compiler for the whole project when tests can use it too (forge-std needs 0.6.2+); older bundles are left to
    # forge's per-file detection so that 0.8 test files can deploy them with vm.deployCode
    pin = f'solc_version = "{bundle.version}"\n' if H._ver(bundle.version) >= (0, 6, 2) else ""
    (work / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\nlibs = ["lib"]\n' + pin +
        f'optimizer = {"true" if opt.get("enabled") else "false"}\noptimizer_runs = {int(opt.get("runs", 200))}\n'
        "remappings = [" + ", ".join(json.dumps(r) for r in remaps) + "]\n")
    return AcfixProject(work, bundle, forge_std=forge_std)


def find_forge_std() -> Path | None:
    for c in (os.environ.get("patchwarden_FORGE_STD"), ROOT / "vendor" / "forge-std"):
        if c and (Path(c) / "src" / "Test.sol").is_file():
            return Path(c).resolve()
    return None


# ---------------------------------------------------------------------------------------------- one case
def record_dir() -> Path:
    return Path(os.environ.get("patchwarden_RECORD_DIR") or (ROOT / "results" / "acfix")).resolve()


def run_case(agent: str, case: dict, *, model=None, out_dir: Path | None = None, rows: list[dict] | None = None) -> dict:
    """Run one arm on one case. Returns {"fixed_code": str | None, "record": dict, "record_path": str}.
    Infrastructure failures of the model service propagate (the runner re-runs the case from the start)."""
    arm = AGENTS[agent]
    rows = rows or csv_rows()
    row = rows[case["row"]]
    out_dir = (out_dir or record_dir()) / agent
    out_dir.mkdir(parents=True, exist_ok=True)
    cid = f"acfix-{case['row']}"
    rec_path = out_dir / f"{cid}.json"
    t0 = time.monotonic()
    rec: dict = {"schema": SCHEMA, "agent": agent, "arm": arm, "setting": SETTING, "case": cid, "row": case["row"],
                 "name": case["name"], "protocol": protocol.describe()}
    fixed = None
    work = Path(tempfile.mkdtemp(prefix=f"patchwarden-{cid}-"))
    try:
        bundle = H.bundle_for(case)
        target_text = bundle.sources[bundle.target_path]
        rec.update(target=f"src/{_safe(bundle.target_path)}", solc=bundle.version, source_origin=bundle.origin,
                   target_sha256=hashlib.sha256(target_text.encode()).hexdigest())
        if len(target_text) > protocol.MAX_TARGET_CHARS:
            rec.update(outcome="TOO_LARGE", target_chars=len(target_text))
            return {"fixed_code": None, "record": rec, "record_path": str(rec_path)}
        project = build_project(bundle, work, find_forge_std())
        cal = project.calibrate()
        rec["calibration"] = cal
        if not cal["exact_compile_ok"]:
            rec["outcome"] = "ORIGINAL_DOES_NOT_COMPILE"
        else:
            report = build_report(case, row, bundle)
            rec["report"] = report
            fn = row["function"].strip()
            spans = {s.name for s in function_spans(target_text)}
            files = [f"src/{_safe(u)}" for u in shown_order(bundle)]
            task = A.ProjectTask(cid, report, files, editable=[project.target_rel], hint_type=HINT_TYPE,
                                 functions=[fn] if fn in spans else [], max_file_chars=protocol.MAX_FILE_CHARS,
                                 check_suite=False)
            budget = Budget(protocol.MAX_CALLS, protocol.WALL_S[SETTING])
            calls = CallLog(out_dir / "calls" / cid)
            ctx = A.ProjectContext(task, project, model or CloudModel(protocol.MODEL_SPEC), budget, calls,
                                   keep=out_dir / "files" / cid)
            run, out_files = A.run_task(arm, ctx)
            rec["run"] = run
            rec["outcome"] = run["outcome"]
            if out_files:
                fixed = out_files.get(project.target_rel) or project.read(project.target_rel)
                rec["submission_sha256"] = hashlib.sha256(fixed.encode()).hexdigest()
                (out_dir / "files" / cid).mkdir(parents=True, exist_ok=True)
                (out_dir / "files" / cid / "submitted.sol").write_text(fixed)
    except InfrastructureError as exc:
        rec.update(outcome="INFRASTRUCTURE_ERROR", error=str(exc))
        raise
    finally:
        rec["submitted"] = fixed is not None
        rec["wall_s"] = round(time.monotonic() - t0, 1)
        rec_path.write_text(json.dumps(rec, indent=1, default=str) + "\n")
        if not os.environ.get("patchwarden_KEEP_WORK"):
            shutil.rmtree(work, ignore_errors=True)
    return {"fixed_code": fixed, "record": rec, "record_path": str(rec_path)}
