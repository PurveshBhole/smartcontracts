"""Adapter for FORGE-Curated (https://github.com/shenyimings/FORGE-Curated).

Each audit report (``dataset-curated/findings/*.json``) lists projects (``project_path``) and
findings (CWE category tree, title, description, severity, ``File.sol::function#lines``
locations, affected files). One patchwarden task is created per (report, project).

Important properties of this dataset (recorded in every manifest):
* ``dataset-curated/contracts`` contains only ``*.sol`` files: no build configuration and
  generally no dependency sources. ``contracts-raw`` entries are git submodules pointing to the
  upstream repository at the audited commit and are not checked out by a plain clone.
* There are no exploit tests.
* Locations may contain links to fix pull requests; these are *reference fixes* and are hidden
  from detectors in both modes.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Iterator

from patchwarden.datasets.base import DatasetAdapter, IngestReport, TaskBundle
from patchwarden.datasets.manifest import (
    CompilerSpec,
    DatasetRef,
    DetectorSource,
    ExecutionRequirements,
    Finding,
    GroundTruth,
    Guidance,
    OriginalSources,
    SourceFile,
    TaskManifest,
)
from patchwarden.datasets.sanitize import strip_comments
from patchwarden.errors import PatchWardenError
from patchwarden.toolchain.pragma import PragmaError, extract_pragmas, parse_range
from patchwarden.toolchain.solc import resolve_version
from patchwarden.util.hashing import opaque_id, sha256_file
from patchwarden.util.jsonio import read_json

IMPORT_RE = re.compile(r"""import\s+(?:[^'";]*?\bfrom\s+)?["']([^"']+)["']""")
LOCATION_RE = re.compile(r"^(?P<file>[^:#\s]+\.sol)(?:::(?P<func>[^#\s]+))?(?:#(?P<l1>\d+)(?:-(?P<l2>\d+))?)?$")
TEST_DIR_RE = re.compile(r"(^|/)(test|tests|mock|mocks|script|scripts|certora|echidna|halmos|fuzz)(/|$)", re.I)


def parse_location(loc: str) -> dict:
    loc = loc.strip()
    if re.match(r"^https?://", loc):
        return {"kind": "url", "url": loc}
    m = LOCATION_RE.match(loc)
    if not m:
        return {"kind": "text", "text": loc}
    d: dict = {"kind": "code", "file": m.group("file")}
    if m.group("func"):
        d["function"] = m.group("func")
    if m.group("l1"):
        d["lines"] = [int(m.group("l1")), int(m.group("l2") or m.group("l1"))]
    return d


def _as_list(v) -> list:
    if v is None or v == "n/a":
        return []
    return v if isinstance(v, list) else [v]


def import_resolution(project_dir: Path, sol_files: list[Path], max_report: int = 25) -> dict:
    """Heuristically check whether imports resolve inside the provided source tree."""
    rel_paths = {str(p.relative_to(project_dir)).replace("\\", "/") for p in sol_files}
    suffixes: set[str] = set()
    for rp in rel_paths:
        parts = rp.split("/")
        for i in range(len(parts)):
            suffixes.add("/".join(parts[i:]))
    unresolved: Counter = Counter()
    total = 0
    for p in sol_files:
        try:
            text = strip_comments(p.read_text(encoding="utf-8", errors="replace")).text
        except OSError:
            continue
        for m in IMPORT_RE.finditer(text):
            imp = m.group(1)
            total += 1
            if imp.startswith("."):
                target = (p.parent / imp).resolve()
                ok = target.is_file()
            else:
                cand = imp.lstrip("@")
                alts = {imp, cand, cand.replace("openzeppelin/contracts", "openzeppelin-contracts/contracts"),
                        cand.replace("openzeppelin/contracts-upgradeable",
                                     "openzeppelin-contracts-upgradeable/contracts")}
                ok = any(a in suffixes for a in alts)
            if not ok:
                unresolved[imp] += 1
    return {
        "imports_total": total,
        "imports_unresolved": sum(unresolved.values()),
        "unresolved_examples": [k for k, _ in unresolved.most_common(max_report)],
    }


class ForgeCuratedAdapter(DatasetAdapter):
    name = "forge-curated"

    def iter_tasks(self, report: IngestReport) -> Iterator[TaskBundle]:
        rev = self.revision()
        ds_ref = DatasetRef(name=self.name, revision=rev.get("revision"), url=rev.get("url"),
                            pinned_revision=rev.get("pinned_revision"))
        base = self.root / "dataset-curated"
        stats: Counter = Counter()
        without_source = sorted((base / "findings-without-source").glob("*.json"))
        stats["reports_without_source"] = len(without_source)
        for report_path in sorted((base / "findings").glob("*.json")):
            stats["reports"] += 1
            data = read_json(report_path)
            pinfo = data.get("project_info") or {}
            projects = pinfo.get("project_path")
            if isinstance(projects, str):
                projects = {Path(projects).name: projects}
            if not isinstance(projects, dict) or not projects:
                report.tasks_skipped.append({"report": report_path.name, "reason": "no project_path"})
                continue
            findings_raw = data.get("findings") or []
            for proj_name, proj_rel in sorted(projects.items()):
                proj_dir = self.root / proj_rel
                if not proj_dir.is_dir():
                    report.tasks_skipped.append({"report": report_path.name, "project": proj_name,
                                                 "reason": f"project directory missing: {proj_rel}"})
                    continue
                sol_files = sorted(p for p in proj_dir.rglob("*.sol") if p.is_file())
                if not sol_files:
                    report.tasks_skipped.append({"report": report_path.name, "project": proj_name,
                                                 "reason": "no .sol files"})
                    continue
                task_id = opaque_id("frg", report_path.name, proj_name)
                files = [SourceFile(path=str(p.relative_to(proj_dir)), sha256=sha256_file(p)) for p in sol_files]
                # ---- compiler information ----
                pragma_counter: Counter = Counter()
                non_test_pragmas: Counter = Counter()
                for p in sol_files:
                    text = strip_comments(p.read_text(encoding="utf-8", errors="replace")).text
                    for pr in extract_pragmas(text):
                        pragma_counter[pr] += 1
                        if not TEST_DIR_RE.search(str(p.relative_to(proj_dir))):
                            non_test_pragmas[pr] += 1
                declared = [v for v in _as_list(pinfo.get("compiler_version")) if isinstance(v, str)]
                notes = []
                version = None
                rule = ""
                valid_pragmas = []
                for pr in non_test_pragmas:
                    try:
                        parse_range(pr)
                        valid_pragmas.append(pr)
                    except PragmaError:
                        notes.append(f"unparseable pragma ignored: {pr}")
                declared_solc = [d for d in declared if re.match(r"^v?\d+\.\d+\.\d+", d)]
                if declared_solc:
                    version = re.match(r"^v?(\d+\.\d+\.\d+)", declared_solc[0]).group(1)
                    rule = f"compiler_version declared in dataset project_info: {declared_solc[0]}"
                else:
                    try:
                        v, rule = resolve_version(valid_pragmas, cache_dir=self.cfg.cache_dir)
                        version = str(v)
                    except PatchWardenError as exc:
                        notes.append(f"no single compiler version satisfies all non-test pragmas ({exc}); "
                                     "per-file selection required")
                if any(d.startswith("vyper") for d in declared):
                    notes.append(f"project declares a Vyper compiler: {declared}")
                # ---- findings ----
                gt_findings: list[Finding] = []
                guide_findings: list[Finding] = []
                fixes: list[str] = []
                for f in findings_raw:
                    locs = [parse_location(str(l)) for l in _as_list(f.get("location"))]
                    fixes += [l["url"] for l in locs if l["kind"] == "url"]
                    code_locs = [l for l in locs if l["kind"] != "url"]
                    common = dict(id=str(f.get("id")), title=f.get("title"), description=f.get("description"),
                                  category=f.get("category"), severity=f.get("severity"))
                    gt_findings.append(Finding(**common, locations=locs + [
                        {"kind": "file", "file": x} for x in _as_list(f.get("files"))]))
                    guide_findings.append(Finding(**common, locations=code_locs))
                    stats["findings"] += 1
                imports = import_resolution(proj_dir, sol_files)
                task = TaskManifest(
                    task_id=task_id,
                    dataset=ds_ref,
                    detector_source=DetectorSource(
                        location="dataset", root=str(proj_dir.relative_to(self.root)), files=files,
                        entry_file=None,
                        sanitization={"comments_removed": False,
                                      "note": "FORGE labels live in separate JSON files; sources are the "
                                              "audited code without audit annotations"}),
                    compiler=CompilerSpec(
                        pragmas=[k for k, _ in pragma_counter.most_common()],
                        version=version, selection_rule=rule, optimizer=False,
                        notes=notes + ["pragma frequencies: " + ", ".join(
                            f"{k} x{v}" for k, v in pragma_counter.most_common())]),
                    deployment_candidates=[],
                    execution=ExecutionRequirements(
                        framework=None, build_config_available=False,
                        requirements={
                            "upstream_url": _as_list(pinfo.get("url")),
                            "upstream_commit": _as_list(pinfo.get("commit_id")),
                            "raw_project_submodule": f"dataset-curated/contracts-raw/{Path(proj_rel).name}",
                            "solidity_files": len(sol_files),
                            **imports,
                        },
                        notes=["Only .sol files are provided; build configuration and dependencies must be "
                               "fetched from the upstream repository at the audited commit.",
                               "No exploit tests are provided by FORGE-Curated."]),
                )
                ground_truth = GroundTruth(
                    task_id=task_id,
                    dataset_relative_paths=[str(report_path.relative_to(self.root)), proj_rel],
                    labels=[{"scheme": "CWE tree (FORGE)", "finding_id": g.id, "category": g.category,
                             "severity": g.severity} for g in gt_findings],
                    findings=gt_findings,
                    reference_fixes=sorted(set(fixes)),
                    exploitability={"exploit_tests_available": False},
                    metadata={"report": data.get("path"), "project": proj_name,
                              "audit_date": pinfo.get("audit_date"), "chain": pinfo.get("chain"),
                              "address": pinfo.get("address")},
                )
                guidance = Guidance(
                    task_id=task_id, findings=guide_findings,
                    derived_from="FORGE-Curated audit findings (title, description, severity, CWE, code locations)",
                    redactions=["reference fix links (pull requests / commits)"],
                ) if guide_findings else None
                original = OriginalSources(task_id=task_id, location="dataset",
                                           root=str(proj_dir.relative_to(self.root)), files=files)
                stats["tasks"] += 1
                report.statistics = dict(stats)
                yield TaskBundle(task=task, ground_truth=ground_truth, original=original, guidance=guidance,
                                 index_entry={"report": report_path.name, "project": proj_name,
                                              "findings": len(gt_findings), "solidity_files": len(sol_files),
                                              "compiler": version})
