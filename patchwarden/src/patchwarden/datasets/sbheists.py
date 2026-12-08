"""Adapter for sb-heists (https://github.com/ASSERT-KTH/sb-heists).

Layout (per Hardhat sub-project, e.g. ``smartbugs-curated/0.4.x``)::

    hardhat.config.js                  compiler list (+ optimizer), hardfork
    contracts/dataset/<category>/*.sol SmartBugs-curated contracts (labels embedded in comments)
    contracts/<category>/*_attack.sol  exploit contracts
    contracts/<category>/exploits.csv  "file path, exploitable and exposed"
    test/<category>/*_test.js          Hardhat exploit tests (functional check + exploit)
    contracts_w_exploits.csv           contracts with a working exploit (0.4.x)
    ../../not-exploitable.md           reasons for non-exploitable contracts

Blind-mode detector inputs: comment-stripped copy renamed to ``Target.sol``; no category,
file name, exploit test, or annotation is exposed.
"""

from __future__ import annotations

import csv
import re
from pathlib import Path
from typing import Iterator

from patchwarden.datasets.base import DatasetAdapter, IngestReport, TaskBundle, deployment_candidates
from patchwarden.datasets.manifest import (
    CompilerSpec,
    DatasetRef,
    DetectorSource,
    ExecutionRequirements,
    ExploitTest,
    Finding,
    GroundTruth,
    Guidance,
    OriginalSources,
    SourceFile,
    TaskManifest,
)
from patchwarden.datasets.sanitize import sanitize_for_blind
from patchwarden.errors import PatchWardenError
from patchwarden.toolchain.pragma import extract_pragmas
from patchwarden.toolchain.solc import resolve_version
from patchwarden.util.hashing import opaque_id, sha256_text

SUBPROJECTS = ("smartbugs-curated/0.4.x", "smartbugs-curated/0.8.x")
DETECTOR_FILE = "Target.sol"

# Generic security requirements per DASP category, offered only in guided mode.
CATEGORY_REQUIREMENTS = {
    "access_control": "Privileged state (ownership/administration variables) and privileged operations "
                      "(ether withdrawal, self-destruction, delegation) must only be modifiable or executable "
                      "by currently authorized principals.",
    "arithmetic": "Arithmetic on balances and counters must not overflow or underflow.",
    "reentrancy": "External calls must not allow re-entering the contract in an inconsistent state.",
    "unchecked_low_level_calls": "The success of low-level calls must be checked before state is updated.",
    "denial_of_service": "No single participant may permanently block functionality for others.",
    "bad_randomness": "Randomness must not be derivable from miner- or user-controllable values.",
    "front_running": "Transaction ordering must not let observers profit at a user's expense.",
    "time_manipulation": "Security decisions must not depend on miner-adjustable timestamps.",
    "short_addresses": "Calldata length must be validated.",
    "other": "The contract must not admit unintended state changes.",
}

_HH_COMPILER_RE = re.compile(r"version\s*:\s*\"(?P<v>\d+\.\d+\.\d+)\"(?P<rest>[^{}]*(?:\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\})?)",
                             re.S)


def parse_hardhat_config(text: str) -> dict:
    """Extract compilers (version, optimizer) and network settings from a hardhat.config.js."""
    compilers = []
    for m in _HH_COMPILER_RE.finditer(text):
        rest = m.group("rest") or ""
        opt = re.search(r"optimizer\s*:\s*\{[^}]*enabled\s*:\s*(true|false)[^}]*?(?:runs\s*:\s*(\d+))?[^}]*\}", rest, re.S)
        compilers.append({
            "version": m.group("v"),
            "optimizer": bool(opt and opt.group(1) == "true"),
            "optimizer_runs": int(opt.group(2)) if opt and opt.group(2) else 200,
        })
    hardfork = re.search(r"hardfork\s*:\s*\"([^\"]+)\"", text)
    initial_date = re.search(r"initialDate\s*:\s*\"([^\"]+)\"", text)
    return {
        "compilers": compilers,
        "hardfork": hardfork.group(1) if hardfork else None,
        "initial_date": initial_date.group(1) if initial_date else None,
    }


def parse_header(text: str) -> dict:
    out: dict = {}
    m = re.search(r"@vulnerable_at_lines\s*:\s*([0-9,\s]+)", text)
    if m:
        out["vulnerable_lines"] = sorted({int(x) for x in re.findall(r"\d+", m.group(1))})
    for key in ("source", "author"):
        m = re.search(rf"@{key}\s*:\s*(.+)", text)
        if m:
            out[key] = m.group(1).strip()
    return out


def parse_annotations(text: str) -> list[dict]:
    """SmartBugs ``<yes> <report> CATEGORY`` markers (line of the marker, 1-based)."""
    out = []
    for i, line in enumerate(text.splitlines(), start=1):
        m = re.search(r"<yes>\s*<report>\s*([A-Z_]+)", line)
        if m:
            out.append({"line": i, "marker": m.group(0), "category": m.group(1).lower(), "annotated_code_line": i + 1})
    return out


def parse_not_exploitable(path: Path) -> dict[tuple[str, str], dict]:
    out: dict[tuple[str, str], dict] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or not cells[1].endswith(".sol"):
            continue
        cat = cells[0].lower().replace(" ", "_")
        out[(cat, cells[1])] = {"reason": cells[2], "comment": cells[3] if len(cells) > 3 else ""}
    return out


def _read_csv_paths(path: Path) -> dict[str, bool | None]:
    out: dict[str, bool | None] = {}
    if not path.is_file():
        return out
    with path.open(newline="", encoding="utf-8", errors="replace") as fh:
        rows = list(csv.reader(fh))
    for row in rows:
        if not row or not row[0].strip().endswith(".sol"):
            continue
        val = row[1].strip().lower() if len(row) > 1 else ""
        out[row[0].strip()] = True if val == "true" else False if val == "false" else None
    return out


def index_tests(project: Path) -> dict[str, dict]:
    """Map ``<category>/<file>.sol`` to exploit test metadata."""
    out: dict[str, dict] = {}
    test_root = project / "test"
    if not test_root.is_dir():
        return out
    for js in sorted(test_root.rglob("*.js")):
        text = js.read_text(encoding="utf-8", errors="replace")
        victim = re.search(r"artifacts/contracts/dataset/([^/\"]+)/([^/\"]+\.sol)/([A-Za-z_]\w*)\.json", text)
        if victim:
            key, main = f"{victim.group(1)}/{victim.group(2)}", victim.group(3)
        else:
            victim = re.search(r"contracts/dataset/([^/\"]+)/([^/\":]+\.sol):([A-Za-z_]\w*)", text)
            if not victim:
                continue
            key, main = f"{victim.group(1)}/{victim.group(2)}", victim.group(3)
        attacks = sorted({m.group(1) for m in re.finditer(r"\"(contracts/(?!dataset/)[^\"]+\.sol):[A-Za-z_]\w*\"", text)})
        entry = out.setdefault(key, {"tests": [], "main_contract": main, "attack_contracts": set()})
        entry["tests"].append(str(js.relative_to(project)))
        entry["attack_contracts"].update(attacks)
    return out


class SbHeistsAdapter(DatasetAdapter):
    name = "sb-heists"

    def iter_tasks(self, report: IngestReport) -> Iterator[TaskBundle]:
        rev = self.revision()
        ds_ref = DatasetRef(name=self.name, revision=rev.get("revision"), url=rev.get("url"),
                            pinned_revision=rev.get("pinned_revision"))
        not_exploitable = parse_not_exploitable(self.root / "not-exploitable.md")
        stats: dict = {"by_subproject": {}, "by_category": {}, "with_exploit_test": 0, "compiler_versions": {}}
        cache_dir = self.cfg.cache_dir
        for sub in SUBPROJECTS:
            project = self.root / sub
            if not project.is_dir():
                report.warnings.append(f"missing sub-project {sub}")
                continue
            hh = parse_hardhat_config((project / "hardhat.config.js").read_text())
            preferred = [c["version"] for c in hh["compilers"]]
            with_exploits = set(_read_csv_paths(project / "contracts_w_exploits.csv").keys())
            if not with_exploits and (project / "contracts_w_exploits.csv").is_file():
                with_exploits = {l.strip() for l in (project / "contracts_w_exploits.csv").read_text().splitlines()
                                 if l.strip().endswith(".sol")}
            tests = index_tests(project)
            for sol in sorted((project / "contracts" / "dataset").glob("*/*.sol")):
                category = sol.parent.name
                key = f"{category}/{sol.name}"
                rel = str(sol.relative_to(self.root))
                text = sol.read_text(encoding="utf-8", errors="replace")
                sanitized = sanitize_for_blind(text)
                pragmas = extract_pragmas(sanitized.text)
                try:
                    version, rule = resolve_version(pragmas, preferred=preferred, cache_dir=cache_dir)
                except PatchWardenError as exc:
                    report.tasks_skipped.append({"path": rel, "reason": str(exc)})
                    continue
                comp = next((c for c in hh["compilers"] if c["version"] == str(version)),
                            {"optimizer": False, "optimizer_runs": 200})
                task_id = opaque_id("sbh", sub, rel)
                exploit_csv = _read_csv_paths(project / "contracts" / category / "exploits.csv")
                test_info = tests.get(key)
                exploit_tests = []
                if test_info:
                    for t in test_info["tests"]:
                        exploit_tests.append(ExploitTest(
                            framework="hardhat", test_file=str(Path(sub) / t),
                            attack_contracts=[str(Path(sub) / a) for a in sorted(test_info["attack_contracts"])],
                            main_contract=test_info["main_contract"], project_root=sub,
                            command=["npx", "hardhat", "test", t]))
                header = parse_header(text)
                annotations = parse_annotations(text)
                ne = not_exploitable.get((category, sol.name))
                lines = text.count("\n") + 1
                task = TaskManifest(
                    task_id=task_id,
                    dataset=ds_ref,
                    detector_source=DetectorSource(
                        location="task_dir", root="detector",
                        files=[SourceFile(path=DETECTOR_FILE, sha256=sha256_text(sanitized.text), lines=lines)],
                        entry_file=DETECTOR_FILE,
                        sanitization={"comments_removed": sanitized.comments_removed,
                                      "line_numbers_preserved": True,
                                      "renamed_to_neutral_file_name": True,
                                      "identifiers_preserved": True},
                    ),
                    compiler=CompilerSpec(pragmas=pragmas, version=str(version), selection_rule=rule,
                                          optimizer=comp["optimizer"], optimizer_runs=comp["optimizer_runs"],
                                          evm_version=hh["hardfork"]),
                    deployment_candidates=deployment_candidates(sanitized.text),
                    execution=ExecutionRequirements(
                        framework="hardhat", build_config_available=True,
                        requirements={"node": ">=20.14.0", "npm": ">=10.7.0", "install": ["npm", "ci"],
                                      "hardhat_compilers": hh["compilers"], "hardfork": hh["hardfork"],
                                      "initial_date": hh["initial_date"]},
                        notes=["Dataset exploit tests are Hardhat (JavaScript) tests; see ground truth "
                               "(not exposed to detectors)."]),
                )
                ground_truth = GroundTruth(
                    task_id=task_id,
                    dataset_relative_paths=[rel],
                    labels=[{"scheme": "DASP (SmartBugs-curated directory)", "category": category}],
                    vulnerable_lines=header.get("vulnerable_lines", []),
                    annotations=annotations,
                    exploit_tests=exploit_tests,
                    exploitability={
                        "listed_in_exploits_csv": exploit_csv.get(key),
                        "has_working_exploit": key in with_exploits if with_exploits else bool(exploit_tests),
                        "not_exploitable_reason": ne,
                    },
                    metadata={"source": header.get("source"), "author": header.get("author"),
                              "subproject": sub, "main_contract": test_info["main_contract"] if test_info else None},
                )
                guidance = Guidance(
                    task_id=task_id,
                    findings=[Finding(
                        id=f"{task_id}-label", title=f"Dataset label: {category}", category=category,
                        description=f"The dataset labels this contract with the DASP category '{category}'. "
                                    "This is an unverified hypothesis, not an executable property.",
                        locations=[{"file": DETECTOR_FILE, "lines": header.get("vulnerable_lines", [])}])],
                    security_requirements=[CATEGORY_REQUIREMENTS.get(category, CATEGORY_REQUIREMENTS["other"])],
                    derived_from="sb-heists directory category and @vulnerable_at_lines header",
                    redactions=["original comments and annotations", "original file name", "exploit tests",
                                "exploit contracts"],
                )
                original = OriginalSources(
                    task_id=task_id, location="task_dir", root="original",
                    files=[SourceFile(path=rel, sha256=sha256_text(text), lines=lines)],
                    entry_file=rel, detector_path_map={rel: DETECTOR_FILE})
                stats["by_subproject"][sub] = stats["by_subproject"].get(sub, 0) + 1
                stats["by_category"][category] = stats["by_category"].get(category, 0) + 1
                stats["compiler_versions"][str(version)] = stats["compiler_versions"].get(str(version), 0) + 1
                stats["with_exploit_test"] += 1 if exploit_tests else 0
                report.statistics = stats
                yield TaskBundle(
                    task=task, ground_truth=ground_truth, original=original, guidance=guidance,
                    detector_files={f"detector/{DETECTOR_FILE}": sanitized.text},
                    original_files={f"original/{rel}": sol},
                    leakage_terms=[a["category"].upper() for a in annotations],
                    index_entry={"dataset_path": rel, "category": category,
                                 "has_exploit_test": bool(exploit_tests),
                                 "main_contract": test_info["main_contract"] if test_info else None},
                )
