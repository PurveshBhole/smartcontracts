"""Halmos invocation and raw-output parsing.

This module only *parses* what Halmos reports. Mapping raw outcomes to patchwarden result
categories is done in :mod:`patchwarden.symbolic.classify`, which is deliberately conservative.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from patchwarden.config import Config
from patchwarden.toolchain import tools
from patchwarden.util import proc

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
RESULT_LINE_RE = re.compile(
    r"^\[(?P<tag>PASS|FAIL|TIMEOUT|ERROR|SKIP)\]\s+(?P<sig>[A-Za-z_][\w$]*\([^)]*\))\s*"
    r"(?:\((?P<details>.*)\))?\s*$"
)
# Halmos error codes printed as "(see https://github.com/a16z/halmos/wiki/warnings#<code>)"
WARNING_CODE_RE = re.compile(r"warnings#(?P<code>[a-z\-]+)")

# Mapping of halmos exit codes (halmos.__main__.Exitcode)
HALMOS_EXITCODES = {0: "PASS", 1: "COUNTEREXAMPLE", 2: "TIMEOUT", 3: "STUCK", 4: "REVERT_ALL", 5: "EXCEPTION"}


@dataclass
class HalmosWarning:
    code: str | None
    function: str | None
    text: str


@dataclass
class HalmosTestOutcome:
    """Everything Halmos reported for one test function."""

    signature: str
    exitcode: int | None = None
    tag: str | None = None  # PASS/FAIL/TIMEOUT/ERROR from stdout
    num_models: int | None = None
    models: list[dict] = field(default_factory=list)
    num_paths: list[int] | None = None
    time: list[float] | None = None
    num_bounded_loops: int | None = None
    warnings: list[HalmosWarning] = field(default_factory=list)
    result_line: str | None = None

    @property
    def name(self) -> str:
        return self.signature.split("(")[0]

    def as_dict(self) -> dict:
        return {
            "signature": self.signature,
            "exitcode": self.exitcode,
            "exitcode_name": HALMOS_EXITCODES.get(self.exitcode) if self.exitcode is not None else None,
            "tag": self.tag,
            "num_models": self.num_models,
            "models": self.models,
            "num_paths": self.num_paths,
            "time": self.time,
            "num_bounded_loops": self.num_bounded_loops,
            "warnings": [w.__dict__ for w in self.warnings],
            "result_line": self.result_line,
        }


@dataclass
class HalmosRun:
    argv: list[str]
    returncode: int | None
    timed_out: bool
    duration_s: float
    stdout: str
    stderr: str
    json_path: Path | None
    json_data: dict | None
    outcomes: dict[str, HalmosTestOutcome]  # keyed by function name
    global_warnings: list[HalmosWarning]
    build_failed: bool = False
    error: str | None = None
    budget_event: str | None = None  # "cut" / "refused" by the hard per-contract budget (Phase 3.1)


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def build_command(
    cfg: Config,
    root: Path,
    contract: str,
    function_prefix: str,
    loop: int,
    array_lengths: list[int],
    bytes_lengths: list[int],
    solver_timeout_assertion: str,
    solver_timeout_branching: str,
    storage_layout: str,
    json_out: Path,
    smt_dir: Path | None,
    width: int = 0,
    depth: int = 0,
) -> list[str]:
    halmos = tools.require("halmos", cfg)
    argv = [
        halmos,
        "--root", str(root),
        "--contract", contract,
        "--function", function_prefix,
        "--solver", cfg.get("tools.solver", "z3"),
        "--loop", str(loop),
        "--default-array-lengths", ",".join(str(x) for x in array_lengths),
        "--default-bytes-lengths", ",".join(str(x) for x in bytes_lengths),
        "--solver-timeout-assertion", str(solver_timeout_assertion),
        "--solver-timeout-branching", str(solver_timeout_branching),
        "--storage-layout", storage_layout,
        "--json-output", str(json_out),
        "--no-status",
        "-vv",
    ]
    if width:
        argv += ["--width", str(width)]
    if depth:
        argv += ["--depth", str(depth)]
    if smt_dir is not None:
        argv += ["--dump-smt-queries", "--dump-smt-directory", str(smt_dir)]
    return argv


def parse_stdout(text: str) -> tuple[dict[str, dict], list[HalmosWarning]]:
    """Extract per-test result lines and warnings (attributed to a test when possible)."""
    clean = strip_ansi(text)
    results: dict[str, dict] = {}
    warnings: list[HalmosWarning] = []
    lines = clean.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        m = RESULT_LINE_RE.match(line.strip())
        if m:
            sig = m.group("sig")
            results[sig.split("(")[0]] = {"tag": m.group("tag"), "signature": sig, "line": line.strip()}
        stripped = line.strip()
        if stripped.startswith("WARNING") or stripped.startswith("ERROR "):
            # Warnings may span multiple lines; the "(see ...#code)" suffix is on a following line
            # that is either indented or begins with "(see".
            block = [stripped]
            j = i + 1
            while j < len(lines):
                nxt = lines[j]
                nxt_s = nxt.strip()
                if not nxt_s or RESULT_LINE_RE.match(nxt_s) or nxt_s.startswith(("WARNING", "ERROR ")):
                    break
                if not (nxt.startswith(" ") or nxt_s.startswith("(see") or "warnings#" in nxt_s):
                    break
                block.append(nxt_s)
                j += 1
                if "warnings#" in nxt_s:
                    break
            text_block = " ".join(block)
            code_m = WARNING_CODE_RE.search(text_block)
            fn_m = re.search(r"\b((?:check|invariant)_[\w$]*)\(", text_block)
            warnings.append(HalmosWarning(code=code_m.group("code") if code_m else None,
                                          function=fn_m.group(1) if fn_m else None, text=text_block[:2000]))
            i = j
            continue
        i += 1
    return results, warnings


def parse_json(data: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for _contract, results in (data.get("test_results") or {}).items():
        for r in results:
            sig = r.get("name", "")
            out[sig.split("(")[0]] = r
    return out


def merge(json_results: dict[str, dict], stdout_results: dict[str, dict],
          warnings: list[HalmosWarning]) -> tuple[dict[str, HalmosTestOutcome], list[HalmosWarning]]:
    outcomes: dict[str, HalmosTestOutcome] = {}
    names = set(json_results) | set(stdout_results)
    for name in sorted(names):
        jr = json_results.get(name, {})
        sr = stdout_results.get(name, {})
        outcomes[name] = HalmosTestOutcome(
            signature=jr.get("name") or sr.get("signature") or f"{name}()",
            exitcode=jr.get("exitcode"),
            tag=sr.get("tag"),
            num_models=jr.get("num_models"),
            models=list(jr.get("models") or []),
            num_paths=jr.get("num_paths"),
            time=jr.get("time"),
            num_bounded_loops=jr.get("num_bounded_loops"),
            result_line=sr.get("line"),
        )
    global_warnings = []
    for w in warnings:
        if w.function and w.function in outcomes:
            outcomes[w.function].warnings.append(w)
        else:
            global_warnings.append(w)
    return outcomes, global_warnings


def run(cfg: Config, argv: list[str], json_out: Path, timeout: float, cwd: Path) -> HalmosRun:
    if json_out.exists():
        json_out.unlink()
    res = proc.run(argv, cwd=cwd, timeout=timeout)
    data = None
    if json_out.is_file():
        try:
            data = json.loads(json_out.read_text())
        except json.JSONDecodeError:
            data = None
    stdout_results, warnings = parse_stdout(res.stdout + "\n" + res.stderr)
    outcomes, global_warnings = merge(parse_json(data) if data else {}, stdout_results, warnings)
    combined = strip_ansi(res.stdout + "\n" + res.stderr)
    build_failed = "Build failed" in combined or "Compiler run failed" in combined
    error = None
    if res.budget_event == "refused":
        error = "not started: hard per-contract time limit reached"
    elif res.budget_event == "cut":
        error = "stopped at the hard per-contract time limit"
    elif res.timed_out:
        error = f"halmos exceeded wall-clock timeout of {timeout}s"
    elif build_failed:
        error = "forge build failed inside halmos"
    elif not outcomes:
        error = "halmos produced no test results"
    return HalmosRun(argv=argv, returncode=res.returncode, timed_out=res.timed_out, duration_s=res.duration_s,
                     budget_event=res.budget_event,
                     stdout=res.stdout, stderr=res.stderr, json_path=json_out if json_out.is_file() else None,
                     json_data=data, outcomes=outcomes, global_warnings=global_warnings,
                     build_failed=build_failed, error=error)
