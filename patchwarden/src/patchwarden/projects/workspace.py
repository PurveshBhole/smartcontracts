"""A project on disk: read and write files, build, run the project's own test suite, run Foundry property tests and
get call traces. Works for Foundry and Hardhat projects (property tests need Foundry).

Every file the arms create (property tests) is tracked and removed by :meth:`Project.cleanup`, because EVMbench diffs
the whole audit directory, untracked files included.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from patchwarden.pilot_v2.toolchain import ForgeResult, errors_only, forge_bin, trace_excerpt
from patchwarden.projects.assert_sigs import ASSERT_SIGNATURES
from patchwarden.projects.keccak import selector

VM_ADDRESS = "0x7109709ecfa91a80626ff3989d68f67f5b1dd12d"
PROPERTY_DIR = "aegis_property"
PROPERTY_FILE = "AegisProperty.t.sol"


@dataclass
class CommandResult:
    ok: bool
    output: str = ""
    errors: str = ""
    wall_s: float = 0.0
    timed_out: bool = False


@dataclass
class SuiteResult:
    ran: bool
    total: int = 0
    failing: set = field(default_factory=set)
    errors: str = ""
    wall_s: float = 0.0


@lru_cache(maxsize=8)
def _selectors_from(vm_sol: str | None) -> frozenset:
    sigs = list(ASSERT_SIGNATURES)
    if vm_sol and Path(vm_sol).is_file():
        text = Path(vm_sol).read_text(errors="replace")
        sigs = [f"{n}({','.join(t.strip().split()[0] for t in ps.split(',') if t.strip())})"
                for n, ps in re.findall(r"function\s+(assert\w*)\s*\(([^)]*)\)", text)] or sigs
    return frozenset(selector(s) for s in sigs)


def _call_selector(trace: dict) -> str:
    """The 4-byte selector of a trace node's call data: a hex string, or (Foundry 2023) {"Raw": hex} or
    {"Decoded": {"signature": ...}}."""
    d = trace.get("data")
    if isinstance(d, dict):
        if d.get("Raw"):
            d = d["Raw"]
        else:
            sig = (d.get("Decoded") or {}).get("signature") if isinstance(d.get("Decoded"), dict) else None
            return selector(sig) if sig else ""
    return str(d or "")[:10].lower()


def failed_by_assertion(traces, selectors: frozenset) -> bool:
    """A failed test failed by an assertion when its frame returned normally (forge-std's failure flag: ds-test style
    assertions and fail(), even after caught reverts), or when the last reverted call is a VM assert* cheatcode."""
    arena = []
    for kind, tr in traces or []:
        if kind == "Execution":
            arena = (tr or {}).get("arena") or []
    if not arena:
        return False
    nodes = [n.get("trace") or {} for n in arena]
    if nodes[0].get("success") is True:
        return True  # the test frame returned normally: forge-std's failure flag (ds-test style assertions, fail())
    reverted = [(i, t) for i, t in enumerate(nodes) if t.get("depth", 0) >= 1 and t.get("success") is False]
    if not reverted:
        return False
    _, last = max(reverted, key=lambda x: x[0])
    return str(last.get("address", "")).lower() == VM_ADDRESS and _call_selector(last) in selectors


_REVERT_REASON = re.compile(r"^(revert|evmerror|custom error|panic|outofgas|out of gas|setup failed|failedcall|"
                            r"call reverted|invalidfe|notactivated|stackunderflow|stackoverflow|opcodenotfound|"
                            r"memorylimit|creationcode|precompile)", re.I)


def assertion_from_reason(reason: str | None) -> bool:
    """For Foundry versions whose JSON report has no traces (2024 nightlies): string reverts arrive as
    ``revert: ...``, panics as ``panic: ...``, custom errors decoded as ``Name(args)``; anything else is a forge-std
    assertion message (``msg: a != b``, ``assertion failed``, or the message of assertTrue/assertFalse/fail)."""
    r = (reason or "").strip()
    if not r or _REVERT_REASON.match(r) or re.fullmatch(r"[A-Za-z_]\w*\(.*\)", r, re.S) or \
            re.fullmatch(r"0x[0-9a-fA-F]*", r):
        return False
    return True


def forge_json_report(stdout: str) -> dict:
    """The JSON report in ``forge test --json`` output. Foundry versions before 2024 print compiler messages, which
    may contain braces, before it, so the last JSON object starting a line whose values carry ``test_results`` is
    taken (an empty ``{}`` when no test matched)."""
    dec = json.JSONDecoder()
    best, empty = None, False
    for m in re.finditer(r"^[ \t]*\{", stdout, re.M):
        try:
            obj, _ = dec.raw_decode(stdout, m.end() - 1)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        if not obj:
            empty = True
        elif all(isinstance(v, dict) for v in obj.values()) and any("test_results" in v for v in obj.values()):
            best = obj
    if best is not None:
        return best
    if empty:
        return {}
    raise ValueError("no JSON test report in forge output")


def parse_forge_tests(stdout: str, selectors: frozenset) -> dict:
    data = forge_json_report(stdout)
    tests = {}
    for suite, s in data.items():
        for key, r in ((s or {}).get("test_results") or {}).items():
            name = key.split("(")[0]
            status = {"Success": "pass", "Failure": "fail", "Skipped": "skip"}.get(r.get("status"), str(r.get("status")))
            if name in tests:
                name = f"{suite.split(':')[-1]}::{name}"
            traces = r.get("traces")
            assertion = status == "fail" and (failed_by_assertion(traces, selectors) if traces
                                              else assertion_from_reason(r.get("reason")))
            tests[name] = {"status": status, "reason": (r.get("reason") or "")[:500], "suite": suite,
                           "assertion": assertion, "traced": bool(traces)}
    return tests


def _run(argv: list[str], cwd: Path, timeout: float, env: dict | None = None) -> tuple[int | None, str, str, float, bool]:
    """(exit code or None on timeout, stdout, stderr, wall seconds, timed out)."""
    t0 = time.monotonic()
    dec = lambda b: (b.decode(errors="replace") if isinstance(b, bytes) else (b or ""))  # noqa: E731
    try:
        p = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=max(5.0, timeout),
                           env=env or os.environ.copy())
        return p.returncode, p.stdout or "", p.stderr or "", time.monotonic() - t0, False
    except subprocess.TimeoutExpired as exc:
        return None, dec(exc.stdout), dec(exc.stderr), time.monotonic() - t0, True
    except FileNotFoundError as exc:
        return 127, "", str(exc), time.monotonic() - t0, False


def find_tool_dir(root: Path, near: list[str] | None = None) -> Path:
    """The directory holding foundry.toml or a hardhat config: the closest ancestor of a hinted file, otherwise the
    shallowest one in the project."""
    names = ("foundry.toml", "hardhat.config.js", "hardhat.config.ts", "hardhat.config.cjs")
    for rel in near or []:
        p = (root / rel).parent
        while True:
            if any((p / n).is_file() for n in names):
                return p
            if p == root or root not in p.parents:
                break
            p = p.parent
    best = None
    for n in names:
        for f in root.rglob(n):
            if "node_modules" in f.parts or "lib" in f.relative_to(root).parts[:-1]:
                continue
            if best is None or len(f.parts) < len(best.parts):
                best = f
    return best.parent if best else root


class Project:
    """See the module docstring. Paths given to read/write are relative to ``root``."""

    def __init__(self, root: Path, tool_dir: Path | None = None, *, offline: bool = True,
                 env: dict | None = None, hints: list[str] | None = None):
        self.root = Path(root).resolve()
        self.tool_dir = Path(tool_dir).resolve() if tool_dir else find_tool_dir(self.root, hints)
        self.framework = "foundry" if (self.tool_dir / "foundry.toml").is_file() else (
            "hardhat" if any((self.tool_dir / n).is_file() for n in ("hardhat.config.js", "hardhat.config.ts",
                                                                     "hardhat.config.cjs")) else "unknown")
        self.offline = offline
        self.env = env or os.environ.copy()
        self.created: list[Path] = []
        self._suite_baseline: SuiteResult | None = None
        self.property_home: str | None = None   # directory (relative to root) for the property test file

    # ------------------------------------------------------------------ files
    def path(self, rel: str) -> Path:
        p = (self.root / rel).resolve()
        if self.root not in p.parents and p != self.root:
            raise ValueError(f"{rel} is outside the project")
        return p

    def read(self, rel: str) -> str | None:
        try:
            p = self.path(rel)
        except ValueError:
            return None
        return p.read_text(errors="replace") if p.is_file() else None

    def write(self, rel: str, text: str) -> None:
        p = self.path(rel)
        if not p.exists():
            self.created.append(p)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def snapshot(self, rels) -> dict[str, str | None]:
        return {r: self.read(r) for r in rels}

    def restore(self, snap: dict[str, str | None]) -> None:
        for rel, text in snap.items():
            p = self.path(rel)
            if text is None:
                if p.exists():
                    p.unlink()
            else:
                p.write_text(text)

    def cleanup(self) -> None:
        """Remove every file and directory the arms created (only those)."""
        for p in sorted(self.created, key=lambda x: len(x.parts), reverse=True):
            if p.is_file() or p.is_symlink():
                p.unlink()
            elif p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
        self.created = []

    def clear_property(self) -> None:
        """Remove the property test file, so that builds and the project's suite never compile a model-written
        test left over from an earlier check."""
        if self.framework != "foundry":
            return
        p = self.property_dir() / PROPERTY_FILE
        if p.is_file():
            p.unlink()

    # ------------------------------------------------------------------ build and suite
    def build(self, timeout: float = 900) -> CommandResult:
        self.clear_property()
        if self.framework == "foundry":
            argv = [forge_bin(), "build"] + (["--offline"] if self.offline else [])
        elif self.framework == "hardhat":
            argv = ["npx", "hardhat", "compile"]
        else:
            return CommandResult(False, errors="no foundry.toml or hardhat config found")
        code, out, err, wall, to = _run(argv, self.tool_dir, timeout, self.env)
        both = out + ("\n" + err if err else "")
        return CommandResult(code == 0 and not to, both[-4000:], "" if code == 0 and not to else
                             (f"timed out after {timeout:.0f} s" if to else errors_only(both)), round(wall, 1), to)

    def suite(self, timeout: float = 1800) -> SuiteResult:
        """The project's own tests (EVMbench's invariant check): failing test ids."""
        t0 = time.monotonic()
        self.clear_property()
        if self.framework == "foundry":
            argv = [forge_bin(), "test", "--allow-failure", "--fuzz-seed", "0", "--json"] + (["--offline"] if self.offline else [])
            argv += ["--no-match-path", f"*{PROPERTY_FILE}"]
            code, out, err, wall, to = _run(argv, self.tool_dir, timeout, self.env)
            if to:
                return SuiteResult(False, errors=f"timed out after {timeout:.0f} s", wall_s=round(wall, 1))
            try:
                tests = parse_forge_tests(out, frozenset())
            except ValueError:
                return SuiteResult(False, errors=errors_only(out + "\n" + err), wall_s=round(wall, 1))
            failing = {f"{t['suite']}::{n.split('::')[-1]}" for n, t in tests.items() if t["status"] == "fail"}
            return SuiteResult(True, len(tests), failing, wall_s=round(time.monotonic() - t0, 1))
        if self.framework == "hardhat":
            code, out, err, wall, to = _run(["npx", "hardhat", "test"], self.tool_dir, timeout, self.env)
            out = out + ("\n" + err if err else "")
            if to:
                return SuiteResult(False, errors=f"timed out after {timeout:.0f} s", wall_s=round(wall, 1))
            passing = re.search(r"(\d+) passing", out)
            failing_n = re.search(r"(\d+) failing", out)
            titles = set(re.findall(r"^\s+\d+\) (.+)$", out, re.M))
            if not passing and not failing_n:
                return SuiteResult(False, errors=errors_only(out), wall_s=round(wall, 1))
            total = int(passing.group(1) if passing else 0) + int(failing_n.group(1) if failing_n else 0)
            return SuiteResult(True, total, titles, wall_s=round(wall, 1))
        return SuiteResult(False, errors="unknown framework")

    def suite_baseline(self, timeout: float = 1800) -> SuiteResult:
        if self._suite_baseline is None:
            self._suite_baseline = self.suite(timeout)
        return self._suite_baseline

    # ------------------------------------------------------------------ property tests (Foundry)
    def property_supported(self) -> bool:
        return self.framework == "foundry"

    def test_dir(self) -> Path:
        cfg = (self.tool_dir / "foundry.toml").read_text(errors="replace") if self.framework == "foundry" else ""
        m = re.search(r'^\s*test\s*=\s*["\']([^"\']+)["\']', cfg, re.M)
        return self.tool_dir / (m.group(1) if m else "test")

    def set_property_home(self, rel_dir: str) -> None:
        """Write the property test next to the project's own tests (``rel_dir``), so that their import lines carry
        over unchanged."""
        target = (self.root / rel_dir).resolve() if rel_dir else None
        if target is not None and target.is_dir() and (target == self.root or self.root in target.parents):
            self.property_home = rel_dir

    def property_dir(self) -> Path:
        return (self.root / self.property_home) if self.property_home else self.test_dir() / PROPERTY_DIR

    def property_rel(self) -> str:
        return str((self.property_dir() / PROPERTY_FILE).relative_to(self.root))

    def selectors(self) -> frozenset:
        vm = next((str(p) for p in (self.tool_dir / "lib").rglob("Vm.sol") if p.parent.name == "src"), None) \
            if (self.tool_dir / "lib").is_dir() else None
        return _selectors_from(vm)

    def run_property(self, test_src: str, timeout: float = 600) -> ForgeResult:
        rel = self.property_rel()
        if not self.property_dir().exists():
            self.property_dir().mkdir(parents=True, exist_ok=True)
            self.created.append(self.property_dir())
        self.write(rel, test_src)
        argv = [forge_bin(), "test", "--match-path", str(self.path(rel).relative_to(self.tool_dir)), "--json", "-vvv",
                "--fuzz-seed", "0"] + (["--offline"] if self.offline else [])
        code, out, err, wall, to = _run(argv, self.tool_dir, timeout, self.env)
        if to:
            return ForgeResult(False, errors=f"forge timed out after {timeout:.0f} s", timed_out=True,
                               wall_s=round(wall, 1))
        try:
            return ForgeResult(True, tests=parse_forge_tests(out, self.selectors()), wall_s=round(wall, 1),
                               exit_code=code)
        except ValueError:
            return ForgeResult(False, errors=errors_only(out + "\n" + err), wall_s=round(wall, 1), exit_code=code)

    def trace(self, test_src: str, *, test: str | None, block: str | None = None, timeout: float = 300,
              max_lines: int = 30) -> str:
        rel = self.property_rel()
        self.write(rel, test_src)
        argv = [forge_bin(), "test", "--match-path", str(self.path(rel).relative_to(self.tool_dir)), "-vvvv",
                "--color", "never"] + (["--offline"] if self.offline else [])
        if test:
            argv += ["--match-test", rf"^{re.escape(test)}\("]
        code, out, err, wall, to = _run(argv, self.tool_dir, timeout, self.env)
        return "" if to else trace_excerpt(out + "\n" + err, block or test or "setUp", max_lines=max_lines)


def sol_files(root: Path, under: Path | None = None) -> list[str]:
    base = under or root
    out = []
    for p in base.rglob("*.sol"):
        parts = p.relative_to(root).parts
        if any(x in ("node_modules", "lib", "out", "cache", "artifacts", PROPERTY_DIR) for x in parts):
            continue
        out.append(str(p.relative_to(root)))
    return sorted(out)
