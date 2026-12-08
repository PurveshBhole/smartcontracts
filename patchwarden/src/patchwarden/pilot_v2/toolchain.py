"""The pilot's compile check (the grader's compiler rule) and a Foundry project for executable properties.

Compile check: the highest of solc 0.4.24, 0.4.25, 0.5.0 that satisfies the file's pragma (the sb-heists Hardhat
configuration), optimizer on with 200 runs. A pragma no grader compiler satisfies does not compile.

Property runs: one Foundry project per (arm, case). ``src/<file>`` holds the contract under test, pinned to the
same compiler as the compile check; ``test/T.t.sol`` holds one test file (Solidity 0.8, forge-std). Model-written
tests run without network access (the proxy is replaced by a closed port), without FFI and without file access.

A failing test fails *by an assertion* when the last call that reverted is a forge-std/VM ``assert*`` cheatcode, or
when nothing reverted and the test set forge-std's failure flag (``fail()``). Any other failure is a revert.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from patchwarden.pilot_v2.cases import solc_for
from patchwarden.pilot_v2.solidity import pragma_of

ROOT = Path(__file__).resolve().parents[3]
FORGE_STD = ROOT / "vendor" / "forge-std"
SVM = Path(os.environ.get("SVM_HOME", Path.home() / ".local" / "share" / "svm"))
VM_ADDRESS = "0x7109709ecfa91a80626ff3989d68f67f5b1dd12d"
CLOSED = "http://127.0.0.1:9"
FORBIDDEN = {"vm.ffi": r"\bffi\s*\(", "forks": r"\b(createFork|createSelectFork|selectFork|rollFork|makePersistent)\b",
             "RPC": r"\b(rpcUrl|rpcUrls|rpcUrlStructs|vm\.rpc)\b|https?://",
             "environment variables": r"\bvm\.(env\w*|setEnv)\b",
             "files": r"\bvm\.(readFile\w*|writeFile\w*|readLine|writeLine|removeFile|closeFile|readDir|copyFile|"
                      r"createDir|removeDir|fsMetadata|projectRoot)\b",
             "broadcasts": r"\b(broadcast|startBroadcast|stopBroadcast)\s*\("}


def forge_bin() -> str:
    for p in (os.environ.get("FORGE_BIN"), str(Path.home() / ".foundry" / "bin" / "forge")):
        if p and Path(p).is_file():
            return p
    return "forge"


def solc_bin(version: str) -> Path:
    return SVM / version / f"solc-{version}"


def forbidden_uses(test_src: str) -> list[str]:
    from patchwarden.pilot_v2.solidity import _strip_comments
    code = _strip_comments(test_src, keep_strings=True)
    return [what for what, pat in FORBIDDEN.items() if re.search(pat, code)]


def compile_check(source: str, file_name: str, work: Path, timeout_s: float = 120) -> dict:
    """Compile one contract file the way the grader would (see the module docstring)."""
    pragma = pragma_of(source)
    try:
        version = solc_for(pragma)
    except ValueError:
        return {"compiles": False, "solc": None, "pragma": pragma,
                "errors": f"no compiler among solc 0.4.24, 0.4.25 and 0.5.0 satisfies the pragma `{pragma}`"}
    work.mkdir(parents=True, exist_ok=True)
    (work / file_name).write_text(source)
    t0 = time.monotonic()
    try:
        p = subprocess.run([str(solc_bin(version)), "--optimize", "--optimize-runs", "200", "--bin", file_name],
                           cwd=work, capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return {"compiles": False, "solc": version, "pragma": pragma, "errors": f"solc timed out after {timeout_s} s"}
    errors = "\n".join(ln for ln in (p.stderr or "").splitlines() if ln.strip())
    return {"compiles": p.returncode == 0, "solc": version, "pragma": pragma, "wall_s": round(time.monotonic() - t0, 2),
            "errors": "" if p.returncode == 0 else errors_only(errors), "warnings": p.returncode == 0 and bool(errors)}


def _trim(text: str, max_lines: int = 40, max_chars: int = 3000) -> str:
    lines = [ln for ln in text.splitlines() if ln.strip()][:max_lines]
    out = "\n".join(lines)
    return out[:max_chars]


_DIAG_HEAD = re.compile(r"^(?:\S+:\d+:\d+:\s*)?(Error|Warning|Info|Note)\b(?:\s*\(\d+\))?:")


def errors_only(text: str, max_blocks: int = 8, max_chars: int = 3000) -> str:
    """Compiler output reduced to its errors: every ``Error`` diagnostic with the lines that follow it (location,
    source excerpt, caret) up to the next diagnostic. Warnings are dropped: compiling forge-std with solc 0.8.33
    alone prints more than a thousand warning lines before the first error. Without any error diagnostic, the last
    40 non-empty lines are returned. (Fixed during the pilot run; see results/pilot_v2/deviations.json.)"""
    lines = [ln.rstrip() for ln in re.sub(r"\x1b\[[0-9;]*m", "", text or "").splitlines()]
    blocks: list[tuple[str, list[str]]] = []
    for ln in lines:
        m = _DIAG_HEAD.match(ln.strip())
        if m:
            blocks.append((m.group(1).lower(), [ln]))
        elif blocks:
            blocks[-1][1].append(ln)
    errs = [b for kind, b in blocks if kind == "error" and not b[0].strip().startswith("Error: Compiler run failed")]
    if not errs:
        return "\n".join([ln for ln in lines if ln.strip()][-40:])[-max_chars:]
    out = "\n\n".join("\n".join(b).strip("\n") for b in errs[:max_blocks])
    if len(errs) > max_blocks:
        out += f"\n\n({len(errs) - max_blocks} more errors)"
    return out[:max_chars]


@lru_cache(maxsize=1)
def assert_selectors() -> frozenset[str]:
    """4-byte selectors of every ``assert*`` cheatcode declared in the vendored forge-std Vm.sol."""
    from Crypto.Hash import keccak  # pycryptodome (installed with slither)

    text = (FORGE_STD / "src" / "Vm.sol").read_text()
    sels = set()
    for name, params in re.findall(r"function\s+(assert\w*)\s*\(([^)]*)\)", text):
        types = [p.strip().split()[0] for p in params.split(",") if p.strip()]
        k = keccak.new(digest_bits=256)
        k.update(f"{name}({','.join(types)})".encode())
        sels.add("0x" + k.hexdigest()[:8])
    return frozenset(sels)


def failed_by_assertion(traces) -> bool:
    """See the module docstring. ``traces`` is the ``traces`` list of one ``forge test --json`` result."""
    arena = []
    for kind, tr in traces or []:
        if kind == "Execution":
            arena = (tr or {}).get("arena") or []
    if not arena:
        return False
    nodes = [n.get("trace") or {} for n in arena]
    reverted = [(i, t) for i, t in enumerate(nodes) if t.get("depth", 0) >= 1 and t.get("success") is False]
    if not reverted:
        top = nodes[0]
        return top.get("success") is True  # nothing reverted: forge-std's failure flag (fail())
    _, last = max(reverted, key=lambda x: x[0])
    return str(last.get("address", "")).lower() == VM_ADDRESS and \
        str(last.get("data", ""))[:10].lower() in assert_selectors()


@dataclass
class ForgeResult:
    built: bool
    tests: dict = field(default_factory=dict)     # name -> {status: pass|fail|skip, reason, assertion, suite}
    errors: str = ""
    wall_s: float = 0.0
    exit_code: int | None = None
    timed_out: bool = False

    def as_dict(self) -> dict:
        return {"built": self.built, "tests": self.tests, "errors": self.errors, "wall_s": self.wall_s,
                "exit_code": self.exit_code, "timed_out": self.timed_out}


def parse_forge_json(stdout: str) -> dict:
    start = stdout.find("{")
    if start < 0:
        raise ValueError("no JSON in forge output")
    data = json.loads(stdout[start:])
    tests = {}
    for suite, s in data.items():
        for key, r in ((s or {}).get("test_results") or {}).items():
            name = key.split("(")[0]
            status = {"Success": "pass", "Failure": "fail", "Skipped": "skip"}.get(r.get("status"), str(r.get("status")))
            if name in tests:
                name = f"{suite.split(':')[-1]}::{name}"
            tests[name] = {"status": status, "reason": (r.get("reason") or "")[:500], "suite": suite,
                           "assertion": status == "fail" and failed_by_assertion(r.get("traces"))}
    return tests


class ForgeProject:
    """See the module docstring. ``run`` swaps the contract and the test file and runs every test."""

    def __init__(self, root: Path, file_name: str):
        self.root = root
        self.file_name = file_name
        for d in ("src", "test", "lib"):
            (root / d).mkdir(parents=True, exist_ok=True)
        link = root / "lib" / "forge-std"
        if not link.exists():
            link.symlink_to(FORGE_STD.resolve(), target_is_directory=True)
        self._solc: str | None = None

    def _write_toml(self, solc: str) -> None:
        (self.root / "foundry.toml").write_text("\n".join([
            "[profile.default]", 'src = "src"', 'test = "test"', 'libs = ["lib"]', 'out = "out"',
            'cache_path = "cache"', 'evm_version = "shanghai"', "optimizer = true", "optimizer_runs = 200",
            "offline = true", "ffi = false", "auto_detect_solc = true",
            'remappings = ["forge-std/=lib/forge-std/src/"]',
            f'compilation_restrictions = [ {{ paths = "src/{self.file_name}", version = "={solc}" }} ]',
            "", "[lint]", "lint_on_build = false", ""]))
        self._solc = solc

    @staticmethod
    def _put(path: Path, text: str) -> None:
        if not path.is_file() or path.read_text() != text:
            path.write_text(text)

    def _prepare(self, contract_src: str, test_src: str, solc: str) -> dict:
        if solc != self._solc:
            self._write_toml(solc)
        self._put(self.root / "src" / self.file_name, contract_src)
        for f in (self.root / "src").iterdir():
            if f.name != self.file_name:
                f.unlink()
        for f in (self.root / "test").iterdir():
            if f.name != "T.t.sol":
                f.unlink()
        self._put(self.root / "test" / "T.t.sol", test_src)
        env = {**os.environ, "FOUNDRY_OFFLINE": "true", "FOUNDRY_FFI": "false", "NO_PROXY": "", "no_proxy": ""}
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
            env[k] = CLOSED
        return env

    def trace(self, contract_src: str, test_src: str, *, solc: str, test: str | None, timeout_s: float = 120,
              max_lines: int = 30, block: str | None = None) -> str:
        """Foundry's decoded call trace (its end, where the failure is) and the backtrace: of ``test``, or, with
        ``block``, of that function (e.g. ``setUp``); ``test=None`` runs every test."""
        env = self._prepare(contract_src, test_src, solc)
        argv = [forge_bin(), "test", "--root", str(self.root), "-vvvv", "--color", "never"]
        if test:
            argv += ["--match-test", rf"^{re.escape(test)}\("]
        try:
            p = subprocess.run(argv, cwd=self.root, capture_output=True, text=True, timeout=max(5.0, timeout_s),
                               env=env)
        except subprocess.TimeoutExpired:
            return ""
        return trace_excerpt(p.stdout or "", block or test or "setUp", max_lines=max_lines)

    def run(self, contract_src: str, test_src: str, *, solc: str, timeout_s: float = 300) -> ForgeResult:
        env = self._prepare(contract_src, test_src, solc)
        t0 = time.monotonic()
        try:
            p = subprocess.run([forge_bin(), "test", "--root", str(self.root), "--json", "-vvv"], cwd=self.root,
                               capture_output=True, text=True, timeout=max(5.0, timeout_s), env=env)
        except subprocess.TimeoutExpired:
            return ForgeResult(False, errors=f"forge timed out after {timeout_s:.0f} s", timed_out=True,
                               wall_s=round(time.monotonic() - t0, 1))
        wall = round(time.monotonic() - t0, 1)
        try:
            tests = parse_forge_json(p.stdout)
        except ValueError:
            return ForgeResult(False, errors=errors_only((p.stderr or "") + "\n" + (p.stdout or "")), wall_s=wall,
                               exit_code=p.returncode)
        return ForgeResult(True, tests=tests, wall_s=wall, exit_code=p.returncode)


def trace_excerpt(stdout: str, test: str, max_lines: int = 30, width: int = 220) -> str:
    """From ``forge test -vvvv`` text output: the call trace of ``test`` (its first lines and its end, where the
    failure is) and the backtrace. Long lines (bytecode) are cut."""
    lines = re.sub(r"\x1b\[[0-9;]*m", "", stdout or "").splitlines()
    out: list[str] = []
    start = next((i for i, ln in enumerate(lines) if re.match(rf"^\s*\[\d+\] \S+::{re.escape(test)}\(", ln)), None)
    if start is not None:
        j = start
        while j < len(lines) and lines[j].strip():
            j += 1
        block = lines[start:j]
        if len(block) > max_lines:
            block = block[:2] + ["    ..."] + block[-(max_lines - 3):]
        out += [ln[:width] for ln in block]
    bt = next((i for i, ln in enumerate(lines) if ln.strip() == "Backtrace:"), None)
    if bt is not None:
        j = bt + 1
        while j < len(lines) and lines[j].strip():
            j += 1
        out += [ln[:width] for ln in lines[bt:j]]
    return "\n".join(out)


def _clean(text: str) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", text or "")
    keep = [ln for ln in text.splitlines() if not re.match(r"^\s*(\[[⠀-⣿⠁-⠿ ]*\]|Compiling|Solc|Installing)", ln)]
    return "\n".join(keep).strip()
