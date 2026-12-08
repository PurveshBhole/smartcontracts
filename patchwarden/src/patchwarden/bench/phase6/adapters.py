"""Baseline adapters (Phase 6, Part D): detection tools produce ``patchwarden.findings/1``; repair tools produce a
patched source that the SAME independent verifier scores.

Every adapter states, from the tool's own repository and documentation (inspected before writing it; see
``TOOLS``): the repository and pinned commit or release, the license, the documented inputs and requirements, the
declared scope (benchmark categories it claims to handle) and how its output is mapped. ``availability()`` decides
from the actual environment whether the tool can run. A tool that cannot run is recorded as ``NOT_EXECUTED`` with its
reason. It is never scored as a zero or as a failure. Unavailable tools are excluded from every comparison table.

Mapping rules (fixed before any pilot run, identical for every case):

* Slither: a result whose ``impact`` is High or Medium is a claimed ``finding``; Low / Informational / Optimization
  results are ``candidate`` (reported, never counted). Family from ``SLITHER_FAMILY`` (detector name); sites are the
  result's source lines in the analysed file.
* ItyFuzz: every reported vulnerability (``work/vuln_info.jsonl``) is a claimed ``finding``; family from its
  ``bug_type`` (``ityfuzz_family``); functions from the reproduction trace; no source lines (dynamic tool).
* patchwarden: the frozen Phase 3 converter (:func:`patchwarden.bench.findings.from_patchwarden_discovery`).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import resource
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from patchwarden.bench.findings import FINDINGS_SCHEMA
from patchwarden.bench.phase6.slm import ARM_POLICIES

RUN_SCHEMA = "patchwarden.phase6_tool_run/1"
EXECUTED, NOT_EXECUTED = "EXECUTED", "NOT_EXECUTED"


@dataclass
class ToolInfo:
    name: str
    kind: str  # detection | repair
    repository: str
    pinned: str
    license: str
    documented_inputs: str
    documented_requirements: str
    scope: list[str]  # benchmark categories the tool claims to handle (its documentation)
    inspected: str  # what was inspected before writing the adapter
    notes: list[str] = field(default_factory=list)


def _ext(tool: str) -> Path:
    return Path(os.environ.get("patchwarden_P6_TOOLS", Path.home() / ".patchwarden-p6-tools")) / tool


# ------------------------------------------------------------------------------------------ process helper
def run_cmd(argv: list[str], *, cwd: Path, timeout: float, env: dict | None = None) -> dict:
    """Run a tool process with a wall-clock limit; record exit, timeout, wall/CPU time and peak child RSS."""
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.monotonic()
    try:
        p = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                           env={**os.environ, **(env or {})})
        rc, out, err, to = p.returncode, p.stdout, p.stderr, False
    except subprocess.TimeoutExpired as e:
        rc, to = None, True
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
    except OSError as e:
        rc, out, err, to = None, "", f"{type(e).__name__}: {e}", False
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {"argv": [str(a) for a in argv], "returncode": rc, "timed_out": to, "stdout": out or "", "stderr": err or "",
            "wall_s": round(time.monotonic() - t0, 2),
            "cpu_s": round((r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime), 2),
            "max_rss_kb_children": r1.ru_maxrss}


def solc_path(version: str) -> Path:
    from patchwarden.toolchain.solc import ensure_solc

    return Path(ensure_solc(version).path)


def _copy_sources(inputs: dict, root: Path, work: Path) -> Path:
    src = root / inputs["source_dir"]
    dst = work / "src"
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst / inputs["entry_file"]


def _findings(tool: str, version: str, case_id: str, task_id: str | None, status: str, wall_s: float,
              error: str | None = None, config: dict | None = None) -> dict:
    return {"schema": FINDINGS_SCHEMA, "tool": {"name": tool, "version": version, "config": config or {}},
            "case_id": case_id, "task_id": task_id, "findings": [], "checks": [],
            "run": {"status": status, "wall_s": wall_s, "error": error}}


# ------------------------------------------------------------------------------------------ base
class Adapter:
    info: ToolInfo

    def availability(self) -> dict:  # pragma: no cover - overridden
        raise NotImplementedError

    def not_executed(self, case_id: str, reason: str) -> dict:
        return {"schema": RUN_SCHEMA, "tool": self.info.name, "kind": self.info.kind, "case_id": case_id,
                "status": NOT_EXECUTED, "reason": reason,
                "note": "not executed: no result exists; never scored as zero or as a failure"}


# ------------------------------------------------------------------------------------------ detection
SLITHER_FAMILY = {
    **dict.fromkeys(("reentrancy-eth", "reentrancy-no-eth", "reentrancy-benign", "reentrancy-events",
                     "reentrancy-unlimited-gas"), "asset_outflow"),
    **dict.fromkeys(("arbitrary-send-eth", "arbitrary-send-erc20", "arbitrary-send-erc20-permit"), "asset_outflow"),
    **dict.fromkeys(("suicidal", "unprotected-upgrade", "controlled-delegatecall", "tx-origin",
                     "protected-vars", "missing-zero-check"), "authorization"),
    **dict.fromkeys(("unchecked-lowlevel", "unchecked-send", "unchecked-transfer"), "unchecked_call"),
    "weak-prng": "randomness", "timestamp": "environment_dependence",
    **dict.fromkeys(("calls-loop", "msg-value-loop", "locked-ether", "costly-loop"), "liveness"),
    **dict.fromkeys(("divide-before-multiply", "tautology", "incorrect-shift", "incorrect-exp"), "arithmetic"),
}


class SlitherAdapter(Adapter):
    info = ToolInfo(
        "slither", "detection", "https://github.com/crytic/slither", "slither-analyzer 0.11.6 (PyPI)", "AGPL-3.0",
        "a Solidity file and the solc binary of its version", "Python 3.8+, solc",
        ["reentrancy", "unchecked_low_level_calls", "access_control", "time_manipulation", "bad_randomness",
         "denial_of_service"],
        "installed package; detector list (slither --list-detectors)",
        ["High/Medium impact = claimed finding; arithmetic overflow has no Slither detector for 0.4.x"])

    def availability(self) -> dict:
        exe = shutil.which("slither")
        return {"status": EXECUTED if exe else NOT_EXECUTED, "executable": exe,
                "reason": None if exe else "slither is not installed"}

    def detect(self, inputs: dict, root: Path, work: Path, budget_s: float) -> dict:
        work.mkdir(parents=True, exist_ok=True)
        entry = _copy_sources(inputs, root, work)
        out = work / "slither.json"
        out.unlink(missing_ok=True)
        r = run_cmd(["slither", entry.name, "--solc", str(solc_path(inputs["compiler"]["version"])), "--json",
                     str(out), "--disable-color", "--fail-none"], cwd=entry.parent, timeout=budget_s)
        rec = _findings("slither", "0.11.6", inputs["case_id"], inputs.get("task_id"), "completed", r["wall_s"])
        rec["process"] = {k: r[k] for k in ("returncode", "timed_out", "wall_s", "cpu_s", "max_rss_kb_children")}
        try:
            data = json.loads(out.read_text())
        except (OSError, ValueError):
            rec["run"].update(status="error", error=("timeout" if r["timed_out"] else
                                                      f"no JSON output (exit {r['returncode']}): "
                                                      + (r["stderr"] or r["stdout"])[-400:]))
            return rec
        if not data.get("success"):
            rec["run"].update(status="error", error=str(data.get("error"))[:400])
            return rec
        rec["findings"], rec["contract"] = parse_slither(data, entry.name)
        return rec


def parse_slither(data: dict, entry_file: str) -> tuple[list[dict], str | None]:
    """``patchwarden.findings/1`` findings from Slither's JSON output (pure)."""
    from collections import Counter

    out, contracts = [], Counter()
    for k, d in enumerate((data.get("results") or {}).get("detectors") or []):
        sites, fns = [], []
        for e in d.get("elements") or []:
            sm = e.get("source_mapping") or {}
            if Path(str(sm.get("filename_relative") or sm.get("filename_short") or "")).name not in ("", entry_file):
                continue
            tsf = e.get("type_specific_fields") or {}
            par = tsf.get("parent") or {}
            fn = e.get("name") if e.get("type") == "function" else (par.get("name") if par.get("type") == "function"
                                                                   else None)
            if fn and fn not in fns:
                fns.append(fn)
            con = ((par.get("type_specific_fields") or {}).get("parent") or {}).get("name") or (
                par.get("name") if par.get("type") == "contract" else None)
            if con:
                contracts[con] += 1
            for ln in (sm.get("lines") or [])[:1] if e.get("type") == "function" else (sm.get("lines") or []):
                sites.append({"line": ln, "function": fn, "role": e.get("type")})
        impact = d.get("impact")
        out.append({"id": f"slither-{k}-{d.get('check')}", "claim": "finding" if impact in ("High", "Medium")
                    else "candidate", "family": SLITHER_FAMILY.get(d.get("check"), "other"),
                    "requirement": d.get("check"), "confirmed": False, "functions": fns, "sites": sites,
                    "evidence": {"impact": impact, "confidence": d.get("confidence"),
                                 "description": str(d.get("description") or "")[:300]}})
    return out, (contracts.most_common(1)[0][0] if contracts else None)


def ityfuzz_family(bug_type: str) -> str:
    b = (bug_type or "").lower()
    if "selfdestruct" in b:
        return "authorization"
    if "reentran" in b:
        return "asset_outflow"
    if any(w in b for w in ("math", "overflow", "underflow", "precision")):
        return "arithmetic"
    if any(w in b for w in ("arbitrary", "fund", "erc20", "balance", "pair", "price", "transfer", "steal")):
        return "asset_outflow"
    return "other"


class ItyFuzzAdapter(Adapter):
    info = ToolInfo(
        "ityfuzz", "detection", "https://github.com/fuzzland/ityfuzz",
        "release nightly-fb4e87a36ae3b4596fe74178004d1b51e4cfcad5 (ityfuzz_nightly_linux_amd64.tar.gz, sha256 "
        "d0f38ac927f001cbda556b7e8cb09043e8e54267f0829d69d21d966af8f9738a)", "MIT",
        "solc --bin --abi build artifacts (-t 'build/*'); optional constructor args", "Linux x86-64 binary",
        ["access_control", "reentrancy", "unchecked_low_level_calls"],
        "README, ityfuzzup installer, integration_test.py (offchain usage with an external timeout), "
        "src/evm/mod.rs (detector groups), src/evm/oracles/",
        ["documented default detector set high_confidence (ERC20, Pair, ArbitraryCall, Echidna, TypedBug, "
         "SelfDestruct, Invariant); no internal time limit: an external wall-clock budget ends a run",
         "runs under the default process limits: on one pilot contract it recursed without bound (stack overflow "
         "at 8 MB and 256 MB, memory exhaustion with an unlimited stack), recorded as a tool error"])

    SCOPES = {"high_confidence": ["access_control"],  # default oracles: fund loss, arbitrary call, selfdestruct
              "all": ["access_control", "reentrancy", "arithmetic"]}  # + Reentrancy, MathCalculate, StateComparison

    def __init__(self, binary: Path | None = None, detectors: str = "high_confidence"):
        from dataclasses import replace

        self.binary = Path(binary) if binary else _ext("ityfuzz") / "bin" / "ityfuzz"
        self.detectors = detectors
        self.info = replace(self.info, scope=list(self.SCOPES.get(detectors, ["access_control"])),
                            name="ityfuzz" if detectors == "high_confidence" else f"ityfuzz_{detectors}")

    def availability(self) -> dict:
        ok = self.binary.is_file() and os.access(self.binary, os.X_OK)
        return {"status": EXECUTED if ok else NOT_EXECUTED, "executable": str(self.binary),
                "reason": None if ok else f"ityfuzz binary not found at {self.binary}"}

    def detect(self, inputs: dict, root: Path, work: Path, budget_s: float) -> dict:
        work.mkdir(parents=True, exist_ok=True)
        entry = _copy_sources(inputs, root, work)
        build = work / "build"
        shutil.rmtree(build, ignore_errors=True)
        c = run_cmd([str(solc_path(inputs["compiler"]["version"])), entry.name, "--bin", "--abi", "--overwrite",
                     "-o", str(build)], cwd=entry.parent, timeout=300)
        cfg = {"detectors": self.detectors, "budget_s": budget_s}
        rec = _findings(self.info.name, "nightly-fb4e87a3", inputs["case_id"], inputs.get("task_id"), "completed",
                        0.0, config=cfg)
        if c["returncode"] != 0 or not list(build.glob("*.bin")):
            rec["run"].update(status="error", error="compilation for ItyFuzz failed: " + c["stderr"][-300:])
            return rec
        wd = work / "ityfuzz-work"
        shutil.rmtree(wd, ignore_errors=True)
        r = run_cmd([str(self.binary), "evm", "-t", f"{build}/*", "-d", self.detectors, "--work-dir", str(wd)],
                    cwd=work, timeout=budget_s, env={"NO_TELEMETRY": "1"})
        rec["run"]["wall_s"] = r["wall_s"]
        rec["process"] = {k: r[k] for k in ("returncode", "timed_out", "wall_s", "cpu_s", "max_rss_kb_children")}
        vi = wd / "vuln_info.jsonl"
        found = parse_ityfuzz(vi.read_text() if vi.is_file() else "", r["stdout"])
        rec["findings"] = found
        if not found and not r["timed_out"] and r["returncode"] not in (0, None):
            rec["run"].update(status="error", error=f"ityfuzz exited {r['returncode']}: " + r["stderr"][-300:])
        else:
            # a fuzzer ends at its budget: reaching it without a finding is its normal completion
            rec["run"]["note"] = "budget exhausted without a finding" if (r["timed_out"] and not found) else None
        return rec


_TRACE = re.compile(r"\[\d+\]\s+0x[0-9a-fA-F]{40}\.([A-Za-z_]\w*)\(")


def parse_ityfuzz(vuln_info_jsonl: str, stdout: str) -> list[dict]:
    """``patchwarden.findings/1`` findings from ItyFuzz's ``vuln_info.jsonl`` and its reproduction trace (pure)."""
    fns = []
    for m in _TRACE.finditer(stdout or ""):
        if m.group(1) not in fns:
            fns.append(m.group(1))
    out = []
    for k, line in enumerate(x for x in (vuln_info_jsonl or "").splitlines() if x.strip()):
        try:
            v = json.loads(line)
        except ValueError:
            continue
        out.append({"id": f"ityfuzz-{k}-{v.get('bug_type')}", "claim": "finding",
                    "family": ityfuzz_family(v.get("bug_type")), "requirement": v.get("bug_type"), "confirmed": True,
                    "functions": fns, "sites": [], "evidence": {"bug_info": str(v.get("bug_info"))[:300]}})
    return out


class patchwardenDetector(Adapter):
    info = ToolInfo(
        "patchwarden", "detection", "this repository", "rules hash f0acc0e40298cddf (frozen at Phase 3.1)", "-",
        "the blind task view (sanitized sources, compiler)", "Slither, Halmos/Z3, Foundry",
        ["access_control", "arithmetic", "state_transition", "accounting", "multi_transaction"],
        "frozen detector; Phase 3.1 protocol (hard per-contract limit)")

    def availability(self) -> dict:
        return {"status": EXECUTED, "reason": None}

    def detect(self, inputs: dict, root: Path, work: Path, budget_s: float, cfg=None) -> dict:
        from patchwarden.bench.codemap import build_codemap
        from patchwarden.bench.findings import from_patchwarden_discovery
        from patchwarden.discovery.run import rules_hash, run_discovery

        t0 = time.monotonic()
        r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
        disc = err = None
        try:
            disc = run_discovery(cfg, inputs["task_id"], "blind", out_dir=work / "disc", time_limit_s=budget_s,
                                 time_limit_mode="hard")
        except Exception as exc:  # recorded, never hidden
            err = f"{type(exc).__name__}: {exc}"[:400]
        wall = round(time.monotonic() - t0, 2)
        cmap = None
        try:
            # built from the blind view, never cached: with an absolute task id a cache path would resolve outside the
            # work directory (beside the blind input), and each detection run is a fresh process anyway
            cmap = build_codemap(cfg, inputs["task_id"], None)
        except Exception:
            pass
        rec = from_patchwarden_discovery(disc, cmap, inputs["case_id"], inputs["task_id"], f"rules {rules_hash()}",
                                     wall_s=wall, error=err, config={"time_limit_s": budget_s, "mode": "blind"})
        rec["discovery_path"] = (disc or {}).get("_path")
        r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
        rec["process"] = {"wall_s": wall, "cpu_s": round((r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime), 2),
                          "max_rss_kb_children": r1.ru_maxrss}
        return rec


class _Unavailable(Adapter):
    def __init__(self, info: ToolInfo, reason: str):
        self.info, self.reason = info, reason

    def availability(self) -> dict:
        return {"status": NOT_EXECUTED, "reason": self.reason}


def _key(var: str) -> bool:
    return bool(os.environ.get(var))


SMARTINV = ToolInfo(
    "smartinv", "detection", "https://github.com/columbia/SmartInv", "4bdf98621768fce9eb4fecf34da7fce9b6c103f6",
    "see repository", "contract source; fine-tuned LLaMA models; OpenAI API key; VeriSol",
    "A100-class GPU (authors), OPENAI_API_KEY, VeriSol on a specific Linux kernel, hard-coded paths; no Docker image",
    ["access_control", "arithmetic", "accounting", "state_transition"], "README (setup and experiments)")
PROPERTYGPT = ToolInfo(
    "propertygpt", "detection", "https://github.com/Pr0pertyGPT/PropertyGPT", "24a80982a6d3d69ad70a114490847d4cccc0609e",
    "see repository", "contract source; GPT-4 for property generation; a prover",
    "the repository releases benchmark contracts, properties and results only; no tool source code",
    ["access_control", "arithmetic", "accounting", "state_transition"], "README and repository tree")
SYMGPT = ToolInfo(
    "symgpt", "detection", "https://github.com/symbolic-gpt/symgpt", "4d4cd6b646f6cce7aae7ac233639fa0e27dc8faa",
    "PolyForm Noncommercial 1.0.0", "one Solidity file (./x audit FILE --out-dir DIR; default mode 'sym')",
    "Python 3.12 (requirements.txt: slither-analyzer 0.10.2, z3-solver 4.12.2.0, solc-select); the shipped GPT "
    "rule corpora (erc/build) make the default symbolic mode deterministic and need no API key",
    ["arithmetic", "access_control", "accounting"],
    "README (setup, Docker image, audit command, output format), py/main.py, py/audit/process.py, py/sol/utils.py "
    "(ERC recognition by contract/base names; solc-select of the lowest pragma-matching version)",
    ["applicable subset: contracts SymGPT itself recognises as ERC20/721/1155 (run status 'unsupported' otherwise) "
     "and, for scoring, cases whose labeled root cause is in an ERC-specified function",
     "every reported rule violation is a claimed finding; rule types map to families conservatively "
     "(symgpt_family): emit/return/call/interface rules and 'not throw' rules are ERC compliance only",
     "SymGPT selects and downloads its own solc (solc-select use --always-install) and silently skips an ERC "
     "whose audit raises; a missing report is a run error"])


ERC_RULE_TYPES_SECURITY = ("throw", "assign")


def symgpt_family(rtype: str | None, rule: str | None) -> str:
    """Requirement family of one SymGPT ERC-rule violation (pure, conservative)."""
    t, r = (rtype or "").strip().lower(), (rule or "").strip().lower()
    if t == "throw":
        if r.startswith("not throw"):
            return "erc_compliance"  # rejecting a valid action (e.g. a zero-value transfer)
        if any(w in r for w in ("zero address", "valid nft", "length of", "onerc721received", "other error")):
            return "input_validation"
        if any(w in r for w in ("balance", "enough tokens", "lower than")):
            return "accounting"
        if any(w in r for w in ("authorized", "approved", "owner", "operator")):
            return "authorization"
        return "erc_compliance"
    if t == "assign":
        return "authorization" if any(w in r for w in ("allowance", "approved")) else "accounting"
    return "erc_compliance"


_HEADER = re.compile(r"\b(?:function\s+([A-Za-z_]\w*)|(constructor))\s*\(")


def parse_symgpt(data: dict, source: str) -> tuple[list[dict], list[str]]:
    """``(findings, contracts SymGPT audited as ERC contracts)`` from its report (pure). Sites are the header lines
    of the reported functions (SymGPT reports a function interface, not a line)."""
    headers: dict[str, int] = {}
    for i, line in enumerate(source.splitlines(), 1):
        for m in _HEADER.finditer(line):
            headers.setdefault(m.group(1) or m.group(2), i)
    out, contracts = [], []
    for cname, vs in (data.get("contract") or {}).items():
        contracts.append(cname)
        for k, v in enumerate(vs or []):
            fi = str(v.get("fn_interface") or "")
            m = re.search(r"function\s+([A-Za-z_]\w*)", fi) or re.match(r"\s*([A-Za-z_]\w*)\s*\(", fi)
            name = m.group(1) if m else None
            line = headers.get(name) if name else None
            out.append({"id": f"symgpt-{cname}-{k}", "claim": "finding", "family": symgpt_family(v.get("type"),
                                                                                                v.get("rule")),
                        "requirement": f"{v.get('erc')}: {str(v.get('rule') or '').strip()}", "confirmed": False,
                        "functions": [name] if name else [],
                        "sites": [{"line": line, "function": name, "role": "function"}] if line else [],
                        "evidence": {k2: v.get(k2) for k2 in ("erc", "type", "rule", "fn_interface", "contract",
                                                              "rid")}})
    return out, contracts


class SymGPTAdapter(Adapter):
    """SymGPT (default symbolic mode with the authors' shipped rule corpora) from a Python 3.12 environment at
    ``$patchwarden_P6_TOOLS/symgpt`` (``src/`` = the repository at the pinned commit, ``.venv`` = requirements.txt)."""

    info = SYMGPT

    @staticmethod
    def home() -> Path:
        return _ext("symgpt")

    def availability(self) -> dict:
        h = self.home()
        py, x = h / ".venv" / "bin" / "python", h / "src" / "x"
        ok = py.is_file() and x.is_file() and (h / "src" / "erc" / "build").is_dir()
        return {"status": EXECUTED if ok else NOT_EXECUTED, "home": str(h),
                "reason": None if ok else f"SymGPT is not installed at {h} (src/ at commit {SYMGPT.pinned} and a "
                                          f"Python 3.12 .venv with its requirements.txt)"}

    def detect(self, inputs: dict, root: Path, work: Path, budget_s: float) -> dict:
        work.mkdir(parents=True, exist_ok=True)
        entry = _copy_sources(inputs, root, work)
        out = work / "symgpt-out"
        h = self.home()
        venv = h / ".venv"
        env = {**os.environ, "VIRTUAL_ENV": str(venv), "PATH": f"{venv / 'bin'}:{os.environ.get('PATH', '')}"}
        r = run_cmd([str(venv / "bin" / "python"), "x", "audit", str(entry), "--out-dir", str(out)], cwd=h / "src",
                    timeout=budget_s, env=env)
        rec = _findings("symgpt", SYMGPT.pinned[:12], inputs["case_id"], inputs.get("task_id"), "completed",
                        r["wall_s"], config={"mode": "sym", "rules": "erc/build (shipped corpus)"})
        rec["process"] = {k: r[k] for k in ("returncode", "timed_out", "wall_s", "cpu_s", "max_rss_kb_children")}
        rep = out / f"{entry.name.split('.')[0]}.json"
        try:
            data = json.loads(rep.read_text())
        except (OSError, ValueError):
            rec["run"].update(status="error", error=("timeout" if r["timed_out"] else
                                                      f"no report (exit {r['returncode']}): "
                                                      + (r["stderr"] or r["stdout"])[-400:]))
            return rec
        rec["findings"], ercs = parse_symgpt(data, entry.read_text())
        rec["erc_contracts"] = ercs
        rec["contract"] = ercs[0] if len(ercs) == 1 else None
        if not ercs:
            rec["run"].update(status="unsupported", error="SymGPT recognised no ERC20/721/1155 contract (outside "
                                                          "its applicable subset)")
        return rec


# ------------------------------------------------------------------------------------------ repair
class SGuardAdapter(Adapter):
    info = ToolInfo(
        "sguard", "repair", "https://github.com/duytai/sGuard", "643c5f67f21d5a433965218a84ce407d93ccdc23", "MIT",
        "one Solidity file, the solc version and the main contract (the SmartFix artifact's documented entry point "
        "index_sGuard/index.js, used for its published sGuard comparison)",
        "Node.js; solc <= 0.7.x (legacy AST)", ["arithmetic", "reentrancy"],
        "README (usage, sample output), package.json, src/index.js, kupl/SmartFix-Artifact index_sGuard/index.js",
        ["sGuard detects and patches itself: the authorized vulnerability information is not consumed",
         "also guards tx.origin, which is not a benchmark category",
         "by design it analyses only contracts whose runtime bytecode contains an external call, CREATE or "
         "SELFDESTRUCT (src/evm/decoder.js 'nexts'); otherwise it exits without a patch"])

    def __init__(self, home: Path | None = None):
        self.home = Path(home) if home else _ext("sguard")

    def availability(self) -> dict:
        ok = (self.home / "src" / "index_smartfix.js").is_file() and (self.home / "node_modules").is_dir() \
            and bool(shutil.which("node"))
        return {"status": EXECUTED if ok else NOT_EXECUTED, "home": str(self.home),
                "reason": None if ok else f"sGuard is not installed at {self.home}"}

    def repair(self, inputs: dict, info: dict | None, root: Path, work: Path, budget_s: float) -> dict:
        work.mkdir(parents=True, exist_ok=True)
        entry = _copy_sources(inputs, root, work)
        ver = inputs["compiler"]["version"]
        rec = {"schema": RUN_SCHEMA, "tool": "sguard", "kind": "repair", "case_id": inputs["case_id"],
               "status": EXECUTED, "inputs_used": ["source", "compiler version", "main contract"]}
        if int(ver.split(".")[1]) >= 8:
            return dict(rec, outcome="UNSUPPORTED", reason=f"solc {ver}: sGuard needs the legacy AST (<= 0.7.x)")
        bindir = work / "bin"
        bindir.mkdir(exist_ok=True)
        (bindir / f"solc_{ver}").unlink(missing_ok=True)
        (bindir / f"solc_{ver}").symlink_to(solc_path(ver))
        out = work / "out"
        shutil.rmtree(out, ignore_errors=True)
        (out / "fixed").mkdir(parents=True)
        (out / "json").mkdir(parents=True)
        main = (info or {}).get("contract") or (inputs.get("contract_candidates") or [None])[0] or \
            _last_contract(entry.read_text())
        r = run_cmd(["node", "src/index_smartfix.js", str(entry), ver, str(out), main], cwd=self.home, timeout=budget_s,
                    env={"PATH": f"{bindir}:{os.environ.get('PATH', '')}"})
        fixed = out / "fixed" / f"fixed_{entry.name}"
        rec.update(main_contract=main, process={k: r[k] for k in ("returncode", "timed_out", "wall_s", "cpu_s",
                                                                   "max_rss_kb_children")},
                   stderr_tail=r["stderr"][-400:], stdout_tail=r["stdout"][-400:])
        if fixed.is_file():
            text = fixed.read_text()
            same = text.strip() == entry.read_text().strip()
            return dict(rec, outcome="NO_CHANGE" if same else "PATCHED", patched_text=text)
        if r["returncode"] == 0 and not r["timed_out"] and "Failed to compile" not in r["stdout"]:
            # by design: the runner exits before analysing when the main contract's runtime bytecode has no
            # CALL / DELEGATECALL / CALLCODE / CREATE / CREATE2 / SELFDESTRUCT (decoder.stats.nexts == 0), the
            # critical instructions sGuard's dependency analysis protects
            return dict(rec, outcome="NO_PATCH", reason="sGuard produced no patch: by design it exits before "
                                                        "analysing a contract whose runtime bytecode has no external "
                                                        "call, CREATE or SELFDESTRUCT (the instructions it protects)")
        why = "timeout" if r["timed_out"] else ("failed to compile" if "Failed to compile" in r["stdout"] else
                                                f"no fixed file (exit {r['returncode']})")
        return dict(rec, outcome="ERROR", reason=why)


def _last_contract(text: str) -> str | None:
    names = re.findall(r"^\s*contract\s+([A-Za-z_]\w*)", text, re.M)
    return names[-1] if names else None


SGUARD_PLUS = ToolInfo(
    "sguard_plus", "repair", "https://github.com/gcf3711/sGuardPlus", "e23119347b47a9d1ad53cd23624a73b4abd2a39d "
    "(Zenodo 10.5281/zenodo.8249340)", "CC-BY-4.0 (Zenodo)", "one Solidity file (node index.js FILE)",
    "Python 3.8 with slither-analyzer 0.8.1, scikit-learn 1.0, xgboost 1.5.1, gensim 4.1.2; Node 16; solc-select",
    ["arithmetic", "reentrancy", "unchecked_low_level_calls"], "README (features: SWC-101/104/106/107/115, usage), "
    "requirements.txt, package.json, src/index.js, slither_func2vec/slither/printers/summary/sguard_plus.py",
    ["at run time sGuard+ loads its authors' pre-trained word2vec model from <tmp>/word2vec.model and downloads it from "
     "Google Drive when absent; the run container has no network, so the same file (sha256 3392febd...) is fetched "
     "once and mounted read-only there"])


class SGuardPlusAdapter(Adapter):
    """sGuard+ in the pinned Docker image built from ``bench/phase6/docker/sguardplus/Dockerfile`` (network disabled
    at run time). The documented entry point ``node index.js FILE`` writes ``FILE.fixed.sol``. The authors'
    word2vec model (``WordVectorizer._load_trained_model``: Google Drive id ``MODEL_DRIVE_ID``, cached at
    ``<tmp>/word2vec.model``) is mounted read-only from ``$patchwarden_P6_TOOLS/sguardplus/word2vec.model``."""

    IMAGE = "patchwarden/sguardplus:e2311934"
    SOLC = ("0.4.25", "0.4.26")  # installed in the image
    MODEL_DRIVE_ID = "1P1VrXIMx5Iglm0ek4qcnGuMicxcALaa-"
    MODEL_SHA256 = "3392febd4ba08c993c16631996147156d2104aa62961c83985e4b17e80987c0c"

    def __init__(self):
        self.info = SGUARD_PLUS

    @staticmethod
    def model_path() -> Path:
        return _ext("sguardplus") / "word2vec.model"

    def availability(self) -> dict:
        if not (shutil.which("docker") and _docker_image(self.IMAGE)):
            return {"status": NOT_EXECUTED, "image": self.IMAGE, "reason": f"the Docker image {self.IMAGE} is not "
                                                                           "built (bench/phase6/docker/sguardplus/Dockerfile)"}
        m = self.model_path()
        if not m.is_file():
            return {"status": NOT_EXECUTED, "image": self.IMAGE, "reason": f"the authors' word2vec model is missing at {m} "
                                                                           f"(Google Drive id {self.MODEL_DRIVE_ID})"}
        h = hashlib.sha256(m.read_bytes()).hexdigest()
        if h != self.MODEL_SHA256:
            return {"status": NOT_EXECUTED, "image": self.IMAGE, "reason": f"{m} has sha256 {h}, expected "
                                                                           f"{self.MODEL_SHA256}"}
        return {"status": EXECUTED, "image": self.IMAGE, "model_sha256": h, "reason": None}

    def repair(self, inputs: dict, info: dict | None, root: Path, work: Path, budget_s: float) -> dict:
        work.mkdir(parents=True, exist_ok=True)
        entry = _copy_sources(inputs, root, work)
        ver = inputs["compiler"]["version"]
        rec = {"schema": RUN_SCHEMA, "tool": "sguard_plus", "kind": "repair", "case_id": inputs["case_id"],
               "status": EXECUTED, "inputs_used": ["source", "compiler version"]}
        if ver not in self.SOLC:
            return dict(rec, outcome="UNSUPPORTED", reason=f"solc {ver} is not installed in the image {self.SOLC}")
        limits = os.environ.get("patchwarden_DOCKER_RESOURCE_ARGS", "").split()  # comparable CPU/memory limits (6.1)
        r = run_cmd(["docker", "run", "--rm", "--network", "none", *limits, "-v", f"{entry.parent}:/w",
                     "-v", f"{self.model_path()}:/tmp/word2vec.model:ro", self.IMAGE, "sh", "-c",
                     f"solc-select use {ver} >/dev/null && cd /opt/sguardplus/src && node index.js /w/{entry.name}"],
                    cwd=work, timeout=budget_s)
        fixed = entry.parent / f"{entry.name}.fixed.sol"
        report = entry.parent / f"{entry.name}_vul_report.json"
        rec.update(process={**{k: r[k] for k in ("returncode", "timed_out", "wall_s", "cpu_s", "max_rss_kb_children")},
                            "resource_scope": "wall_s is the container run; cpu_s and max_rss measure the docker CLI "
                                              "client only (the container's CPU and memory are not captured)"},
                   stdout_tail=r["stdout"][-400:], stderr_tail=r["stderr"][-400:],
                   tool_report=(report.read_text()[:20000] if report.is_file() else None))
        if fixed.is_file():
            text = fixed.read_text()
            same = text.strip() == entry.read_text().strip()
            return dict(rec, outcome="NO_CHANGE" if same else "PATCHED", patched_text=text)
        if "Failed to detect vulnerabilities" in r["stdout"]:
            return dict(rec, outcome="ERROR", reason="sGuard+ could not analyse the contract (its Slither step failed)")
        return dict(rec, outcome="ERROR" if r["returncode"] not in (0,) else "NO_PATCH",
                    reason="timeout" if r["timed_out"] else f"no fixed file (exit {r['returncode']})")


SMARTFIX = ToolInfo(
    "smartfix", "repair", "https://github.com/kupl/SmartFix-Artifact", "5c891ff147242036e8a9d5cb48fc673065668e59",
    "see repository", "one Solidity file (./main.native -input FILE -mode repair -outdir DIR)",
    "Docker image built from the artifact Dockerfile (ocaml/opam ubuntu-20.04, Z3 4.11.2 compiled from source, "
    "many solc versions); authors recommend 64 cores / 64 GB", ["arithmetic", "reentrancy", "access_control"],
    "README, REQUIREMENTS.md, INSTALL.md, Dockerfile")
DEFINERY = ToolInfo(
    "definery", "repair", "https://github.com/palinatolmach/DeFinery", "4839baf74ed18945f5fc5002fda5d3bc0e64e3c4 "
    "(Docker image definerysc/definery)", "see repository",
    "a contract with a user-defined correctness property and a violating trace, plus an author-written 'User' "
    "driver contract", "Docker; Python 3.7, Node 14", ["accounting", "access_control"],
    "README (quick start limited to its 9 evaluation contracts), start.sh, contracts/eval")
CONTRACTTINKER = ToolInfo(
    "contracttinker", "repair", "https://github.com/CheWang09/LLM4SMAPR", "0a99f5385501db138fbcd985c4a45c7bb6ac584f",
    "see repository", "a project, an audit report and the vulnerability name (patch_generate.py)",
    "OpenAI API (gpt-3.5-turbo / gpt-4, openai 1.25.0), Slither 0.10.3, solc 0.8.0",
    ["access_control", "arithmetic", "accounting", "state_transition"], "README, ContractTinker/LLM_Interfaces.py")
ACFIX = ToolInfo(
    "acfix", "repair", "(no public implementation found)", "-", "-", "a contract with an access-control vulnerability",
    "GPT-4 (paper); mined RBAC taxonomy", ["access_control"],
    "paper arXiv 2403.06838 / TSE 2025; searches for a code or artifact release found none")


class OllamaRepairAdapter(Adapter):
    """The user-selected Ollama SLM through the existing repair loop. ``arm``: ``direct`` (no fault localization,
    no feedback), ``compiler_tests`` (no patchwarden localization; compiler/test feedback only), or one of the patchwarden
    localization modes ``none`` / ``static`` / ``counterexample`` / ``combined`` (full verifier feedback)."""

    ARMS = ARM_POLICIES  # one definition, shared with the Part B driver

    def __init__(self, arm: str, model: str | None, base_url: str | None = None):
        self.arm, self.model, self.base_url = arm, model, base_url
        loc, fb, acc = self.ARMS[arm]
        self.info = ToolInfo(
            f"ollama_{arm}" if arm in ("direct", "compiler_tests") else f"patchwarden_{arm}", "repair", "local Ollama server",
            f"model {model or '(none selected)'}", "-", "the repair task (authorized vulnerability information)",
            "an Ollama server with the researcher-selected model installed (never pulled or substituted)",
            ["access_control", "arithmetic", "accounting", "multi_transaction", "state_transition"],
            "patchwarden.repair (Phase 4/4.1 loop and model selection)",
            [f"localization={loc}, feedback={fb}, acceptance={acc}"])

    def availability(self) -> dict:
        from patchwarden.repair.llm.settings import load_settings

        s = load_settings(None)
        if self.base_url:
            s.base_url = self.base_url
        chk = s.client().check()
        if not self.model:
            return {"status": NOT_EXECUTED, "server_check": chk,
                    "reason": "no model selected: the researcher must name an installed model (--model)"}
        if not chk.get("reachable"):
            return {"status": NOT_EXECUTED, "server_check": chk,
                    "reason": f"the Ollama server is not reachable at {s.base_url}"}
        return {"status": EXECUTED, "server_check": chk, "reason": None}

    def repair(self, inputs: dict, info: dict | None, root: Path, work: Path, budget_s: float, *, task=None,
               cfg=None, manifest=None, budget=None, seed: int = 0) -> dict:
        """One arm of the researcher-selected SLM on one repair task (:func:`patchwarden.bench.phase6.slm.run_arm`).
        ``work`` keeps the loop's complete record (every prompt and raw response). The submitted candidate is
        returned as ``patched_text``; the caller verifies it like every other tool's patch."""
        from patchwarden.bench.phase6 import slm
        from patchwarden.repair.loop import RepairBudget

        rec = {"schema": RUN_SCHEMA, "tool": self.info.name, "kind": "repair", "case_id": inputs["case_id"],
               "status": EXECUTED, "inputs_used": ["the repair task: source and requirement, plus the arm's fault "
                                                   "localization and feedback"]}
        if task is None:
            return dict(rec, outcome="UNSUPPORTED", reason="no repair task for this case: the SLM loop needs a "
                                                           "requirement to prompt with and to check against")
        gen, sel = slm.generator(self.model, base_url=self.base_url, seed=seed)
        budget = budget or RepairBudget(max_attempts=3, inference_s=budget_s, total_s=2 * budget_s,
                                        validation_s=2 * budget_s)
        row = slm.run_arm(cfg, task, gen, sel, self.info.name, work, budget, manifest, final_verify=False)
        text = row.pop("patched_text")
        outcome = "PATCHED" if text else ("ERROR" if row.get("final_status") == "error" else "NO_PATCH")
        return dict(rec, outcome=outcome, patched_text=text, model=sel.as_dict(), budget=budget.as_dict(), slm=row,
                    process={"wall_s": None, "note": "see slm.repair_result (loop wall time and model usage)"})


def registry(model: str | None = None) -> dict[str, Adapter]:
    sf_img = shutil.which("docker") and _docker_image("smartfix")
    return {
        "patchwarden": patchwardenDetector(), "slither": SlitherAdapter(), "ityfuzz": ItyFuzzAdapter(),
        "ityfuzz_all": ItyFuzzAdapter(detectors="all"),
        "symgpt": SymGPTAdapter(),
        "smartinv": _Unavailable(SMARTINV, SMARTINV.documented_requirements),
        "propertygpt": _Unavailable(PROPERTYGPT, PROPERTYGPT.documented_requirements),
        "sguard": SGuardAdapter(),
        "sguard_plus": SGuardPlusAdapter(),
        "smartfix": _Unavailable(SMARTFIX, "the SmartFix Docker image is not built: it compiles Z3 from source and "
                                           "installs ~50 solc versions, beyond this session's disk allowance"
                                 if not sf_img else "image present; adapter not enabled"),
        "definery": _Unavailable(DEFINERY, "needs an author-written correctness property, violating trace and driver "
                                           "contract per task; none exist for the benchmark tasks"),
        "contracttinker": _Unavailable(CONTRACTTINKER, "needs the OpenAI API (no key is configured; a cloud LLM is "
                                                       "outside this study's local-SLM setting)"
                                       if not _key("OPENAI_API_KEY") else "OPENAI_API_KEY present but the adapter is "
                                                                          "not enabled"),
        "acfix": _Unavailable(ACFIX, "no public implementation was found"),
        **{f"ollama_{a}": OllamaRepairAdapter(a, model) for a in ("direct", "compiler_tests")},
        **{f"patchwarden_{a}": OllamaRepairAdapter(a, model) for a in ("none", "static", "counterexample", "combined")},
    }


def _docker_image(name: str) -> bool:
    try:
        return subprocess.run(["docker", "image", "inspect", name], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def tool_table(model: str | None = None) -> list[dict]:
    """Every adapter's documented facts and its availability in this environment."""
    out = []
    for name, a in registry(model).items():
        av = a.availability()
        out.append({**asdict(a.info), "key": name, "availability": {k: v for k, v in av.items()
                                                                     if k != "server_check"}})
    return out
