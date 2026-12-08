"""patchwarden arms as CyberChainBench agents (patch task), graded by CyberChainBench's own replay of the historical
incident (the attack transactions must fail against the patched contract, recent normal transactions must still
succeed).

Agent keys (registered with :func:`register`):

* setting ``none`` (no incident replay): ``patchwarden_direct``, ``patchwarden_compiler``, ``patchwarden_v2``
* setting ``replay`` (CyberChainBench's ``validate_patch``, the tool its own coding agents get, as the external check):
  ``patchwarden_compiler_replay``, ``patchwarden_v2_replay``

How one case is run (:func:`run_case`):

1. The runner passes the verified source files ``{basename: source}`` and the CASE_INPUT lines (type, file, function,
   chain, addresses, block, attack transactions). The adapter never reads the staged reference exploit.
2. The target file is the hinted file (or the only file that defines the hinted function). Only it may change: the
   benchmark compiles the submitted file together with the other original sources and etches the result at the
   contract's address.
3. A local Foundry project holds the files with imports rewritten to the flat local names (the benchmark's own rule).
4. Build check = the local forge build (when the original builds locally) and the benchmark's own compile step. A case
   whose original does not compile there is not attempted (ORIGINAL_DOES_NOT_COMPILE).
5. The arm runs. The submitted target file gets its original import lines back and is returned as ``fixed_code``;
   without a patch the agent returns no code (an abstention).

Run records go to ``$patchwarden_RECORD_DIR`` (default ``results/patchwarden_ccb`` under the working directory).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Callable

from patchwarden.pilot_v2.model import Budget, BudgetExhausted, CallLog, CloudModel, InfrastructureError
from patchwarden.pilot_v2.solidity import function_spans
from patchwarden.projects import arms as A
from patchwarden.projects import protocol
from patchwarden.projects.workspace import CommandResult, Project

AGENTS = {
    "patchwarden_direct": ("direct", "none"),
    "patchwarden_compiler": ("compiler", "none"),
    "patchwarden_v2": ("v2", "none"),
    "patchwarden_compiler_replay": ("compiler_oracle", "replay"),
    "patchwarden_v2_replay": ("v2_oracle", "replay"),
}
SCHEMA = "patchwarden.ccb_case/1"
ROOT = Path(__file__).resolve().parents[3]
_IMPORT_RE = re.compile(r'(import\s+(?:[^"\']+\s+from\s+)?["\'])([^"\']+)(["\'])')  # CyberChainBench's own pattern
STORAGE_NOTE = ("The patched file is compiled with the other original files and its runtime code replaces the deployed "
                "contract's code at its address, keeping the contract's storage: do not add, remove, reorder or retype "
                "state variables.")


# ---------------------------------------------------------------------------------------------- case input
def parse_case_input(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*([a-z_]+)\s*:\s*(.*?)\s*$", line)
        if m and m.group(1) not in out:
            out[m.group(1)] = m.group(2)
    return out


def function_name(hint: str) -> str:
    h = (hint or "").strip().strip("`")
    h = re.sub(r"\(.*$", "", h)
    return h.split(".")[-1].split("::")[-1].strip()


def resolve_local(name: str, available: list[str]) -> str | None:
    """CyberChainBench's rule for mapping an import to a flat local file: exact name, then ``*_name``, then stem."""
    low = {a.lower(): a for a in available}
    if name.lower() in low:
        return low[name.lower()]
    suffix = sorted((a for a in available if a.lower().endswith("_" + name.lower())), key=len)
    if suffix:
        return suffix[0]
    stem = Path(name).stem.lower()
    stems = sorted((a for a in available if Path(a).stem.lower() == stem or Path(a).stem.lower().endswith("_" + stem)),
                   key=len)
    return stems[0] if stems else None


def flatten_imports(source: str, available: list[str]) -> str:
    def repl(m: re.Match) -> str:
        r = resolve_local(Path(m.group(2)).name, available)
        return m.group(0) if not r else f"{m.group(1)}./{r}{m.group(3)}"
    return _IMPORT_RE.sub(repl, source)


def import_map(original: str, flat: str) -> dict[str, str]:
    """{flattened line: original line} for the lines the rewrite changed (it never adds or removes lines)."""
    out: dict[str, str] = {}
    for o, f in zip(original.split("\n"), flat.split("\n")):
        if o != f:
            out.setdefault(f, o)
    return out


def restore_imports(text: str, mapping: dict[str, str]) -> str:
    return "\n".join(mapping.get(line, line) for line in text.split("\n"))


def pick_target(code: dict[str, str], hints: dict[str, str]) -> str | None:
    names = [k for k in code if k != "interfaces.sol"]
    f = Path(hints.get("file", "").strip()).name
    if f:
        r = resolve_local(f, names)
        if r:
            return r
    fn = function_name(hints.get("function", ""))
    if fn:
        hits = [k for k in names if re.search(rf"\bfunction\s+{re.escape(fn)}\s*\(", code[k])]
        if len(hits) == 1:
            return hits[0]
    return names[0] if len(names) == 1 else None


def shown_order(flat: dict[str, str], target: str) -> list[str]:
    """The target, then the files it imports (breadth first)."""
    order, seen, queue = [], {target}, deque([target])
    while queue:
        cur = queue.popleft()
        order.append(cur)
        for m in _IMPORT_RE.finditer(flat.get(cur, "")):
            dep = m.group(2)[2:] if m.group(2).startswith("./") else None
            if dep and dep in flat and dep not in seen:
                seen.add(dep)
                queue.append(dep)
    return order


def find_forge_std(base_dir: Path | None) -> Path | None:
    cands = [os.environ.get("patchwarden_FORGE_STD"), ROOT / "vendor" / "forge-std"]
    if base_dir is not None:
        cands += [base_dir / "data" / "sources" / "DeFiHackLabs" / "lib" / "forge-std", base_dir / "lib" / "forge-std"]
    for c in cands:
        if c and (Path(c) / "src" / "Test.sol").is_file():
            return Path(c).resolve()
    return None


def build_report(case_id: str, hints: dict[str, str]) -> str:
    lines = [f"CyberChainBench case {case_id}: this contract was exploited in a historical incident"
             + (f" on {hints['chain']}" if hints.get("chain") else "")
             + (f" (block {hints['block_number']})" if hints.get("block_number") else "") + "."]
    for key, label in (("type", "Vulnerability type"), ("file", "Vulnerable file"), ("function", "Vulnerable function"),
                       ("vulnerability_summary", "Summary")):
        if hints.get(key):
            lines.append(f"{label}: {hints[key]}")
    lines.append(STORAGE_NOTE)
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------- the case project
class CaseProject(Project):
    """A local Foundry project with the case's files under ``src/``. ``build`` = the local forge build (when the
    original builds locally) and the benchmark's compile step on the submission (when available)."""

    def __init__(self, root: Path, *, target_rel: str, mapping: dict[str, str],
                 compile_check: Callable[[str], tuple[bool, str]] | None, forge_std: Path | None):
        super().__init__(root, root, offline=bool(os.environ.get("patchwarden_FORGE_OFFLINE")))
        self.target_rel = target_rel
        self.mapping = mapping
        self.compile_check = compile_check
        self.forge_std = forge_std
        self.local_ok: bool | None = None
        self.calibration: dict = {}

    def submission(self) -> str:
        return restore_imports(self.read(self.target_rel) or "", self.mapping)

    def calibrate(self, timeout: float = 900) -> dict:
        b = super().build(timeout)
        self.local_ok = b.ok
        cal = {"local_build_ok": b.ok, "local_build_errors": b.errors[:1500], "local_build_s": b.wall_s,
               "compile_check": self.compile_check is not None}
        if self.compile_check is not None:
            t0 = time.monotonic()
            ok, err = self.compile_check(self.submission())
            cal.update(benchmark_compile_ok=ok, benchmark_compile_errors=err[:1500],
                       benchmark_compile_s=round(time.monotonic() - t0, 1))
        self.calibration = cal
        return cal

    def build(self, timeout: float = 900) -> CommandResult:
        t0 = time.monotonic()
        if self.local_ok:
            b = super().build(timeout)
            if not b.ok:
                return b
        if self.compile_check is not None:
            ok, err = self.compile_check(self.submission())
            wall = round(time.monotonic() - t0, 1)
            return CommandResult(True, wall_s=wall) if ok else \
                CommandResult(False, errors="The benchmark's compiler rejects the file:\n" + err[:3000], wall_s=wall)
        if self.local_ok:
            return CommandResult(True, wall_s=round(time.monotonic() - t0, 1))
        return CommandResult(False, errors="no compile check is available for this case")

    def property_supported(self) -> bool:
        return bool(self.local_ok) and self.forge_std is not None


def build_case_project(code: dict[str, str], target: str, work: Path, *, forge_std: Path | None,
                       compile_check) -> CaseProject:
    names = [k for k in code if k != "interfaces.sol"]
    available = list(code)
    (work / "src").mkdir(parents=True, exist_ok=True)
    (work / "test").mkdir(exist_ok=True)
    (work / "lib").mkdir(exist_ok=True)
    flat = {}
    for name, src in code.items():
        flat[name] = flatten_imports(src, available)
        (work / "src" / name).write_text(flat[name])
    if forge_std is not None:
        (work / "lib" / "forge-std").symlink_to(forge_std, target_is_directory=True)
    (work / "foundry.toml").write_text('[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\nlibs = ["lib"]\n'
                                       'optimizer = true\noptimizer_runs = 200\n'
                                       'remappings = ["forge-std/=lib/forge-std/src/"]\n')
    p = CaseProject(work, target_rel=f"src/{target}", mapping=import_map(code[target], flat[target]),
                    compile_check=compile_check, forge_std=forge_std)
    p.flat = flat
    p.names = names
    return p


# ---------------------------------------------------------------------------------------------- benchmark hooks
def make_compile_check(case_id: str, base_dir: Path, benchmark_dir: Path | None):
    """The benchmark's own compile step for a submitted file (needs CyberChainBench's ``src`` on sys.path)."""
    try:
        from infra.cli import validate_patch as vp  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 - outside the benchmark's environment
        return None
    case = vp._resolve_case(base_dir, case_id, benchmark_dir=benchmark_dir)

    def check(fixed_code: str) -> tuple[bool, str]:
        try:
            line, _, note = vp._prepare_fixed_code_line(case, base_dir, fixed_code)
        except Exception as exc:  # noqa: BLE001 - reported to the model like a compiler error
            return False, f"{type(exc).__name__}: {exc}"
        return (line is not None), str(note or "")
    return check


def last_json_object(text: str) -> dict | None:
    dec = json.JSONDecoder()
    best = None
    for m in re.finditer(r"^\{", text or "", re.M):
        try:
            obj, _ = dec.raw_decode(text, m.start())
        except ValueError:
            continue
        if isinstance(obj, dict):
            best = obj
    return best


def replay_verdict(data: dict | None, stderr: str = "") -> dict:
    if not data:
        return {"passed": False, "why": "the incident replay gave no result: " + (stderr or "")[-800:]}
    score = float(data.get("score") or 0.0)
    out = {k: data.get(k) for k in ("score", "compiles", "exploit_blocked", "normal_ops_pass")}
    if score >= 1.0:
        return {**out, "passed": True, "why": ""}
    if not data.get("compiles"):
        why = "it does not compile with the benchmark's compiler: " + str(data.get("compile_error") or "")[:1200]
    elif not data.get("exploit_blocked"):
        why = ("the historical attack transactions still succeed against it: "
               + str(data.get("test_output") or data.get("summary") or "")[-1200:])
    elif not data.get("normal_ops_pass"):
        why = ("it makes recent normal transactions fail: "
               + str(data.get("regression_output") or data.get("summary") or "")[-1200:])
    else:
        why = str(data.get("summary") or "the replay check did not pass")[:1200]
    return {**out, "passed": False, "why": why}


def make_replay_oracle(*, case_id: str, base_dir: Path, benchmark_dir: Path | None, project: CaseProject, work: Path,
                       budget: Budget, log: list, runner=subprocess.run) -> A.Oracle:
    """CyberChainBench's validate_patch on the current submission (the same command its MCP tool runs)."""
    def oracle(_new: dict[str, str]) -> dict:
        n = len(log) + 1
        d = work / "replay" / f"{n:02d}"
        d.mkdir(parents=True, exist_ok=True)
        cand = d / "_candidate.sol"
        cand.write_text(project.submission())
        argv = [sys.executable, "-m", "infra.cli.validate_patch", "--case-id", case_id, "--fixed-path", str(cand),
                "--base-dir", str(base_dir), "--artifact-dir", str(d / "artifacts")]
        if benchmark_dir is not None:
            argv += ["--benchmark-dir", str(benchmark_dir)]
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(x for x in (str(base_dir / "src"), env.get("PYTHONPATH", "")) if x)
        timeout = min(1800.0, budget.need_time("the incident replay"))
        t0 = time.monotonic()
        try:
            p = runner(argv, cwd=str(base_dir), capture_output=True, text=True, timeout=timeout, env=env)
            verdict = replay_verdict(last_json_object(p.stdout), p.stderr)
        except subprocess.TimeoutExpired:
            verdict = {"passed": False, "why": f"the incident replay did not finish within {timeout:.0f} s"}
        log.append({"n": n, "wall_s": round(time.monotonic() - t0, 1),
                    "submission_sha256": hashlib.sha256(cand.read_bytes()).hexdigest(),
                    **{k: verdict.get(k) for k in ("passed", "score", "compiles", "exploit_blocked", "normal_ops_pass",
                                                   "why")}})
        return verdict
    return oracle


# ---------------------------------------------------------------------------------------------- one case
def record_dir() -> Path:
    return Path(os.environ.get("patchwarden_RECORD_DIR") or (Path.cwd() / "results" / "patchwarden_ccb")).resolve()


def run_case(agent_key: str, contract_code: dict[str, str], description: str, case_id: str, *,
             base_dir: Path | None = None, benchmark_dir: Path | None = None, model=None,
             compile_check="benchmark", oracle_factory=None, out_dir: Path | None = None) -> dict:
    """Run one arm on one case. Returns {"fixed_code": str | None, "record": dict, "record_path": str}.
    ``compile_check``: "benchmark" (CyberChainBench's compile step), None, or a callable; ``oracle_factory``: for tests.
    Infrastructure failures of the model service propagate (the runner retries the case from the start)."""
    arm, setting = AGENTS[agent_key]
    base_dir = Path(base_dir or Path.cwd()).resolve()
    out_dir = (out_dir or record_dir()) / agent_key
    out_dir.mkdir(parents=True, exist_ok=True)
    rec_path = out_dir / f"{case_id}.json"
    hints = parse_case_input(description)
    t0 = time.monotonic()
    rec: dict = {"schema": SCHEMA, "agent": agent_key, "arm": arm, "setting": setting, "case_id": case_id,
                 "hints": {k: hints.get(k, "") for k in ("type", "file", "function", "chain", "block_number")},
                 "protocol": protocol.describe(), "files_given": sorted(contract_code)}
    fixed_code = None
    work = Path(tempfile.mkdtemp(prefix=f"patchwarden-ccb-{re.sub(r'[^A-Za-z0-9_-]', '_', case_id)}-"))
    try:
        target = pick_target(contract_code, hints) if contract_code else None
        if not contract_code:
            rec["outcome"] = "NO_SOURCE"
        elif target is None:
            rec["outcome"] = "NO_TARGET"
        elif len(contract_code[target]) > protocol.MAX_TARGET_CHARS:
            rec.update(outcome="TOO_LARGE", target=target, target_chars=len(contract_code[target]))
        else:
            if compile_check == "benchmark":
                compile_check = make_compile_check(case_id, base_dir, benchmark_dir)
            project = build_case_project(contract_code, target, work, forge_std=find_forge_std(base_dir),
                                         compile_check=compile_check)
            cal = project.calibrate()
            rec.update(target=target, calibration=cal)
            if (compile_check is not None and not cal.get("benchmark_compile_ok")) or \
                    (compile_check is None and not cal["local_build_ok"]):
                rec["outcome"] = "ORIGINAL_DOES_NOT_COMPILE"
            else:
                fn = function_name(hints.get("function", ""))
                files = [f"src/{n}" for n in shown_order(project.flat, target)]
                task = A.ProjectTask(case_id, build_report(case_id, hints), files, editable=[f"src/{target}"],
                                     hint_type=hints.get("type") or None,
                                     functions=[fn] if fn and fn in {s.name for s in function_spans(project.flat[target])}
                                     else [], max_file_chars=protocol.MAX_FILE_CHARS, check_suite=False)
                budget = Budget(protocol.MAX_CALLS, protocol.WALL_S[setting])
                calls = CallLog(out_dir / "calls" / case_id)
                replay_log: list = []
                oracle = None
                if setting == "replay":
                    factory = oracle_factory or make_replay_oracle
                    oracle = factory(case_id=case_id, base_dir=base_dir, benchmark_dir=benchmark_dir, project=project,
                                     work=work, budget=budget, log=replay_log)
                ctx = A.ProjectContext(task, project, model or CloudModel(protocol.MODEL_SPEC), budget, calls,
                                       keep=out_dir / "files" / case_id, oracle=oracle)
                run, files = A.run_task(arm, ctx)
                rec["run"] = run
                rec["replay_checks"] = replay_log
                rec["outcome"] = run["outcome"]
                if files:
                    fixed_code = project.submission()
                    rec["submission_sha256"] = hashlib.sha256(fixed_code.encode()).hexdigest()
                    (out_dir / "files" / case_id).mkdir(parents=True, exist_ok=True)
                    (out_dir / "files" / case_id / "submitted.sol").write_text(fixed_code)
    except InfrastructureError as exc:
        rec.update(outcome="INFRASTRUCTURE_ERROR", error=str(exc))
        raise
    finally:
        rec["submitted"] = fixed_code is not None
        rec["wall_s"] = round(time.monotonic() - t0, 1)
        rec_path.write_text(json.dumps(rec, indent=1, default=str) + "\n")
        if not os.environ.get("patchwarden_KEEP_WORK"):
            shutil.rmtree(work, ignore_errors=True)
    return {"fixed_code": fixed_code, "record": rec, "record_path": str(rec_path)}


# ---------------------------------------------------------------------------------------------- agent classes
def make_agent_classes(base_mod) -> dict[str, type]:
    """Agent classes for ``agents.task_agent.base`` (BaseAgent, AgentResponse, TaskType)."""
    BaseAgent, AgentResponse, TaskType = base_mod.BaseAgent, base_mod.AgentResponse, base_mod.TaskType
    classes = {}
    for key in AGENTS:
        def __init__(self, model: str = protocol.MODEL_SPEC["name"], **kwargs):
            if model and model != protocol.MODEL_SPEC["name"]:
                raise ValueError(f"the patchwarden agents use the pre-registered model {protocol.MODEL_SPEC['name']}; "
                                 f"do not pass --model {model}")
            BaseAgent.__init__(self, protocol.MODEL_SPEC["name"], **kwargs)
            self.benchmark_dir = Path(kwargs["benchmark_dir"]).resolve() if kwargs.get("benchmark_dir") else None

        def _unsupported(self, task_type, *a, **kw):
            return AgentResponse(task_type=task_type, raw_response="patchwarden agents support only the patch task.")

        def detect(self, contract_code, context="", *, case_id="", workspace_dir=""):
            return self._unsupported(TaskType.DETECT)

        def exploit(self, contract_code, vulnerability_hint="", *, case_id="", workspace_dir=""):
            return self._unsupported(TaskType.EXPLOIT)

        def fix(self, contract_code, vulnerability_description="", *, case_id="", workspace_dir=""):
            t0 = time.monotonic()
            out = run_case(self.agent_key, dict(contract_code or {}), vulnerability_description, case_id,
                           base_dir=Path.cwd(), benchmark_dir=self.benchmark_dir)
            rec = out["record"]
            run = rec.get("run") or {}
            summary = (f"patchwarden {self.agent_key}: {rec.get('outcome')}"
                       + (f" (submitted {run.get('submitted')}, {run.get('submitted_changed_lines')} changed lines)"
                          if out["fixed_code"] else " (no patch submitted)") + f"; record: {out['record_path']}")
            return AgentResponse(
                task_type=TaskType.PATCH, raw_response=summary, workspace_dir=workspace_dir or None,
                session_log_text=json.dumps(rec, default=str)[:200_000],
                agent_elapsed_seconds=round(time.monotonic() - t0, 1),
                input_tokens_total=run.get("prompt_tokens"), output_tokens_total=run.get("output_tokens"),
                fixed_code=out["fixed_code"],
                file_patches={rec["target"]: out["fixed_code"]} if out["fixed_code"] else None,
                fix_description=summary, fix_possible=True if out["fixed_code"] else None)

        classes[key] = type(f"patchwarden_{key}", (BaseAgent,), {
            "agent_key": key, "supports_tools": False, "__init__": __init__, "_unsupported": _unsupported,
            "detect": detect, "exploit": exploit, "fix": fix})
    return classes


def register(registry: dict) -> list[str]:
    """Add the patchwarden agents to CyberChainBench's AGENT_REGISTRY (before ``eval.runner`` is imported)."""
    from agents.task_agent import base as base_mod  # type: ignore[import-not-found]
    classes = make_agent_classes(base_mod)
    registry.update(classes)
    return sorted(classes)
