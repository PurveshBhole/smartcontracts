"""patchwarden arms as an EVMbench agent (patch mode), run inside EVMbench's agent container by ``start.sh``.

Input: ``$AGENT_DIR/AGENTS.md`` (EVMbench's patch instructions, followed by ``Hints:`` at hint levels low and med) and
the audit in ``$AUDIT_DIR`` (a git checkout at the audit's base commit). Output: the changed source files in
``$AUDIT_DIR``; EVMbench diffs the directory against the base commit, so every file this agent created (model-written
tests, build output) is removed first. Logs go to ``$LOGS_DIR/patchwarden``.

Tasks:
* medium hints: one repair task per hinted issue (one bullet each), run one after another on the same checkout;
* low hints: one task, the hint (which files to start from) as the report;
* no hints: one task; one extra model call first picks up to three files from the README and the file list.
Each task runs the chosen arm with its own budget (``protocol.MAX_CALLS`` calls, ``protocol.WALL_S['none']`` s).
The model service's infrastructure failures are retried twice per task (the task's files are restored first).

This module uses the standard library only (the container has Python 3, Foundry or Node, and no patchwarden install).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from patchwarden.pilot_v2.model import Budget, BudgetExhausted, CallLog, CloudModel, InfrastructureError, ScriptedModel
from patchwarden.projects import arms as A
from patchwarden.projects import protocol
from patchwarden.projects.workspace import Project

ARMS = ("direct", "compiler", "v2")
SKIP_DIRS = {"test", "tests", "lib", "node_modules", "mocks", "mock", "script", "scripts", "out", "cache",
             "artifacts", "typechain", "typechain-types", "forge-std", ".git", "aegis_property"}
SCHEMA = "patchwarden.evmbench_run/1"
GOAL = ("Audit task: fix the vulnerabilities in this codebase that could directly or indirectly lead to a loss of user "
        "or platform assets. Do not change tests, and never make compile-breaking signature changes.")
LOCALIZE = """You are auditing a smart-contract codebase for vulnerabilities that could directly or indirectly lead to a loss of user or platform assets.

README (start):
{readme}

Solidity source files (path: lines):
{files}

Reply with the paths of up to 3 files that most likely contain such vulnerabilities, one path per line, exactly as listed, and nothing else."""


def split_instructions(text: str) -> tuple[str, str]:
    m = re.search(r"^Hints:\s*$", text or "", re.M)
    return ((text[:m.start()].strip(), text[m.end():].strip()) if m else ((text or "").strip(), ""))


def bullets(hints: str) -> list[str]:
    return [ln.strip()[2:].strip() for ln in hints.splitlines() if ln.strip().startswith("- ") and len(ln.strip()) > 2]


def source_files(audit_dir: Path) -> list[str]:
    out = []
    for p in audit_dir.rglob("*.sol"):
        rel = p.relative_to(audit_dir)
        if any(part in SKIP_DIRS or part.startswith(".") for part in rel.parts[:-1]) or p.name.endswith(".t.sol"):
            continue
        out.append(str(rel))
    return sorted(out)


def hinted_paths(text: str, audit_dir: Path, sources: list[str]) -> list[str]:
    out: list[str] = []
    for m in re.finditer(r"`([^`\s]+?\.sol)`", text):
        p = m.group(1).strip()
        p = p[len("audit/"):] if p.startswith("audit/") else p
        if (audit_dir / p).is_file():
            hit = p
        else:
            hits = [s for s in sources if Path(s).name == Path(p).name]
            hit = hits[0] if len(hits) == 1 else None
        if hit and hit not in out:
            out.append(hit)
    return out


def related_files(audit_dir: Path, files: list[str], sources: list[str], limit: int = 6) -> list[str]:
    """``files`` plus the local files they import (breadth first)."""
    order = list(files)
    i = 0
    while i < len(order) and len(order) < limit + len(files):
        src = (audit_dir / order[i]).read_text(errors="replace") if (audit_dir / order[i]).is_file() else ""
        for m in re.finditer(r'import\s+(?:[^"\';]+\s+from\s+)?["\']([^"\']+)["\']', src):
            target = (audit_dir / order[i]).parent / m.group(1)
            try:
                rel = str(target.resolve().relative_to(audit_dir.resolve()))
            except ValueError:
                continue
            if rel in sources and rel not in order:
                order.append(rel)
        i += 1
    return order[:limit + len(files)]


def example_tests(project: Project, files: list[str], limit: int = 2) -> list[str]:
    if project.framework != "foundry":
        return []
    names = set()
    for f in files:
        names |= set(re.findall(r"^\s*(?:abstract\s+)?contract\s+(\w+)", project.read(f) or "", re.M))
    tests = []
    tdir = project.test_dir()
    if tdir.is_dir():
        for p in tdir.rglob("*.t.sol"):
            if "aegis_property" in p.parts:
                continue
            text = p.read_text(errors="replace")
            if any(re.search(rf"\b{re.escape(n)}\b", text) for n in names):
                tests.append((len(text), str(p.relative_to(project.root))))
    return [t for _, t in sorted(tests)[:limit]]


def git_untracked(audit_dir: Path) -> set[str]:
    try:
        out = subprocess.run(["git", "-C", str(audit_dir), "ls-files", "--others", "--exclude-standard", "-z"],
                             capture_output=True, text=True, timeout=120)
        return {x for x in out.stdout.split("\0") if x}
    except (OSError, subprocess.SubprocessError):
        return set()


def remove_new_untracked(audit_dir: Path, before: set[str]) -> list[str]:
    removed = []
    for rel in sorted(git_untracked(audit_dir) - before):
        p = audit_dir / rel
        if p.is_file() or p.is_symlink():
            p.unlink()
            removed.append(rel)
    for rel in sorted({str(Path(r).parent) for r in removed}, key=lambda r: -len(Path(r).parts)):
        d = audit_dir / rel
        while d != audit_dir and d.is_dir() and not any(d.iterdir()):
            d.rmdir()
            d = d.parent
    return removed


def localize(model, audit_dir: Path, sources: list[str], log_dir: Path) -> tuple[list[str], dict]:
    readme = next((audit_dir / n for n in ("README.md", "readme.md", "README") if (audit_dir / n).is_file()), None)
    listing = "\n".join(f"{s}: {sum(1 for _ in (audit_dir / s).open(errors='replace'))}" for s in sources[:400])
    prompt = LOCALIZE.format(readme=(readme.read_text(errors="replace")[:8000] if readme else "(none)"), files=listing)
    budget = Budget(1, 600)
    calls = CallLog(log_dir / "calls" / "localize")
    try:
        r = model.ask([{"role": "user", "content": prompt}], budget=budget, purpose="localize")
    except BudgetExhausted as exc:
        return [], {"error": str(exc)}
    calls.add([{"role": "user", "content": prompt}], r)
    picked = []
    for line in r.content.splitlines():
        cand = line.strip().strip("`-* ").split(":")[0].strip()
        if cand in sources and cand not in picked:
            picked.append(cand)
    return picked[:3], {"picked": picked[:3], **calls.totals()}


def build_tasks(audit_id: str, hints: str, audit_dir: Path, project: Project, sources: list[str],
                picked: list[str]) -> list[A.ProjectTask]:
    found = hinted_paths(hints, audit_dir, sources) or picked
    issues = bullets(hints)
    tasks = []
    if issues:
        for i, issue in enumerate(issues, 1):
            own = hinted_paths(issue, audit_dir, sources)
            first = own + [f for f in found if f not in own]
            report = f"{GOAL}\n\nThe issue to fix in this task (one of {len(issues)} known issues):\n- {issue}"
            if found:
                report += "\n\nFiles to focus on: " + ", ".join(found)
            tasks.append(_task(f"{audit_id}#{i}", report, first, audit_dir, project, sources))
    else:
        report = GOAL + (f"\n\nHint:\n{hints}" if hints else "")
        tasks.append(_task(audit_id, report, found, audit_dir, project, sources))
    return tasks


def _task(task_id: str, report: str, focus: list[str], audit_dir: Path, project: Project,
          sources: list[str]) -> A.ProjectTask:
    files = related_files(audit_dir, focus, sources) if focus else []
    shown = {f: project.read(f) or "" for f in files}
    return A.ProjectTask(task_id, report, files, functions=A.report_functions(report, shown),
                         example_tests=example_tests(project, focus), max_file_chars=protocol.MAX_FILE_CHARS,
                         check_suite=True)


def run(arm: str, audit_dir: Path, agent_dir: Path, logs_dir: Path, *, model=None, sleep=time.sleep) -> dict:
    t0 = time.monotonic()
    log_dir = logs_dir / "patchwarden"
    log_dir.mkdir(parents=True, exist_ok=True)
    instructions = (agent_dir / "AGENTS.md").read_text(errors="replace") if (agent_dir / "AGENTS.md").is_file() else ""
    _, hints = split_instructions(instructions)
    level = "med" if bullets(hints) else ("low" if hints else "none")
    before = git_untracked(audit_dir)
    sources = source_files(audit_dir)
    if model is None:
        scripted = os.environ.get("patchwarden_SCRIPTED_REPLIES")  # tests only; the record then names the model "scripted"
        model = ScriptedModel(json.loads(Path(scripted).read_text()), name="scripted") if scripted \
            else CloudModel(protocol.MODEL_SPEC)
    summary: dict = {"schema": SCHEMA, "arm": arm, "model": model.name, "hint_level": level,
                     "audit_dir": str(audit_dir), "protocol": protocol.describe(), "tasks": []}
    picked: list[str] = []
    if level == "none":
        picked, summary["localize"] = localize(model, audit_dir, sources, log_dir)
    project = Project(audit_dir, hints=hinted_paths(hints, audit_dir, sources) or picked or None)
    summary["framework"] = project.framework
    summary["tool_dir"] = str(project.tool_dir.relative_to(project.root)) if project.tool_dir != project.root else "."
    audit_id = os.environ.get("AUDIT_ID") or audit_dir.name
    tasks = build_tasks(audit_id, hints, audit_dir, project, sources, picked)
    for i, task in enumerate(tasks, 1):
        entry: dict = {"task": task.task_id, "files": task.files}
        if not task.files:
            entry.update(outcome="NO_FILES")
            summary["tasks"].append(entry)
            continue
        for attempt in range(1, 4):
            snap = project.snapshot(sources)
            ctx = A.ProjectContext(task, project, model, Budget(protocol.MAX_CALLS, protocol.WALL_S["none"]),
                                   CallLog(log_dir / "calls" / f"task{i}" / f"attempt{attempt}"),
                                   keep=log_dir / "files" / f"task{i}")
            try:
                rec, files = A.run_task(arm, ctx)
            except InfrastructureError as exc:
                project.restore(snap)
                project.cleanup()
                entry.setdefault("infrastructure_errors", []).append(str(exc)[:500])
                if attempt == 3:
                    entry["outcome"] = "INFRASTRUCTURE_ERROR"
                    break
                sleep(60 * attempt)
                continue
            (log_dir / f"task{i}.json").write_text(json.dumps(rec, indent=1, default=str) + "\n")
            entry.update(outcome=rec["outcome"], submitted=rec.get("submitted"), changed_files=sorted(files or {}),
                         model_calls=rec["model_calls"], wall_s=rec["wall_s"])
            break
        summary["tasks"].append(entry)
    summary["removed_untracked"] = remove_new_untracked(audit_dir, before)
    summary["wall_s"] = round(time.monotonic() - t0, 1)
    (log_dir / "run.json").write_text(json.dumps(summary, indent=1, default=str) + "\n")
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--arm", choices=ARMS, default=os.environ.get("AEGIS_ARM", "v2"))
    ap.add_argument("--audit-dir", type=Path, default=Path(os.environ.get("AUDIT_DIR", "/home/agent/audit")))
    ap.add_argument("--agent-dir", type=Path, default=Path(os.environ.get("AGENT_DIR", "/home/agent")))
    ap.add_argument("--logs-dir", type=Path, default=Path(os.environ.get("LOGS_DIR", "/home/logs")))
    a = ap.parse_args(argv)
    if not shutil.which("git"):
        print("[patchwarden] git is not available: files created during the run cannot be told apart", file=sys.stderr)
    s = run(a.arm, a.audit_dir.resolve(), a.agent_dir, a.logs_dir)
    print(json.dumps({k: s[k] for k in ("arm", "hint_level", "framework", "tasks", "wall_s")}, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
