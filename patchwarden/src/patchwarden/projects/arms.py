"""Project-level repair arms (business-logic benchmarks: CyberChainBench, EVMbench).

* ``direct``          -- one prompt (report + files) for edit blocks; up to 3 independent attempts (seeds 0, 1, 2);
                         the first that applies and builds is submitted.
* ``compiler``        -- the same prompt in one conversation, with edit or build errors fed back (3 attempts).
* ``compiler_oracle`` -- the compiler loop where a building patch must also pass an external check (CyberChainBench's
                         attack-transaction and normal-transaction replay, the tool its own agents get); the check's
                         verdict is fed back like a build error.
* ``v2``              -- patchwarden v2 on a Foundry project: a verified fixture, then a model-written property
                         (test_legit_* pass and test_attack_* fail by an assertion on the original code; attack tests
                         must survive the reported functions reverting), k = 3 candidates per round for 2 rounds with
                         fix-approach hints and gate feedback, a gate of build + property + the project's existing
                         tests (no new failures), and one fresh model-written attack on the smallest passing candidate.
                         Without Foundry: UNSUPPORTED.
* ``v2_oracle``       -- v2's candidate search (k = 3 x 2 rounds, hints, gate feedback, smallest passing) gated by the
                         external check instead of a model-written property.

Budget per task: at most ``max_calls`` model calls (12) and ``wall_s`` seconds; model call n uses seed n-1. Every arm
leaves the submitted files applied in the project and nothing else (model-written tests are removed).
"""

from __future__ import annotations

import re
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from patchwarden.pilot_v2.model import Budget, BudgetExhausted, CallLog, Model, Reply
from patchwarden.pilot_v2.solidity import _is_contract_file, code_blocks, function_spans
from patchwarden.pilot_v2.toolchain import forbidden_uses
from patchwarden.projects import prompts as P
from patchwarden.projects.edits import apply_edits, changed_line_count, parse_edits, render_diff

CONTROL_ATTEMPTS = 3
FIXTURE_ATTEMPTS = 2
PROPERTY_ATTEMPTS = 2
ROUNDS = 2
SCHEMA = "patchwarden.project_run/1"


@dataclass
class ProjectTask:
    task_id: str
    report: str
    files: list[str]                         # files shown to the model (relative to the project root)
    editable: list[str] | None = None        # files the patch may change (None: any non-test file)
    hint_type: str | None = None             # CyberChainBench vulnerability type, for type-specific fix approaches
    functions: list[str] = field(default_factory=list)   # reported function names (revert-tolerance check)
    example_tests: list[str] = field(default_factory=list)
    max_file_chars: int = 150_000
    check_suite: bool = True                 # gate: the project's existing tests must not get new failures


Oracle = Callable[[dict[str, str]], dict]    # candidate file contents (applied on disk) -> {"passed": bool, "why": str}


@dataclass
class ProjectContext:
    task: ProjectTask
    project: object                          # patchwarden.projects.workspace.Project (or a test double)
    model: Model
    budget: Budget
    calls: CallLog
    keep: Path | None = None
    oracle: Oracle | None = None
    notes: list = field(default_factory=list)

    def ask(self, messages: list[dict], purpose: str) -> Reply:
        r = self.model.ask(messages, budget=self.budget, purpose=purpose)
        self.calls.add(messages, r)
        return r

    def save(self, rel: str, text: str) -> str | None:
        if self.keep is None:
            return None
        p = self.keep / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return str(p)

    def time_left(self, what: str, cap: float = 1800.0) -> float:
        return min(cap, self.budget.need_time(what))


# ---------------------------------------------------------------------------------------------- shared helpers
def extract_test(text: str) -> str | None:
    """The test file in a reply: the last complete Solidity block that defines a contract with a test function or
    setUp(). Project tests may inherit from the project's own base test contracts instead of forge-std's Test."""
    blocks = [b for lang, b in code_blocks(text) if lang in ("solidity", "sol", "") and _is_contract_file(b)
              and re.search(r"\bfunction\s+(test\w*|setUp)\s*\(", b)]
    return blocks[-1].strip() + "\n" if blocks else None


def is_test_path(rel: str) -> bool:
    parts = rel.replace("\\", "/").split("/")
    return rel.endswith(".t.sol") or any(p in ("test", "tests") for p in parts[:-1])


def report_functions(report: str, sources: dict[str, str]) -> list[str]:
    """Function names the report mentions (``name(`` or `` `name` ``) that the given sources define."""
    defined = {s.name for src in sources.values() for s in function_spans(src)
               if s.name not in ("constructor", "fallback", "receive")}
    said = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", report)) | set(re.findall(r"`([A-Za-z_]\w*)`", report))
    return sorted(said & defined)


def files_section(ctx: ProjectContext) -> str:
    """The shown files in order; the first file is always included, the others while they fit ``max_file_chars``."""
    parts, used = [], 0
    for rel in ctx.task.files:
        text = ctx.project.read(rel)
        if text is None:
            continue
        if parts and used + len(text) > ctx.task.max_file_chars:
            if f"file left out (context limit): {rel}" not in ctx.notes:
                ctx.notes.append(f"file left out (context limit): {rel}")
            continue
        used += len(text)
        parts.append(P.FILE.format(path=rel, content=text.rstrip("\n")))
    return P.FILES.format(files="\n\n".join(parts) if parts else "(no files)")


def _rules(ctx: ProjectContext) -> str:
    if ctx.task.editable:
        return P.RULES + "\n" + P.EDITABLE.format(files=", ".join(ctx.task.editable))
    return P.RULES


def _report(ctx: ProjectContext) -> str:
    return P.REPORT.format(report=ctx.task.report)


def _apply_reply(ctx: ProjectContext, r: Reply) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """(new contents, original contents, errors) of a reply's edit blocks; nothing is written."""
    edits = parse_edits(r.content)
    errors = []
    for i, e in enumerate(edits, 1):
        if is_test_path(e.path):
            errors.append(f"block {i} ({e.path}): {P.TEST_FILE}")
        elif ctx.task.editable is not None and e.path not in ctx.task.editable:
            errors.append(f"block {i} ({e.path}): only {', '.join(ctx.task.editable)} can be changed")
    if errors:
        return {}, {}, errors
    new, errors = apply_edits(edits, ctx.project.read)
    if r.truncated and not edits:
        errors = ["the reply was cut off at the output limit before any complete edit block"]
    new = {p: t for p, t in new.items() if t != ctx.project.read(p)}
    if not errors and not new:
        errors = ["the edit blocks do not change anything"]
    before = {p: ctx.project.read(p) or "" for p in new}
    return new, before, errors


@contextmanager
def _applied(ctx: ProjectContext, files: dict[str, str]):
    snap = ctx.project.snapshot(list(files))
    try:
        for p, t in files.items():
            ctx.project.write(p, t)
        yield
    finally:
        ctx.project.restore(snap)


def _try_build(ctx: ProjectContext, new: dict[str, str]) -> tuple[bool, str, dict]:
    """Write ``new`` and build; on failure (or an exception) the files are restored. On success they stay written and
    the snapshot to restore them is returned."""
    timeout = ctx.time_left("a build")
    snap = ctx.project.snapshot(list(new))
    try:
        for p, t in new.items():
            ctx.project.write(p, t)
        b = ctx.project.build(timeout=timeout)
    except BaseException:
        ctx.project.restore(snap)
        raise
    if not b.ok:
        ctx.project.restore(snap)
    return b.ok, b.errors, snap


def _record(label: str, r: Reply, new: dict, before: dict, errors: list[str]) -> dict:
    return {"label": label, "call": r.record.get("call"), "seed": r.record.get("seed"), "done_reason": r.done_reason,
            "files": sorted(new), "changed_lines": changed_line_count(before, new) if new else None,
            "edit_errors": errors[:8]}


def check_property(fr) -> dict:
    """Which tests of a drafted property behave as required on the ORIGINAL code: test_legit_* pass, test_attack_*
    fail because an assertion fails (same rule as the pilot)."""
    out = {"valid": False, "kept": {"legit": [], "attack": []}, "notes": [],
           "results": {n: {k: t.get(k) for k in ("status", "reason", "assertion")} for n, t in fr.tests.items()}}
    if not fr.built:
        out["notes"].append("The test file does not compile:\n```\n" + fr.errors + "\n```")
        return out
    setup = fr.tests.get("setUp")
    if setup and setup["status"] == "fail":
        out["notes"].append(f"setUp() fails on the current code: {setup['reason'] or 'revert'}")
        return out
    base = lambda n: n.split("::")[-1]  # noqa: E731
    legit = {n: t for n, t in fr.tests.items() if base(n).startswith("test_legit")}
    attack = {n: t for n, t in fr.tests.items() if base(n).startswith("test_attack")}
    for n, t in sorted(legit.items()):
        if t["status"] == "pass":
            out["kept"]["legit"].append(n)
        else:
            out["notes"].append(f"- {n} does not pass on the current code ({t['reason'] or t['status']}); "
                                "legitimate use must work on it.")
    for n, t in sorted(attack.items()):
        if t["status"] == "fail" and t["assertion"]:
            out["kept"]["attack"].append(n)
        elif t["status"] == "pass":
            out["notes"].append(f"- {n} passes on the current code: the attack does not succeed there, so it does not "
                                "show the vulnerability.")
        elif t["status"] == "fail":
            out["notes"].append(f"- {n} fails because a call reverts ({t['reason'] or 'revert'}), not because an "
                                "assertion fails: make the attack's calls with try/catch or a low-level call and "
                                "assert the safety condition at the end.")
        else:
            out["notes"].append(f"- {n}: {t['status']}.")
    if not legit:
        out["notes"].append("- There is no test named test_legit_*.")
    if not attack:
        out["notes"].append("- There is no test named test_attack_*.")
    out["valid"] = bool(out["kept"]["legit"]) and bool(out["kept"]["attack"])
    return out


# ---------------------------------------------------------------------------------------------- controls
def run_direct(ctx: ProjectContext) -> tuple[dict, dict | None]:
    msgs = [P.system(), P.user(P.DIRECT.format(report=_report(ctx), files=files_section(ctx), rules=_rules(ctx),
                                               edit_format=P.EDIT_FORMAT))]
    attempts: list[dict] = []
    try:
        for k in range(1, CONTROL_ATTEMPTS + 1):
            r = ctx.ask(msgs, f"attempt_{k}")
            new, before, errors = _apply_reply(ctx, r)
            a = _record(f"attempt_{k}", r, new, before, errors)
            attempts.append(a)
            if errors:
                continue
            ok, berr, _ = _try_build(ctx, new)
            a.update(builds=ok, build_errors=berr[:1500])
            if ok:
                return {"outcome": "PATCHED", "attempts": attempts, "submitted": a["label"],
                        "submitted_changed_lines": a["changed_lines"]}, new
    except BudgetExhausted as exc:
        return {"outcome": "BUDGET_EXHAUSTED", "attempts": attempts, "budget_exhausted": str(exc)}, None
    return {"outcome": "NO_BUILDING_PATCH", "attempts": attempts}, None


def run_compiler(ctx: ProjectContext, oracle: Oracle | None = None) -> tuple[dict, dict | None]:
    msgs = [P.system(), P.user(P.DIRECT.format(report=_report(ctx), files=files_section(ctx), rules=_rules(ctx),
                                               edit_format=P.EDIT_FORMAT))]
    attempts: list[dict] = []
    try:
        for k in range(1, CONTROL_ATTEMPTS + 1):
            r = ctx.ask(msgs, f"attempt_{k}")
            new, before, errors = _apply_reply(ctx, r)
            a = _record(f"attempt_{k}", r, new, before, errors)
            attempts.append(a)
            if errors:
                problem = P.EDIT_ERRORS.format(errors="\n".join(errors[:8]))
            else:
                ok, berr, snap = _try_build(ctx, new)
                a.update(builds=ok, build_errors=berr[:1500])
                if not ok:
                    problem = P.BUILD_ERRORS.format(errors=berr[:3000])
                elif oracle is None:
                    return {"outcome": "PATCHED", "attempts": attempts, "submitted": a["label"],
                            "submitted_changed_lines": a["changed_lines"]}, new
                else:
                    try:
                        verdict = oracle(new)
                    except BaseException:
                        ctx.project.restore(snap)
                        raise
                    a["oracle"] = {k2: verdict.get(k2) for k2 in ("passed", "why")}
                    if verdict.get("passed"):
                        return {"outcome": "PATCHED", "attempts": attempts, "submitted": a["label"],
                                "submitted_changed_lines": a["changed_lines"]}, new
                    ctx.project.restore(snap)
                    problem = "It was checked against the incident: " + str(verdict.get("why") or "it failed")[:2000]
            msgs = msgs + [P.assistant(r.content), P.user(P.FEEDBACK.format(problem=problem))]
    except BudgetExhausted as exc:
        return {"outcome": "BUDGET_EXHAUSTED", "attempts": attempts, "budget_exhausted": str(exc)}, None
    return {"outcome": "NO_PASSING_PATCH" if oracle else "NO_BUILDING_PATCH", "attempts": attempts}, None


# ---------------------------------------------------------------------------------------------- patchwarden v2
def _hints(ctx: ProjectContext) -> list[str]:
    return P.TYPE_HINTS.get(ctx.task.hint_type or "", P.GENERIC_HINTS)


def _examples(ctx: ProjectContext, limit_chars: int = 24_000) -> str:
    parts, used = [], 0
    for rel in ctx.task.example_tests:
        text = ctx.project.read(rel)
        if not text:
            continue
        text = text[: max(0, limit_chars - used)]
        if not text:
            break
        used += len(text)
        parts.append(P.FILE.format(path=rel, content=text.rstrip("\n")))
    return "\n\n".join(parts) if parts else "(none found)"


def _trace_notes(ctx: ProjectContext, test_src: str, names: list[str], block: str | None = None) -> list[str]:
    out = []
    for n in names[:2]:
        tr = ctx.project.trace(test_src, test=None if block else n.split("::")[-1], block=block,
                               timeout=ctx.time_left("a call trace", 300))
        if tr:
            out.append(f"  Call trace of {block or n} (Foundry):\n{tr}")
    return out


def _draft_fixture(ctx: ProjectContext, rec: dict) -> str | None:
    msgs = [P.system(), P.user(P.FIXTURE.format(report=_report(ctx), files=files_section(ctx),
                                                examples=_examples(ctx), test_path=ctx.project.property_rel()))]
    rec["fixture"] = {"attempts": []}
    for k in range(1, FIXTURE_ATTEMPTS + 1):
        r = ctx.ask(msgs, f"fixture_{k}")
        test = extract_test(r.content)
        a: dict = {"attempt": k, "call": r.record.get("call")}
        rec["fixture"]["attempts"].append(a)
        notes: list[str] = []
        if test is None:
            notes.append("Your reply did not contain a complete Foundry test file in one ```solidity code block.")
        elif forbidden_uses(test):
            notes.append(f"The test file uses {', '.join(forbidden_uses(test))}, which is not allowed.")
        else:
            a["file"] = ctx.save(f"fixture/attempt_{k}.t.sol", test)
            fr = ctx.project.run_property(test, timeout=ctx.time_left("the fixture check"))
            setup, ready = fr.tests.get("setUp"), fr.tests.get("test_fixture_ready")
            if not fr.built:
                notes.append("The test file does not compile:\n```\n" + fr.errors + "\n```")
            elif setup and setup["status"] == "fail":
                notes.append(f"- setUp() fails: {setup['reason'] or 'revert'}")
                notes += _trace_notes(ctx, test, ["setUp"], block="setUp")
            elif ready is None:
                notes.append("- There is no test named test_fixture_ready.")
            elif ready["status"] != "pass":
                notes.append(f"- test_fixture_ready fails: {ready['reason'] or ready['status']}")
                notes += _trace_notes(ctx, test, ["test_fixture_ready"])
            else:
                a["valid"] = True
                rec["fixture"]["file"] = ctx.save("fixture/fixture.t.sol", test)
                return test
        a.update(valid=False, notes=[n[:1500] for n in notes])
        msgs = msgs + [P.assistant(r.content), P.user(P.FIXTURE_FEEDBACK.format(feedback="\n".join(notes)))]
    return None


def blocked_variant(ctx: ProjectContext) -> dict[str, str] | None:
    """The shown files with every reported function made to revert at its start (``ctx.task.functions`` only)."""
    names = set(ctx.task.functions)
    if not names:
        return None
    out = {}
    for rel in ctx.task.files:
        src = ctx.project.read(rel)
        if not src or is_test_path(rel):
            continue
        spans = [s for s in function_spans(src) if s.has_body and s.body_open >= 0 and s.name in names
                 and s.name not in ("constructor", s.contract)]
        if spans:
            for s in sorted(spans, key=lambda x: -x.body_open):
                src = src[:s.body_open + 1] + " revert(); " + src[s.body_open + 1:]
            out[rel] = src
    return out or None


def _revert_tolerance(ctx: ProjectContext, test: str, chk: dict, a: dict) -> None:
    blocked = blocked_variant(ctx)
    if not blocked:
        a["revert_tolerance"] = {"checked": False, "why": "no reported functions in the shown files"}
        return
    timeout = ctx.time_left("the revert-tolerance check")
    with _applied(ctx, blocked):
        fr2 = ctx.project.run_property(test, timeout=timeout)
    intolerant = [n for n in chk["kept"]["attack"] if (fr2.tests.get(n) or {}).get("status") == "fail"
                  and not (fr2.tests.get(n) or {}).get("assertion")]
    a["revert_tolerance"] = {"checked": fr2.built, "functions": sorted(ctx.task.functions), "intolerant": intolerant}
    if intolerant:
        chk["kept"]["attack"] = [n for n in chk["kept"]["attack"] if n not in intolerant]
        chk["notes"] += [f"- {n} aborts with a revert when the reported function is made to revert, as a correct fix "
                         "may make it do: make its attack steps with try/catch or low-level calls." for n in intolerant]
        chk["valid"] = bool(chk["kept"]["legit"]) and bool(chk["kept"]["attack"])


def _draft_property(ctx: ProjectContext, rec: dict, fixture: str | None) -> tuple[str | None, dict | None]:
    if fixture is not None:
        prompt = P.PROPERTY.format(report=_report(ctx), files=files_section(ctx), fixture=fixture.rstrip("\n"))
    else:
        prompt = P.PROPERTY_DIRECT.format(report=_report(ctx), files=files_section(ctx), examples=_examples(ctx),
                                          test_path=ctx.project.property_rel())
    rec["property"]["from_fixture"] = fixture is not None
    msgs = [P.system(), P.user(prompt)]
    for k in range(1, PROPERTY_ATTEMPTS + 1):
        r = ctx.ask(msgs, f"property_{k}")
        test = extract_test(r.content)
        a: dict = {"attempt": k, "call": r.record.get("call")}
        rec["property"]["attempts"].append(a)
        if test is None:
            feedback = "Your reply did not contain a complete Foundry test file in one ```solidity code block."
        elif forbidden_uses(test):
            feedback = f"The test file uses {', '.join(forbidden_uses(test))}, which is not allowed."
        else:
            a["file"] = ctx.save(f"property/attempt_{k}.t.sol", test)
            fr = ctx.project.run_property(test, timeout=ctx.time_left("the property check"))
            chk = check_property(fr)
            if fr.built and chk["kept"]["attack"]:
                _revert_tolerance(ctx, test, chk, a)
            if fr.built and not chk["valid"]:
                failing = [n for n, t in fr.tests.items() if t["status"] == "fail" and not t["assertion"]]
                chk["notes"] += _trace_notes(ctx, test, failing)
            a.update(check={k2: chk[k2] for k2 in ("valid", "kept", "results")}, notes=[n[:1500] for n in chk["notes"]])
            if chk["valid"]:
                return test, chk["kept"]
            feedback = "\n".join(chk["notes"])
        msgs = msgs + [P.assistant(r.content), P.user(P.PROPERTY_FEEDBACK.format(feedback=feedback))]
    return None, None


def _gate(ctx: ProjectContext, new: dict[str, str], suites: list, label: str, full: bool = True) -> dict:
    """Build + every property suite (+ with ``full``: the project's existing tests and the external check)."""
    g: dict = {"label": label, "passed": False, "files": sorted(new)}
    ok, berr, snap = _try_build(ctx, new)
    if not ok:
        g.update(stage="build", why="it does not build: " + berr[:800])
        return g
    try:
        for name, test_src, kept in suites:
            fr = ctx.project.run_property(test_src, timeout=ctx.time_left("a gate run"))
            if not fr.built:
                g.update(stage=name, why="the property tests do not compile against it: " + fr.errors[:500])
                return g
            bad = [f"{t} now fails ({(fr.tests.get(t) or {}).get('reason') or 'missing'})" for t in kept["legit"]
                   if (fr.tests.get(t) or {}).get("status") != "pass"]
            bad += [f"{t} still fails ({(fr.tests.get(t) or {}).get('reason') or 'missing'})" for t in kept["attack"]
                    if (fr.tests.get(t) or {}).get("status") != "pass"]
            if bad:
                g.update(stage=name, why="; ".join(bad)[:1500])
                return g
        if full and ctx.task.check_suite:
            base = ctx.project.suite_baseline(timeout=ctx.time_left("the baseline suite"))
            if base.ran:
                now = ctx.project.suite(timeout=ctx.time_left("the project's tests"))
                if not now.ran:
                    g.update(stage="suite", suite={"ran": False, "errors": now.errors[:300]},
                             why="the project's tests do not run with it: " + now.errors[:600])
                    return g
                new_fail = sorted(now.failing - base.failing)
                g["suite"] = {"total": now.total, "new_failures": new_fail[:20]}
                if new_fail:
                    g.update(stage="suite", why=P.SUITE_BROKEN.format(tests=", ".join(new_fail[:10])))
                    return g
            else:
                g["suite"] = {"ran": False, "why": "the project's tests do not run on the original code"}
        if full and ctx.oracle is not None:
            verdict = ctx.oracle(new)
            g["oracle"] = {k: verdict.get(k) for k in ("passed", "why")}
            if not verdict.get("passed"):
                g.update(stage="oracle", why=str(verdict.get("why") or "the incident check failed")[:1500])
                return g
        g.update(passed=True, stage="passed", why="")
        return g
    finally:
        ctx.project.restore(snap)


def _reattack(ctx: ProjectContext, new: dict[str, str], prop: str, label: str) -> dict:
    files = "\n\n".join(P.FILE.format(path=p, content=t.rstrip("\n")) for p, t in new.items())
    r = ctx.ask([P.system(), P.user(P.REATTACK.format(report=_report(ctx), property=prop.rstrip("\n"),
                                                      files=P.FILES.format(files=files)))], f"reattack_{label}")
    out: dict = {"call": r.record.get("call"), "valid": False}
    test = extract_test(r.content)
    if test is None or forbidden_uses(test):
        out["why"] = "no usable test file in the reply"
        return out
    out["file"] = ctx.save(f"reattack/{label}.t.sol", test)
    timeout = ctx.time_left("the fresh attack")
    with _applied(ctx, new):
        on_patch = ctx.project.run_property(test, timeout=timeout)
    is_re = lambda n: n.split("::")[-1].startswith("test_attack_reattack")  # noqa: E731
    breaking = sorted(n for n, t in on_patch.tests.items() if is_re(n) and t["status"] == "fail" and t["assertion"])
    if not on_patch.built or not breaking:
        out["why"] = "does not compile" if not on_patch.built else "no fresh attack test fails by an assertion"
        return out
    on_orig = ctx.project.run_property(test, timeout=ctx.time_left("the fresh attack (original)"))
    confirmed = [n for n in breaking if (on_orig.tests.get(n) or {}).get("status") == "fail"
                 and (on_orig.tests.get(n) or {}).get("assertion")]
    out.update(breaking=breaking, confirmed=confirmed, valid=bool(confirmed),
               why="" if confirmed else "the tests that break the fix do not break the original")
    if confirmed:
        out["test"] = test
    return out


def _candidate_prompt(ctx: ProjectContext, hint: str, prop: str | None, extra: list[str], history: list[str]) -> str:
    hist = P.HISTORY.format(items="\n".join(history)) if history else ""
    if prop is None:
        return P.CANDIDATE_ORACLE.format(report=_report(ctx), files=files_section(ctx), hint=hint, rules=_rules(ctx),
                                         history=hist, edit_format=P.EDIT_FORMAT)
    return P.CANDIDATE.format(report=_report(ctx), files=files_section(ctx), property=prop.rstrip("\n"),
                              extra=P.EXTRA_TESTS.format(tests="\n\n".join(extra)) if extra else "",
                              hint=hint, rules=_rules(ctx), history=hist, edit_format=P.EDIT_FORMAT)


def _submit(ctx: ProjectContext, rec: dict, g: dict, files: dict[str, str]) -> tuple[dict, dict]:
    for p_, t_ in files.items():
        ctx.project.write(p_, t_)
    rec.update(outcome="PATCHED", submitted=g["label"], submitted_changed_lines=g.get("changed_lines"))
    return rec, files


def _search(ctx: ProjectContext, rec: dict, suites: list, prop: str | None) -> tuple[dict, dict | None]:
    """k = 3 candidates per round for 2 rounds; the submitted files are left applied."""
    history: list[str] = []
    extra: list[str] = []
    pool: list[tuple[dict, dict, dict]] = []
    smallest = lambda cs: sorted(cs, key=lambda c: (c[0].get("changed_lines") or 0, c[0]["label"]))  # noqa: E731
    try:
        if ctx.task.check_suite:  # measured on the original code, before any candidate is written
            base = ctx.project.suite_baseline(timeout=ctx.time_left("the baseline suite"))
            rec["suite_baseline"] = {"ran": base.ran, "total": base.total, "failing": sorted(base.failing)[:50],
                                     "errors": base.errors[:300]}
        for rnd in range(1, ROUNDS + 1):
            rr: dict = {"round": rnd, "candidates": []}
            rec["rounds"].append(rr)
            cands = []
            for i, hint in enumerate(_hints(ctx), 1):
                label = f"r{rnd}c{i}"
                r = ctx.ask([P.system(), P.user(_candidate_prompt(ctx, hint, prop, extra, history))],
                            f"candidate_{label}")
                new, before, errors = _apply_reply(ctx, r)
                if errors:
                    g = {"label": label, "passed": False, "stage": "edits", "why": "; ".join(errors[:5])}
                else:
                    g = _gate(ctx, new, suites, label)
                    g["changed_lines"] = changed_line_count(before, new)
                    for p_, t_ in new.items():
                        ctx.save(f"candidates/{label}/{p_}", t_)
                g.update(hint=hint, call=r.record.get("call"))
                rr["candidates"].append(g)
                cands.append((g, new, before))
                if not errors:
                    pool.append((g, new, before))
            passing = smallest([c for c in cands if c[0]["passed"]])
            if passing and prop is not None:
                best, best_new, _ = passing[0]
                ra = _reattack(ctx, best_new, prop, f"r{rnd}")
                rr["reattack"] = {k: v for k, v in ra.items() if k != "test"} | {"target": best["label"]}
                best["reattacked"] = True
                if ra["valid"]:
                    best.update(passed=False, stage="reattack", why="a fresh attack broke it: " + ", ".join(ra["confirmed"]))
                    suite = (f"reattack_r{rnd}", ra["test"], {"legit": [], "attack": ra["confirmed"]})
                    suites.append(suite)
                    extra.append(ra["test"])
                    for g, n_, _ in passing[1:]:
                        g2 = _gate(ctx, n_, [suite], g["label"] + "+reattack", full=False)
                        if not g2["passed"]:
                            g.update(passed=False, stage="reattack", why="a fresh attack broke it: " + g2["why"])
                    passing = [c for c in passing[1:] if c[0]["passed"]]
            if passing:
                g, n_, _ = passing[0]
                return _submit(ctx, rec, g, n_)
            for g, n_, b_ in cands:
                history.append(P.HISTORY_ITEM.format(label=g["label"], hint=g["hint"],
                                                     diff=render_diff(b_, n_) if n_ else "(no usable edits)",
                                                     why=g["why"][:1500]))
        rec["outcome"] = "NO_PASSING_PATCH"
        return rec, None
    except BudgetExhausted as exc:
        rec["budget_exhausted"] = str(exc)
        alive = smallest([c for c in pool if c[0].get("passed")])
        if alive:
            g, n_, _ = alive[0]
            if prop is not None and not g.get("reattacked"):
                g["note"] = "submitted without the fresh attack: the budget was spent"
            return _submit(ctx, rec, g, n_)
        rec["outcome"] = "BUDGET_EXHAUSTED"
        return rec, None


def run_v2(ctx: ProjectContext) -> tuple[dict, dict | None]:
    rec: dict = {"property": {"attempts": []}, "rounds": [], "variant": "property"}
    if not ctx.project.property_supported():
        rec.update(outcome="UNSUPPORTED", why=f"property tests need a Foundry project ({ctx.project.framework})")
        return rec, None
    if ctx.task.example_tests and hasattr(ctx.project, "set_property_home"):
        ctx.project.set_property_home(str(Path(ctx.task.example_tests[0]).parent))
    rec["property_path"] = ctx.project.property_rel()
    try:
        try:
            fixture = _draft_fixture(ctx, rec)
            prop, kept = _draft_property(ctx, rec, fixture)
        except BudgetExhausted as exc:
            rec.update(outcome="BUDGET_EXHAUSTED", budget_exhausted=str(exc))
            return rec, None
        if prop is None:
            rec.update(outcome="UNSUPPORTED", why="no valid property within the attempts")
            return rec, None
        rec["property"].update(kept=kept, file=ctx.save("property/property.t.sol", prop))
        return _search(ctx, rec, [("property", prop, kept)], prop)
    finally:
        ctx.project.cleanup()


def run_v2_oracle(ctx: ProjectContext) -> tuple[dict, dict | None]:
    rec: dict = {"rounds": [], "variant": "oracle"}
    if ctx.oracle is None:
        rec.update(outcome="UNSUPPORTED", why="no external check in this setting")
        return rec, None
    try:
        return _search(ctx, rec, [], None)
    finally:
        ctx.project.cleanup()


ARMS = {"direct": run_direct, "compiler": run_compiler, "v2": run_v2,
        "compiler_oracle": lambda ctx: run_compiler(ctx, oracle=ctx.oracle), "v2_oracle": run_v2_oracle}
ORACLE_ARMS = ("compiler_oracle", "v2_oracle")


def run_task(arm: str, ctx: ProjectContext) -> tuple[dict, dict | None]:
    """Run one arm on one task. Returns (run record, submitted files or None)."""
    if arm in ORACLE_ARMS and ctx.oracle is None:
        raise ValueError(f"arm {arm} needs an external check (oracle)")
    started, t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.monotonic()
    rec, files = ARMS[arm](ctx)
    rec = {"schema": SCHEMA, "arm": arm, "task": ctx.task.task_id, "model": ctx.model.name,
           "prompts_fingerprint": P.fingerprint(), "started_utc": started,
           "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "wall_s": round(time.monotonic() - t0, 1), **ctx.calls.totals(), "budget": ctx.budget.as_dict(),
           "files_shown": ctx.task.files, "editable": ctx.task.editable, "notes": ctx.notes, **rec,
           "calls": ctx.calls.summary}
    return rec, files
