"""The pilot's model-based repair arms, as pre-registered in bench/pilot_v2/preregistration.json.

* ``control_direct``   -- one prompt (contract + report) for the full fixed contract; up to 3 independent attempts
                          (seeds 0, 1, 2); the first that compiles is submitted.
* ``control_compiler`` -- the same first prompt; each later attempt is given the previous compiler errors (one
                          conversation); the first that compiles is submitted.
* ``patchwarden_v2``       -- revision 2, single-file path:
    1. the model drafts an executable property: a Foundry test file with test_legit_* tests (must pass on the
       original) and test_attack_* tests (must fail on the original *by an assertion*); up to 2 attempts with the
       forge result fed back; otherwise UNSUPPORTED. Tests that do not behave as required are dropped; at least one
       of each kind must remain.
    2. suspicious functions: those containing a reported line and those the attack code calls.
    3. k = 3 candidates per round, one fix-pattern hint each; up to 2 rounds, gate feedback between rounds.
    4. gate: compiles (grader's compiler rule); every kept test_attack_* now passes and every kept test_legit_*
       still passes. The smallest passing candidate gets one model-written fresh attack; the attack counts only if
       it fails by an assertion on the candidate AND on the original. A counted attack rejects the candidate, joins
       the property, and the remaining passing candidates are re-checked against it. The smallest candidate that
       survives is submitted.
   Pilot simplifications (disclosed): no Halmos re-check (the property is a concrete test), no template path.

Every arm sees only the contract source and the report; the grader's tests are never read here.
"""

from __future__ import annotations

import re
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import hashlib
import json

from patchwarden.pilot_v2 import categories_extra as X
from patchwarden.pilot_v2 import prompts as P
from patchwarden.pilot_v2 import prompts_rev3 as P3
from patchwarden.pilot_v2 import prompts_rev4 as P4
from patchwarden.pilot_v2.cases import Case
from patchwarden.pilot_v2.model import Budget, BudgetExhausted, CallLog, Model, Reply
from patchwarden.pilot_v2.solidity import (_strip_comments, changed_lines, extract_contract, extract_test, function_spans,
                                       unified_diff)
from patchwarden.pilot_v2.toolchain import ForgeProject, ForgeResult, compile_check, forbidden_uses

PROPERTY_ATTEMPTS = 2
ROUNDS = 2
CONTROL_ATTEMPTS = 3


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


@dataclass
class ArmContext:
    case: Case
    model: Model
    budget: Budget
    calls: CallLog
    work: Path                       # scratch directory of this (arm, case)
    keep: Path | None = None         # results directory for this (arm, case)'s candidates and tests
    compile: Callable[[str, str, Path], dict] = compile_check
    forge: Callable[[Path, str], ForgeProject] = ForgeProject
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

    def forge_timeout(self, what: str) -> float:
        return min(300.0, self.budget.need_time(what))


def _patch_prompt_tail(case: Case) -> dict:
    return {"report": case.report(), "contract": P.contract_section(case.file_name, case.source), "rules": P.RULES,
            "reply": P.REPLY_PATCH.format(file_name=case.file_name)}


def _reply_problem(reply: Reply) -> str:
    return P.CUT_OFF if reply.truncated else P.NO_CODE


# ============================================================================ controls
def run_control_direct(ctx: ArmContext) -> tuple[dict, str | None]:
    case = ctx.case
    msgs = [P.system(), P.user(P.DIRECT.format(**_patch_prompt_tail(case)))]
    attempts: list[dict] = []
    try:
        for k in range(1, CONTROL_ATTEMPTS + 1):
            r = ctx.ask(msgs, f"attempt_{k}")
            a, patched = _try_compile(ctx, r, f"attempt_{k}")
            attempts.append(a)
            if a.get("compiles"):
                return {"outcome": "PATCHED", "attempts": attempts, "submitted": f"attempt_{k}"}, patched
    except BudgetExhausted as exc:
        return {"outcome": "BUDGET_EXHAUSTED", "attempts": attempts, "budget_exhausted": str(exc)}, None
    return {"outcome": "NO_COMPILING_PATCH", "attempts": attempts}, None


def run_control_compiler(ctx: ArmContext) -> tuple[dict, str | None]:
    case = ctx.case
    tail = _patch_prompt_tail(case)
    msgs = [P.system(), P.user(P.DIRECT.format(**tail))]
    attempts: list[dict] = []
    try:
        for k in range(1, CONTROL_ATTEMPTS + 1):
            r = ctx.ask(msgs, f"attempt_{k}")
            a, patched = _try_compile(ctx, r, f"attempt_{k}")
            attempts.append(a)
            if a.get("compiles"):
                return {"outcome": "PATCHED", "attempts": attempts, "submitted": f"attempt_{k}"}, patched
            if patched is None:
                problem = _reply_problem(r)
            elif a.get("solc") is None:
                problem = a["errors"].rstrip(".") + "; keep the original pragma."
            else:
                problem = P.SOLC_ERRORS.format(solc=a["solc"], errors=a["errors"])
            msgs = msgs + [P.assistant(r.content), P.user(P.COMPILER_FEEDBACK.format(problem=problem,
                                                                                     reply=tail["reply"]))]
    except BudgetExhausted as exc:
        return {"outcome": "BUDGET_EXHAUSTED", "attempts": attempts, "budget_exhausted": str(exc)}, None
    return {"outcome": "NO_COMPILING_PATCH", "attempts": attempts}, None


def _try_compile(ctx: ArmContext, r: Reply, label: str) -> tuple[dict, str | None]:
    case = ctx.case
    a = {"label": label, "call": r.record.get("call"), "seed": r.record.get("seed"), "done_reason": r.done_reason}
    patched = extract_contract(r.content)
    if patched is None:
        a.update(compiles=False, problem="cut off" if r.truncated else "no fixed contract in the reply")
        return a, None
    a["file"] = ctx.save(f"{label}.sol", patched)
    a["changed_lines"] = changed_lines(case.source, patched)
    cc = ctx.compile(patched, case.file_name, ctx.work / f"compile_{label}")
    a.update(compiles=cc["compiles"], solc=cc["solc"], errors=cc.get("errors", ""))
    return a, patched


# ============================================================================ patchwarden v2
def check_property(fr: ForgeResult) -> dict:
    """Which tests of a drafted property behave as required on the ORIGINAL contract (see the module docstring)."""
    out = {"valid": False, "kept": {"legit": [], "attack": []}, "notes": [],
           "results": {n: {k: t[k] for k in ("status", "reason", "assertion")} for n, t in fr.tests.items()}}
    if not fr.built:
        out["notes"].append("The test file does not compile:\n```\n" + fr.errors + "\n```")
        return out
    setup = fr.tests.get("setUp")
    if setup and setup["status"] == "fail":
        out["notes"].append(f"setUp() fails on the current contract: {setup['reason'] or 'revert'}")
        return out
    base = lambda n: n.split("::")[-1]  # noqa: E731
    legit = {n: t for n, t in fr.tests.items() if base(n).startswith("test_legit")}
    attack = {n: t for n, t in fr.tests.items() if base(n).startswith("test_attack")}
    for n, t in sorted(legit.items()):
        if t["status"] == "pass":
            out["kept"]["legit"].append(n)
        else:
            out["notes"].append(f"- {n} does not pass on the current contract ({t['reason'] or t['status']}); "
                                "legitimate use must work on it.")
    for n, t in sorted(attack.items()):
        if t["status"] == "fail" and t["assertion"]:
            out["kept"]["attack"].append(n)
        elif t["status"] == "pass":
            out["notes"].append(f"- {n} passes on the current contract: the attack does not succeed there, so it "
                                "does not show the vulnerability.")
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


def suspicious_functions(case: Case, property_src: str) -> list[dict]:
    """Functions of the contract containing a reported line, and those the attack code (the property file without
    setUp and the test_legit_* tests) calls by name, by encoded signature or by selector."""
    spans = [s for s in function_spans(case.source) if s.has_body]
    names = {s.name for s in spans}
    lines = property_src.split("\n")
    drop = set()
    for s in function_spans(property_src):
        if s.name == "setUp" or s.name.startswith("test_legit"):
            drop.update(range(s.start, s.end + 1))
    attack_code = _strip_comments("\n".join(ln for i, ln in enumerate(lines, 1) if i not in drop), keep_strings=True)
    called = set(re.findall(r"\.\s*(\w+)\s*[({]", attack_code))
    called |= set(re.findall(r"encodeWith(?:Signature|Selector)\s*\(\s*\"(\w+)\s*\(", attack_code))
    called |= set(re.findall(r"\.(\w+)\.selector\b", attack_code))
    out = []
    for s in spans:
        why = []
        hit = [ln for ln in case.vulnerable_lines if s.start <= ln <= s.end]
        if hit:
            why.append("contains reported line " + ", ".join(map(str, hit)))
        if s.name in called and s.name in names:
            why.append("called by the attack test")
        if why:
            out.append({**s.as_dict(), "why": why})
    return out


def _suspicious_text(susp: list[dict]) -> str:
    if not susp:
        return "- (none found; use the reported lines)"
    return "\n".join(f"- {s['name']} in contract {s['contract']} (lines {s['start']}-{s['end']}): "
                     f"{'; '.join(s['why'])}" for s in susp)


GENERIC_HINTS = ["correct the reported statements with the smallest change",
                 "add the missing check that rejects the harmful input or caller",
                 "restructure the reported function so that the harmful sequence of steps cannot happen"]


def hints_for(category: str) -> list[str]:
    return P.HINTS.get(category) or X.HINTS.get(category) or GENERIC_HINTS


def _contract_bodies(clean: str) -> list[tuple[str, str, int, int]]:
    """(kind, name, body start, body end) of every contract, library and interface (comment-stripped source)."""
    out = []
    for m in re.finditer(r"\b(contract|library|interface)\s+(\w+)[^{;]*\{", clean):
        depth, k = 0, m.end() - 1
        while k < len(clean):
            if clean[k] == "{":
                depth += 1
            elif clean[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        out.append((m.group(1), m.group(2), m.end(), k))
    return out


def deployment_facts(case: Case) -> str:
    """Revision 4: what a fixture must deploy, extracted from the source without a model: the contracts of the file,
    their constructors, contract-typed state variables and the functions that set them, and payable functions."""
    clean = _strip_comments(case.source)
    bodies = _contract_bodies(clean)
    names = {n for _, n, _, _ in bodies}
    lines = [P4.FACTS_HEADER.format(file_name=case.file_name)]
    for kind, name, b0, b1 in bodies:
        if kind != "contract":
            lines.append(f"- {name} ({kind})")
            continue
        body = clean[b0:b1]
        top, depth = [], 0
        for ch in body:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            elif depth == 0:
                top.append(ch)
        decls = [d.strip() for d in "".join(top).split(";") if d.strip()]
        typed = []
        for d in decls:
            m = re.match(r"^(\w+)\s+(?:(?:public|private|internal|constant)\s+)*(\w+)\s*(?:=.*)?$", d, re.S)
            if m and m.group(1) in names and m.group(1) != name:
                typed.append((m.group(1), m.group(2)))
        funcs = list(re.finditer(r"\b(function\s*(\w*)|constructor)\s*\(([^)]*)\)([^{;]*)\{", body))
        if re.search(r"\bfunction\s*\w*\s*\([^)]*\)[^{;]*;", body):
            lines.append(f"- {name}: abstract (it has functions without a body), so it cannot be deployed")
            continue
        ctor = next((f for f in funcs if f.group(1) == "constructor" or f.group(2) == name), None)
        parts = [f"constructor {name}({' '.join(ctor.group(3).split())})" + (" payable" if "payable" in ctor.group(4) else "")
                 if ctor else "no constructor (deploy without arguments)"]
        pay = [(f.group(2) or "fallback") for f in funcs if f is not ctor and "payable" in f.group(4)]
        parts.append("payable functions: " + (", ".join(pay) if pay else "none"))
        for typ, var in typed:
            setters = []
            for i, f in enumerate(funcs):
                end = funcs[i + 1].start() if i + 1 < len(funcs) else len(body)
                if re.search(rf"\b{re.escape(var)}\s*=[^=]", body[f.end():end]):
                    setters.append("constructor" if f is ctor else (f.group(2) or "fallback"))
            parts.append(f"state variable {var} of type {typ} (a contract of this file) is set in: "
                         + (", ".join(setters) if setters else "its declaration or nowhere"))
        lines.append(f"- {name}: " + "; ".join(parts))
    return "\n".join(lines)


def _overflow_notes(results: dict) -> list[str]:
    """Revision 4: an arithmetic panic can only come from the test's own 0.8 code (the contract is 0.4/0.5)."""
    return [P4.PANIC_NOTE.format(name=n) for n, t in results.items()
            if "arithmetic underflow or overflow" in str(t.get("reason") or "")][:2]


def _draft_fixture(ctx: ArmContext, fp: ForgeProject, rec: dict) -> str | None:
    """Revision 4, step 1: a verified fixture (builds, setUp succeeds, test_fixture_ready passes)."""
    case = ctx.case
    facts = deployment_facts(case)
    rec["fixture"] = {"facts": facts, "attempts": []}
    msgs = [P.system(), P.user(P4.FIXTURE.format(
        report=case.report(), contract=P.contract_section(case.file_name, case.source), facts=facts,
        file_name=case.file_name, category=case.category,
        template=P3.template(case.category, case.file_name, overflow_note=True)))]
    for k in range(1, PROPERTY_ATTEMPTS + 1):
        r = ctx.ask(msgs, f"fixture_{k}")
        test = extract_test(r.content)
        a = {"attempt": k, "call": r.record.get("call"), "done_reason": r.done_reason}
        rec["fixture"]["attempts"].append(a)
        notes: list[str] = []
        if test is None:
            notes.append(P.NO_TEST if not r.truncated else P.NO_TEST + " (the reply was cut off at the output limit)")
        elif forbidden_uses(test):
            notes.append(f"The test file uses {', '.join(forbidden_uses(test))}, which is not allowed.")
            a["file"] = ctx.save(f"fixture/attempt_{k}.t.sol", test)
        else:
            a["file"] = ctx.save(f"fixture/attempt_{k}.t.sol", test)
            fr = fp.run(case.source, test, solc=case.solc, timeout_s=ctx.forge_timeout("the fixture check"))
            setup, ready = fr.tests.get("setUp"), fr.tests.get("test_fixture_ready")
            if not fr.built:
                notes.append("The test file does not compile:\n```\n" + fr.errors + "\n```")
            elif setup and setup["status"] == "fail":
                notes.append(f"- setUp() fails on the current contract: {setup['reason'] or 'revert'}")
                tr = fp.trace(case.source, test, solc=case.solc, test=None, block="setUp",
                              timeout_s=ctx.forge_timeout("a call trace"))
                if tr:
                    notes.append(P3.TRACE.format(name="setUp", trace=tr))
                notes += _overflow_notes({"setUp": setup})
            elif ready is None:
                notes.append(P4.NO_FIXTURE_TEST)
            elif ready["status"] != "pass":
                notes.append(f"- test_fixture_ready fails: {ready['reason'] or ready['status']}")
                notes += _with_traces(ctx, fp, case.source, test, case.solc, ["test_fixture_ready"], limit=1)
                notes += _overflow_notes({"test_fixture_ready": ready})
            else:
                a["valid"] = True
                rec["fixture"]["file"] = ctx.save("fixture/fixture.t.sol", test)
                return test
        a.update(valid=False, notes=notes)
        msgs = msgs + [P.assistant(r.content), P.user(P4.FIXTURE_FEEDBACK.format(feedback="\n".join(notes)))]
    return None


def blocked_variant(case: Case) -> str | None:
    """Revision 3: the original contract with ``revert();`` as the first statement of every function that contains a
    reported line (constructors, including old-style ones named after their contract, are left alone), standing in
    for a fix that makes the vulnerable step revert. None when no such function exists."""
    targets = [s for s in function_spans(case.source)
               if s.has_body and s.body_open >= 0 and s.name not in ("constructor", s.contract)
               and any(s.start <= ln <= s.end for ln in case.vulnerable_lines)]
    if not targets:
        return None
    src = case.source
    for s in sorted(targets, key=lambda x: -x.body_open):
        src = src[:s.body_open + 1] + " revert(); " + src[s.body_open + 1:]
    return src


def _with_traces(ctx: ArmContext, fp: ForgeProject, contract_src: str, test_src: str, solc: str, names: list[str],
                 limit: int = 2) -> list[str]:
    """Revision 3: Foundry's call trace for (at most ``limit``) failing tests."""
    out = []
    for n in names[:limit]:
        tr = fp.trace(contract_src, test_src, solc=solc, test=n.split("::")[-1],
                      timeout_s=ctx.forge_timeout("a call trace"))
        if tr:
            out.append(P3.TRACE.format(name=n, trace=tr))
    return out


def revert_tolerance(ctx: ArmContext, fp: ForgeProject, test: str, attack: list[str]) -> dict:
    """Revision 3: run the kept attack tests against :func:`blocked_variant`. An attack test that fails there by a
    revert (not an assertion) would also abort on a correct fix that makes the attack revert: it is dropped.
    Passing, or failing by an assertion (the attack may not need the blocked function), keeps it."""
    case = ctx.case
    variant = blocked_variant(case)
    if variant is None:
        return {"checked": False, "why": "no function contains a reported line", "intolerant": [], "notes": []}
    cc = ctx.compile(variant, case.file_name, ctx.work / "compile_blocked")
    if not cc["compiles"]:
        return {"checked": False, "why": "the blocked variant does not compile", "intolerant": [], "notes": []}
    fr = fp.run(variant, test, solc=cc["solc"], timeout_s=ctx.forge_timeout("the revert-tolerance check"))
    if not fr.built or (fr.tests.get("setUp") or {}).get("status") == "fail":
        return {"checked": False, "why": "setUp fails on the blocked variant", "intolerant": [], "notes": []}
    res = {n: (fr.tests.get(n) or {}) for n in attack}
    intolerant = [n for n, t in res.items() if t.get("status") == "fail" and not t.get("assertion")]
    notes = []
    for n in intolerant[:2]:
        tr = fp.trace(variant, test, solc=cc["solc"], test=n.split("::")[-1], timeout_s=ctx.forge_timeout("a call trace"))
        notes.append(P3.REVERT_INTOLERANT.format(name=n, trace=tr or "  (no trace)"))
    return {"checked": True, "results": {n: t.get("status", "missing") + ("/assertion" if t.get("assertion") else "")
                                         for n, t in res.items()},
            "intolerant": intolerant, "notes": notes}


def _draft_property(ctx: ArmContext, fp: ForgeProject, rec: dict, rev3: bool = False, rev: int | None = None,
                    fixture: str | None = None) -> tuple[str | None, dict | None]:
    case = ctx.case
    rev = rev or (3 if rev3 else 2)
    rev3 = rev >= 3
    contract = P.contract_section(case.file_name, case.source)
    if rev >= 4 and fixture is not None:
        prompt = P4.PROPERTY.format(report=case.report(), contract=contract, safety=P3.safety_text(case.category),
                                    fixture=fixture.rstrip("\n"))
    elif rev3:
        prompt = P3.PROPERTY.format(report=case.report(), contract=contract, file_name=case.file_name,
                                    category=case.category,
                                    template=P3.template(case.category, case.file_name, overflow_note=rev >= 4))
    else:
        prompt = P.PROPERTY.format(report=case.report(), contract=contract, file_name=case.file_name)
    msgs = [P.system(), P.user(prompt)]
    for k in range(1, PROPERTY_ATTEMPTS + 1):
        r = ctx.ask(msgs, f"property_{k}")
        test = extract_test(r.content)
        a = {"attempt": k, "call": r.record.get("call"), "done_reason": r.done_reason}
        rec["property"]["attempts"].append(a)
        if test is None:
            feedback = P.NO_TEST if not r.truncated else P.NO_TEST + " (the reply was cut off at the output limit)"
            a["problem"] = "no test file in the reply"
        elif forbidden_uses(test):
            bad = forbidden_uses(test)
            a.update(problem="forbidden: " + ", ".join(bad), file=ctx.save(f"property/attempt_{k}.t.sol", test))
            feedback = f"The test file uses {', '.join(bad)}, which is not allowed."
        else:
            a["file"] = ctx.save(f"property/attempt_{k}.t.sol", test)
            fr = fp.run(case.source, test, solc=case.solc, timeout_s=ctx.forge_timeout("the property check"))
            chk = check_property(fr)
            if rev3 and fr.built:
                if chk["kept"]["attack"]:
                    rt = revert_tolerance(ctx, fp, test, chk["kept"]["attack"])
                    a["revert_tolerance"] = {k2: v for k2, v in rt.items() if k2 != "notes"}
                    if rt["intolerant"]:
                        chk["kept"]["attack"] = [n for n in chk["kept"]["attack"] if n not in rt["intolerant"]]
                        chk["notes"] += rt["notes"]
                        chk["valid"] = bool(chk["kept"]["legit"]) and bool(chk["kept"]["attack"])
                if not chk["valid"]:
                    failing = [n for n, t in fr.tests.items() if t["status"] == "fail" and not t["assertion"]]
                    chk["notes"] += _with_traces(ctx, fp, case.source, test, case.solc, failing)
                    if rev >= 4:
                        chk["notes"] += _overflow_notes(fr.tests)
            a.update(check={k2: chk[k2] for k2 in ("valid", "kept", "notes", "results")}, forge_wall_s=fr.wall_s)
            if chk["valid"]:
                return test, chk["kept"]
            feedback = "\n".join(chk["notes"])
        msgs = msgs + [P.assistant(r.content), P.user(P.PROPERTY_FEEDBACK.format(feedback=feedback))]
    return None, None


def _gate(ctx: ArmContext, fp: ForgeProject, patched: str | None, suites: list, label: str,
          traces: bool = False) -> dict:
    case = ctx.case
    g: dict = {"label": label, "passed": False}
    if patched is None:
        g.update(stage="extract", why="no complete fixed contract in the reply")
        return g
    g["changed_lines"] = changed_lines(case.source, patched)
    if g["changed_lines"] == 0:
        g.update(stage="extract", why="the reply repeats the original contract unchanged")
        return g
    cc = ctx.compile(patched, case.file_name, ctx.work / f"compile_{label}")
    g["solc"] = cc["solc"]
    if not cc["compiles"]:
        g.update(stage="compile", why="does not compile: " + (cc.get("errors") or "")[:700])
        return g
    g["runs"] = []
    for name, test_src, kept in suites:
        fr = fp.run(patched, test_src, solc=cc["solc"], timeout_s=ctx.forge_timeout("a gate run"))
        run = {"suite": name, "built": fr.built, "wall_s": fr.wall_s,
               "tests": {t: (fr.tests.get(t) or {}).get("status", "missing") for t in kept["legit"] + kept["attack"]}}
        g["runs"].append(run)
        if not fr.built:
            g.update(stage=name, why="the property tests do not build against it: " + fr.errors[:500])
            return g
        bad = []
        for t in kept["legit"]:
            r = fr.tests.get(t) or {}
            if r.get("status") != "pass":
                bad.append(f"{t} now fails ({r.get('reason') or r.get('status', 'missing')})")
        for t in kept["attack"]:
            r = fr.tests.get(t) or {}
            if r.get("status") != "pass":
                bad.append(f"{t} still fails ({r.get('reason') or r.get('status', 'missing')})")
        if bad:
            why = "; ".join(bad)[:900]
            if traces:
                first = next((t for t in kept["legit"] + kept["attack"]
                              if (fr.tests.get(t) or {}).get("status") == "fail"
                              and not (fr.tests.get(t) or {}).get("assertion")), None)
                if first:
                    tr = fp.trace(patched, test_src, solc=cc["solc"], test=first.split("::")[-1], max_lines=14,
                                  timeout_s=ctx.forge_timeout("a call trace"))
                    if tr:
                        why += f"\n  Call trace of {first} on this candidate (Foundry):\n{tr}"
            g.update(stage=name, why=why)
            return g
    g.update(passed=True, stage="passed", why="")
    return g


def _reattack(ctx: ArmContext, fp: ForgeProject, patched: str, solc: str, prop: str, label: str) -> dict:
    case = ctx.case
    r = ctx.ask([P.system(), P.user(P.REATTACK.format(report=case.report(), property=prop.rstrip("\n"),
                                                      file_name=case.file_name, patched=patched.rstrip("\n")))],
                f"reattack_{label}")
    out: dict = {"call": r.record.get("call"), "valid": False}
    test = extract_test(r.content)
    if test is None:
        out["why"] = "no test file in the reply"
        return out
    out["file"] = ctx.save(f"reattack/{label}.t.sol", test)
    bad = forbidden_uses(test)
    if bad:
        out["why"] = "uses " + ", ".join(bad)
        return out
    on_patch = fp.run(patched, test, solc=solc, timeout_s=ctx.forge_timeout("the fresh attack"))
    if not on_patch.built:
        out["why"] = "does not compile: " + on_patch.errors[:300]
        return out
    is_re = lambda n: n.split("::")[-1].startswith("test_attack_reattack")  # noqa: E731
    breaking = sorted(n for n, t in on_patch.tests.items() if is_re(n) and t["status"] == "fail" and t["assertion"])
    out["on_patch"] = {n: t["status"] + ("/assertion" if t["assertion"] else "") for n, t in on_patch.tests.items()}
    if not breaking:
        out["why"] = "no test_attack_reattack_* test fails by an assertion on the fixed contract"
        return out
    on_orig = fp.run(case.source, test, solc=case.solc, timeout_s=ctx.forge_timeout("the fresh attack (original)"))
    confirmed = [n for n in breaking if (on_orig.tests.get(n) or {}).get("status") == "fail"
                 and (on_orig.tests.get(n) or {}).get("assertion")]
    out["on_original"] = {n: t["status"] + ("/assertion" if t["assertion"] else "") for n, t in on_orig.tests.items()}
    out.update(breaking=breaking, confirmed=confirmed, valid=bool(confirmed),
               why="" if confirmed else "the tests that break the fix do not break the original")
    if confirmed:
        out["test"] = test
    return out


def run_patchwarden_v2(ctx: ArmContext, rev3: bool = False, rev: int | None = None) -> tuple[dict, str | None]:
    case = ctx.case
    rev = rev or (3 if rev3 else 2)
    rev3 = rev >= 3
    rec: dict = {"property": {"attempts": []}, "rounds": [], "revision": rev}
    fp = ctx.forge(ctx.work / "forge", case.file_name)
    pool: list[tuple[dict, str]] = []   # every candidate with its text, in generation order

    def submit(g: dict, patched: str, outcome: str = "PATCHED") -> tuple[dict, str]:
        rec.update(outcome=outcome, submitted=g["label"], submitted_changed_lines=g.get("changed_lines"))
        return rec, patched

    try:
        fixture = _draft_fixture(ctx, fp, rec) if rev >= 4 else None
        prop, kept = _draft_property(ctx, fp, rec, rev=rev, fixture=fixture)
        if prop is None:
            rec["outcome"] = "UNSUPPORTED"
            return rec, None
        rec["property"].update(kept=kept, file=ctx.save("property/property.t.sol", prop))
        susp = suspicious_functions(case, prop)
        rec["suspicious"] = susp
        suites: list = [("property", prop, kept)]
        extra: list[str] = []
        history: list[str] = []
        for rnd in range(1, ROUNDS + 1):
            rr: dict = {"round": rnd, "candidates": []}
            rec["rounds"].append(rr)
            cands = []
            for i, hint in enumerate(hints_for(case.category), 1):
                label = f"r{rnd}c{i}"
                prompt = P.CANDIDATE.format(
                    report=case.report(), contract=P.contract_section(case.file_name, case.source),
                    property=prop.rstrip("\n"),
                    extra_tests=P.EXTRA_TESTS.format(tests="\n\n".join(t.rstrip("\n") for t in extra)) if extra else "",
                    suspicious=_suspicious_text(susp), hint=hint, rules=P.RULES,
                    history=P.HISTORY.format(items="\n".join(history)) if history else "",
                    reply=P.REPLY_PATCH.format(file_name=case.file_name))
                r = ctx.ask([P.system(), P.user(prompt)], f"candidate_{label}")
                patched = extract_contract(r.content)
                file = ctx.save(f"candidates/{label}.sol", patched) if patched else None
                g = _gate(ctx, fp, patched, suites, label, traces=rev3)
                g.update(hint=hint, call=r.record.get("call"), done_reason=r.done_reason, file=file)
                rr["candidates"].append(g)
                cands.append((g, patched))
                if patched:
                    pool.append((g, patched))
            passing = sorted([(g, p) for g, p in cands if g["passed"]], key=lambda x: (x[0]["changed_lines"], x[0]["label"]))
            if passing:
                best, best_p = passing[0]
                ra = _reattack(ctx, fp, best_p, best["solc"], prop, f"r{rnd}")
                rr["reattack"] = {k: v for k, v in ra.items() if k != "test"} | {"target": best["label"]}
                best["reattacked"] = True
                if not ra["valid"]:
                    return submit(best, best_p)
                best.update(passed=False, stage="reattack", why="a fresh attack broke it: " + ", ".join(ra["confirmed"]))
                suite = (f"reattack_r{rnd}", ra["test"], {"legit": [], "attack": ra["confirmed"]})
                suites.append(suite)
                extra.append(ra["test"])
                for g, _ in passing[1:]:
                    g["pending_recheck"] = True
                for g, p in passing[1:]:
                    g2 = _gate(ctx, fp, p, [suite], g["label"] + "+reattack", traces=rev3)
                    g["after_reattack"] = {k: g2.get(k) for k in ("passed", "why", "runs")}
                    g.pop("pending_recheck")
                    if not g2["passed"]:
                        g.update(passed=False, stage="reattack", why="a fresh attack broke it: " + g2["why"])
                survivors = [(g, p) for g, p in passing[1:] if g["passed"]]
                if survivors:
                    return submit(*survivors[0])
            for g, p in cands:
                diff = unified_diff(case.source, p, case.file_name) if p else "(no fixed contract in the reply)"
                history.append(P.HISTORY_ITEM.format(label=g["label"], hint=g["hint"], diff=diff[:2500],
                                                     why=g["why"][:2000] if rev3 else g["why"]))
        rec["outcome"] = "NO_PASSING_PATCH"
        return rec, None
    except BudgetExhausted as exc:
        rec["budget_exhausted"] = str(exc)
        alive = sorted([(g, p) for g, p in pool if g.get("passed") and not g.get("pending_recheck")],
                       key=lambda x: (x[0]["changed_lines"], x[0]["label"]))
        if alive:
            g, p = alive[0]
            if not g.get("reattacked"):
                g["note"] = "submitted without the fresh attack: the budget was spent"
            return submit(g, p)
        rec["outcome"] = "BUDGET_EXHAUSTED"
        return rec, None


ARMS = {"patchwarden_v2": run_patchwarden_v2, "control_direct": run_control_direct, "control_compiler": run_control_compiler,
        "patchwarden_v2_rev3": lambda ctx: run_patchwarden_v2(ctx, rev=3),
        "patchwarden_v2_rev4": lambda ctx: run_patchwarden_v2(ctx, rev=4)}
EXPLORATORY_ARMS = ("patchwarden_v2_rev3", "patchwarden_v2_rev4")


def prompts_fingerprint(arm: str, extended: bool = False) -> str:
    """The arm's prompt texts. ``extended`` adds the texts of the harder categories (categories_extra), as recorded
    in the hard-case pre-registration."""
    base = {"patchwarden_v2_rev3": P3.fingerprint(), "patchwarden_v2_rev4": P4.fingerprint()}.get(arm, P.fingerprint())
    if not extended:
        return base
    return hashlib.sha256(json.dumps({"arm": base, "categories_extra": X.fingerprint()},
                                     sort_keys=True).encode()).hexdigest()
INPUTS = ["contract source (sb-heists, pinned revision)", "report: category and @vulnerable_at_lines"]


def run_case(arm: str, case: Case, model: Model, *, results: Path, scratch: Path, budget: Budget | None = None,
             compile: Callable = compile_check, forge: Callable = ForgeProject) -> tuple[dict, str | None]:
    """Run one arm on one case. Model calls go to results/calls/<arm>/<case>/, kept files to
    results/candidates/<arm>/<case>/. InfrastructureError propagates (the caller discards the attempt)."""
    budget = budget or Budget()
    work = scratch / arm / case.key
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    calls = CallLog(results / "calls" / arm / case.key)
    ctx = ArmContext(case, model, budget, calls, work, keep=results / "candidates" / arm / case.key,
                     compile=compile, forge=forge)
    started, t0 = _utc(), time.monotonic()
    rec, patch = ARMS[arm](ctx)
    rec = {"schema": "patchwarden.pilot_v2_run/1", "arm": arm, "case": case.key, "model": model.name,
           "prompts_fingerprint": prompts_fingerprint(arm), "inputs": INPUTS, "started_utc": started, "finished_utc": _utc(),
           "wall_s": round(time.monotonic() - t0, 1), **calls.totals(), "budget": budget.as_dict(),
           "patch_changed_lines": changed_lines(case.source, patch) if patch else None, **rec, "calls": calls.summary}
    return rec, patch
