"""Patch-validation replay (Phase 4.1, Task 1) and legitimate-behaviour probes (Task 4).

Why a separate mode. The confirmation replay (:mod:`patchwarden.replay.foundry_replay`) asserts that the violation
reproduces, so on a repaired contract its test fails *by design*. A validator that reads that test's evidence can
then not distinguish "the repair prevents the violation" from "the harness failed for an unrelated reason". This
module renders its own Foundry test from the same plan (same deployment, inputs, calldata, environment and
observations). The test never asserts the outcome: it records, for every step, whether the call succeeded and its
revert data, the assumption flags, the property value and optional storage/ETH snapshots, and then completes. A
failing patch-validation test therefore means the harness itself failed (e.g. the deployment reverted), never
that the vulnerability was fixed.

Outcomes of the counterexample replay (``classify_counterexample``):

``VIOLATION_PERSISTS``  fresh, matching evidence; the property is violated after the original witness (FAIL);
``PREVENTED_BY_CHECK``  the property holds and the first step that now reverts was stopped by a check the patch
                        introduced or modified (revert message or custom error from the patch, checked arithmetic,
                        or a message-less check added to that function); later reverts are its consequences (PASS);
``NO_VIOLATION``        every step succeeds and the property holds (the patch changed the effect) (PASS);
``UNEXPECTED_REVERT``   the property holds only because a step reverts for a reason not attributable to the patch
                        (UNKNOWN: not counted as mitigation);
``HARNESS_FAILURE``     forge did not complete, exited non-zero or the test did not pass (UNKNOWN);
``EVIDENCE_INVALID``    the witness does not match the plan, or the evidence is missing, stale, from another run,
                        incomplete, structurally different from the witness, or the witness inputs no longer
                        satisfy the property's assumptions (UNKNOWN).

This module lives outside the rules-hashed packages: the detector and the confirmation replay are unchanged.
"""

from __future__ import annotations

import json
import re
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from patchwarden.config import Config
from patchwarden.properties.harness import (
    CONSTANTS,
    HEADER,
    capture,
    deploy_setup_lines,
    funding_lines,
    input_state_decls,
    obs_by_point,
    observation_state_decls,
    render_inputs,
    step_calldata_expr,
)
from patchwarden.properties.plan import CheckPlan
from patchwarden.replay.foundry_replay import _ser_obs, expected_steps
from patchwarden.symbolic.witness import check_witness_matches_plan
from patchwarden.toolchain import halmos as H
from patchwarden.toolchain.foundry import TargetCompileSpec, create_workspace, forge_test
from patchwarden.util.jsonio import read_json

PATCH_REPLAY_SCHEMA = "patchwarden.patch_replay/1"
VIOLATION_PERSISTS = "VIOLATION_PERSISTS"
PREVENTED_BY_CHECK = "PREVENTED_BY_CHECK"
NO_VIOLATION = "NO_VIOLATION"
UNEXPECTED_REVERT = "UNEXPECTED_REVERT"
HARNESS_FAILURE = "HARNESS_FAILURE"
EVIDENCE_INVALID = "EVIDENCE_INVALID"
STAGE_STATUS = {VIOLATION_PERSISTS: "FAIL", PREVENTED_BY_CHECK: "PASS", NO_VIOLATION: "PASS",
                UNEXPECTED_REVERT: "UNKNOWN", HARNESS_FAILURE: "UNKNOWN", EVIDENCE_INVALID: "UNKNOWN"}
CONTRACT = "AegisPatchValidation"
PANIC_NAMES = {0x01: "assert", 0x11: "arithmetic overflow/underflow", 0x12: "division by zero",
               0x21: "invalid enum value", 0x22: "corrupt storage byte array", 0x31: "pop on empty array",
               0x32: "array index out of bounds", 0x41: "memory overflow", 0x51: "invalid internal function"}


# ------------------------------------------------------------------------------------------ revert data
def decode_revert(hexdata: str | None) -> dict:
    """Classify revert data: empty, Error(string), Panic(uint256) or a custom error selector."""
    h = (hexdata or "").lower()
    h = h[2:] if h.startswith("0x") else h
    if not h:
        return {"kind": "empty"}
    sel = "0x" + h[:8]
    if sel == "0x08c379a0" and len(h) >= 8 + 128:
        try:
            n = int(h[8 + 64:8 + 128], 16)
            msg = bytes.fromhex(h[8 + 128:8 + 128 + 2 * n]).decode("utf-8", errors="replace")
            return {"kind": "error", "selector": sel, "message": msg}
        except ValueError:
            pass
    if sel == "0x4e487b71" and len(h) >= 8 + 64:
        code = int(h[8:8 + 64], 16)
        return {"kind": "panic", "selector": sel, "code": code, "message": PANIC_NAMES.get(code, f"panic 0x{code:x}")}
    return {"kind": "custom", "selector": sel, "data": "0x" + h[:200]}


def _keccak_selector(sig: str) -> str:
    from Crypto.Hash import keccak

    k = keccak.new(digest_bits=256)
    k.update(sig.encode())
    return "0x" + k.hexdigest()[:8]


_CANON = {"uint": "uint256", "int": "int256", "byte": "bytes1"}


def _canonical(params: str) -> str:
    out = []
    for p in [x.strip() for x in params.split(",") if x.strip()]:
        t = p.split()[0]
        out.append(_CANON.get(t, t))
    return ",".join(out)


@dataclass
class PatchInfo:
    """What the patch introduced, for attributing a revert to it (Phase 4.1)."""

    edited_functions: list[str] = field(default_factory=list)
    replacements: list[str] = field(default_factory=list)
    originals: list[str] = field(default_factory=list)
    messages_added: list[str] = field(default_factory=list)  # literals in a replacement, absent from its original
    messages_new: list[str] = field(default_factory=list)  # literals absent from the whole original contract
    messages_touched: list[str] = field(default_factory=list)  # literals inside replaced text (new or kept)
    check_functions: list[str] = field(default_factory=list)  # functions where the patch added require/assert/revert
    assert_functions: list[str] = field(default_factory=list)  # functions where the patch added an assert
    unchecked_removed: list[str] = field(default_factory=list)  # functions where the patch removed `unchecked`
    error_selectors: list[str] = field(default_factory=list)  # custom errors the patch reverts with
    reach: dict = field(default_factory=dict)  # entry function -> functions it calls transitively (original facts)
    silent_check_functions: list[str] = field(default_factory=list)  # ORIGINAL functions with message-less checks
    silent_modifiers: list[str] = field(default_factory=list)  # ORIGINAL modifiers with message-less checks
    modifiers: dict = field(default_factory=dict)  # function -> modifiers it applies (original facts)

    def as_dict(self) -> dict:
        return asdict(self)

    def path(self, fn: str | None) -> list[str]:
        return sorted({fn, *self.reach.get(fn, [])} - {None}) if fn else []


_LIT = re.compile(r'"((?:[^"\\\n]|\\.)*)"')


def _lits(text: str) -> list[str]:
    """String literals of ``text``, with escapes decoded so they compare with decoded revert messages."""
    out = []
    for m in _LIT.findall(text or ""):
        if "\\" in m:
            try:
                m = m.encode("latin-1", "backslashreplace").decode("unicode_escape")
            except (UnicodeDecodeError, UnicodeEncodeError):
                pass
        out.append(m)
    return out
_CHECK = re.compile(r"\b(require|assert)\s*\(|\brevert\b")
_COMMENTS = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def _call_args(text: str, open_idx: int) -> list[str] | None:
    """Top-level comma-separated arguments of the call whose '(' is at ``open_idx``."""
    depth, cur, args, i, q = 0, [], [], open_idx, None
    while i < len(text):
        ch = text[i]
        if q:
            cur.append(ch)
            if ch == "\\":
                cur.append(text[i + 1:i + 2])
                i += 1
            elif ch == q:
                q = None
        elif ch in "\"'":
            q = ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            if depth > 1:
                cur.append(ch)
        elif ch == ")":
            depth -= 1
            if depth == 0:
                args.append("".join(cur).strip())
                return [a for a in args if a]
            cur.append(ch)
        elif ch == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    return None


def silent_checks(code: str) -> list[str]:
    """Message-less revert sources in ``code``: require(cond), assert(...), revert(), throw (comments ignored)."""
    code = _COMMENTS.sub("", code)
    out = []
    for m in re.finditer(r"\b(require|assert)\s*\(", code):
        args = _call_args(code, m.end() - 1)
        if m.group(1) == "assert" or (args is not None and len(args) <= 1):
            out.append(code[m.start():m.start() + 60].split(";")[0])
    out += [m.group(0) for m in re.finditer(r"\brevert\s*\(\s*\)|\bthrow\b", code)]
    return out


def _modifier_bodies(text: str) -> dict[str, str]:
    code = _COMMENTS.sub("", text)
    out = {}
    for m in re.finditer(r"\bmodifier\s+([A-Za-z_]\w*)[^{;]*\{", code):
        depth, i = 1, m.end()
        while i < len(code) and depth:
            depth += {"{": 1, "}": -1}.get(code[i], 0)
            i += 1
        out[m.group(1)] = code[m.end():i - 1]
    return out


def call_reach(functions) -> tuple[dict, dict]:
    """(reach, modifiers) from Slither facts: entry signature -> signatures it calls transitively (internal calls;
    canonical names ``Contract.f(types)``), and signature -> applied modifier names."""
    sigs = {f.signature for f in functions if f.signature}
    direct = {f.signature: {c.split(".", 1)[-1] for c in (f.internal_calls or [])} & sigs for f in functions if f.signature}
    reach = {}
    for sig in direct:
        seen, todo = set(), list(direct[sig])
        while todo:
            x = todo.pop()
            if x not in seen:
                seen.add(x)
                todo += list(direct.get(x, ()))
        reach[sig] = sorted(seen - {sig})
    mods = {f.signature: list(f.modifiers or []) for f in functions if f.signature}
    return reach, mods


def patch_info(apply_result, fn_ranges: list[tuple[str, int, int]], patched_text: str, *,
               original_text: str | None = None, reach: dict | None = None,
               modifiers: dict | None = None) -> PatchInfo:
    """Derive :class:`PatchInfo` from an applied proposal; ``fn_ranges`` are (signature, first, last line) of the
    ORIGINAL contract's functions (edit lines refer to the original text); ``reach``/``modifiers`` from
    :func:`call_reach` of the original facts."""
    info = PatchInfo(reach=dict(reach or {}), modifiers=dict(modifiers or {}))
    orig_lits = set(_lits(original_text)) if original_text is not None else None
    for e in apply_result.edits:
        fns = [n for n, a, b in fn_ranges if a <= e.start_line <= b]
        info.edited_functions += fns
        info.replacements.append(e.replacement)
        info.originals.append(e.original)
        old_l, new_l = set(_lits(e.original)), _lits(e.replacement)
        info.messages_touched += new_l
        info.messages_added += [m for m in new_l if m not in old_l]
        info.messages_new += [m for m in new_l if m not in (orig_lits if orig_lits is not None else old_l)]
        rep_c, org_c = _COMMENTS.sub("", e.replacement), _COMMENTS.sub("", e.original)
        if len(_CHECK.findall(rep_c)) > len(_CHECK.findall(org_c)):
            info.check_functions += fns
        if len(re.findall(r"\bassert\s*\(", rep_c)) > len(re.findall(r"\bassert\s*\(", org_c)):
            info.assert_functions += fns
        if len(re.findall(r"\bunchecked\b", rep_c)) < len(re.findall(r"\bunchecked\b", org_c)):
            info.unchecked_removed += fns
        for name in re.findall(r"\brevert\s+([A-Za-z_]\w*)\s*\(", e.replacement):
            m = re.search(r"\berror\s+" + re.escape(name) + r"\s*\(([^)]*)\)", patched_text)
            if m:
                info.error_selectors.append(_keccak_selector(f"{name}({_canonical(m.group(1))})"))
    if original_text is not None:
        lines = original_text.splitlines()
        info.silent_check_functions = [n for n, a, b in fn_ranges if silent_checks("\n".join(lines[a - 1:b]))]
        info.silent_modifiers = sorted(n for n, body in _modifier_bodies(original_text).items() if silent_checks(body))
    for k in ("edited_functions", "messages_added", "messages_new", "messages_touched", "check_functions",
              "assert_functions", "unchecked_removed", "error_selectors", "silent_check_functions"):
        setattr(info, k, sorted(dict.fromkeys(getattr(info, k))))
    return info


def attribute_revert(fn: str | None, rev: dict, info: PatchInfo | None) -> tuple[bool, str]:
    """(justified, why): is this revert explained by a check the patch introduced or modified?

    * ``Error(string)``: the message is new to the contract (only the patch can raise it), or the patch added or
      modified a check with this message in a function on the step's call path;
    * custom error: its selector is one the patch reverts with;
    * ``Panic``: 0x01 from an assert the patch added on the call path; 0x11/0x12 where the patch removed
      ``unchecked`` on the call path (pre-existing checked arithmetic is NOT attributed to the patch);
    * empty revert data: the patch added a check on the call path AND the original code on that path (functions
      and the modifiers they apply) contained no message-less check, so no pre-existing silent revert can
      explain it; otherwise ambiguous (not justified)."""
    if info is None:
        return False, "no patch information"
    kind = rev.get("kind")
    path = info.path(fn)
    on = [f for f in info.edited_functions if f in path]
    msg = rev.get("message")
    if kind == "error":
        if msg in info.messages_new:
            return True, f"revert message {msg!r} was introduced by the patch (it does not occur in the original contract)"
        if on and (msg in info.messages_added or msg in info.messages_touched):
            return True, f"revert message {msg!r} belongs to a check the patch added or modified in {', '.join(on)}"
        return False, f"Error({msg!r}) in {fn} comes from code the patch did not add or modify"
    if kind == "custom":
        if rev.get("selector") in info.error_selectors:
            return True, f"custom error {rev.get('selector')} is raised by the patch"
        return False, f"custom error {rev.get('selector')} in {fn} is not one the patch introduced"
    if kind == "panic":
        code = rev.get("code")
        if code == 0x01 and [f for f in on if f in info.assert_functions]:
            return True, f"an assert the patch added in {', '.join(on)}"
        if code in (0x11, 0x12) and [f for f in on if f in info.unchecked_removed]:
            return True, f"checked arithmetic ({rev.get('message')}) the patch enabled in {', '.join(on)}"
        return False, f"panic ({rev.get('message')}) in {fn} is not attributable to a check the patch introduced"
    if kind == "empty":
        added = [f for f in on if f in info.check_functions]
        if not added:
            return False, f"message-less revert in {fn}, but the patch added no check on its call path"
        silent = [f for f in path if f in info.silent_check_functions]
        smods = sorted({m for f in path for m in info.modifiers.get(f, []) if m in info.silent_modifiers})
        if silent or smods:
            return False, (f"ambiguous message-less revert in {fn}: the original code on its call path already "
                           f"contains message-less checks ({', '.join(silent + smods)})")
        return True, (f"a message-less check the patch added in {', '.join(added)} (the original call path had no "
                      "message-less check)")
    return False, f"{kind} revert in {fn} is not attributable to a check the patch introduced"


# ------------------------------------------------------------------------------------------ snapshots / cases
@dataclass
class SnapshotSpec:
    """Storage words and ETH balances captured before/after a probe (compared original vs patched)."""

    slots: list[tuple[str, str]] = field(default_factory=list)  # (name, Solidity bytes32 slot expression)
    accounts: list[tuple[str, str]] = field(default_factory=list)  # (name, Solidity address expression)


@dataclass
class RawCall:
    """A concrete call that is not a plan step (behaviour probes): caller, calldata and value as Solidity
    expressions."""

    caller: str
    calldata: str
    value: str = "0"
    label: str = ""


@dataclass
class ReplayCase:
    name: str  # Solidity identifier suffix
    leaves: dict  # witness leaf values for this case
    steps: list[int] | None = None  # plan step indices to execute (None: all)
    callers: dict[int, str] | None = None  # per-step caller override (Solidity address expressions)
    evaluate_property: bool = True
    snapshot: SnapshotSpec | None = None
    fund: list[str] = field(default_factory=list)  # extra accounts to fund (Solidity expressions)
    calls: list[RawCall] | None = None  # raw calls instead of plan steps (no property evaluation)


def _step_lines(plan: CheckPlan, i: int, caller: str, key: str, caps) -> list[str]:
    st = plan.steps[i]
    value = st.value_local or "0"
    lines = [f"// --- step {i}: {st.function.signature if st.function else '<symbolic calldata>'} ---",
             f"vm.roll({st.block_number});", f"vm.warp({st.block_timestamp});",
             f"cd{i} = {step_calldata_expr(st)};", f"vm.prank({caller}, {caller});",
             f"{{ (bool s_, bytes memory r_) = target.call{{value: {value}}}(cd{i}); ok{i} = s_; ret{i} = r_; }}"]
    for obs in (caps.get(i + 1, []) if caps is not None else []):
        lines += capture(obs, declare=False)
    lines += [f'vm.serializeAddress("{key}", "s{i}.caller", {caller});',
              f'vm.serializeUint("{key}", "s{i}.value", uint256({value}));',
              f'vm.serializeBytes("{key}", "s{i}.calldata", cd{i});',
              f'vm.serializeBool("{key}", "s{i}.ok", ok{i});',
              f'vm.serializeBytes("{key}", "s{i}.ret", ret{i});',
              f'vm.serializeUint("{key}", "s{i}.block_number", block.number);',
              f'vm.serializeUint("{key}", "s{i}.block_timestamp", block.timestamp);']
    return lines


def _snapshot_lines(snap: SnapshotSpec | None, key: str, when: str) -> list[str]:
    if snap is None:
        return []
    out = []
    for name, slot in snap.slots:
        out.append(f'vm.serializeBytes32("{key}", "snap.{when}.{name}", vm.load(target, {slot}));')
    for name, addr in snap.accounts:
        out.append(f'vm.serializeUint("{key}", "eth.{when}.{name}", ({addr}).balance);')
    return out


def _raw_case_lines(c: ReplayCase, key: str, token: str) -> list[str]:
    body = [f'vm.serializeString("{key}", "run_token", "{token}");', f'vm.serializeString("{key}", "case", "{c.name}");',
            f'vm.serializeAddress("{key}", "target", target);', f'vm.serializeUint("{key}", "raw_calls", {len(c.calls)});']
    body += [f"vm.deal({a}, 100 ether);" for a in c.fund]
    body += _snapshot_lines(c.snapshot, key, "pre")
    for i, rc in enumerate(c.calls):
        body += ["{", f"    bytes memory c_ = {rc.calldata};", f"    vm.prank({rc.caller}, {rc.caller});",
                 f"    (bool s_, bytes memory r_) = target.call{{value: {rc.value}}}(c_);",
                 f'    vm.serializeBool("{key}", "r{i}.ok", s_);', f'    vm.serializeBytes("{key}", "r{i}.ret", r_);',
                 f'    vm.serializeBytes("{key}", "r{i}.calldata", c_);', "}"]
    body += _snapshot_lines(c.snapshot, key, "post")
    body += [f'vm.writeJson(vm.serializeBool("{key}", "completed", true), "./aegis-out/{c.name}.json");']
    return ["        " + x for x in body]


def render_suite(plan: CheckPlan, cases: list[ReplayCase], token: str, target_file: str = "Target.sol",
                 harness_solc: str = "0.8.28") -> str:
    caps = obs_by_point(plan.observations)
    n = plan.sequence_depth
    state = [*input_state_decls(plan), *observation_state_decls(plan),
             "    bool internal assumptionsHold;", "    bool internal postAssumptionsHold;", "    bool internal propertyHolds;",
             *[f"    bytes internal cd{i};" for i in range(n)], *[f"    bytes internal ret{i};" for i in range(n)]]
    tests = []
    for c in cases:
        key = f"aegis_{c.name}"
        if c.calls is not None:
            tests += [f"    function test_{c.name}() public {{", *_raw_case_lines(c, key, token), "    }", ""]
            continue
        steps = list(range(n)) if c.steps is None else list(c.steps)
        body = render_inputs(plan, leaf_values=c.leaves, declare=False)
        body += [f"        bool ok{i};" for i in range(n)]
        body += [f'        vm.serializeString("{key}", "run_token", "{token}");',
                 f'        vm.serializeString("{key}", "case", "{c.name}");',
                 f'        vm.serializeAddress("{key}", "target", target);',
                 f'        vm.serializeUint("{key}", "steps", {len(steps)});']
        if c.evaluate_property:
            for o in caps.get(0, []):
                body += ["        " + s for s in capture(o, declare=False)]
            body += ["        assumptionsHold = true;"]
            body += [f"        assumptionsHold = assumptionsHold && ({a});" for a in
                     plan.env_assumptions_sol + plan.assumptions_sol]
            # each assumption separately (env first, then the property's), so a probe can tell WHY it is out of scope
            body += [f'        vm.serializeBool("{key}", "assume.{j}", ({a}));' for j, a in
                     enumerate(plan.env_assumptions_sol + plan.assumptions_sol)]
            body += ["        " + _ser_obs(o).replace("(obj,", f'("{key}",') for o in caps.get(0, [])]
        body += funding_lines(plan)
        body += [f"        vm.deal({a}, {plan.env.caller_balance});" for a in c.fund]
        body += ["        " + x for x in _snapshot_lines(c.snapshot, key, "pre")]
        for i in steps:
            caller = (c.callers or {}).get(i, plan.steps[i].caller_local)
            body += ["        " + x for x in _step_lines(plan, i, caller, key, caps if c.evaluate_property else None)]
        body += ["        " + x for x in _snapshot_lines(c.snapshot, key, "post")]
        if c.evaluate_property:
            body += ["        postAssumptionsHold = true;"]
            body += [f"        postAssumptionsHold = postAssumptionsHold && ({a});" for a in plan.post_assumptions_sol]
            for point in sorted(p for p in caps if p > 0):
                body += ["        " + _ser_obs(o).replace("(obj,", f'("{key}",') for o in caps[point]]
            body += [f"        propertyHolds = {plan.assertion_sol};",
                     f'        vm.serializeBool("{key}", "assumptions_hold", assumptionsHold);',
                     f'        vm.serializeBool("{key}", "post_assumptions_hold", postAssumptionsHold);',
                     f'        vm.serializeBool("{key}", "property_holds", propertyHolds);']
        body += [f'        vm.writeJson(vm.serializeBool("{key}", "completed", true), "./aegis-out/{c.name}.json");']
        body += [f"        ok{i};" for i in range(n)]  # silence unused-variable warnings; never asserted
        tests += [f"    function test_{c.name}() public {{", *body, "    }", ""]
    lines = [HEADER.format(harness_solc=harness_solc, extra_imports=""), f"contract {CONTRACT} is Test {{",
             CONSTANTS.format(deployer=plan.deployer), *state, "",
             "    function setUp() public {", *deploy_setup_lines(plan, target_file), "    }", "", *tests, "}"]
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------------------------ execution
@dataclass
class SuiteRun:
    ok_run: bool  # forge completed with exit 0
    timed_out: bool
    returncode: int | None
    tests: dict  # test name -> {"status", "reason"}
    evidence: dict  # case name -> evidence dict (fresh + token-checked) or None
    problems: dict  # case name -> list of evidence problems
    stderr_tail: str
    test_file: str
    workdir: str
    wall_s: float


def run_suite(cfg: Config, workdir: Path, sources: dict[str, str], spec: TargetCompileSpec, plan: CheckPlan,
              cases: list[ReplayCase], target_file: str, timeout_s: float = 300) -> SuiteRun:
    workdir = Path(workdir).resolve()
    token = secrets.token_hex(16)
    src = render_suite(plan, cases, token, target_file, cfg.get("tools.harness_solc", "0.8.28"))
    create_workspace(cfg, workdir, spec, sources, {f"test/{CONTRACT}.t.sol": src})
    out = workdir / "aegis-out"
    for c in cases:
        (out / f"{c.name}.json").unlink(missing_ok=True)
    t0 = time.time()
    tf = forge_test(cfg, workdir, match_contract=CONTRACT, verbosity=2, timeout=timeout_s)
    tests: dict = {}
    try:
        data = json.loads(tf.stdout[tf.stdout.index("{"):])
        for suite, body in data.items():
            if suite.endswith(f":{CONTRACT}"):
                for name, tr in (body.get("test_results") or {}).items():
                    tests[name.split("(")[0]] = {"status": tr.get("status"), "reason": tr.get("reason")}
    except ValueError:
        pass
    evidence, problems = {}, {}
    for c in cases:
        p = out / f"{c.name}.json"
        probs = []
        ev = None
        if not p.is_file():
            probs.append("no evidence file was written")
        else:
            if p.stat().st_mtime < t0 - 1.0:
                probs.append("evidence file predates this run (stale)")
            try:
                ev = read_json(p)
            except (ValueError, OSError):
                probs.append("evidence file is not valid JSON")
            if ev is not None:
                if ev.get("run_token") != token:
                    probs.append("evidence run token does not match this run")
                if ev.get("case") != c.name:
                    probs.append("evidence belongs to another case")
                if ev.get("completed") is not True:
                    probs.append("evidence is incomplete")
        evidence[c.name] = ev if not probs else None
        problems[c.name] = probs
    return SuiteRun(ok_run=bool(tf.returncode == 0 and not tf.timed_out), timed_out=bool(tf.timed_out),
                    returncode=tf.returncode, tests=tests, evidence=evidence, problems=problems,
                    stderr_tail=H.strip_ansi(tf.stderr or "")[-1500:], test_file=str(workdir / "test" / f"{CONTRACT}.t.sol"),
                    workdir=str(workdir), wall_s=round(time.time() - t0, 2))


def case_raw_calls(ev: dict) -> list[dict]:
    out = []
    for i in range(int(ev.get("raw_calls") or 0)):
        ok = ev.get(f"r{i}.ok")
        out.append({"index": i, "ok": ok, "calldata": str(ev.get(f"r{i}.calldata", "")).lower(),
                    "revert": None if ok else decode_revert(ev.get(f"r{i}.ret"))})
    return out


def case_steps(ev: dict) -> list[dict]:
    out = []
    for i in range(int(ev.get("steps") or 0)):
        out.append({"index": i, "caller": ev.get(f"s{i}.caller"), "value": ev.get(f"s{i}.value"),
                    "calldata": str(ev.get(f"s{i}.calldata", "")).lower(), "ok": ev.get(f"s{i}.ok"),
                    "revert": None if ev.get(f"s{i}.ok") else decode_revert(ev.get(f"s{i}.ret")),
                    "block_number": ev.get(f"s{i}.block_number"), "block_timestamp": ev.get(f"s{i}.block_timestamp")})
    return out


# ------------------------------------------------------------------------------------------ counterexample replay
@dataclass
class PatchReplayResult:
    schema: str
    outcome: str
    stage_status: str
    reason: str
    checks: dict
    steps: list[dict] = field(default_factory=list)
    first_revert: dict | None = None
    attribution: str | None = None
    assumptions_hold: bool | None = None
    post_assumptions_hold: bool | None = None
    property_holds: bool | None = None
    observations: dict = field(default_factory=dict)
    forge: dict = field(default_factory=dict)
    test_file: str | None = None
    patch_info: dict | None = None
    preexisting_reverts: list[int] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


def classify_counterexample(*, structural_problems: list[str], run_ok: bool, timed_out: bool, test_status: str | None,
                            evidence: dict | None, evidence_problems: list[str], witness: dict,
                            info: PatchInfo | None, target_addr: int | None = None,
                            original_step_ok: list | None = None, test_reason: str | None = None) -> PatchReplayResult:
    """Pure outcome decision for the patch-validation replay of the ORIGINAL witness (see the module docstring).
    ``original_step_ok`` (per step: did it succeed in the confirmed replay on the ORIGINAL contract) lets a step
    that already reverted there be ignored: only reverts that are new on the patched contract are attributed."""
    checks = {"witness_matches_plan": not structural_problems, "forge_completed": not timed_out,
              "forge_exit_ok": run_ok, "harness_passed": test_status == "Success",
              "evidence_valid": evidence is not None and not evidence_problems}

    def res(outcome, reason, **kw):
        return PatchReplayResult(PATCH_REPLAY_SCHEMA, outcome, STAGE_STATUS[outcome], reason, checks,
                                 patch_info=info.as_dict() if info else None, **kw)
    if structural_problems:
        return res(EVIDENCE_INVALID, "the witness does not match the replay plan: " + "; ".join(structural_problems)[:300])
    if timed_out:
        return res(HARNESS_FAILURE, "the patch-validation harness did not complete (timeout)")
    if not run_ok or test_status != "Success":
        why = f": {test_reason}" if test_reason else ""
        return res(HARNESS_FAILURE, f"the patch-validation harness failed (test status {test_status!r}{why}); a "
                   "failing harness is never evidence that the vulnerability was fixed")
    if evidence is None or evidence_problems:
        return res(EVIDENCE_INVALID, "replay evidence is missing or invalid: " + "; ".join(evidence_problems)[:300])
    steps = case_steps(evidence)
    exp = expected_steps(witness, target_addr if target_addr is not None else
                         (int(evidence["target"], 16) if isinstance(evidence.get("target"), str) else None))
    mism = []
    if len(steps) != len(exp):
        mism.append(f"{len(steps)} recorded vs {len(exp)} expected steps")
    for s, e in zip(steps, exp):
        for k in ("caller", "value", "calldata", "block_number", "block_timestamp"):
            got = s[k]
            got = int(got, 16) if k == "caller" and isinstance(got, str) else (int(got) if isinstance(got, (int, float))
                                                                              or (isinstance(got, str) and got.isdigit())
                                                                              else got)
            if got != e[k]:
                mism.append(f"step {s['index']} {k}: recorded {got!r} != witness {e[k]!r}")
    checks["steps_match_witness"] = not mism
    obs = {k: v for k, v in evidence.items() if "@" in k}
    base = dict(steps=steps, assumptions_hold=evidence.get("assumptions_hold"),
                post_assumptions_hold=evidence.get("post_assumptions_hold"),
                property_holds=evidence.get("property_holds"), observations=obs)
    if mism:
        return res(EVIDENCE_INVALID, "recorded transactions differ from the witness: " + "; ".join(mism[:4]), **base)
    checks["assumptions_hold"] = evidence.get("assumptions_hold") is True
    if evidence.get("assumptions_hold") is not True:
        return res(EVIDENCE_INVALID, "the witness inputs no longer satisfy the property's assumptions on the patched "
                   "contract, so the replay says nothing about the violation", **base)
    if evidence.get("property_holds") is False:
        return res(VIOLATION_PERSISTS, "the original counterexample still violates the property on the patched "
                   "contract", **base)
    if evidence.get("property_holds") is not True:
        return res(EVIDENCE_INVALID, "the property value was not recorded", **base)
    reverted_all = [s for s in steps if s["ok"] is False]
    orig = list(original_step_ok or [])
    reverted = [s for s in reverted_all if not (s["index"] < len(orig) and orig[s["index"]] is False)]
    if len(reverted) != len(reverted_all):
        base["preexisting_reverts"] = [s["index"] for s in reverted_all if s not in reverted]
    if not reverted:
        if evidence.get("post_assumptions_hold") is not True:
            return res(EVIDENCE_INVALID, "post-sequence assumptions do not hold although every step succeeded", **base)
        return res(NO_VIOLATION, "every step of the original witness succeeds and the property holds (the patch "
                   "changed the effect without reverting)", **base)
    first = reverted[0]
    fn = (witness.get("steps") or [{}] * (first["index"] + 1))[first["index"]].get("function")
    justified, why = attribute_revert(fn, first["revert"] or {}, info)
    if justified:
        cascade = [s["index"] for s in reverted[1:]]
        return res(PREVENTED_BY_CHECK, f"the violation is prevented: step {first['index']} ({fn}) is stopped by a "
                   f"check - {why}" + (f"; later step(s) {cascade} revert as a consequence" if cascade else ""),
                   first_revert={"index": first["index"], "function": fn, **(first["revert"] or {})},
                   attribution=why, **base)
    return res(UNEXPECTED_REVERT, f"the property holds only because step {first['index']} ({fn}) reverts, and {why}; "
               "this is not counted as mitigation", first_revert={"index": first["index"], "function": fn,
                                                                  **(first["revert"] or {})}, attribution=why, **base)


def replay_counterexample(cfg: Config, workdir: Path, patched_sources: dict[str, str], spec: TargetCompileSpec,
                          plan: CheckPlan, witness: dict, target_file: str, info: PatchInfo | None,
                          timeout_s: float = 300, original_step_ok: list | None = None) -> PatchReplayResult:
    problems = check_witness_matches_plan(witness, plan)
    if problems:
        return classify_counterexample(structural_problems=problems, run_ok=False, timed_out=False, test_status=None,
                                       evidence=None, evidence_problems=[], witness=witness, info=info)
    case = ReplayCase(name="cex", leaves=witness["leaves"])
    run = run_suite(cfg, workdir, patched_sources, spec, plan, [case], target_file, timeout_s)
    t = run.tests.get("test_cex") or {}
    setup = run.tests.get("setUp") or {}
    reason = t.get("reason") or (f"setUp failed: {setup.get('reason')}" if setup.get("status") == "Failure" else None)
    if reason is None and not run.tests:
        reason = "forge reported no test result" + (f" ({run.stderr_tail.strip().splitlines()[-1][:200]})"
                                                     if run.stderr_tail.strip() else "")
    r = classify_counterexample(structural_problems=[], run_ok=run.ok_run, timed_out=run.timed_out,
                                test_status=t.get("status"), test_reason=reason,
                                evidence=run.evidence.get("cex"), evidence_problems=run.problems.get("cex") or [],
                                witness=witness, info=info, original_step_ok=original_step_ok)
    r.forge = {"returncode": run.returncode, "timed_out": run.timed_out, "wall_s": run.wall_s,
               "test": run.tests.get("test_cex"), "setUp": run.tests.get("setUp"),
               "stderr_tail": run.stderr_tail[-600:]}
    r.test_file = run.test_file
    return r
