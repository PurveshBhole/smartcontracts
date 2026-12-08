"""Concrete counterexample confirmation with Foundry.

A symbolic witness is turned into a concrete Foundry test that runs on the EVM against the
*original* compiled contract (not the sanitized detector copy). The test body is rendered from the
same plan as the symbolic harness, with the witness's concrete values in place of the symbolic
inputs, so it deploys identically, pins the same environment and executes every witness step in
order, each in its own block. It records per-step evidence and evaluates the property's
assumptions and assertion, then writes ``aegis-out/replay.json`` stamped with a fresh run token.

A witness is CONFIRMED only if **all** of the following hold (Phase 1.1 hardening):

* the witness structurally matches the plan (sequence, step count, inputs, block schedule);
* ``forge test`` completed (no timeout), exited 0, and reported ``test_replay()`` as ``Success``;
* the evidence file exists, was written during this run (mtime) and carries this run's token;
* the recorded steps match the witness exactly (callers, values, calldata, blocks, timestamps);
* the witness inputs satisfied the property assumptions and post-sequence assumptions;
* the property assertion evaluated to false (violation reproduced).

Anything else is UNCONFIRMED, with the failed checks listed.
"""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from patchwarden.config import Config
from patchwarden.properties.dsl import Observation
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
    sequence_lines,
)
from patchwarden.properties.plan import CheckPlan
from patchwarden.symbolic.witness import check_witness_matches_plan, render_calldata
from patchwarden.toolchain import halmos as H
from patchwarden.toolchain.foundry import TargetCompileSpec, create_workspace, forge_test, forge_test_traces
from patchwarden.util.jsonio import read_json

REPLAY_SCHEMA = "patchwarden.replay/2"
CONFIRMED = "CONFIRMED"
UNCONFIRMED = "UNCONFIRMED"
EVIDENCE_REL = Path("aegis-out") / "replay.json"


@dataclass
class ReplayResult:
    schema: str
    property_id: str
    check_id: str
    contract: str
    sequence: list[str]
    method: str  # "foundry_test"
    status: str  # CONFIRMED | UNCONFIRMED
    reason: str
    checks: dict = field(default_factory=dict)
    violation_reproduced: bool | None = None
    assumptions_hold: bool | None = None
    pre_state: dict = field(default_factory=dict)
    post_state: dict = field(default_factory=dict)
    executed_steps: list[dict] = field(default_factory=list)
    transaction_sequence: list[dict] = field(default_factory=list)
    environment: dict = field(default_factory=dict)
    observable_behavior: str = ""
    property_assertion: str = ""
    symbolic_constraints: list[str] = field(default_factory=list)
    attacker_model: str = "eoa"
    execution_logs: str = ""
    test_source_file: str | None = None
    evidence_file: str | None = None
    run_token: str | None = None
    forge: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)


def _obs_key(o: Observation) -> str:
    return f"{o.text.replace(chr(34), chr(39))} [{o.local}@{o.point}]"


def _ser_obs(o: Observation) -> str:
    key = _obs_key(o)
    if o.kind == "eth" or o.sol_type.startswith("uint"):
        return f'vm.serializeUint(obj, "{key}", uint256({o.local}));'
    if o.sol_type == "address":
        return f'vm.serializeAddress(obj, "{key}", {o.local});'
    if o.sol_type == "bool":
        return f'vm.serializeBool(obj, "{key}", {o.local});'
    if o.sol_type.startswith("int"):
        return f'vm.serializeInt(obj, "{key}", int256({o.local}));'
    return f'vm.serializeBytes32(obj, "{key}", bytes32({o.local}));'


def replay_contract_name(plan: CheckPlan) -> str:
    return "AegisReplay_" + "".join(ch if ch.isalnum() else "_" for ch in plan.property_id)[:60]


def generate_replay_test(plan: CheckPlan, witness: dict, token: str, target_file: str = "Target.sol",
                         harness_solc: str = "0.8.28") -> str:
    """Concrete replay test rendered from the same plan code as the symbolic harness.

    Every scalar of the replay (witness inputs, observations, verdict flags) is a storage variable
    of the test contract instead of a stack local: the replay serialises per-step evidence on top
    of the harness logic, and keeping these values off the stack avoids solc's "stack too deep"
    for sequences whose symbolic harness still compiles."""
    caps = obs_by_point(plan.observations)

    def record_step(i: int) -> list[str]:
        st = plan.steps[i]
        return [f'vm.serializeAddress(obj, "s{i}.caller", {st.caller_local});',
                f'vm.serializeUint(obj, "s{i}.value", {st.value_local or "0"});',
                f'vm.serializeBytes(obj, "s{i}.calldata", cd{i});',
                f'vm.serializeBool(obj, "s{i}.ok", ok{i});',
                f'vm.serializeUint(obj, "s{i}.block_number", block.number);',
                f'vm.serializeUint(obj, "s{i}.block_timestamp", block.timestamp);']

    body: list[str] = []
    body += render_inputs(plan, leaf_values=witness["leaves"], declare=False)
    for o in caps.get(0, []):
        body += ["        " + s for s in capture(o, declare=False)]
    body += [f'        vm.serializeString(obj, "run_token", "{token}");',
             '        vm.serializeAddress(obj, "target", target);',
             f'        vm.serializeUint(obj, "steps", {plan.sequence_depth});',
             "        assumptionsHold = true;"]
    body += [f"        assumptionsHold = assumptionsHold && ({a});" for a in plan.env_assumptions_sol + plan.assumptions_sol]
    body += ["        " + _ser_obs(o) for o in caps.get(0, [])]
    body += funding_lines(plan)
    body += sequence_lines(plan, caps, record_step=lambda i: record_step(i), declare=False)
    body += ["        postAssumptionsHold = true;"]
    body += [f"        postAssumptionsHold = postAssumptionsHold && ({a});" for a in plan.post_assumptions_sol]
    for point in sorted(p for p in caps if p > 0):
        body += ["        " + _ser_obs(o) for o in caps[point]]
    body += [f"        propertyHolds = {plan.assertion_sol};",
             "        violated = !propertyHolds;",
             '        vm.serializeBool(obj, "assumptions_hold", assumptionsHold);',
             '        vm.serializeBool(obj, "post_assumptions_hold", postAssumptionsHold);',
             '        vm.serializeBool(obj, "property_holds", propertyHolds);',
             f'        vm.writeJson(vm.serializeBool(obj, "violation_reproduced", violated), '
             f'"./{EVIDENCE_REL.as_posix()}");',
             '        assertTrue(assumptionsHold, "patchwarden: witness inputs violate the property assumptions");',
             '        assertTrue(postAssumptionsHold, "patchwarden: witness violates post-sequence assumptions");',
             '        assertTrue(violated, "patchwarden: witness did not reproduce the property violation");']
    state = ['    string internal constant obj = "aegis_replay";',
             *input_state_decls(plan), *observation_state_decls(plan),
             "    bool internal assumptionsHold;", "    bool internal postAssumptionsHold;",
             "    bool internal propertyHolds;", "    bool internal violated;"]
    lines = [HEADER.format(harness_solc=harness_solc, extra_imports=""),
             f"contract {replay_contract_name(plan)} is Test {{",
             CONSTANTS.format(deployer=plan.deployer), *state, "",
             "    function setUp() public {", *deploy_setup_lines(plan, target_file), "    }", "",
             "    function test_replay() public {", *body, "    }", "}"]
    return "\n".join(lines) + "\n"


def _parse_test_status(stdout: str, contract: str) -> tuple[str | None, str | None]:
    """(status, reason) of test_replay() from `forge test --json` output."""
    try:
        start = stdout.index("{")
        data = json.loads(stdout[start:])
    except (ValueError, json.JSONDecodeError):
        return None, "forge produced no parseable JSON"
    for suite, body in data.items():
        if not suite.endswith(f":{contract}"):
            continue
        for name, tr in (body.get("test_results") or {}).items():
            if name.startswith("test_replay"):
                return tr.get("status"), tr.get("reason")
    return None, "test_replay() not found in forge results"


def _as_int(v) -> int | None:
    try:
        return int(v, 0) if isinstance(v, str) else int(v)
    except (TypeError, ValueError):
        return None


def expected_steps(witness: dict, target_addr: int | None) -> list[dict]:
    out = []
    for st in witness.get("steps", []):
        try:
            cd = st["calldata"] or render_calldata(st, target_addr)
        except Exception:
            cd = None
        out.append({"caller": int(st["caller"], 16), "value": int(st["value"]),
                    "calldata": (cd or "").lower(), "block_number": int(st["block_number"]),
                    "block_timestamp": int(st["block_timestamp"])})
    return out


def decide_confirmation(*, forge_completed: bool, forge_returncode: int | None, test_status: str | None,
                        evidence: dict | None, evidence_mtime: float | None, run_started: float, token: str,
                        witness: dict, structural_problems: list[str]) -> tuple[str, dict, list[str]]:
    """Pure decision: (status, named checks, failure reasons). CONFIRMED only if every check holds."""
    checks: dict[str, bool] = {}
    reasons: list[str] = []

    def chk(name: str, ok: bool, why: str) -> None:
        checks[name] = bool(ok)
        if not ok:
            reasons.append(why)

    chk("witness_matches_plan", not structural_problems, "; ".join(structural_problems) or "")
    chk("forge_completed", forge_completed, "forge test did not complete (timeout or failure to start)")
    chk("forge_exit_ok", forge_returncode == 0, f"forge test exited with code {forge_returncode}")
    chk("test_passed", test_status == "Success", f"test_replay() status is {test_status!r}, not 'Success'")
    chk("evidence_present", evidence is not None, "no evidence file was produced by this run")
    ev = evidence or {}
    chk("evidence_fresh", evidence_mtime is not None and evidence_mtime >= run_started - 1.0,
        "evidence file predates this replay run (stale)")
    chk("evidence_token_matches", ev.get("run_token") == token, "evidence run token does not match this run")
    target_addr = _as_int(ev.get("target"))
    exp = expected_steps(witness, target_addr)
    rec_n = _as_int(ev.get("steps"))
    steps_ok = rec_n == len(exp) and bool(exp)
    mismatches = []
    for i, e in enumerate(exp):
        got = {"caller": _as_int(ev.get(f"s{i}.caller")), "value": _as_int(ev.get(f"s{i}.value")),
               "calldata": str(ev.get(f"s{i}.calldata", "")).lower(),
               "block_number": _as_int(ev.get(f"s{i}.block_number")),
               "block_timestamp": _as_int(ev.get(f"s{i}.block_timestamp"))}
        for k in e:
            if got[k] != e[k]:
                mismatches.append(f"step {i} {k}: recorded {got[k]!r} != witness {e[k]!r}")
    if mismatches:
        steps_ok = False
    chk("steps_match_witness", steps_ok,
        "recorded transactions differ from the witness: " + ("; ".join(mismatches[:4]) or
                                                             f"{rec_n} recorded vs {len(exp)} expected steps"))
    chk("assumptions_hold", ev.get("assumptions_hold") is True, "witness inputs do not satisfy the property assumptions")
    chk("post_assumptions_hold", ev.get("post_assumptions_hold") is True,
        "post-sequence assumptions do not hold on replay")
    chk("violation_reproduced", ev.get("violation_reproduced") is True and ev.get("property_holds") is False,
        "the property assertion held on replay (violation not reproduced)")
    status = CONFIRMED if all(checks.values()) else UNCONFIRMED
    return status, checks, [r for r in reasons if r]


@dataclass
class PreparedReplay:
    workdir: Path
    contract: str
    token: str
    test_file: Path
    evidence: Path
    structural_problems: list[str]


def prepare_replay(cfg: Config, workdir: Path, original_sources: dict[str, str], target_spec: TargetCompileSpec,
                   plan: CheckPlan, witness: dict, target_file: str = "Target.sol") -> PreparedReplay:
    workdir = Path(workdir).resolve()
    token = secrets.token_hex(16)
    problems = check_witness_matches_plan(witness, plan)
    name = replay_contract_name(plan)
    src = "" if problems else generate_replay_test(plan, witness, token, target_file,
                                                   cfg.get("tools.harness_solc", "0.8.28"))
    tests = {f"test/{name}.t.sol": src} if src else {}
    create_workspace(cfg, workdir, target_spec, original_sources, tests)
    return PreparedReplay(workdir, name, token, workdir / "test" / f"{name}.t.sol", workdir / EVIDENCE_REL, problems)


def execute_replay(cfg: Config, prep: PreparedReplay, plan: CheckPlan, witness: dict) -> ReplayResult:
    res = ReplayResult(
        schema=REPLAY_SCHEMA, property_id=witness.get("property_id", plan.property_id.split("__")[0]),
        check_id=plan.property_id, contract=plan.contract, sequence=plan.sequence_signature,
        method="foundry_test", status=UNCONFIRMED, reason="", property_assertion=plan.assertion_sol,
        symbolic_constraints=plan.env_assumptions_sol + plan.assumptions_sol,
        attacker_model=witness.get("attacker_model", "eoa"), environment=witness.get("environment", {}),
        test_source_file=str(prep.test_file), run_token=prep.token,
        transaction_sequence=[{k: s.get(k) for k in ("index", "function", "caller", "value", "args", "calldata",
                                                      "block_number", "block_timestamp")}
                              for s in witness.get("steps", [])])
    run_started = time.time()
    tf = None
    if not prep.structural_problems:
        tf = forge_test(cfg, prep.workdir, match_contract=prep.contract, match_test="test_replay",
                        timeout=cfg.get("replay.timeout_seconds", 300))
    status, reason = (_parse_test_status(tf.stdout, prep.contract) if tf is not None else (None, "not run"))
    res.forge = {"returncode": tf.returncode if tf else None, "timed_out": tf.timed_out if tf else None,
                 "duration_s": round(tf.duration_s, 2) if tf else None, "test_status": status,
                 "test_reason": reason, "stderr_tail": H.strip_ansi(tf.stderr)[-1500:] if tf else ""}
    evidence = None
    mtime = None
    if prep.evidence.is_file():
        mtime = prep.evidence.stat().st_mtime
        try:
            evidence = read_json(prep.evidence)
        except json.JSONDecodeError:
            evidence = None
        res.evidence_file = str(prep.evidence)
    decision, checks, reasons = decide_confirmation(
        forge_completed=tf is not None and not tf.timed_out, forge_returncode=tf.returncode if tf else None,
        test_status=status, evidence=evidence, evidence_mtime=mtime, run_started=run_started, token=prep.token,
        witness=witness, structural_problems=prep.structural_problems)
    res.status, res.checks = decision, checks
    res.reason = ("the witness was replayed step by step on the original compiled contract and reproduced the "
                  "violation; all confirmation checks passed") if decision == CONFIRMED else "; ".join(reasons)
    ev = evidence or {}
    res.violation_reproduced = ev.get("violation_reproduced") if checks.get("evidence_token_matches") else None
    res.assumptions_hold = ev.get("assumptions_hold") if checks.get("evidence_token_matches") else None
    if checks.get("evidence_token_matches"):
        for k, v in ev.items():
            if k.startswith("pre."):
                res.pre_state[k] = v
            elif k.startswith("post.") or "@" in k and not k.startswith("pre."):
                res.post_state[k] = v
        res.executed_steps = [{"index": i, **{f: ev.get(f"s{i}.{f}") for f in
                                              ("caller", "value", "calldata", "ok", "block_number", "block_timestamp")}}
                              for i in range(_as_int(ev.get("steps")) or 0)]
    if tf is not None:
        traces = forge_test_traces(cfg, prep.workdir, match_contract=prep.contract, match_test="test_replay",
                                   timeout=cfg.get("replay.timeout_seconds", 300))
        res.execution_logs = H.strip_ansi(traces.stdout)[-12000:]
    res.observable_behavior = _describe(plan, res)
    return res


def replay_witness(cfg: Config, workdir: Path, original_sources: dict[str, str], target_spec: TargetCompileSpec,
                   plan: CheckPlan, witness: dict, target_file: str = "Target.sol") -> ReplayResult:
    prep = prepare_replay(cfg, workdir, original_sources, target_spec, plan, witness, target_file)
    if prep.evidence.exists():  # never let a previous run's evidence be read as this run's
        prep.evidence.unlink()
    return execute_replay(cfg, prep, plan, witness)


def _describe(plan: CheckPlan, res: ReplayResult) -> str:
    if res.status == CONFIRMED:
        steps = " -> ".join(plan.sequence_signature)
        return (f"Property '{plan.title}' ({plan.kind}) is violated by the {plan.sequence_depth}-transaction "
                f"sequence {steps}: the assertion `{plan.assertion_sol}` is false afterwards. "
                f"Pre-state {res.pre_state} -> post-state {res.post_state}.")
    return "No confirmed violation: " + res.reason
