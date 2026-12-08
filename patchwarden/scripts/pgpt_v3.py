"""PropertyGPT track, rules v3 (development): pre-registration, detection, the model-proposed-properties arm, scoring.

    python -I scripts/pgpt_v3.py prereg   --mat DIR               # bench/propertygpt/protocol_v3.json (once)
    python -I scripts/pgpt_v3.py detect   --mat DIR --work DIR    # rules v3 on the issue-free subset
    python -I scripts/pgpt_v3.py propose  --mat DIR               # model-proposed properties (model calls only)
    python -I scripts/pgpt_v3.py check    --mat DIR --work DIR    # check the model-proposed properties
    python -I scripts/pgpt_v3.py score    --mat DIR               # results/propertygpt_v3/{score.json,tables.md}
    python -I scripts/pgpt_v3.py supersede --deviation ID --step STEP   # set aside the records a deviation re-runs

Same subset (``bench/propertygpt/subset_v2.json``), same ground truth (the benchmark's own labels,
``native_labels.json``; deviation D1) and same scoring code as rules v2. Rules v3 is the frozen v1 detector plus the
v2 overlay plus the v3 overlay (``src/patchwarden/rules_v3``), installed at run time in each child process; v1 and v2 stay
reproducible (their files are unchanged and hash-checked).

Arms, each run in its own child process per unit, sequentially, in units.json order:

* ``patchwarden_v3``      rules v3 (main arm). Its run also writes two separate tiers (``tiers.json``): tier 2
                      (symbolic storage, never replayed) and static (predictable randomness). Tiers are reported next
                      to the main criterion and never counted as detections.
* ``patchwarden_v3_llm``  the model-proposed-properties arm (``src/patchwarden/llmprops``): the researcher's model proposes
                      properties from the source (``propose``), patchwarden checks only those (``check``) with the same
                      machinery and limits. Exploratory; reported separately and as a union with ``patchwarden_v3``.

Constraints (v3, disclosed): all 4 CPUs (taskset 0-3) for one unit at a time, two Halmos workers, 8 GiB address
space per process, 240 s hard limit per unit for the main checking, plus at most 60 s for tier 2.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import resource
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

# The environment overrides exist only for the plumbing smoke test on a synthetic unit; the benchmark run uses none.
BENCH = Path(os.environ.get("patchwarden_PGPT_V3_BENCH") or ROOT / "bench" / "propertygpt")
OUT = Path(os.environ.get("patchwarden_PGPT_V3_OUT") or ROOT / "results" / "propertygpt_v3")
V1_DET = Path(os.environ.get("patchwarden_PGPT_V3_V1DET") or ROOT / "results" / "propertygpt" / "detection")
V2_DET = Path(os.environ.get("patchwarden_PGPT_V3_V2DET") or ROOT / "results" / "propertygpt_v2" / "detection")
SUBSET = BENCH / "subset_v2.json"
PROTOCOL = BENCH / "protocol_v3.json"
DEVIATIONS = BENCH / "deviations.json"
BUDGET_S = 240.0
TIER2_S = 60.0
CPUS = "0-3"
AS_LIMIT = 8 * 1024 ** 3
CONSTRAINTS = {"sequential_units": True, "cpus": CPUS, "halmos_workers": 2, "address_space_limit_bytes": AS_LIMIT,
               "budget_s": BUDGET_S, "tier2_budget_s": TIER2_S, "time_limit_mode": "hard", "mode": "blind"}
CHILD_TIMEOUT_S = BUDGET_S * 4 + 1800
FROZEN_RULES_HASH = "f0acc0e40298cddf"
IGNORE = shutil.ignore_patterns("workspace", "workspace_*", "workspaces", "out", "cache", "lib")


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


V2 = _load("pgpt_v2", "scripts/pgpt_v2.py")  # pure helpers and constants only (unchanged, hashed in protocol_v2.json)
_sha, _utc, _rel, _finding_row = V2._sha, V2._utc, V2._rel, V2._finding_row


def _units() -> list[dict]:
    return json.loads((BENCH / "units.json").read_text())["units"]


def _subset_ids() -> list[str]:
    keep = {u["unit_id"] for u in json.loads(SUBSET.read_text())["units"] if u["in_subset"]}
    return [u["unit_id"] for u in _units() if u["unit_id"] in keep]


def _blind(unit: dict, mat: Path):
    from patchwarden.bench.phase61.blind import BlindInput

    return BlindInput.from_projection(json.loads((BENCH / "detector_inputs.json").read_text()), unit["blind_id"], mat)


# ------------------------------------------------------------------------------------------ pre-registration
CODE = [*sorted(_rel(f) for f in (ROOT / "src" / "patchwarden" / "rules_v3").glob("*.py")),
        "src/patchwarden/llmprops/__init__.py", "src/patchwarden/pilot_v2/model.py", "src/patchwarden/repair/llm/ollama.py",
        "scripts/pgpt_v3.py", *V2.CODE]
DATA = [*V2.DATA, "bench/propertygpt/protocol_v2.json"]
DEV_TESTS = ["tests/integration/test_rules_v3_synthetic.py", "tests/integration/test_llmprops_synthetic.py",
             "tests/unit/test_rules_v3.py",
             *sorted(f"tests/fixtures/rules_v3/{f.name}" for f in (ROOT / "tests" / "fixtures" / "rules_v3").glob("*.sol"))]
LOGIC_ERROR_FIX = "logic error"


def _baselines(ids: list[str]) -> list[str]:
    """Scorer code maps and the v1 / v2 / Slither records the comparison reuses, locked with the protocol."""
    out = []
    for uid in ids:
        for p in (ROOT / "results" / "propertygpt" / "codemaps" / f"{uid}.json", V1_DET / "patchwarden" / f"{uid}.json",
                  V1_DET / "slither" / f"{uid}.json", V2_DET / "patchwarden" / f"{uid}.json"):
            if p.is_file() and p.resolve().is_relative_to(ROOT):
                out.append(_rel(p))
    return out


def _model_spec() -> dict:
    from patchwarden.pilot_v2.model import prereg_model

    spec = dict(prereg_model())
    spec["options"] = {**spec["options"], "num_ctx": 65536}
    return spec


def cmd_prereg(a) -> int:
    from patchwarden.discovery.run import rules_hash

    if PROTOCOL.is_file():
        raise SystemExit("protocol_v3.json already exists: a pre-registration is written once")
    if any((OUT / "detection").glob("*/*.json")) or any((OUT / "llm").glob("*/*.json")):
        raise SystemExit("rules-v3 results already exist: pre-registration must precede every run")
    v1 = rules_hash()
    if v1 != FROZEN_RULES_HASH:
        raise SystemExit(f"v1 rules hash {v1} != frozen {FROZEN_RULES_HASH}")
    from patchwarden import llmprops as L
    from patchwarden.rules_v3 import NEW_TEMPLATE_FAMILY, install, package_files

    v3 = install()
    ids = _subset_ids()
    units = {u["unit_id"]: u for u in _units()}
    for uid in ids:  # every input present and exact before anything is registered
        _blind(units[uid], a.mat)
    sub = json.loads(SUBSET.read_text())
    proto = {
        "schema": "patchwarden.pgpt_protocol_v3/1", "written_utc": _utc(),
        "written_before_any_rules_v3_benchmark_run": True,
        "question": "On the PropertyGPT RQ2 units whose benchmark data has no issue (subset_v2.json), how many labeled "
                    "vulnerabilities does patchwarden with rules v3 find, next to rules v2, the frozen v1 detector and "
                    "PropertyGPT's published results on the same units; and how many does a separate arm find that "
                    "checks only properties proposed by the researcher's language model?",
        "nature": "DEVELOPMENT RESULT. The v3 rules (src/patchwarden/rules_v3) were written after reading why rules v1 and "
                  "v2 missed defects on this benchmark (docs/PROPERTYGPT_TRACK.md; per-unit reading of the v2 runs, "
                  "and reading two benchmark inputs, Revest and SushiSwap, to calibrate the inference rules, as "
                  "disclosed). They use no label, no name as evidence and no benchmark input in their tests, but "
                  "their design was informed by this benchmark, so these results are not a held-out evaluation and "
                  "do not estimate performance on new contracts.",
        "subset": {"file": _rel(SUBSET), "sha256": _sha(SUBSET), "rules": sub["rules"],
                   "tracks": {tr: {"meaning": V2.TRACK_NAMES[tr], "units": t["in_subset"], "left_out": t["left_out"]}
                              for tr, t in sub["tracks"].items()}},
        "ground_truth": "the benchmark's own labels (bench/propertygpt/native_labels.json, deviation D1); no label is "
                        "added or changed",
        "detector": {
            "rules_v1_frozen": v1, "rules_v3": v3,
            "v3_package_sha256": {_rel(f): _sha(f) for f in package_files()},
            "how": "the frozen v1 code and the v2 overlay, unchanged on disk, plus the rules_v3 overlay installed in "
                   "each child process",
            "changes": {
                "U1 no_free_credit": "measured around the last call (setup prefixes); allowance tables and "
                                     "caller-first nested entries written by assignment are not balances",
                "U1b single_use": "rejected when the marker is not written on every successful path",
                "U2 account_isolation widened": "deployments that fund no account go to tier 2 (symbolic storage, "
                                                "not replayed); a payable or calling function may fund the victim",
                "U3 config_integrity widened": "constant-key mapping entries; initialisers without caller input; a "
                                               "function gating itself on a value its caller sets",
                "U4 no_overflow_expr": "unchecked + and * of caller-influenced operands written to storage, sent or "
                                       "passed on do not overflow (measured around the last call)",
                "U5 supply_consistency": "the change of the ledger entries a call writes equals the change of the "
                                         "supply variable(s) updated together with that ledger elsewhere",
                "U6 check_everywhere": "a bound one function enforces on the updated value holds after every call",
                "U7 record_integrity": "a record created by one account under an id of its choice is not changed by "
                                       "another account's call",
                "U8 value_counted_once": "msg.value is counted once across a self-delegatecall batch",
                "U9 ether to an unsettable address": "ether paid to a stored address the caller cannot set is not "
                                                     "taken by the caller (false-alarm fix); predictable randomness "
                                                     "goes to the static tier",
                "U10 stored addresses": "an unauthorized caller differs from every stored address scalar",
                "scheduling": "exploration engine on (semantic order, then shortest first), depth 3, setup prefixes "
                              "pruned by read/write dependency, pruning of last calls that cannot change the "
                              "observation, two Halmos workers, workspace hygiene",
                "environment": "neutral stubs at hard-coded addresses and at one attacker address; a contract "
                               "inheriting an unimplemented interface function through a public getter is "
                               "deployable; a fallback target when no contract is deployable",
                "replay": "pinned payload calls are replayed from the property"},
            "claimed_finding": "unchanged: replay-confirmed violation of an applicable inferred requirement "
                               "(patchwarden.bench.findings FINDING_CONCLUSIONS)",
            "scoring_family_of_new_templates": NEW_TEMPLATE_FAMILY,
            "tiers": {"symbolic_state": f"tier 2: isolation candidates no deployed state can fund, checked with "
                                        f"symbolic storage under their own {TIER2_S:.0f} s; never replayed",
                      "static": "predictable-randomness sites (block data hashed or reduced, reaching a branch, an "
                                "index or a payment); no checking"},
        },
        "llm_arm": {
            "name": "patchwarden_v3_llm", "nature": "EXPLORATORY ARM (development)",
            "model": _model_spec(), "model_choice": "the researcher's model (as in the earlier arms); options as "
                                                     "pre-registered for the pilot, except num_ctx 65536 so that the "
                                                     "longest inputs fit",
            "limits": {"max_calls": L.MAX_CALLS, "model_wall_s": L.MODEL_WALL_S, "max_properties": L.MAX_PROPERTIES,
                       "max_source_chars": L.MAX_SOURCE_CHARS},
            "prompt": "src/patchwarden/llmprops build_messages (system prompt, the input's source files, the analysed "
                      "contract's mutating entry points and observable state variables, the property forms, the "
                      "family list); one repair call returning the validation errors",
            "checking": "only the accepted model-proposed properties (no rule-inferred candidate), rules v3 "
                        "machinery and constraints (240 s, two workers, replay). A function property is pinned as "
                        "the last call and measured around it, with up to two setup calls before it; an invariant "
                        "is assumed before and asserted after sequences of one to three calls; a multi-call "
                        "sequence is kept only when every call writes state a later call reads (the main arm's rule "
                        "for setup prefixes); shortest sequences first",
            "claimed_finding": "replay-confirmed violation of a model-proposed property (conclusion "
                               "confirmed_violation_unreviewed_user_property); family = the family the model "
                               "declared for that property",
            "caveats": ["a model-proposed property is not an established requirement; its violation can be the "
                        "property's error", "the benchmark contracts and incidents are public and may be in the "
                        "model's training data (contamination)"],
            "runs": "proposals for every unit first (model calls only, may run while the main arm runs), then the "
                    "checking runs after the main arm, one unit at a time"},
        "constraints": CONSTRAINTS,
        "runs": "one run per subset unit and arm, sequential, in units.json order; a unit is re-run only if its child "
                "process left no record (infrastructure failure, or a model infrastructure error), and any re-run is "
                "recorded as a deviation",
        "scoring": {
            "primary": "claimed finding in a labeled function and, where the benchmark gives a type, of a family "
                       "compatible with it (frozen CATEGORY_FAMILIES and type mapping, unchanged)",
            "corrected_primary_D2": "as primary, except that the benchmark type 'logic error' (frozen mapping: "
                                    "category 'accounting', which has no family entry, so no finding can ever match) "
                                    "places no family restriction; reported next to the frozen primary for v1, v2, "
                                    "v3 and the arm (deviation D2)",
            "lenient": "claimed finding in a labeled function, any family",
            "code": "scripts/pgpt_native.py _resolve_location and _verdict, unchanged",
            "tiers": "tier-2 violations and static sites located in a labeled function are counted separately "
                     "('tier-2 / static evidence'), never as detected",
            "union": "patchwarden_v3 or patchwarden_v3_llm detected (from the two separate runs)",
        },
        "comparisons": {**json.loads((BENCH / "protocol_v2.json").read_text())["comparisons"],
                        "patchwarden_v2": "the pre-registered rules-v2 runs in results/propertygpt_v2/detection/patchwarden, "
                                      "re-scored with the same criteria"},
        "reporting": ["per track: detected / subset units (primary, corrected primary, lenient) for every arm",
                      "paired per unit: v3 vs v2, v3 vs PropertyGPT, the arm and the union vs PropertyGPT",
                      "every claimed v3 and arm finding away from the labeled functions, listed (not scored)",
                      "tier-2 and static evidence per unit; wall time and time-limited runs",
                      "no claim of superiority or equivalence; UNKNOWN never counts as detected",
                      "deviations in bench/propertygpt/deviations.json; superseded results kept"],
        "development_tests": {"files": {p: _sha(ROOT / p) for p in DEV_TESTS},
                              "note": "synthetic contracts written for v3 development (not benchmark code); no v3 run "
                                      "on any benchmark input before this pre-registration"},
        "code_sha256": {p: _sha(ROOT / p) for p in CODE + DATA + _baselines(ids)},
    }
    proto["protocol_sha256"] = hashlib.sha256(json.dumps(proto, sort_keys=True).encode()).hexdigest()
    PROTOCOL.write_text(json.dumps(proto, indent=1, ensure_ascii=False) + "\n")
    _record_d2(proto)
    print(f"pre-registered: {PROTOCOL} ({proto['protocol_sha256'][:16]}) at {proto['written_utc']}; rules {v3}")
    return 0


def _record_d2(proto: dict) -> None:
    dev = json.loads(DEVIATIONS.read_text())
    if any(d.get("id") == "D2" for d in dev["deviations"]):
        return
    dev["deviations"].append({
        "id": "D2", "recorded_utc": _utc(),
        "decided_by": "the evaluator, before any rules-v3 benchmark run, after reading the v2 scores",
        "what_changes": "an additional scoring column. The frozen type mapping sends the benchmark type 'logic "
                        "error' to the category 'accounting', which has no entry in the frozen CATEGORY_FAMILIES, so "
                        "under the primary criterion no finding of any family can match a 'logic error' unit (two "
                        "units of the subset, both Track B). The corrected column places no family restriction on "
                        "that type (location alone). The frozen primary column is kept and reported unchanged.",
        "applies_to": "the v1, v2, v3 and model-arm records alike (re-scored from the existing records)",
        "unchanged": "every detection record, the frozen scoring code and its outputs",
        "protocol": _rel(PROTOCOL), "protocol_sha256": proto["protocol_sha256"]})
    DEVIATIONS.write_text(json.dumps(dev, indent=1, ensure_ascii=False) + "\n")


def _deviations(proto: dict) -> list[dict]:
    """The deviations recorded against this protocol, in the order they were recorded."""
    if not DEVIATIONS.is_file():
        return []
    return [d for d in json.loads(DEVIATIONS.read_text())["deviations"]
            if d.get("protocol_sha256") == proto["protocol_sha256"]]


def _locked_hashes(proto: dict, devs: list[dict]) -> tuple[dict[str, str], list[str]]:
    """The hash every locked file must have now: the pre-registered one, replaced by the new hash a deviation
    recorded for it (only when that deviation's old hash is the one then in force). Returns (hashes, ids of the
    deviations whose code changes are in force)."""
    want = dict(proto["code_sha256"])
    used = []
    for d in devs:
        ch = d.get("files_changed") or {}
        for path, h in ch.items():
            if path in want and want[path] == h.get("old_sha256"):
                want[path] = h["new_sha256"]
        if ch:
            used.append(d["id"])
    return want, used


def _check_prereg() -> dict:
    if not PROTOCOL.is_file():
        raise SystemExit("no pre-registration (run prereg first)")
    proto = json.loads(PROTOCOL.read_text())
    want, used = _locked_hashes(proto, _deviations(proto))
    changed = [k for k, v in want.items() if _sha(ROOT / k) != v]
    if changed:
        raise SystemExit(f"files changed after pre-registration: {changed} (record a deviation first)")
    proto["_code_deviations"] = used
    return proto


# ------------------------------------------------------------------------------------------ child processes
def _copy_raw(rec: dict, dst: Path) -> list[str]:
    if not rec.get("discovery_path"):
        return []
    src = Path(rec["discovery_path"]).parent
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst, ignore=IGNORE)
    rec["discovery_path"] = _rel(dst / Path(rec["discovery_path"]).name)
    return [_rel(dst)]


def _tiers(rec: dict) -> dict | None:
    p = ROOT / rec["discovery_path"] if rec.get("discovery_path") else None
    t = p.parent / "tiers.json" if p else None
    return json.loads(t.read_text()) if t and t.is_file() else None


def _usage_out(out: dict, t0: float) -> dict:
    out["child_wall_s"] = round(time.monotonic() - t0, 2)
    rs, rc = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    out["child_peak_rss_kb"] = max(rs.ru_maxrss, rc.ru_maxrss)
    return out


def cmd_run_one(a) -> int:
    """patchwarden rules v3 (main arm) or the model-proposed-properties check on one unit, inside the child process."""
    from patchwarden.rules_v3 import install

    v3 = install()  # refuses to run if the frozen v1 files changed
    from patchwarden.bench.phase6.adapters import registry
    from patchwarden.config import load_config

    unit = next(u for u in _units() if u["unit_id"] == a.unit)
    inp = _blind(unit, a.mat).tool_inputs()  # the only thing the adapter receives
    arm = a.arm
    if arm == "patchwarden_v3_llm":
        _install_llm_candidates(unit["unit_id"])
    work = Path(a.work) / arm / unit["blind_id"]
    shutil.rmtree(work, ignore_errors=True)
    t0 = time.monotonic()
    try:
        rec = registry()["patchwarden"].detect(inp, ROOT, work, BUDGET_S, cfg=load_config(ROOT / "patchwarden.toml"))
    except Exception as exc:  # recorded, never hidden
        rec = {"run": {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]}, "findings": []}
    raw = _copy_raw(rec, OUT / "detection" / arm / "raw" / a.unit / "discovery")
    out = {"findings_record": rec, "raw": raw, "rules": v3, "tiers": _tiers(rec) if raw else None}
    if arm == "patchwarden_v3_llm":
        _declared_families(rec, unit["unit_id"])
    Path(a.out).write_text(json.dumps(_usage_out(out, t0), indent=1))
    shutil.rmtree(work, ignore_errors=True)
    return 0


def _proposal_file(uid: str) -> Path:
    return OUT / "llm" / "proposals" / f"{uid}.json"


def _install_llm_candidates(uid: str) -> None:
    from patchwarden import llmprops as L
    from patchwarden.discovery import run as R
    from patchwarden.rules_v3 import env_v3

    L.install_templates()
    prop = json.loads(_proposal_file(uid).read_text())
    cands = L.candidates_of(uid, prop["proposal"].get("accepted") or [])
    name = prop["proposal"].get("contract")

    def infer(contract, sdg):
        env_v3.register(contract)  # the same environment stubs as the main arm
        return list(cands) if contract.name == name else []

    R.infer_candidates = infer


def _declared_families(rec: dict, uid: str) -> None:
    prop = json.loads(_proposal_file(uid).read_text())
    from patchwarden import llmprops as L

    fam = {c.id: c.property["evidence"]["details"]["family"]
           for c in L.candidates_of(uid, prop["proposal"].get("accepted") or [])}
    for f in rec.get("findings") or []:
        if f.get("id") in fam:
            f["template_family"], f["family"] = f.get("family"), fam[f["id"]]
    for c in rec.get("checks") or []:
        if c.get("candidate_id") in fam:
            c["family"] = fam[c["candidate_id"]]


def cmd_propose_one(a) -> int:
    """Model-proposed properties for one unit (model calls only), inside the child process."""
    from patchwarden.rules_v3 import install

    v3 = install()
    from patchwarden import llmprops as L

    L.install_templates()
    from patchwarden.config import load_config
    from patchwarden.datasets.registry import resolve_task
    from patchwarden.pilot_v2.model import CloudModel, InfrastructureError
    from patchwarden.pipeline import _open_view, select_target, slither_analyze

    cfg = load_config(ROOT / "patchwarden.toml")
    unit = next(u for u in _units() if u["unit_id"] == a.unit)
    bi = _blind(unit, a.mat)
    inp = bi.tool_inputs()
    task_dir = resolve_task(cfg, inp["task_id"])
    t0 = time.monotonic()
    out = {"schema": "patchwarden.pgpt_v3_proposal/1", "unit_id": a.unit, "rules": v3, "model": _model_spec()}
    try:
        view = _open_view(cfg, task_dir, "blind")
        record, facts = slither_analyze(cfg, view, None)
        if record.get("status") != "OK":
            raise RuntimeError(f"analysis failed: {record.get('status')}")
        contract, _sel = select_target(facts, view, None)
        src = Path(inp["source_dir"])
        files = [(str(p.relative_to(src)), p.read_text(errors="replace")) for p in sorted(src.rglob("*.sol"))]
        out["proposal"] = L.propose(CloudModel(_model_spec()), files, contract, cfg, a.unit)
        out["status"] = "ok"
    except InfrastructureError as exc:
        out.update(status="infrastructure_error", error=str(exc)[:500])
    except Exception as exc:  # recorded, never hidden
        out.update(status="error", error=f"{type(exc).__name__}: {exc}"[:500])
    Path(a.out).write_text(json.dumps(_usage_out(out, t0), indent=1, default=str))
    return 0


def _spawn(cmd: str, unit: dict, a, tmp: Path, extra: list[str]) -> dict:
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.unlink(missing_ok=True)
    argv = ["taskset", "-c", CPUS, "prlimit", f"--as={AS_LIMIT}", "--", sys.executable, "-I",
            str(Path(__file__).resolve()), cmd, "--unit", unit["unit_id"], "--out", str(tmp),
            "--mat", str(a.mat), *extra]
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.monotonic()
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=CHILD_TIMEOUT_S)
        rc, err = p.returncode, (p.stderr or p.stdout or "")[-800:]
    except subprocess.TimeoutExpired:  # a hung child is recorded as an error; the loop goes on
        rc, err = None, f"child process killed after {CHILD_TIMEOUT_S:.0f} s"
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    out = json.loads(tmp.read_text()) if tmp.is_file() else {"child_error": err}
    usage = {"wall_s": round(time.monotonic() - t0, 2),
             "cpu_s": round((r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime), 2),
             "max_rss_kb": out.get("child_peak_rss_kb"), "returncode": rc}
    return {**out, "usage": usage}


def _base(proto: dict, arm: str, uid: str, bi) -> dict:
    return {"schema": "patchwarden.propertygpt_v3_run/1", "protocol_sha256": proto["protocol_sha256"], "tool": arm,
            "rules": proto["detector"]["rules_v3"], "unit_id": uid,
            "code_deviations": list(proto.get("_code_deviations") or []),
            "inputs_given": {"blind_id": bi.blind_id, "files": [list(x) for x in bi.files],
                             "entry_file": bi.entry_file, "compiler": dict(bi.compiler),
                             "contract_candidates": list(bi.contract_candidates)},
            "constraints": CONSTRAINTS, "started_utc": _utc()}


def _detect_arm(a, arm: str) -> int:
    proto = _check_prereg()
    units = {u["unit_id"]: u for u in _units()}
    for uid in _subset_ids():
        if a.only and uid not in a.only.split(","):
            continue
        f = OUT / "detection" / arm / f"{uid}.json"
        if f.is_file():
            continue  # one run per unit
        if arm == "patchwarden_v3_llm":
            pf = _proposal_file(uid)
            if not pf.is_file() or json.loads(pf.read_text()).get("status") != "ok":
                print(f"{arm} {uid}: no usable proposal yet (run propose first)", flush=True)
                continue
        unit = units[uid]
        bi = _blind(unit, a.mat)  # hashes re-verified before every run
        base = _base(proto, arm, uid, bi)
        res = _spawn("run-one", unit, a, Path(a.work) / "child" / f"{arm}-{uid}.json",
                     ["--work", str(a.work), "--arm", arm])
        fr = res.get("findings_record") or {"run": {"status": "error", "error": res.get("child_error")}, "findings": []}
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({**base, "status": "EXECUTED", "finished_utc": _utc(), "findings_record": fr,
                                 "tiers": res.get("tiers"), "child_rules": res.get("rules"),
                                 "raw": res.get("raw") or [], "usage": res["usage"]}, indent=1) + "\n")
        t = res.get("tiers") or {}
        print(f"{arm} {uid:<28} {fr['run'].get('status'):<12} claimed "
              f"{sum(1 for x in fr.get('findings') or [] if x.get('claim') == 'finding')} tier2 "
              f"{sum(1 for x in t.get('symbolic_state') or [] if x.get('status') == 'VIOLATED')} static "
              f"{len(t.get('static') or [])} [{res['usage']['wall_s']} s, rss {res['usage']['max_rss_kb']} kB]",
              flush=True)
    return 0


def cmd_detect(a) -> int:
    return _detect_arm(a, "patchwarden_v3")


def cmd_check(a) -> int:
    return _detect_arm(a, "patchwarden_v3_llm")


def cmd_propose(a) -> int:
    proto = _check_prereg()
    units = {u["unit_id"]: u for u in _units()}
    for uid in _subset_ids():
        if a.only and uid not in a.only.split(","):
            continue
        f = _proposal_file(uid)
        if f.is_file() and json.loads(f.read_text()).get("status") != "infrastructure_error":
            continue  # one proposal per unit; only a unit the model service never answered is tried again
        unit = units[uid]
        bi = _blind(unit, a.mat)
        tries = []
        for attempt in range(3):  # infrastructure errors (no reply for a reason outside the model) are retried
            res = _spawn("propose-one", unit, a, Path(a.work or "/tmp") / "child" / f"propose-{uid}.json", [])
            tries.append({k: res.get(k) for k in ("status", "error", "child_error")})
            if res.get("status") != "infrastructure_error":
                break
            time.sleep(30 * (attempt + 1))
        f.parent.mkdir(parents=True, exist_ok=True)
        doc = {**_base(proto, "patchwarden_v3_llm.propose", uid, bi), **res, "attempts": tries, "finished_utc": _utc()}
        f.write_text(json.dumps(doc, indent=1, ensure_ascii=False, default=str) + "\n")
        pr = res.get("proposal") or {}
        print(f"propose {uid:<28} {res.get('status')}: accepted {len(pr.get('accepted') or [])}, rejected "
              f"{len(pr.get('rejected') or [])}, calls {len(pr.get('calls') or [])} [{res['usage']['wall_s']} s]",
              flush=True)
    return 0


# ------------------------------------------------------------------------------------------ deviations
STEPS = {"patchwarden_v3": lambda uid: (OUT / "detection" / "patchwarden_v3" / f"{uid}.json",
                                    OUT / "detection" / "patchwarden_v3" / "raw" / uid),
         "patchwarden_v3_llm": lambda uid: (OUT / "detection" / "patchwarden_v3_llm" / f"{uid}.json",
                                        OUT / "detection" / "patchwarden_v3_llm" / "raw" / uid),
         "proposals": lambda uid: (_proposal_file(uid), None)}


def _superseded_dir(step: str, dev_id: str) -> Path:
    base = OUT / "llm" / "proposals" if step == "proposals" else OUT / "detection" / step
    return base / "superseded" / dev_id


def cmd_supersede(a) -> int:
    """Move the records of the units a recorded deviation re-runs out of the way (kept, never deleted), so that
    the normal command runs them again."""
    proto = _check_prereg()
    dev = next((d for d in _deviations(proto) if d["id"] == a.deviation), None)
    if dev is None:
        raise SystemExit(f"no deviation {a.deviation} recorded for this protocol")
    reruns = dev.get("reruns") or {}
    units = reruns.get(a.step) if isinstance(reruns, dict) else None
    if not units:
        raise SystemExit(f"deviation {a.deviation} re-runs no unit of step {a.step}")
    dst = _superseded_dir(a.step, a.deviation)
    for uid in units:
        rec, raw = STEPS[a.step](uid)
        if (dst / rec.name).exists():
            print(f"{a.step} {uid}: already set aside under {_rel(dst)}")
            continue
        if not rec.is_file():
            raise SystemExit(f"{a.step} {uid}: no record to set aside")
        dst.mkdir(parents=True, exist_ok=True)
        if raw is not None and raw.is_dir():
            shutil.move(str(raw), str(dst / "raw" / uid))
        doc = json.loads(rec.read_text())
        doc["superseded_by"] = {"deviation": a.deviation, "moved_utc": _utc()}
        (dst / rec.name).write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
        rec.unlink()
        print(f"{a.step} {uid}: set aside under {_rel(dst)}")
    return 0


# ------------------------------------------------------------------------------------------ scoring
TOOLS = {"patchwarden_v3": OUT / "detection" / "patchwarden_v3", "patchwarden_v3_llm": OUT / "detection" / "patchwarden_v3_llm",
         "patchwarden_v2": V2_DET / "patchwarden", "patchwarden_v1": V1_DET / "patchwarden", "slither": V1_DET / "slither"}


def _verdicts(pn, lab: dict, names: set, fs: list[dict]) -> dict:
    v = pn._verdict(lab, names, fs)
    corrected = v["primary"]
    if (lab.get("benchmark_type") or "").lower() == LOGIC_ERROR_FIX:
        corrected = v["lenient"]
    return {**v, "corrected": bool(corrected)}


def _tier_evidence(pn, rec: dict, names: set) -> dict:
    t = rec.get("tiers") or {}
    t2 = [x for x in t.get("symbolic_state") or [] if x.get("status") == "VIOLATED"]

    def located(x):  # as the frozen scorer locates a finding: its functions and the violating sequence's calls
        fs = set(x.get("functions") or []) | {f for c in x.get("checks") or [] if c.get("status") == "VIOLATED"
                                               for f in c.get("sequence") or []}
        return {pn._bare(f) for f in fs} & names

    t2_hit = [x.get("title") for x in t2 if located(x)]
    st_hit = [x.get("function") for x in t.get("static") or [] if pn._bare(x.get("name") or x.get("function"))
              in names]
    return {"tier2_violations": len(t2), "tier2_in_labeled_function": t2_hit,
            "static_sites": len(t.get("static") or []), "static_in_labeled_function": st_hit,
            "stubbed": bool(((t.get("environment") or {}).get("stubbed_addresses")))}


def cmd_score(a) -> int:
    proto = _check_prereg()
    pn = _load("pgpt_native", "scripts/pgpt_native.py")
    labels = json.loads((BENCH / "native_labels.json").read_text())["units"]
    units = {u["unit_id"]: u for u in _units()}
    rows = []
    for uid in _subset_ids():
        u, lab = units[uid], labels[uid]
        sp = Path(a.mat) / u["blind_id"] / "src" / "Target.sol"
        src = sp.read_text() if sp.exists() else None
        names, missing = pn._resolve_location(uid, lab, src)
        row = {"unit_id": uid, "tracks": u["tracks"], "name": u["name"], "benchmark_type": lab["benchmark_type"],
               "benchmark_functions": lab["functions"], "matched_against": sorted(names),
               "labeled_functions_missing_from_input": missing, "paper": u.get("paper") or {}}
        for tool, d in TOOLS.items():
            fp = d / f"{uid}.json"
            if not fp.is_file():
                row[tool] = {"primary": False, "corrected": False, "lenient": False, "status": "NOT_RUN"}
                continue
            rec = json.loads(fp.read_text())
            fr = rec.get("findings_record") or {}
            fs = fr.get("findings") or []
            v = _verdicts(pn, lab, names, fs)
            claimed = [f for f in fs if f.get("claim") == "finding"]
            row[tool] = {**v, "status": rec.get("status"), "run_status": (fr.get("run") or {}).get("status"),
                         "claimed": len(claimed), "wall_s": (rec.get("usage") or {}).get("wall_s")}
            if tool.startswith("patchwarden"):
                row[tool]["away_from_label"] = [_finding_row(f) for f in claimed
                                                if f.get("id") not in set(v["lenient_findings"])]
                row[tool]["matched"] = [_finding_row(f) for f in claimed if f.get("id") in set(v["lenient_findings"])]
            if tool == "patchwarden_v3":
                row[tool]["tiers"] = _tier_evidence(pn, rec, names)
            if tool in ("patchwarden_v3", "patchwarden_v3_llm"):
                row[tool]["code_deviations"] = rec.get("code_deviations") or []
                row[tool]["superseded"] = []
                for old_fp in sorted((d / "superseded").glob(f"*/{uid}.json")):
                    old = json.loads(old_fp.read_text())
                    ofr = old.get("findings_record") or {}
                    ov = _verdicts(pn, lab, names, ofr.get("findings") or [])
                    row[tool]["superseded"].append({
                        "deviation": old_fp.parent.name, **{k: ov[k] for k in ("primary", "corrected", "lenient")},
                        "run_status": (ofr.get("run") or {}).get("status"),
                        "wall_s": (old.get("usage") or {}).get("wall_s")})
        row["union"] = {k: bool(row["patchwarden_v3"].get(k) or row["patchwarden_v3_llm"].get(k))
                        for k in ("primary", "corrected", "lenient")}
        pf = _proposal_file(uid)
        prop = json.loads(pf.read_text()) if pf.is_file() else {}
        row["proposal"] = {"status": prop.get("status"), "accepted": len((prop.get("proposal") or {}).get("accepted")
                                                                         or []),
                           "rejected": len((prop.get("proposal") or {}).get("rejected") or []),
                           "code_deviations": prop.get("code_deviations") or [],
                           "superseded": [q.parent.name for q in sorted(
                               (OUT / "llm" / "proposals" / "superseded").glob(f"*/{uid}.json"))]}
        rows.append(row)

    def pub(r, key="propertygpt"):
        return bool(r["paper"].get(key))

    def pub_noak(r):
        return pub(r) and not r["paper"].get("propertygpt_after_added_knowledge")

    def paired(rs, tool, ref, k="primary"):
        get = (lambda r: r[tool][k]) if tool != "union" else (lambda r: r["union"][k])
        return {"both": sum(get(r) and ref(r) for r in rs), "propertygpt_only": sum(ref(r) and not get(r) for r in rs),
                "patchwarden_only": sum(get(r) and not ref(r) for r in rs),
                "neither": sum(not ref(r) and not get(r) for r in rs)}

    summary = {}
    arms = [*TOOLS, "union"]
    for tr in ("A", "B", "C"):
        rs = [r for r in rows if tr in r["tracks"]]
        s = {"units": len(rs)}
        for t in arms:
            g = (lambda r, k, t=t: r[t].get(k, False))
            s[t] = {k: sum(bool(g(r, k)) for r in rs) for k in ("primary", "corrected", "lenient")}
            if t != "union":
                s[t].update(time_limited=sum(r[t].get("run_status") == "time_limited" for r in rs),
                            errors=sum(r[t].get("run_status") == "error" for r in rs))
        s["v3_vs_v2"] = {"gained": [r["unit_id"] for r in rs if r["patchwarden_v3"]["primary"] and not r["patchwarden_v2"]["primary"]],
                         "lost": [r["unit_id"] for r in rs if r["patchwarden_v2"]["primary"] and not r["patchwarden_v3"]["primary"]]}
        s["tiers"] = {"units_with_tier2_violation": sum(bool(r["patchwarden_v3"].get("tiers", {}).get("tier2_violations"))
                                                        for r in rs),
                      "tier2_in_labeled_function": [r["unit_id"] for r in rs
                                                    if r["patchwarden_v3"].get("tiers", {}).get("tier2_in_labeled_function")],
                      "static_in_labeled_function": [r["unit_id"] for r in rs
                                                     if r["patchwarden_v3"].get("tiers", {}).get("static_in_labeled_function")]}
        if tr in ("A", "C"):
            s["propertygpt_published"] = sum(pub(r) for r in rs)
            for t in ("patchwarden_v3", "patchwarden_v3_llm", "union"):
                s[f"paired_{t}_propertygpt"] = paired(rs, t, pub)
        if tr == "A":
            for k in ("gptscan_plus", "slither", "manticore", "mythril"):
                s[f"{k}_published"] = sum(pub(r, k) for r in rs)
        if tr == "C":
            s["propertygpt_published_without_added_knowledge"] = sum(pub_noak(r) for r in rs)
            for t in ("patchwarden_v3", "union"):
                s[f"paired_{t}_propertygpt_without_added_knowledge"] = paired(rs, t, pub_noak)
        summary[tr] = s
    OUT.mkdir(parents=True, exist_ok=True)
    devs = [{"id": d["id"], "recorded_utc": d["recorded_utc"], "applies_to": d.get("applies_to"),
             "reruns": d.get("reruns")} for d in _deviations(proto)]
    doc = {"schema": "patchwarden.pgpt_v3_score/1", "scored_utc": _utc(), "protocol_sha256": proto["protocol_sha256"],
           "nature": proto["nature"], "rules": proto["detector"]["rules_v3"], "criteria": proto["scoring"],
           "deviations": devs, "code_deviations_in_force": proto.get("_code_deviations") or [],
           "summary": summary, "rows": rows}
    (OUT / "score.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    (OUT / "tables.md").write_text(_tables(rows, summary, proto, devs))
    print(json.dumps({tr: {t: s[t] for t in arms} for tr, s in summary.items()}, indent=1))
    return 0


def _mk(v: dict, k: str = "primary") -> str:
    if v.get("status") == "NOT_RUN":
        return "not run"
    m = "**yes**" if v[k] else ("lenient only" if v["lenient"] else "no")
    return m + (" (time limit)" if v.get("run_status") == "time_limited" else "") + \
        (" (error)" if v.get("run_status") == "error" else "")


def _tables(rows: list[dict], s: dict, proto: dict, devs: list[dict] | None = None) -> str:
    A, C = s["A"], s["C"]

    def n(tr, tool, k="primary"):
        return f"{s[tr][tool][k]}/{s[tr]['units']}"

    names = {"patchwarden_v1": "patchwarden v1 (frozen)", "patchwarden_v2": "patchwarden v2 (development)",
             "patchwarden_v3": "**patchwarden v3 (development)**", "patchwarden_v3_llm": "patchwarden v3 model-proposed arm "
             "(exploratory)", "union": "v3 or the model arm", "slither": "Slither 0.11.6 (our run)"}
    out = ["# PropertyGPT benchmark: rules v3 on the issue-free subset", "",
           f"**{proto['nature'].split('. ', 1)[0].capitalize()}.** {proto['nature'].split('. ', 1)[1]}", "",
           f"Rules: `{proto['detector']['rules_v3']}` (v1 frozen `{proto['detector']['rules_v1_frozen']}`). "
           f"Protocol `{proto['protocol_sha256'][:16]}`. Ground truth: the benchmark's own labels.", "",
           "## Detected units", "",
           "Primary criterion (frozen), then the corrected column (D2: the benchmark type 'logic error' places no "
           "family restriction), then lenient (a claimed finding in a labeled function, any family).", "",
           "| tool | Track A: CVE ports | Track B: CVE originals | Track C: incidents |", "|---|---|---|---|",
           f"| PropertyGPT (published) | {A['propertygpt_published']}/{A['units']} | not reported | "
           f"{C['propertygpt_published']}/{C['units']} ({C['propertygpt_published_without_added_knowledge']}/"
           f"{C['units']} without added knowledge) |"]
    for t in ("patchwarden_v1", "patchwarden_v2", "patchwarden_v3", "patchwarden_v3_llm", "union", "slither"):
        out.append(f"| {names[t]} | " + " | ".join(
            f"{n(tr, t)} / {n(tr, t, 'corrected')} / {n(tr, t, 'lenient')}" for tr in "ABC") + " |")
    out += [f"| GPTScan+ / Slither / Mythril / Manticore (published) | {A['gptscan_plus_published']} / "
            f"{A['slither_published']} / {A['mythril_published']} / {A['manticore_published']} of {A['units']} | "
            "not reported | not reported |", "",
            "Runs cut by the 240 s limit: " + "; ".join(
                f"Track {tr}: v3 {s[tr]['patchwarden_v3']['time_limited']}, model arm {s[tr]['patchwarden_v3_llm']['time_limited']}"
                for tr in "ABC") + ".", "",
            "## Separate tiers (never counted as detected)", ""]
    for tr in "ABC":
        t = s[tr]["tiers"]
        out.append(f"* Track {tr}: units with a tier-2 (symbolic storage) violation: {t['units_with_tier2_violation']}; "
                   f"tier-2 violation in a labeled function: {t['tier2_in_labeled_function'] or 'none'}; static "
                   f"randomness site in a labeled function: {t['static_in_labeled_function'] or 'none'}.")
    out += ["", "## Paired", ""]
    for tr, S in (("A", A), ("C", C)):
        for t in ("patchwarden_v3", "patchwarden_v3_llm", "union"):
            p = S[f"paired_{t}_propertygpt"]
            out.append(f"* Track {tr}, {names[t].strip('*')} vs PropertyGPT: both {p['both']}, PropertyGPT only "
                       f"{p['propertygpt_only']}, patchwarden only {p['patchwarden_only']}, neither {p['neither']}.")
    for tr in "ABC":
        out.append(f"* Track {tr}, v3 vs v2: gained {s[tr]['v3_vs_v2']['gained'] or 'none'}; lost "
                   f"{s[tr]['v3_vs_v2']['lost'] or 'none'}.")
    out += ["", "## Per unit (primary; corrected where it differs)", "",
            "| unit | track | type | labeled functions | PropertyGPT | v1 | v2 | v3 | model arm | v3 wall s | tier 2 / static |",
            "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        tr = r["tracks"][0]
        pg = "n/a" if tr == "B" else ("**yes**" if r["paper"].get("propertygpt") else "no") + (
            " (added knowledge)" if r["paper"].get("propertygpt_after_added_knowledge") else "")

        def cell(t):
            v = r[t]
            c = _mk(v)
            if v.get("status") != "NOT_RUN" and v.get("corrected") != v.get("primary"):
                c += " (corrected: yes)"
            return c
        te = r["patchwarden_v3"].get("tiers") or {}
        tiers = f"{'t2 ' + str(len(te.get('tier2_in_labeled_function') or [])) if te.get('tier2_violations') else '-'} / " \
                f"{len(te.get('static_in_labeled_function') or []) if te.get('static_sites') else '-'}"
        out.append(f"| {r['unit_id']} | {tr} | {r['benchmark_type'] or '-'} | {', '.join(r['benchmark_functions'])} | "
                   f"{pg} | {cell('patchwarden_v1')} | {cell('patchwarden_v2')} | {cell('patchwarden_v3')} | "
                   f"{cell('patchwarden_v3_llm')} | {r['patchwarden_v3'].get('wall_s')} | {tiers} |")
    reruns = [(r["unit_id"], t, x) for r in rows for t in ("patchwarden_v3", "patchwarden_v3_llm")
              for x in r[t].get("superseded") or []]
    reprop = [(r["unit_id"], r["proposal"]) for r in rows if r["proposal"]["superseded"]]
    if devs or reruns or reprop:
        out += ["", "## Deviations", ""]
        out += [f"* {d['id']} (recorded {d['recorded_utc']}): see bench/propertygpt/deviations.json"
                + (f"; units: {', '.join(d['applies_to'])}" if isinstance(d.get("applies_to"), list) else "")
                for d in devs or []]
        for uid, t, x in reruns:
            out.append(f"* {uid}, {names[t].strip('*')}: re-run under {x['deviation']} (the re-run is scored); the "
                       f"set-aside run: primary {'yes' if x['primary'] else 'no'}, lenient "
                       f"{'yes' if x['lenient'] else 'no'}, {x['run_status']}, {x['wall_s']} s")
        for uid, pr in reprop:
            out.append(f"* {uid}: proposal re-made under {', '.join(pr['superseded'])}: accepted {pr['accepted']}, "
                       f"rejected {pr['rejected']}")
    for t in ("patchwarden_v3", "patchwarden_v3_llm"):
        out += ["", f"## {names[t].strip('*')}: claimed findings away from the labeled functions (not scored)", ""]
        any_away = False
        for r in rows:
            for f in r[t].get("away_from_label") or []:
                any_away = True
                out.append(f"* {r['unit_id']}: `{f['template']}` ({f['family']}) on {f['functions']}: {f['requirement']}")
        if not any_away:
            out.append("None.")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------------------------------ CLI
def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prereg")
    p.add_argument("--mat", required=True, type=Path)
    for name in ("run-one", "propose-one"):
        p = sub.add_parser(name)
        p.add_argument("--unit", required=True)
        p.add_argument("--out", required=True)
        p.add_argument("--mat", required=True, type=Path)
        p.add_argument("--work", default="")
        p.add_argument("--arm", default="patchwarden_v3")
    for name in ("detect", "check", "propose"):
        p = sub.add_parser(name)
        p.add_argument("--mat", required=True, type=Path)
        p.add_argument("--work", required=name != "propose", default="")
        p.add_argument("--only", default="")
    p = sub.add_parser("score")
    p.add_argument("--mat", required=True, type=Path)
    p = sub.add_parser("supersede")
    p.add_argument("--deviation", required=True)
    p.add_argument("--step", required=True, choices=sorted(STEPS))
    a = ap.parse_args()
    return {"prereg": cmd_prereg, "run-one": cmd_run_one, "propose-one": cmd_propose_one, "detect": cmd_detect,
            "check": cmd_check, "propose": cmd_propose, "score": cmd_score, "supersede": cmd_supersede}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())
