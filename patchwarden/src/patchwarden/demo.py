"""End-to-end demonstration (Phase 1 cases + Phase 1.1 multi-transaction example).

Runs the full pipeline (ingest -> analyze -> detect -> replay) on a curated set of access-control
and accounting cases, the locally controlled two-transaction example, and one known-exploit
reproduction, and checks that:

  * each vulnerable dataset contract yields a VIOLATED property with a counterexample that is
    CONFIRMED by concrete replay against the original compiled contract;
  * each benign control yields no violation (its applicable properties are PROVED_BOUNDED);
  * the two-transaction example (examples/local/DepositClaimVault.sol) has no violating single
    transaction (depth 1: every main check is a complete PASS), but at depth 2 yields the
    violating sequence deposit() -> claimOwnership(address) with a complete two-step witness
    that Foundry CONFIRMS and an independent Anvil node reproduces in the recorded blocks;
  * findings are classified by requirement provenance (established requirement vs. inferred
    hypothesis).

Every experiment's structured JSON is written under the demo output directory. Nothing is
hard-coded: results come from the actual tools, and every check records what it observed.
"""

from __future__ import annotations

from pathlib import Path

from patchwarden.config import Config
from patchwarden.datasets.registry import get_adapter
from patchwarden.logging_utils import get_logger
from patchwarden.pipeline import (
    FINDING_SECURITY,
    FINDING_INFERRED,
    run_detect,
    run_exploit_tests,
)
from patchwarden.provenance import new_run_id, provenance
from patchwarden.symbolic import classify as C
from patchwarden.util.jsonio import write_json

log = get_logger("demo")

# (alias, expectation) — expectation is what a correct pipeline should conclude.
VULNERABLE = [
    ("sb-heists:access_control/unprotected0.sol", "unguarded owner reassignment"),
    ("sb-heists:access_control/wallet_04_confused_sign.sol", "confused-sign withdraw drains ether"),
    ("sb-heists:access_control/multiowned_vulnerable.sol", "unguarded newOwner authorizes anyone"),
]
CONTROLS = [
    ("controls:unprotected-fixed", "changeOwner guarded by onlyowner"),
    ("controls:wallet-fixed", "withdraw bounded by balance"),
    ("controls:missing-fixed", "owner set in constructor"),
]
EXPLOIT_REPRO = "sb-heists:access_control/unprotected0.sol"

MULTITX = "local-examples:deposit-claim-vault"
MULTITX_PROPERTY = "properties/examples/multitx_owner_integrity.json"
MULTITX_SEQUENCE = ["deposit()", "claimOwnership(address)"]


def _ensure_ingested(cfg: Config) -> dict:
    out = {}
    for name in ("sb-heists", "controls", "local-examples"):
        tl = cfg.tasks_dir / name / "tasks.json"
        if not tl.is_file():
            log.info("ingesting %s", name)
            rep = get_adapter(name, cfg).ingest(cfg.tasks_dir)
            out[name] = {"ingested": rep.tasks_written}
        else:
            out[name] = {"ingested": "already present"}
    return out


def _confirmed(detect: dict) -> bool:
    return any(rep.get("confirmation", {}).get("status") == "CONFIRMED" for rep in detect.get("replays", []))


def _sequence_checks(detect: dict) -> list[dict]:
    return [sc for p in detect.get("properties", []) for sc in p.get("sequence_checks", [])]


def _complete_pass(sc: dict) -> bool:
    cl = sc.get("classification", {})
    return cl.get("main_exitcode") == 0 and not cl.get("incomplete_signals") and not cl.get("run_signals")


def _multitx_depth1(res: dict) -> dict:
    scs = _sequence_checks(res)
    return {
        "expected": "no VIOLATED at depth 1; every single-transaction main check is a complete PASS",
        "observed": {"summary": res.get("summary"),
                     "checks": [{"sequence": sc["sequence"], "status": sc["classification"]["status"],
                                 "main": sc["classification"].get("main_exitcode_name"),
                                 "complete_pass": _complete_pass(sc)} for sc in scs]},
        "ok": bool(scs) and res.get("summary", {}).get("violated", 1) == 0 and all(_complete_pass(sc) for sc in scs),
    }


def _multitx_depth2(res: dict, finding_class: str) -> dict:
    viol = [sc for sc in _sequence_checks(res) if sc["classification"]["status"] == C.VIOLATED]
    reps = res.get("replays", [])
    rep = next((r for r in reps if r.get("sequence") == MULTITX_SEQUENCE), None)
    w = viol[0].get("witness") if viol else None
    steps = (w or {}).get("steps", [])
    fr = (rep or {}).get("foundry_replay") or {}
    ar = (rep or {}).get("anvil_replay") or {}
    findings = [f for f in res.get("findings", []) if f.get("sequence") == MULTITX_SEQUENCE]
    observed = {
        "violating_sequences": [sc["sequence"] for sc in viol],
        "witness_steps": [{k: s.get(k) for k in ("index", "function", "caller", "value", "args", "block_number",
                                                  "block_timestamp")} for s in steps],
        "foundry": fr.get("status"), "foundry_checks": fr.get("checks"),
        "foundry_executed_steps": fr.get("executed_steps"),
        "anvil": ar.get("status"), "anvil_environment_matches": ar.get("environment_matches"),
        "anvil_step_txs": [{k: t.get(k) for k in ("function", "status", "block_number", "block_timestamp")}
                           for t in ar.get("step_txs", [])],
        "finding_classes": [f.get("finding_class") for f in findings],
    }
    ok = (any(sc["sequence"] == MULTITX_SEQUENCE for sc in viol) and len(steps) == 2
          and fr.get("status") == "CONFIRMED" and ar.get("status") == "reproduced"
          and ar.get("environment_matches") is True and finding_class in observed["finding_classes"])
    return {"expected": f"VIOLATED by {' -> '.join(MULTITX_SEQUENCE)} with a 2-step witness; Foundry CONFIRMED; "
                        f"Anvil reproduced in the recorded blocks; finding class {finding_class}",
            "observed": observed, "ok": bool(ok)}


def run_demo(cfg: Config, out_dir: Path | None = None, quick: bool = False) -> dict:
    run_id = new_run_id("demo")
    demo_dir = ((out_dir or cfg.runs_dir.parent / "demo") / run_id).resolve()
    demo_dir.mkdir(parents=True, exist_ok=True)
    log.info("demo run %s -> %s", run_id, demo_dir)

    ingest = _ensure_ingested(cfg)
    vulnerable = VULNERABLE[:1] if quick else VULNERABLE
    controls = CONTROLS[:1] if quick else CONTROLS

    experiments = []
    checks = []

    for alias, note in vulnerable:
        log.info("VULNERABLE %s", alias)
        res = run_detect(cfg, alias, mode="blind", out_dir=demo_dir / "runs", run_replay=True)
        confirmed = _confirmed(res)
        experiments.append({"class": "vulnerable", "alias": alias, "note": note, "run_id": res.get("run_id"),
                            "summary": res.get("summary"), "confirmed": confirmed,
                            "finding_classes": [f.get("finding_class") for f in res.get("findings", [])],
                            "detect_path": res.get("_path")})
        checks.append({"alias": alias, "expected": "VIOLATED+CONFIRMED",
                       "ok": bool(res.get("summary", {}).get("violated", 0) >= 1 and confirmed)})

    for alias, note in controls:
        log.info("CONTROL %s", alias)
        res = run_detect(cfg, alias, mode="blind", out_dir=demo_dir / "runs", run_replay=True)
        summ = res.get("summary", {})
        no_violation = summ.get("violated", 0) == 0
        has_proof = summ.get("proved_bounded", 0) >= 1
        experiments.append({"class": "control", "alias": alias, "note": note, "run_id": res.get("run_id"),
                            "summary": summ, "detect_path": res.get("_path")})
        checks.append({"alias": alias, "expected": "no VIOLATED (>=1 PROVED_BOUNDED)",
                       "ok": bool(no_violation and has_proof)})

    # Phase 1.1: the locally controlled two-transaction example.
    prop_file = str(cfg.root / MULTITX_PROPERTY)
    multitx_runs = [
        ("user-requirement depth 1", dict(property_file=prop_file, depth=1), "depth1", None),
        ("user-requirement depth 2", dict(property_file=prop_file, depth=2), "depth2", FINDING_SECURITY),
    ]
    if not quick:
        multitx_runs.append(("synthesized-hypotheses depth 2", dict(property_file=None, depth=2), "depth2",
                             FINDING_INFERRED))
    for label, kwargs, kind, finding_class in multitx_runs:
        log.info("MULTI-TX %s: %s", MULTITX, label)
        res = run_detect(cfg, MULTITX, mode="blind", out_dir=demo_dir / "runs", run_replay=True, **kwargs)
        chk = _multitx_depth1(res) if kind == "depth1" else _multitx_depth2(res, finding_class)
        experiments.append({"class": "multi_transaction", "alias": MULTITX, "note": label, "run_id": res.get("run_id"),
                            "summary": res.get("summary"), "detect_path": res.get("_path"), **chk})
        checks.append({"alias": f"{MULTITX} ({label})", "expected": chk["expected"], "ok": chk["ok"]})

    # Known-exploit reproduction (ground-truth driven; not discovery).
    try:
        exploit = run_exploit_tests(cfg, EXPLOIT_REPRO, out_dir=demo_dir / "runs")
        exploit_summary = {"status": exploit["result"]["status"], "passed": exploit["result"]["passed"],
                           "failed": exploit["result"]["failed"], "path": exploit.get("_path"),
                           "disclaimer": exploit["result"]["disclaimer"]}
    except Exception as exc:  # node/npm may be unavailable; report, don't fail the demo
        exploit_summary = {"status": "skipped", "error": repr(exc)}

    symbolic_ran = any(sc.get("classification", {}).get("main_exitcode_name")
                       for e in experiments for sc in _detect_sequence_checks(e))

    ok = all(c["ok"] for c in checks)
    out = {
        "schema": "patchwarden.demo/2",
        "run_id": run_id,
        "ok": ok,
        "ingest": ingest,
        "checks": checks,
        "symbolic_property_test_ran": symbolic_ran,
        "experiments": experiments,
        "known_exploit_reproduction": exploit_summary,
        "notes": [
            "Vulnerable dataset contracts are expected VIOLATED and CONFIRMED by concrete replay.",
            "Controls are expected to have no violated property (applicable properties PROVED_BOUNDED).",
            "The two-transaction example must not be violated by any single transaction and must be "
            "violated, confirmed and independently reproduced at depth 2.",
            "Findings on synthesized properties are violations of inferred hypotheses, not of "
            "established security requirements.",
            "The exploit-test reproduction is ground-truth driven and is NOT blind discovery.",
        ],
        "provenance": provenance(cfg, {"command": "demo", "quick": quick}),
    }
    path = write_json(demo_dir / "demo.json", out)
    out["_path"] = str(path)
    out["_dir"] = str(demo_dir)
    log.info("demo %s: ok=%s", run_id, ok)
    return out


def _detect_sequence_checks(experiment: dict) -> list[dict]:
    try:
        from patchwarden.util.jsonio import read_json

        return _sequence_checks(read_json(experiment["detect_path"]))
    except Exception:
        return []
