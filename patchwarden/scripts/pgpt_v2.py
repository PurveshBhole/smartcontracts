"""PropertyGPT track, rules v2: the issue-free subset, pre-registration, detection runs and scoring.

    python -I scripts/pgpt_v2.py subset  --mat DIR --pgpt-repo DIR   # bench/propertygpt/subset_v2.json
    python -I scripts/pgpt_v2.py prereg  --mat DIR                   # bench/propertygpt/protocol_v2.json (once)
    python -I scripts/pgpt_v2.py detect  --mat DIR --work DIR        # rules v2 on the subset, sequential
    python -I scripts/pgpt_v2.py score   --mat DIR                   # results/propertygpt_v2/{score.json,tables.md}

Ground truth is the benchmark's own labels (``bench/propertygpt/native_labels.json``, deviation D1); this script adds
no label. It only leaves out units where the benchmark data itself has an issue, under four rules fixed before any
rules-v2 run (``ISSUE_RULES``). Every quoted piece of evidence is re-checked against PropertyGPT's spreadsheets and
the analysed inputs when the subset is built, and the build fails if a quote is not found.

Rules v2 is the frozen detector (rules hash f0acc0e40298cddf, unchanged on disk) plus the overlay in
``src/patchwarden/rules_v2/``, installed at run time in the child process only. Constraints are the v1 ones: one run at a
time, CPUs 0-1, 8 GiB address space, 240 s hard limit per input.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

# The environment overrides exist only for the plumbing smoke test on a synthetic unit; the benchmark run uses none.
BENCH = Path(os.environ.get("patchwarden_PGPT_V2_BENCH") or ROOT / "bench" / "propertygpt")
OUT = Path(os.environ.get("patchwarden_PGPT_V2_OUT") or ROOT / "results" / "propertygpt_v2")
V1_DET = Path(os.environ.get("patchwarden_PGPT_V2_V1DET") or ROOT / "results" / "propertygpt" / "detection")
SUBSET = BENCH / "subset_v2.json"
PROTOCOL = BENCH / "protocol_v2.json"
BUDGET_S = 240.0
CPUS = "0,1"
AS_LIMIT = 8 * 1024 ** 3
CONSTRAINTS = {"sequential": True, "cpus": CPUS, "address_space_limit_bytes": AS_LIMIT, "budget_s": BUDGET_S,
               "time_limit_mode": "hard", "mode": "blind"}
FROZEN_RULES_HASH = "f0acc0e40298cddf"


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "missing"


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rel(p: Path) -> str:
    p = Path(p).resolve()
    return str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else str(p)


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


# ------------------------------------------------------------------------------------------ the issue-free subset
ISSUE_RULES = {
    "I1_no_labeled_function_in_input": "the benchmark labels one or more functions and none of them exists in the "
                                       "released input, so no finding can be located against the label",
    "I2_no_function_labeled": "the benchmark names no vulnerable function (type only), so a finding cannot be "
                              "located at all and any finding of a compatible type would count",
    "I3_benchmark_says_not_reproducible": "PropertyGPT's own spreadsheet says the labeled defect is not exploitable "
                                          "in this contract, or that only part of the vulnerable code is provided",
    "I4_input_contains_the_fix": "the input contains the check whose absence the benchmark's own description names "
                                 "as the defect",
}

# Quoted evidence for I3/I4. ``sheet`` quotes come from PropertyGPT's spreadsheets (as released), ``input`` quotes
# from the analysed input (comments blanked, line numbers kept); both are verified when the subset is built.
EVIDENCE = {
    "pgpt-cve-2018-17111": {
        "rule": "I3_benchmark_says_not_reproducible",
        "sheet": [("cve", "CVE-2018-17111", "Description",
                   "This bug is not exploitable, because the code does not use this modifier.")],
        "input": [],
        "reading": "the CVE description quoted by the benchmark says the faulty onlyOwner modifier is used by no "
                   "function"},
    "pgpt-inc-eulerfinance": {
        "rule": "I3_benchmark_says_not_reproducible",
        "sheet": [("incident", "EulerFinance", "propertyGPT", "Only part of the vulnerability core code can be provided")],
        "input": [],
        "reading": "the benchmark's own note for the code given to PropertyGPT"},
    "pgpt-cve-2018-18425": {
        "rule": "I4_input_contains_the_fix",
        "sheet": [("cve", "CVE-2018-18425", "Description", "doAirdrop 功能不检查空投量与代币总供应量之间的数值关系")],
        "input": [(88, 'require(totalDistributed.add(amount) <= totalSupply, "Would exceed total supply");')],
        "reading": "the description says doAirdrop does not check the airdrop amount against the total supply; the "
                   "port (PropertyGPT's simplified 0.6.12 version) checks exactly that"},
    "pgpt-cve-2018-14089": {
        "rule": "I4_input_contains_the_fix",
        "sheet": [("cve", "CVE-2018-14089", "Description", "bool sufficientAllowance = allowance <= _value;")],
        "input": [(24, "bool sufficientFunds = fromBalance >= _value;"),
                  (25, "bool sufficientAllowance = allowance >= _value;")],
        "reading": "the description quotes the inverted comparisons as the defect; the port has them the right way "
                   "round"},
    "pgpt-inc-bancor": {
        "rule": "I4_input_contains_the_fix",
        "sheet": [("incident", "Bancor", "Analysis", "導致任何人皆可呼叫此函數，將他人的 Token 轉移")],
        "input": [(33, "transferFrom(_from, _to, _value);"),
                  (22, 'require(allowance[from][msg.sender] >= value, "Insufficient allowance");')],
        "reading": "the analysis says anyone can call safeTransferFrom to move other people's tokens; in the input "
                   "safeTransferFrom makes an internal call to transferFrom, which requires the caller's own "
                   "allowance from _from"},
}


def _sheets(repo: Path) -> dict:
    pb = _load("pgpt_build", "scripts/pgpt_build.py")
    pn = _load("pgpt_native", "scripts/pgpt_native.py")
    cve = pb.read_xlsx(repo / pb.CVE_SHEET)["Sheet1"]
    inc = pb.read_xlsx(repo / pn.INC_SHEET)[pn.INC_TAB]

    def rows(sheet):
        h = sheet[0]
        return [dict(zip(h, r + [""] * (len(h) - len(r)))) for r in sheet[1:] if r]
    return {"cve": {r["CVE"]: r for r in rows(cve) if r.get("CVE")},
            "incident": {r["Attack"]: r for r in rows(inc) if r.get("Attack")},
            "files": {"cve": (pb.CVE_SHEET, _sha(repo / pb.CVE_SHEET)), "incident": (pn.INC_SHEET, _sha(repo / pn.INC_SHEET))}}


def cmd_subset(a) -> int:
    pn = _load("pgpt_native", "scripts/pgpt_native.py")
    mat, repo = Path(a.mat), Path(a.pgpt_repo)
    units = json.loads((BENCH / "units.json").read_text())["units"]
    labels = json.loads((BENCH / "native_labels.json").read_text())["units"]
    sh = _sheets(repo)
    rows = []
    for u in units:
        uid = u["unit_id"]
        lab = labels[uid]
        src_p = mat / u["blind_id"] / "src" / "Target.sol"
        src = src_p.read_text()
        names, missing = pn._resolve_location(uid, lab, src)
        issues = []
        if lab["functions"] and len(missing) == len(lab["functions"]):
            issues.append({"rule": "I1_no_labeled_function_in_input",
                           "evidence": f"labeled {lab['functions']}; not declared in the input: {missing}"})
        if not lab["functions"]:
            issues.append({"rule": "I2_no_function_labeled",
                           "evidence": f"benchmark type {lab['benchmark_type']!r}, no function named"})
        ev = EVIDENCE.get(uid)
        if ev:
            lines = src.splitlines()
            checked = []
            for kind, key, col, quote in ev["sheet"]:
                cell = sh[kind][key][col]
                if _norm(quote) not in _norm(cell):
                    raise SystemExit(f"{uid}: quote not found in {kind} sheet row {key!r} column {col!r}: {quote!r}")
                checked.append({"source": sh["files"][kind][0], "row": key, "column": col, "quote": quote})
            for ln, quote in ev["input"]:
                if _norm(quote) not in _norm(lines[ln - 1]):
                    raise SystemExit(f"{uid}: line {ln} of the input does not contain {quote!r}")
                checked.append({"source": "analysed input", "line": ln, "quote": quote})
            issues.append({"rule": ev["rule"], "evidence": checked, "reading": ev["reading"]})
        rows.append({"unit_id": uid, "tracks": u["tracks"], "benchmark_functions": lab["functions"],
                     "labeled_functions_missing_from_input": missing, "issues": issues,
                     "input_sha256": hashlib.sha256(src.encode()).hexdigest(), "in_subset": not issues})
    tracks = {}
    for tr in ("A", "B", "C"):
        rs = [r for r in rows if tr in r["tracks"]]
        tracks[tr] = {"units": len(rs), "in_subset": [r["unit_id"] for r in rs if r["in_subset"]],
                      "left_out": {r["unit_id"]: [i["rule"] for i in r["issues"]] for r in rs if not r["in_subset"]}}
    doc = {"schema": "patchwarden.pgpt_subset/1", "written_utc": _utc(),
           "written_before_any_rules_v2_run": True,
           "purpose": "the PropertyGPT RQ2 units whose benchmark data has none of the issues found in the v1 "
                      "comparison; ground truth stays the benchmark's own labels (native_labels.json)",
           "rules": ISSUE_RULES,
           "not_issues": ["a defect that needs a privileged caller (the CVE descriptions say so for some units)",
                          "a defect that needs contracts the input does not contain (routers, tokens, factories): "
                          "a limitation of a deploy-and-replay detector, not of the data; these units stay in",
                          "a labeled function missing when another labeled function exists (dfxFinance `flash`, "
                          "monoSwap `_removeLiquidityHelper`): the label can still be located",
                          "simplified re-creations written by the PropertyGPT authors (the benchmark says the "
                          "vulnerable code is provided correctly for them)"],
           "sources": {"pgpt_repo_commit": "24a80982a6d3d69ad70a114490847d4cccc0609e",
                       "sheets": {k: {"file": v[0], "sha256": v[1]} for k, v in sh["files"].items()},
                       "native_labels_sha256": _sha(BENCH / "native_labels.json"),
                       "units_sha256": _sha(BENCH / "units.json")},
           "tracks": tracks, "units": rows}
    SUBSET.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    for tr, t in tracks.items():
        print(f"track {tr}: {len(t['in_subset'])}/{t['units']} in subset; left out: {t['left_out']}")
    return 0


# ------------------------------------------------------------------------------------------ pre-registration
CODE = ["src/patchwarden/rules_v2/__init__.py", "src/patchwarden/rules_v2/infer_v2.py", "src/patchwarden/rules_v2/templates_v2.py",
        "src/patchwarden/rules_v2/detect_v2.py", "scripts/pgpt_v2.py", "scripts/pgpt_native.py",
        "src/patchwarden/bench/findings.py", "src/patchwarden/bench/codemap.py", "src/patchwarden/bench/phase6/adapters.py",
        "src/patchwarden/bench/phase61/blind.py", "src/patchwarden/bench/phase6/scoring.py", "src/patchwarden/bench/rootcause.py",
        "scripts/pgpt_build.py", "patchwarden.toml"]
DATA = ["bench/propertygpt/units.json", "bench/propertygpt/native_labels.json",
        "bench/propertygpt/detector_inputs.json", "bench/propertygpt/subset_v2.json"]
DEV_TESTS = ["tests/unit/test_rules_v2.py", "tests/integration/test_rules_v2_synthetic.py",
             *sorted(f"tests/fixtures/rules_v2/{f.name}" for f in (ROOT / "tests" / "fixtures" / "rules_v2").glob("*.sol"))]
TRACK_NAMES = {"A": "CVE inputs as PropertyGPT analysed them (ports)", "B": "the released original CVE contracts",
               "C": "attack incidents"}


def _units() -> list[dict]:
    return json.loads((BENCH / "units.json").read_text())["units"]


def _subset_ids() -> list[str]:
    sub = json.loads(SUBSET.read_text())
    keep = {u["unit_id"] for u in sub["units"] if u["in_subset"]}
    return [u["unit_id"] for u in _units() if u["unit_id"] in keep]


def _blind(unit: dict, mat: Path):
    from patchwarden.bench.phase61.blind import BlindInput

    return BlindInput.from_projection(json.loads((BENCH / "detector_inputs.json").read_text()), unit["blind_id"], mat)


def _baseline_files(ids: list[str]) -> list[str]:
    """Scorer code maps and the v1 / Slither records the comparison reuses, locked with the protocol."""
    out = []
    for uid in ids:
        for p in (ROOT / "results" / "propertygpt" / "codemaps" / f"{uid}.json", V1_DET / "patchwarden" / f"{uid}.json",
                  V1_DET / "slither" / f"{uid}.json"):
            if p.is_file() and p.resolve().is_relative_to(ROOT):
                out.append(_rel(p))
    return out


def cmd_prereg(a) -> int:
    from patchwarden.discovery.run import rules_hash

    if PROTOCOL.is_file():
        raise SystemExit("protocol_v2.json already exists: a pre-registration is written once")
    if any((OUT / "detection").glob("*/*.json")):
        raise SystemExit("rules-v2 detection results already exist: pre-registration must precede every run")
    v1 = rules_hash()
    if v1 != FROZEN_RULES_HASH:
        raise SystemExit(f"v1 rules hash {v1} != frozen {FROZEN_RULES_HASH}")
    from patchwarden.rules_v2 import NEW_TEMPLATE_FAMILY, install, package_files

    v2 = install()
    ids = _subset_ids()
    units = {u["unit_id"]: u for u in _units()}
    for uid in ids:  # every input present and exact before anything is registered
        _blind(units[uid], a.mat)
    sub = json.loads(SUBSET.read_text())
    proto = {
        "schema": "patchwarden.pgpt_protocol_v2/1", "written_utc": _utc(),
        "written_before_any_rules_v2_benchmark_run": True,
        "question": "On the PropertyGPT RQ2 units whose benchmark data has no issue (subset_v2.json), how many labeled "
                    "vulnerabilities does patchwarden with rules v2 find, next to the frozen v1 detector and PropertyGPT's "
                    "published results on the same units?",
        "nature": "DEVELOPMENT RESULT. The v2 rules (src/patchwarden/rules_v2) were written after reading why the frozen v1 "
                  "rules missed defects on this benchmark (docs/PROPERTYGPT_TRACK.md). They use no label, no name as "
                  "evidence and no benchmark input in their tests, but their design was informed by this benchmark, "
                  "so these results are not a held-out evaluation and do not estimate performance on new contracts.",
        "subset": {"file": _rel(SUBSET), "sha256": _sha(SUBSET), "rules": sub["rules"],
                   "tracks": {tr: {"meaning": TRACK_NAMES[tr], "units": t["in_subset"], "left_out": t["left_out"]}
                              for tr, t in sub["tracks"].items()}},
        "ground_truth": "the benchmark's own labels (bench/propertygpt/native_labels.json, deviation D1); no label is "
                        "added or changed",
        "detector": {
            "rules_v1_frozen": v1, "rules_v2": v2,
            "v2_package_sha256": {_rel(f): _sha(f) for f in package_files()},
            "how": "the frozen v1 code, unchanged on disk, plus the rules_v2 overlay installed in each child process",
            "changes": {
                "T1 no_free_credit": "new template: a non-payable bookkeeping call by an unauthorized caller cannot "
                                     "raise the total of the balance entries it writes",
                "T2 account_isolation widened": "victim funded by the constructor (deployer) or by an unguarded setup "
                                                "call; nested ledgers; only where a cross-account decrease has no "
                                                "recognised authorization",
                "T3 config_integrity": "new template: an unauthorized caller cannot change a consumed configuration "
                                       "scalar; one-time initialisers are first run by the deployer",
                "T4 no_wraparound_deep": "v1 wraparound relation after two issuance calls [g, g, f]; ranked last",
                "T6 pruning and early stop": "sequences whose last call cannot change the observed state are skipped; "
                                             "shortest first; stop at the first violation with a witness",
                "T7 single_use": "not applied to functions guarded by an authorization predicate"},
            "claimed_finding": "unchanged: replay-confirmed violation of an applicable inferred requirement "
                               "(patchwarden.bench.findings FINDING_CONCLUSIONS)",
            "scoring_family_of_new_templates": NEW_TEMPLATE_FAMILY,
        },
        "constraints": CONSTRAINTS,
        "runs": "one run per subset unit, sequential, in units.json order; a unit is re-run only if its child process "
                "left no record (infrastructure failure), and any re-run is recorded as a deviation",
        "scoring": {
            "primary": "claimed finding in a labeled function (finding functions, sites or witness steps) and, where "
                       "the benchmark gives a type, of a family compatible with it (frozen CATEGORY_FAMILIES, "
                       "unchanged); type alone where no function is labeled (none in the subset)",
            "lenient": "claimed finding in a labeled function, any family",
            "code": "scripts/pgpt_native.py _resolve_location and _verdict, unchanged",
        },
        "comparisons": {
            "propertygpt": "published per-unit results (Tables IV and V) on the subset units; for incidents also "
                           "without the units the repository records as detected only after added knowledge",
            "patchwarden_v1": "the frozen v1 runs already in results/propertygpt/detection/patchwarden (same inputs, same "
                          "constraints), re-scored with the same native criterion",
            "slither": "the Slither 0.11.6 runs already in results/propertygpt/detection/slither",
            "track_a_published_baselines": "GPTScan+, Slither, Mythril, Manticore as published, on the subset units",
        },
        "reporting": ["per track: detected / subset units, primary and lenient",
                      "paired per unit: v2 vs PropertyGPT (A, C) and v2 vs v1 (all tracks)",
                      "every claimed v2 finding away from the labeled functions, listed and read (not scored)",
                      "wall time and time-limited runs",
                      "no claim of superiority or equivalence; UNKNOWN never counts as detected",
                      "deviations in bench/propertygpt/deviations.json; superseded results kept"],
        "development_tests": {"files": {p: _sha(ROOT / p) for p in DEV_TESTS},
                              "note": "synthetic contracts written for v2 development (not benchmark code); no v2 run "
                                      "on any benchmark input before this pre-registration"},
        "code_sha256": {p: _sha(ROOT / p) for p in CODE + DATA + _baseline_files(ids)},
    }
    proto["protocol_sha256"] = hashlib.sha256(json.dumps(proto, sort_keys=True).encode()).hexdigest()
    PROTOCOL.write_text(json.dumps(proto, indent=1, ensure_ascii=False) + "\n")
    print(f"pre-registered: {PROTOCOL} ({proto['protocol_sha256'][:16]}) at {proto['written_utc']}; rules {v2}")
    return 0


def _check_prereg() -> dict:
    if not PROTOCOL.is_file():
        raise SystemExit("no pre-registration (run prereg first)")
    proto = json.loads(PROTOCOL.read_text())
    changed = [k for k, v in proto["code_sha256"].items() if _sha(ROOT / k) != v]
    if changed:
        raise SystemExit(f"files changed after pre-registration: {changed} (record a deviation first)")
    return proto


# ------------------------------------------------------------------------------------------ detection
def cmd_run_one(a) -> int:
    """patchwarden rules v2 on one unit, inside the constrained child process."""
    from patchwarden.rules_v2 import install

    v2 = install()  # refuses to run if the frozen v1 files changed
    from patchwarden.bench.phase6.adapters import registry
    from patchwarden.config import load_config

    unit = next(u for u in _units() if u["unit_id"] == a.unit)
    inp = _blind(unit, a.mat).tool_inputs()  # the only thing the adapter receives
    work = Path(a.work) / "patchwarden" / unit["blind_id"]
    shutil.rmtree(work, ignore_errors=True)
    t0 = time.monotonic()
    try:
        rec = registry()["patchwarden"].detect(inp, ROOT, work, BUDGET_S, cfg=load_config(ROOT / "patchwarden.toml"))
    except Exception as exc:  # recorded, never hidden
        rec = {"run": {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]}, "findings": []}
    raw = []
    if rec.get("discovery_path"):
        src = Path(rec["discovery_path"]).parent
        dst = OUT / "detection" / "patchwarden" / "raw" / a.unit / "discovery"
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("workspace", "workspaces", "out", "cache", "lib"))
        rec["discovery_path"] = _rel(dst / Path(rec["discovery_path"]).name)
        raw.append(_rel(dst))
    out = {"findings_record": rec, "raw": raw, "rules": v2, "child_wall_s": round(time.monotonic() - t0, 2)}
    rs, rc = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    out["child_peak_rss_kb"] = max(rs.ru_maxrss, rc.ru_maxrss)
    Path(a.out).write_text(json.dumps(out, indent=1))
    shutil.rmtree(work, ignore_errors=True)
    return 0


def _spawn(unit: dict, mat: Path, work: Path) -> dict:
    tmp = work / "child" / f"patchwarden-v2-{unit['unit_id']}.json"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.unlink(missing_ok=True)
    argv = ["taskset", "-c", CPUS, "prlimit", f"--as={AS_LIMIT}", "--", sys.executable, "-I",
            str(Path(__file__).resolve()), "run-one", "--unit", unit["unit_id"], "--out", str(tmp),
            "--mat", str(mat), "--work", str(work)]
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.monotonic()
    p = subprocess.run(argv, capture_output=True, text=True, timeout=BUDGET_S * 4 + 600)
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    out = json.loads(tmp.read_text()) if tmp.is_file() else {"child_error": (p.stderr or p.stdout)[-800:]}
    usage = {"wall_s": round(time.monotonic() - t0, 2),
             "cpu_s": round((r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime), 2),
             "max_rss_kb": out.get("child_peak_rss_kb"), "returncode": p.returncode}
    return {**out, "usage": usage}


def cmd_detect(a) -> int:
    proto = _check_prereg()
    units = {u["unit_id"]: u for u in _units()}
    for uid in _subset_ids():
        if a.only and uid not in a.only.split(","):
            continue
        f = OUT / "detection" / "patchwarden" / f"{uid}.json"
        if f.is_file():
            continue  # one run per unit
        unit = units[uid]
        bi = _blind(unit, a.mat)  # hashes re-verified before every run
        base = {"schema": "patchwarden.propertygpt_v2_run/1", "protocol_sha256": proto["protocol_sha256"],
                "tool": "patchwarden", "rules": proto["detector"]["rules_v2"], "unit_id": uid,
                "inputs_given": {"blind_id": bi.blind_id, "files": [list(x) for x in bi.files],
                                 "entry_file": bi.entry_file, "compiler": dict(bi.compiler),
                                 "contract_candidates": list(bi.contract_candidates)},
                "constraints": CONSTRAINTS, "started_utc": _utc()}
        res = _spawn(unit, a.mat, Path(a.work))
        fr = res.get("findings_record") or {"run": {"status": "error", "error": res.get("child_error")}, "findings": []}
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({**base, "status": "EXECUTED", "finished_utc": _utc(), "findings_record": fr,
                                 "child_rules": res.get("rules"), "raw": res.get("raw") or [],
                                 "usage": res["usage"]}, indent=1) + "\n")
        print(f"patchwarden-v2 {uid:<28} {fr['run'].get('status'):<12} claimed "
              f"{sum(1 for x in fr.get('findings') or [] if x.get('claim') == 'finding')} "
              f"[{res['usage']['wall_s']} s, rss {res['usage']['max_rss_kb']} kB]", flush=True)
    return 0


# ------------------------------------------------------------------------------------------ scoring
TOOLS = {"patchwarden_v2": OUT / "detection" / "patchwarden", "patchwarden_v1": V1_DET / "patchwarden", "slither": V1_DET / "slither"}


def _finding_row(f: dict) -> dict:
    return {"id": f.get("id"), "template": f.get("template"), "family": f.get("family"),
            "requirement": f.get("requirement"), "functions": f.get("functions"),
            "sites": [{k: s.get(k) for k in ("line", "function", "role")} for s in f.get("sites") or []
                      if isinstance(s, dict)][:6]}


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
                row[tool] = {"primary": False, "lenient": False, "status": "NOT_RUN"}
                continue
            rec = json.loads(fp.read_text())
            fr = rec.get("findings_record") or {}
            fs = fr.get("findings") or []
            v = pn._verdict(lab, names, fs)
            claimed = [f for f in fs if f.get("claim") == "finding"]
            row[tool] = {**v, "status": rec.get("status"), "run_status": (fr.get("run") or {}).get("status"),
                         "claimed": len(claimed), "wall_s": (rec.get("usage") or {}).get("wall_s")}
            if tool.startswith("patchwarden"):
                row[tool]["away_from_label"] = [_finding_row(f) for f in claimed
                                                if f.get("id") not in set(v["lenient_findings"])]
                row[tool]["matched"] = [_finding_row(f) for f in claimed if f.get("id") in set(v["lenient_findings"])]
        rows.append(row)

    def pub(r, key="propertygpt"):
        return bool(r["paper"].get(key))

    def pub_noak(r):
        return pub(r) and not r["paper"].get("propertygpt_after_added_knowledge")

    summary = {}
    for tr in ("A", "B", "C"):
        rs = [r for r in rows if tr in r["tracks"]]
        s = {"units": len(rs)}
        for t in TOOLS:
            s[t] = {"primary": sum(r[t]["primary"] for r in rs), "lenient": sum(r[t]["lenient"] for r in rs),
                    "time_limited": sum(r[t].get("run_status") == "time_limited" for r in rs),
                    "errors": sum(r[t].get("run_status") == "error" for r in rs)}
        s["v2_vs_v1"] = {"gained": [r["unit_id"] for r in rs if r["patchwarden_v2"]["primary"] and not r["patchwarden_v1"]["primary"]],
                         "lost": [r["unit_id"] for r in rs if r["patchwarden_v1"]["primary"] and not r["patchwarden_v2"]["primary"]]}
        if tr in ("A", "C"):
            s["propertygpt_published"] = sum(pub(r) for r in rs)
            s["paired_v2_propertygpt"] = {
                "both": sum(r["patchwarden_v2"]["primary"] and pub(r) for r in rs),
                "propertygpt_only": sum(pub(r) and not r["patchwarden_v2"]["primary"] for r in rs),
                "patchwarden_v2_only": sum(r["patchwarden_v2"]["primary"] and not pub(r) for r in rs),
                "neither": sum(not pub(r) and not r["patchwarden_v2"]["primary"] for r in rs)}
        if tr == "A":
            for k in ("gptscan_plus", "slither", "manticore", "mythril"):
                s[f"{k}_published"] = sum(pub(r, k) for r in rs)
        if tr == "C":
            s["propertygpt_published_without_added_knowledge"] = sum(pub_noak(r) for r in rs)
            s["paired_v2_propertygpt_without_added_knowledge"] = {
                "both": sum(r["patchwarden_v2"]["primary"] and pub_noak(r) for r in rs),
                "propertygpt_only": sum(pub_noak(r) and not r["patchwarden_v2"]["primary"] for r in rs),
                "patchwarden_v2_only": sum(r["patchwarden_v2"]["primary"] and not pub_noak(r) for r in rs),
                "neither": sum(not pub_noak(r) and not r["patchwarden_v2"]["primary"] for r in rs)}
        summary[tr] = s
    OUT.mkdir(parents=True, exist_ok=True)
    doc = {"schema": "patchwarden.pgpt_v2_score/1", "scored_utc": _utc(), "protocol_sha256": proto["protocol_sha256"],
           "nature": proto["nature"], "rules": proto["detector"]["rules_v2"], "criteria": proto["scoring"],
           "summary": summary, "rows": rows}
    (OUT / "score.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    (OUT / "tables.md").write_text(_tables(rows, summary, proto))
    print(json.dumps(summary, indent=1))
    return 0


def _mk(v: dict) -> str:
    if v.get("status") == "NOT_RUN":
        return "not run"
    m = "**yes**" if v["primary"] else ("lenient only" if v["lenient"] else "no")
    return m + (" (time limit)" if v.get("run_status") == "time_limited" else "") + \
        (" (error)" if v.get("run_status") == "error" else "")


def _tables(rows: list[dict], s: dict, proto: dict) -> str:
    A, B, C = s["A"], s["B"], s["C"]

    def n(tr, tool, k="primary"):
        return f"{s[tr][tool][k]}/{s[tr]['units']}"
    out = ["# PropertyGPT benchmark: rules v2 on the issue-free subset", "",
           f"**{proto['nature'].split('. ', 1)[0].capitalize()}.** {proto['nature'].split('. ', 1)[1]}", "",
           f"Rules: `{proto['detector']['rules_v2']}` (v1 frozen `{proto['detector']['rules_v1_frozen']}`). "
           f"Protocol `{proto['protocol_sha256'][:16]}`. Ground truth: the benchmark's own labels.", "",
           "## Detected units (primary criterion)", "",
           "| tool | Track A: CVE ports | Track B: CVE originals | Track C: incidents |", "|---|---|---|---|",
           f"| PropertyGPT (published) | {A['propertygpt_published']}/{A['units']} | not reported | "
           f"{C['propertygpt_published']}/{C['units']} ({C['propertygpt_published_without_added_knowledge']}/"
           f"{C['units']} without added knowledge) |",
           f"| patchwarden v1 (frozen) | {n('A', 'patchwarden_v1')} | {n('B', 'patchwarden_v1')} | {n('C', 'patchwarden_v1')} |",
           f"| **patchwarden v2 (development)** | **{n('A', 'patchwarden_v2')}** | **{n('B', 'patchwarden_v2')}** | "
           f"**{n('C', 'patchwarden_v2')}** |",
           f"| Slither 0.11.6 (our run) | {n('A', 'slither')} | {n('B', 'slither')} | {n('C', 'slither')} |",
           f"| GPTScan+ / Slither / Mythril / Manticore (published) | {A['gptscan_plus_published']} / "
           f"{A['slither_published']} / {A['mythril_published']} / {A['manticore_published']} of {A['units']} | "
           "not reported | not reported |", "",
           "Lenient (a claimed finding in a labeled function, any family): "
           + "; ".join(f"Track {tr}: v2 {n(tr, 'patchwarden_v2', 'lenient')}, v1 {n(tr, 'patchwarden_v1', 'lenient')}"
                       for tr in "ABC") + ".", "",
           "Runs cut by the 240 s limit (v2): " + ", ".join(f"Track {tr} {s[tr]['patchwarden_v2']['time_limited']}"
                                                            for tr in "ABC") + ".", "",
           "## Paired", "",
           f"* Track A, v2 vs PropertyGPT: both {A['paired_v2_propertygpt']['both']}, PropertyGPT only "
           f"{A['paired_v2_propertygpt']['propertygpt_only']}, v2 only {A['paired_v2_propertygpt']['patchwarden_v2_only']}, "
           f"neither {A['paired_v2_propertygpt']['neither']}.",
           f"* Track C, v2 vs PropertyGPT: both {C['paired_v2_propertygpt']['both']}, PropertyGPT only "
           f"{C['paired_v2_propertygpt']['propertygpt_only']}, v2 only {C['paired_v2_propertygpt']['patchwarden_v2_only']}, "
           f"neither {C['paired_v2_propertygpt']['neither']}. Without added knowledge: both "
           f"{C['paired_v2_propertygpt_without_added_knowledge']['both']}, PropertyGPT only "
           f"{C['paired_v2_propertygpt_without_added_knowledge']['propertygpt_only']}, v2 only "
           f"{C['paired_v2_propertygpt_without_added_knowledge']['patchwarden_v2_only']}, neither "
           f"{C['paired_v2_propertygpt_without_added_knowledge']['neither']}.",
           *[f"* Track {tr}, v2 vs v1: gained {s[tr]['v2_vs_v1']['gained'] or 'none'}; lost "
             f"{s[tr]['v2_vs_v1']['lost'] or 'none'}." for tr in "ABC"], "",
           "## Per unit", "",
           "| unit | track | type | labeled functions | PropertyGPT | v1 | v2 | v2 wall s | Slither |",
           "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        tr = r["tracks"][0]
        pg = "n/a" if tr == "B" else ("**yes**" if r["paper"].get("propertygpt") else "no") + (
            " (added knowledge)" if r["paper"].get("propertygpt_after_added_knowledge") else "")
        out.append(f"| {r['unit_id']} | {tr} | {r['benchmark_type'] or '-'} | {', '.join(r['benchmark_functions'])} | "
                   f"{pg} | {_mk(r['patchwarden_v1'])} | {_mk(r['patchwarden_v2'])} | {r['patchwarden_v2'].get('wall_s')} | "
                   f"{_mk(r['slither'])} |")
    out += ["", "## v2 findings away from the labeled functions (not scored)", ""]
    any_away = False
    for r in rows:
        for f in r["patchwarden_v2"].get("away_from_label") or []:
            any_away = True
            out.append(f"* {r['unit_id']}: `{f['template']}` ({f['family']}) on {f['functions']}: {f['requirement']}")
    if not any_away:
        out.append("None.")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------------------------------ CLI
def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("subset")
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--pgpt-repo", required=True, type=Path)
    p = sub.add_parser("prereg")
    p.add_argument("--mat", required=True, type=Path)
    p = sub.add_parser("run-one")
    p.add_argument("--unit", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--work", required=True)
    p = sub.add_parser("detect")
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--work", required=True)
    p.add_argument("--only", default="")
    p = sub.add_parser("score")
    p.add_argument("--mat", required=True, type=Path)
    a = ap.parse_args()
    return {"subset": cmd_subset, "prereg": cmd_prereg, "run-one": cmd_run_one, "detect": cmd_detect,
            "score": cmd_score}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())
