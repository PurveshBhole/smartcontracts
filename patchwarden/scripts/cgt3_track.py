#!/usr/bin/env python3
"""CGT track, test set (track 3): patchwarden rules v6 (wrap probes in the main run, and a separately reported
possible-wrap tier) against rules v4 and Slither, scored at contract level against CGT's own judgments (precision,
recall, F1).

Rules v6 (src/patchwarden/rules_v6) was written after studying rules v4's and v5's misses on the CGT development
contracts judged vulnerable (samples 1 and 2). The test set:

* the 267 eligible contracts judged VULNERABLE that no arm has run (every eligible vulnerable unit of the frozen pool
  outside samples 1 and 2 and the plumbing units); none was read or run for rules v6;
* the 239 contracts judged NOT VULNERABLE of samples 1 and 2 (every eligible not-vulnerable unit except track 1's
  plumbing unit). These were SEEN: rules v4's and Slither's results on them (and rules v5's on sample 2's) were read
  in the earlier tracks, and one aggregate fact about sample 1's was known before v6 was written (19 of its 150 have
  unchecked state updates; results/cgt/exploratory_coverage.json). Their sources were not read for rules v6, and no
  not-vulnerable contract was run with rules v6 before this protocol (the plumbing test runs one, never scored).

* Pool, inputs, opaque ids and compilers: the frozen SWC-101 pool of track 1 (bench/cgt/pool.json, whose hash must
  equal the one track 1 registered), rebuilt from CGT at the pinned commit exactly as scripts/cgt_build.py builds
  them. The rebuilt input of every seen unit must equal its earlier input byte for byte (bench/cgt or bench/cgt2
  units.json); so must the plumbing units'. Third-party code stays in scratch (``--mat``).
* Plumbing: track 1's two plumbing units (never scored), all three arms, before the pre-registration.

Arms (one child process per unit and arm; track 1's constraints: 240 s hard budget for the main run, two Halmos
workers, CPUs 0-3, 8 GiB address space, one child at a time; a claimed finding is a replay-confirmed violation):
  slither      Slither 0.11.6 through the Phase 6 adapter (scripts/cgt_track.py's child, unchanged), every unit
  patchwarden_v6   rules v6 (``_run_one_v6``), every unit
  patchwarden_v4   rules v4 (scripts/pgpt_v4.py cmd_run_one, unchanged) on the units without a v4 record; on the seen
               units its pre-registered records of tracks 1 and 2 are reused (the same rules, constraints and inputs)
Order: Slither on every unit; then each unit in units.json order (by opaque id) with the patchwarden arms it needs (v4
first on even positions and v6 first on odd ones where both run).

Usage, from the repository root:
  .venv/bin/python -I scripts/cgt3_track.py build --cgt CGT --mat MAT            # once: units, labels, inputs
  .venv/bin/python -I scripts/cgt3_track.py plumbing --mat MAT --work WORK       # plumbing units, before prereg
  .venv/bin/python -I scripts/cgt3_track.py prereg --mat MAT                     # once, before any run on the set
  .venv/bin/python -I scripts/cgt3_track.py detect --mat MAT --work WORK [--only U1,U2]
  .venv/bin/python -I scripts/cgt3_track.py score
(``run-one`` is the per-unit child that ``detect`` and ``plumbing`` start.)
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

BENCH1 = ROOT / "bench" / "cgt"  # track 1 (read only)
BENCH2 = ROOT / "bench" / "cgt2"  # track 2 (read only)
BENCH = ROOT / "bench" / "cgt3"
OUT_MAIN = ROOT / "results" / "cgt3"
OUT_PLUMBING = OUT_MAIN / "plumbing"
DEV_RECORD = OUT_MAIN / "development_v6.json"  # rules v6 on development positives only (written before prereg)
PROTOCOL = BENCH / "protocol.json"
DEVIATIONS = BENCH / "deviations.json"
BENCH_FILES = ("units.json", "labels.json", "detector_inputs.json")
ARMS = ("slither", "patchwarden_v4", "patchwarden_v6")
patchwarden_ARMS = ("patchwarden_v4", "patchwarden_v6")
NAMES = {"slither": "Slither 0.11.6", "patchwarden_v4": "patchwarden rules v4", "patchwarden_v6": "patchwarden rules v6",
         "patchwarden_v6_possible": "rules v6 possible-wrap tier", "patchwarden_v6_union": "rules v6 proven or possible"}
ROWS = (*ARMS, "patchwarden_v6_possible", "patchwarden_v6_union")  # the last two: primary analysis only
REUSED_V4 = {"cgt": ROOT / "results" / "cgt" / "detection" / "patchwarden_v4",
             "cgt2": ROOT / "results" / "cgt2" / "detection" / "patchwarden_v4"}
BOOT_SEED_TEXT = "patchwarden-cgt-swc101-bootstrap-3"
PAIRS = (("patchwarden_v6", "patchwarden_v4"), ("patchwarden_v6", "slither"), ("patchwarden_v4", "slither"))


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


T1 = _load("cgt_track", "scripts/cgt_track.py")  # track 1's runner: helpers and the Slither child (unchanged)
_sha, _rel = T1._sha, T1._rel


def _load_v4(out: Path):
    """The v4 runner with its bench and output folders pointed at the test set (its documented overrides)."""
    os.environ["patchwarden_PGPT_V4_BENCH"] = str(BENCH)
    os.environ["patchwarden_PGPT_V4_OUT"] = str(out)
    return _load("pgpt_v4", "scripts/pgpt_v4.py")


def _units() -> list[dict]:
    return json.loads((BENCH / "units.json").read_text())["units"]


def _ids(role: str) -> list[str]:
    return [u["unit_id"] for u in _units() if u["role"] == role]  # units.json order = run order (by opaque id)


def _deviations(proto: dict) -> list[dict]:
    if not DEVIATIONS.is_file():
        return []
    return [d for d in json.loads(DEVIATIONS.read_text())["deviations"]
            if d.get("protocol_sha256") == proto["protocol_sha256"]]


def _check_prereg(m) -> dict:
    if not PROTOCOL.is_file():
        raise SystemExit("no pre-registration (run prereg first)")
    proto = json.loads(PROTOCOL.read_text())
    want, used = m.V3._locked_hashes(proto, _deviations(proto))
    changed = [k for k, v in want.items() if _sha(ROOT / k) != v]
    if changed:
        raise SystemExit(f"files changed after pre-registration: {changed} (record a deviation first)")
    proto["_code_deviations"] = used
    return proto


def _constraints(m, arm: str) -> dict:
    if arm in patchwarden_ARMS:
        return dict(m.CONSTRAINTS)
    return {"sequential_units": True, "cpus": m.CPUS, "address_space_limit_bytes": m.AS_LIMIT,
            "timeout_s": T1.SLITHER_TIMEOUT_S, "mode": "blind"}


def _install(m, plumbing: bool) -> None:
    """Points the v4 runner at the test set's units, protocol and record format; its own code is not changed."""
    m.__file__ = str(Path(__file__).resolve())  # the per-unit children run this script
    m.PROTOCOL, m.DEVIATIONS = PROTOCOL, DEVIATIONS
    m._subset_ids = lambda: _ids("plumbing" if plumbing else "sample")
    if plumbing:
        m._check_prereg = lambda: {"protocol_sha256": None, "_code_deviations": [],
                                   "note": "plumbing test before the pre-registration (plumbing units only)"}
    else:
        m._check_prereg = lambda: _check_prereg(m)
    units = {u["unit_id"]: u for u in _units()}

    def _base(proto: dict, arm: str, uid: str, bi) -> dict:
        return {"schema": "patchwarden.cgt3_run/1", "protocol_sha256": proto.get("protocol_sha256"), "tool": arm,
                "role": units[uid]["role"], "unit_id": uid,
                "rules": ((proto.get("arms") or {}).get(arm) or {}).get("rules"),
                "code_deviations": list(proto.get("_code_deviations") or []),
                "inputs_given": {"blind_id": bi.blind_id, "files": [list(x) for x in bi.files],
                                 "entry_file": bi.entry_file, "compiler": dict(bi.compiler),
                                 "contract_candidates": list(bi.contract_candidates)},
                "constraints": _constraints(m, arm), "started_utc": m._utc()}

    m._base = _base
    spawn = m._spawn

    def _spawn(cmd, unit, a, tmp, extra, timeout=m.CHILD_TIMEOUT_S):
        res = spawn(cmd, unit, a, tmp, extra, timeout)
        arm = extra[extra.index("--arm") + 1]
        raw = m.OUT / "detection" / arm / "raw" / unit["unit_id"]
        gone = T1._strip_sources(raw, unit["input_sha256"])  # also every .sol under src (the probe copies)
        fr = res.get("findings_record")
        if isinstance(fr, dict):
            fr["raw_sources_removed"] = gone
        else:
            res["findings_record"] = {"run": {"status": "error", "error": res.get("child_error")}, "findings": [],
                                      "raw_sources_removed": gone}
        return res

    m._spawn = _spawn


# ------------------------------------------------------------------------------------------ build
def cmd_build(a) -> int:
    from patchwarden.bench.phase61.materialize import sha256_bytes, write_case
    from patchwarden.datasets.sanitize import leakage_scan, sanitize_for_blind

    B = _load("cgt_build", "scripts/cgt_build.py")  # track 1's build: its constants and opaque ids (unchanged)
    for f in BENCH_FILES:
        if (BENCH / f).exists():
            raise SystemExit(f"bench/cgt3/{f} exists: the test set is built once")
    p1 = json.loads((BENCH1 / "protocol.json").read_text())
    if _sha(BENCH1 / "pool.json") != p1["sample"]["files"]["bench/cgt/pool.json"]:
        raise SystemExit("bench/cgt/pool.json differs from the pool track 1 registered")
    p2 = json.loads((BENCH2 / "protocol.json").read_text())
    for f, h in p2["sample"]["files"].items():
        if _sha(ROOT / f) != h:
            raise SystemExit(f"{f} differs from the file track 2 registered")
    cgt = a.cgt.resolve()
    head = subprocess.run(["git", "-C", str(cgt), "rev-parse", "HEAD"], capture_output=True, text=True,
                          check=False).stdout.strip()
    if head != B.COMMIT:
        raise SystemExit(f"CGT checkout is at {head or '?'}, expected {B.COMMIT}")
    pool = json.loads((BENCH1 / "pool.json").read_text())
    earlier = {}
    for track, bench in (("cgt2", BENCH2), ("cgt", BENCH1)):  # track 1 last: its entry wins (the plumbing units)
        for u in json.loads((bench / "units.json").read_text())["units"]:
            earlier[u["unit_id"]] = (track, u)
    eligible = [u for u in pool["units"] if not u["exclusions"]]
    unseen_v = sorted((u for u in eligible if u["label"] == "vulnerable" and u["unit_id"] not in earlier),
                      key=lambda u: u["unit_id"])
    seen_nv = sorted((u for u in eligible if u["label"] == "not_vulnerable" and u["unit_id"] in earlier
                      and earlier[u["unit_id"]][1]["role"] == "sample"), key=lambda u: u["unit_id"])
    unplaced = [u["unit_id"] for u in eligible if u["label"] == "not_vulnerable" and u["unit_id"] not in earlier]
    if unplaced:
        raise SystemExit(f"eligible not-vulnerable units outside samples 1 and 2: {unplaced[:5]}")
    by_id = {u["unit_id"]: u for u in pool["units"]}
    plumbing = [by_id[uid] for uid, (t, u) in earlier.items() if t == "cgt" and u["role"] == "plumbing"]
    B.checkout_sources(cgt, sorted({u["fp_sol"] for u in unseen_v + seen_nv + plumbing}))

    a.mat.mkdir(parents=True, exist_ok=True)
    projection = {"schema": "patchwarden.cgt_detector_inputs/1", "inputs": {}}
    units_out, labels_out = [], {}
    for u in sorted(unseen_v + seen_nv + plumbing, key=lambda x: B.bid(x["unit_id"])):  # run order: by opaque id
        raw = (cgt / u["source_file"]).read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        if sha256_bytes(raw.encode("utf-8")) != u["source_sha256"]:
            raise SystemExit(f"{u['unit_id']}: source differs from the pool's")
        san = sanitize_for_blind(raw)
        if leakage_scan(san.text):
            raise SystemExit(f"{u['unit_id']}: forbidden marker left after sanitization")
        data = san.text.encode("utf-8")
        role = "plumbing" if u in plumbing else "sample"
        track, prev = earlier.get(u["unit_id"], (None, None))
        if prev is not None and sha256_bytes(data) != prev["input_sha256"]:
            raise SystemExit(f"{u['unit_id']}: rebuilt input differs from track {track}'s (not the same procedure)")
        b = B.bid(u["unit_id"])
        if prev is not None and b != prev["blind_id"]:
            raise SystemExit(f"{u['unit_id']}: opaque id differs from track {track}'s")
        rec = {"blind_id": b, "case_id": u["unit_id"], "kind": "single_file",
               "files": [{"path": "Target.sol", "sha256": sha256_bytes(data)}], "entry_file": "Target.sol",
               "compiler": {k: u["compiler"][k] for k in ("version", "optimizer", "optimizer_runs", "evm_version")},
               "contract_candidates": u["target"]["contract_candidates"]}
        write_case(a.mat, rec, {"Target.sol": data})
        projection["inputs"][b] = {k: rec[k] for k in ("blind_id", "kind", "files", "entry_file", "compiler",
                                                         "contract_candidates")}
        v4_rec = None
        if role == "sample" and track is not None:
            p = REUSED_V4[track] / f"{u['unit_id']}.json"
            if not p.is_file():
                raise SystemExit(f"{u['unit_id']}: no rules-v4 record in track {track}")
            v4_rec = {"file": _rel(p), "sha256": _sha(p)}
        units_out.append({"unit_id": u["unit_id"], "blind_id": b, "role": role, "datasets": u["datasets"],
                          "contract_name": u["contract_name"], "source_file": u["source_file"],
                          "source_sha256": u["source_sha256"], "input_sha256": rec["files"][0]["sha256"],
                          "compiler": u["compiler"], "contract_candidates": rec["contract_candidates"],
                          "lines": u["lines"], "label_words_in_identifiers": u["label_words_in_identifiers"],
                          "earlier_track": track, "reused_v4_record": v4_rec})
        labels_out[u["unit_id"]] = {"label": u["label"], "judgments": u["judgments"]}
    meta = {"benchmark": pool["benchmark"], "pool": {"file": "bench/cgt/pool.json", "sha256": _sha(BENCH1 / "pool.json")},
            "salt": B.SALT, "built_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "composition": {"unseen_vulnerable": len(unseen_v), "seen_not_vulnerable": len(seen_nv),
                            "plumbing": [u["unit_id"] for u in plumbing]},
            "eligible_by_label": dict(Counter(u["label"] for u in eligible))}
    BENCH.mkdir(parents=True, exist_ok=True)
    (BENCH / "units.json").write_text(json.dumps({"schema": "patchwarden.cgt3_units/1", **meta, "units": units_out},
                                                 indent=1) + "\n")
    (BENCH / "labels.json").write_text(json.dumps({"schema": "patchwarden.cgt_labels/1", "benchmark": pool["benchmark"],
                                                   "note": "CGT's own judgments, never given to a detector",
                                                   "labels": labels_out}, indent=1) + "\n")
    (BENCH / "detector_inputs.json").write_text(json.dumps(projection, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"composition": meta["composition"], "eligible_by_label": meta["eligible_by_label"]}, indent=1))
    return 0


# ------------------------------------------------------------------------------------------ child process
def _run_one_v6(m, a) -> int:
    """Rules v6 on one unit: scripts/pgpt_v4.py's cmd_run_one with the v6 overlay instead of v4."""
    from patchwarden.rules_v6 import install

    v6 = install()  # installs v5, v4, v3 and v2 first; refuses to run if the frozen v1 files changed
    from patchwarden.bench.phase6.adapters import registry
    from patchwarden.config import load_config

    unit = next(u for u in m._units() if u["unit_id"] == a.unit)
    inp = m._blind(unit, a.mat).tool_inputs()  # the only thing the adapter receives
    work = Path(a.work) / "patchwarden_v6" / unit["blind_id"]
    shutil.rmtree(work, ignore_errors=True)
    t0 = time.monotonic()
    try:
        rec = registry()["patchwarden"].detect(inp, ROOT, work, m.BUDGET_S, cfg=load_config(ROOT / "patchwarden.toml"))
    except Exception as exc:  # recorded, never hidden
        rec = {"run": {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]}, "findings": []}
    raw = m.V3._copy_raw(rec, m.OUT / "detection" / "patchwarden_v6" / "raw" / a.unit / "discovery")
    out = {"findings_record": rec, "raw": raw, "rules": v6, "tiers": m.V3._tiers(rec) if raw else None}
    Path(a.out).write_text(json.dumps(m.V3._usage_out(out, t0), indent=1))
    shutil.rmtree(work, ignore_errors=True)
    return 0


def cmd_run_one(m, a) -> int:
    if a.arm == "patchwarden_v6":
        return _run_one_v6(m, a)
    if a.arm in ("patchwarden_v4", "slither"):
        return T1.cmd_run_one(m, a)  # v4: scripts/pgpt_v4.py cmd_run_one; Slither: track 1's child
    raise SystemExit(f"unknown arm {a.arm}")


# ------------------------------------------------------------------------------------------ runs
def _detect(m, mat: Path, work: str, ids: list[str], reuse_v4: bool) -> None:
    def ns(only: str) -> argparse.Namespace:
        return argparse.Namespace(mat=mat, work=work, only=only)

    units = {u["unit_id"]: u for u in _units()}
    m._detect_arm(ns(",".join(ids)), "slither")
    for i, uid in enumerate(ids):
        for arm in (patchwarden_ARMS if i % 2 == 0 else patchwarden_ARMS[::-1]):
            if arm == "patchwarden_v4" and reuse_v4 and units[uid].get("reused_v4_record"):
                continue  # the pre-registered v4 record of track 1 or 2 is reused (scored from there)
            m._detect_arm(ns(uid), arm)


def cmd_detect(m, a) -> int:
    ids = _ids("sample")
    if a.only:
        keep = set(a.only.split(","))
        ids = [u for u in ids if u in keep]
    _detect(m, a.mat, a.work, ids, reuse_v4=True)
    return 0


def cmd_plumbing(m, a) -> int:
    _detect(m, a.mat, a.work, _ids("plumbing"), reuse_v4=False)
    return 0


# ------------------------------------------------------------------------------------------ pre-registration
def cmd_prereg(m, a) -> int:
    from patchwarden.bench.rootcause import CATEGORY_FAMILIES
    from patchwarden.discovery.run import rules_hash
    from patchwarden.rules_v4 import rules_v4_hash
    from patchwarden.rules_v6 import explore_v6, install

    if PROTOCOL.is_file():
        raise SystemExit("bench/cgt3/protocol.json exists: a pre-registration is written once")
    if any((OUT_MAIN / "detection").glob("*/*.json")):
        raise SystemExit("test-set results exist: the pre-registration must precede every run on the set")
    v1 = rules_hash()
    if v1 != m.FROZEN_RULES_HASH:
        raise SystemExit(f"v1 rules hash {v1} != frozen {m.FROZEN_RULES_HASH}")
    v6 = install()
    v4 = rules_v4_hash()
    p1 = json.loads((BENCH1 / "protocol.json").read_text())
    p2 = json.loads((BENCH2 / "protocol.json").read_text())
    for p in (p1, p2):
        if v4 != p["arms"]["patchwarden_v4"]["rules"]:
            raise SystemExit(f"rules v4 is {v4}, not the earlier tracks' v4 {p['arms']['patchwarden_v4']['rules']}")
    sv = subprocess.run([str(Path(sys.executable).parent / "slither"), "--version"], capture_output=True,
                        text=True, check=False).stdout.strip()
    if sv != T1.SLITHER_VERSION:
        raise SystemExit(f"slither {sv or '?'} found, {T1.SLITHER_VERSION} expected")
    units = {u["unit_id"]: u for u in _units()}
    sample = _ids("sample")
    for uid in sample:  # every input present and exact before anything is registered
        m._blind(units[uid], a.mat)
    reused = {}
    for uid in sample:  # every reused v4 record unchanged, with the registered rules and a run
        r = units[uid].get("reused_v4_record")
        if not r:
            continue
        if _sha(ROOT / r["file"]) != r["sha256"]:
            raise SystemExit(f"{r['file']} changed since the build")
        d = json.loads((ROOT / r["file"]).read_text())
        if d.get("child_rules") != v4:
            raise SystemExit(f"{r['file']}: rules {d.get('child_rules')} are not v4 {v4}")
        reused[r["file"]] = r["sha256"]
    if not DEV_RECORD.is_file():
        raise SystemExit(f"{_rel(DEV_RECORD)} is missing: the development record precedes the pre-registration")
    dev = json.loads(DEV_RECORD.read_text())
    test_ids = set(sample) | set(_ids("plumbing"))
    if any(u["unit_id"] in test_ids for u in dev["units"]):
        raise SystemExit("the development record names a test unit")
    meta = json.loads((BENCH / "units.json").read_text())
    pool = json.loads((BENCH1 / "pool.json").read_text())
    labels = json.loads((BENCH / "labels.json").read_text())["labels"]
    by_label = Counter(labels[u]["label"] for u in sample)
    by_track = Counter((units[u]["earlier_track"] or "unseen", labels[u]["label"]) for u in sample)
    by_ds = Counter((d, labels[u]["label"]) for u in sample for d in units[u]["datasets"])
    with_words = Counter(labels[u]["label"] for u in sample if units[u]["label_words_in_identifiers"])
    plumbing = {}
    for f in sorted((OUT_PLUMBING / "detection").glob("*/*.json")):
        d = json.loads(f.read_text())
        fr = d.get("findings_record") or {}
        plumbing[f"{d['tool']}:{d['unit_id']}"] = {"status": (fr.get("run") or {}).get("status"),
                                                  "child_rules": d.get("child_rules"),
                                                  "wall_s": (d.get("usage") or {}).get("wall_s")}
    package = [_rel(f) for f in (ROOT / "src" / "patchwarden").rglob("*.py") if "__pycache__" not in f.parts]
    tests = ["tests/unit/test_rules_v6.py", "tests/integration/test_rules_v6_synthetic.py",
             *sorted(_rel(f) for f in (ROOT / "tests" / "fixtures" / "rules_v6").glob("*.sol"))]
    code = sorted({*m.CODE, *package, *tests, "scripts/cgt3_track.py", "scripts/cgt2_track.py",
                   "scripts/cgt_track.py", "scripts/cgt_build.py", "patchwarden.toml", "bench/cgt/pool.json",
                   "bench/cgt/protocol.json", "bench/cgt2/protocol.json", *(f"bench/cgt3/{f}" for f in BENCH_FILES)})
    proto = {
        "schema": "patchwarden.cgt3_protocol/1", "written_utc": m._utc(),
        "written_before_any_run_on_the_set": True,
        "question": "On the CGT SWC-101 test set (every eligible contract judged vulnerable that no arm has run, and "
                    "every contract judged not vulnerable of samples 1 and 2), what precision, recall and F1 do "
                    "patchwarden with rules v6 (proven: replay-confirmed findings of the main run; separately, the "
                    "possible-wrap tier), patchwarden with rules v4 and Slither reach at contract level against CGT's "
                    "own judgments?",
        "nature": "EVALUATION OF DEVELOPMENT RULES. Rules v6 was written after studying rules v4's and v5's misses "
                  "on the CGT development contracts judged vulnerable (samples 1 and 2: 239 contracts, their "
                  "sources and results) and tested on synthetic contracts (tests/fixtures/rules_v6) and on "
                  "development contracts judged vulnerable only. Its recall is measured on the 267 vulnerable "
                  "contracts no arm has run. Its precision is measured on the 239 not-vulnerable contracts of "
                  "samples 1 and 2, which were SEEN: the earlier arms' results on them were read, and one aggregate "
                  "fact was known (19 of sample 1's 150 have unchecked state updates; "
                  "results/cgt/exploratory_coverage.json); their sources were not read for rules v6 and no "
                  "not-vulnerable contract was run with rules v6 before this protocol, except track 1's "
                  "not-vulnerable plumbing unit in the plumbing test (never scored). No pool unit is left that "
                  "is both not vulnerable and unseen. No contract, function or variable name and no label is used "
                  "as evidence by any rule.",
        "development": {
            "record": _rel(DEV_RECORD), "sha256": _sha(DEV_RECORD),
            "what": "rules v6 on CGT development contracts judged vulnerable only (samples 1 and 2; never a "
                    "not-vulnerable contract), with the same constraints as the test runs; runs made before the "
                    "final code are superseded by later runs of the same unit",
            "phase_cap_rule": dev.get("phase_cap_rule"),
            "chosen_phase_cap_s": explore_v6.PROBE_HEAD_S,
            "totals": dev["totals"]},
        "benchmark": pool["benchmark"],
        "ground_truth": "CGT's own judgments (bench/cgt3/labels.json, copied from the frozen pool): vulnerable if "
                        "any SWC-101 judgment of the contract holds, not vulnerable if all are negative; no label is "
                        "added or changed",
        "sample": {"files": {f"bench/cgt3/{f}": _sha(BENCH / f) for f in BENCH_FILES},
                   "pool": meta["pool"], "rules": "scripts/cgt3_track.py docstring (test set, inputs, plumbing)",
                   "composition": meta["composition"], "pool_prevalence": T1._pool_prevalence(pool),
                   "units": len(sample), "by_label": dict(by_label),
                   "by_earlier_track_and_label": {f"{k[0]}:{k[1]}": v for k, v in sorted(by_track.items())},
                   "by_dataset_and_label": {f"{k[0]}:{k[1]}": v for k, v in sorted(by_ds.items())},
                   "plumbing_units": _ids("plumbing"),
                   "units_with_label_words_in_identifiers_by_label": dict(with_words)},
        "arms": {
            "patchwarden_v6": {
                "rules": v6, "rules_v1_frozen": v1,
                "how": "registry()['patchwarden'].detect in a child process with the rules v6 overlay installed "
                       "(scripts/cgt3_track.py _run_one_v6: scripts/pgpt_v4.py's child with rules_v6.install "
                       "instead of rules_v4.install); the blind input only",
                "changes_from_v5": [
                    "wrap probes: an instrumented copy of the source in which every unchecked unsigned +, - and * "
                    "an entry point can execute also counts its wraps (exactly for + and -; for * when the operand "
                    "sizes make the wrap certain); the copy computes the same values",
                    "sites left as written (uncounted): a postfix ++/-- whose value is used, and a compound "
                    "assignment or ++/-- whose location holds a call, an assignment or an increment (the copy would "
                    "evaluate it twice); sites in view and pure functions are counted only when a state-changing "
                    "entry point executes them",
                    "when the compiler rejects the copy but accepts the original (e.g. 'Stack too deep' from the "
                    "helper calls), the copy is rebuilt without the sites of the function or modifier that holds the "
                    f"error (at most {explore_v6.COPY_RETRIES} times); a probe candidate left without sites is "
                    "recorded as not checked",
                    "P1 no_wrap_probe: per state-changing entry point that can execute a site, a successful call "
                    "(any caller, after up to two set-up calls) wraps no site; arithmetic family",
                    "a probe witness is a finding only if it replays on the copy (the counter changes) and the "
                    "same transactions replayed on the original contract succeed and fail exactly as on the copy",
                    f"phase P: the probe units run first, on the copy, for at most {explore_v6.PROBE_HEAD_S:g} s "
                    "of the 240 s budget (ending at the first replay-confirmed probe finding); then v5's "
                    "exploration (v4's units, then v5's) until the hard limit",
                    "v4's modular tier is not run; its slot runs the possible-wrap tier"],
                "possible_wrap_tier": {
                    "what": "one call to each entry point with possible-wrap sites, from the deployed state with "
                            "the stored unsigned values the call reads (scalars; mapping entries under the caller, "
                            "a parameter or a literal) set to SYMBOLIC starting values; a violation is replayed on "
                            "the copy and on the original from the solver's values",
                    "excluded_sites": "additions of a literal below 2^(bits-40) to a stored value of at least 64 "
                                      "bits, and of msg.value to a stored value of at least 128 bits, unless some "
                                      "function assigns that variable from a parameter",
                    "budget": f"{explore_v6.POSSIBLE_S:g} s of checks ({explore_v6.POSSIBLE_UNIT_S:g} s per "
                              f"call) and {explore_v6.POSSIBLE_REPLAY_S:g} s of replays after the main run; stops "
                              "at the first confirmed possible wrap",
                    "meaning": "some starting value makes the call wrap; NOT that a reachable state has that value",
                    "reported": "separately (row patchwarden_v6_possible) and as a union row (patchwarden_v6_union); never "
                                "part of the proven rows"},
                "constraints": _constraints(m, "patchwarden_v6"),
                "claimed_finding": "replay-confirmed violation of an applicable inferred requirement of the main "
                                   "run (for probe checks: both replays), as in v4 and v5",
                "not_counted": "tier 2 and static tiers, and the possible-wrap tier (its own rows)"},
            "patchwarden_v4": {
                "rules": v4, "rules_v1_frozen": v1,
                "how": "as in tracks 1 and 2 (scripts/pgpt_v4.py cmd_run_one, unchanged) on the 267 unseen units; "
                       "on the 239 seen units the pre-registered records of track 1 (results/cgt) and track 2 "
                       "(results/cgt2) are reused: the same rules, constraints, inputs (byte-identical, checked) "
                       "and runner",
                "reused_records": reused,
                "constraints": _constraints(m, "patchwarden_v4"),
                "claimed_finding": "replay-confirmed violation of an applicable inferred requirement",
                "not_counted": "tier 2, static and modular tiers"},
            "slither": {
                "rules": f"slither-analyzer {T1.SLITHER_VERSION}, default detectors",
                "how": "as in track 1 (scripts/cgt_track.py's child, Phase 6 adapter, unchanged), every unit",
                "constraints": _constraints(m, "slither"),
                "claimed_finding": "a High or Medium impact result; families from the adapter's SLITHER_FAMILY",
                "note": "no integer-overflow detector for this code (see track 1); the common baseline"}},
        "runs": "Slither on every test unit, then for each unit in units.json order the patchwarden arms it needs "
                "(rules v6 on every unit; rules v4 on the units without a reused record), v4 first on even "
                "positions and v6 first on odd positions; one child at a time; one run per unit and arm; a unit is "
                "run again only if its child left no record (an interruption before the record was written), "
                "recorded in a run note; any other re-run is a deviation (bench/cgt3/deviations.json). Every "
                "record must carry the registered rules of its arm (child_rules); a record with other rules is "
                "reported and not scored as that arm",
        "scoring": {
            "unit": "one contract (a test unit); plumbing units are never scored",
            "flagged": dict(T1.ANALYSES), "primary_analysis": "primary",
            "category_families": sorted(CATEGORY_FAMILIES["arithmetic"]),
            "no_finding": "as in track 1: a run without a claimed finding of the analysis's families counts as not "
                          "flagged, whatever its status; a time-limited run with a claimed finding counts as "
                          "flagged",
            "rows": {"patchwarden_v6": "proven: claimed findings of the main run (the primary result)",
                     "patchwarden_v6_possible": "flagged iff the possible-wrap tier confirmed a possible wrap "
                                            "(tiers.json rules_v6.possible_wrap.confirmed); primary analysis only",
                     "patchwarden_v6_union": "flagged iff patchwarden_v6 (primary) or patchwarden_v6_possible; primary only"},
            "metrics": "as in track 1 (scripts/cgt_track.py metrics): TP, FP, FN, TN, precision, recall, F1, "
                       "specificity, accuracy, balanced accuracy, MCC, and precision and F1 at the eligible pool's "
                       "prevalence",
            "intervals": f"95%: Wilson for precision, recall and specificity; stratified bootstrap "
                         f"({T1.BOOT_B} replicates, seed from sha256('{BOOT_SEED_TEXT}')) for F1 and the "
                         "prevalence-weighted values",
            "primary_comparison": "rules v6 (proven) against rules v4 on the same units, primary analysis: units "
                                  "flagged by one arm only, per label, with the exact two-sided McNemar p-value "
                                  "(descriptive; no claim rests on a significance test)",
            "secondary": ["the two other analyses (category, any) for the three arms",
                          "the units on which all three arms ran (completed or time_limited)",
                          "per CGT dataset: detected / vulnerable and flagged / not vulnerable per row",
                          "paired v6 against Slither and v4 against Slither",
                          "the origin of v6's arithmetic flags: probe findings only, findings of v5's checks only, "
                          "or both",
                          "phase P: probe candidates, units checked, duration, early ends, copies not built",
                          "the possible-wrap tier: eligible units, units checked, confirmed per label"],
            "code": "scripts/cgt3_track.py cmd_score"},
        "reporting": ["the primary analysis for the three arms and the two v6 tier rows, with intervals; the v6-v4 "
                      "paired table",
                      "that the not-vulnerable contracts were seen (results read, one aggregate fact known) and that "
                      "rules v6 is development work evaluated once on this set",
                      "that the possible-wrap tier shows a starting value that makes a call wrap, not a reachable "
                      "state, and is never merged into the proven rows",
                      "the secondary analyses; run status, compile failures, wall time; out-of-memory kills",
                      "that the result measures agreement with CGT's judgments, not exploitability",
                      "no claim of superiority or equivalence; deviations in bench/cgt3/deviations.json"],
        "plumbing_test": {"records": _rel(OUT_PLUMBING), "runs": plumbing,
                          "note": "the three arms on track 1's two plumbing units (never scored), before this "
                                  "protocol"},
        "code_sha256": {p: _sha(ROOT / p) for p in code},
    }
    proto["protocol_sha256"] = hashlib.sha256(json.dumps(proto, sort_keys=True).encode()).hexdigest()
    PROTOCOL.write_text(json.dumps(proto, indent=1, ensure_ascii=False) + "\n")
    print(f"pre-registered: {_rel(PROTOCOL)} ({proto['protocol_sha256'][:16]}) at {proto['written_utc']}; "
          f"rules v6 {v6}; {len(sample)} units {dict(by_label)}")
    return 0


# ------------------------------------------------------------------------------------------ scoring
def _v6_detail(d: dict | None) -> dict:
    """What the v6 record says: the origin of its arithmetic findings, phase P and the possible-wrap tier."""
    tiers = (d or {}).get("tiers") or {}
    r6 = tiers.get("rules_v6") or {}
    claimed = [x for x in ((d or {}).get("findings_record") or {}).get("findings") or []
               if x.get("claim") == "finding" and x.get("family") == T1.PRIMARY_FAMILY]
    phase = r6.get("probe_phase") or {}
    pw = r6.get("possible_wrap") or {}
    return {"recorded": bool(r6),
            "probe_candidates": len((r6.get("probe_candidates") or {}).get("probe_candidates") or []),
            "probe_finding": any(x.get("template") == "no_wrap_probe" for x in claimed),
            "other_arithmetic_finding": any(x.get("template") != "no_wrap_probe" for x in claimed),
            "phase_units": phase.get("units", 0), "phase_units_checked": phase.get("units_checked", 0),
            "phase_s": (round(phase["ended_s"] - phase["started_s"], 2)
                        if phase.get("ended_s") is not None and phase.get("started_s") is not None else None),
            "phase_ended_at_first_confirmed": bool(phase.get("ended_at_first_confirmed")),
            "copy_built": bool((phase.get("copy") or {}).get("built")),
            "copy_reason": (phase.get("copy") or {}).get("reason") if phase.get("copy") else None,
            "possible_eligible": pw.get("eligible_functions", 0),
            "possible_checked": sum(1 for f in pw.get("functions") or []
                                    if not str(f.get("reason") or "").startswith(("not checked", "cannot be checked"))),
            "possible_confirmed": bool(pw.get("confirmed")),
            "rule_errors": len((r6.get("probe_candidates") or {}).get("rule_errors") or [])}


def _record(arm: str, uid: str, unit: dict, proto: dict) -> tuple[dict | None, str]:
    """The record scored for (arm, unit) and where it comes from."""
    if arm == "patchwarden_v4" and unit.get("reused_v4_record"):
        r = unit["reused_v4_record"]
        p = ROOT / r["file"]
        if _sha(p) != r["sha256"]:
            raise SystemExit(f"{r['file']}: reused record changed")
        return json.loads(p.read_text()), "reused"
    f = OUT_MAIN / "detection" / arm / f"{uid}.json"
    d = json.loads(f.read_text()) if f.is_file() else None
    if d is not None and d.get("protocol_sha256") != proto["protocol_sha256"]:
        raise SystemExit(f"{f}: recorded under another protocol")
    return d, "this track"


def cmd_score(m, a) -> int:
    from patchwarden.bench import findings as F
    from patchwarden.bench.rootcause import CATEGORY_FAMILIES
    from patchwarden.rules_v6 import install

    proto = _check_prereg(m)
    install()  # the template families of rules v2 to v6, for the tier evidence
    cat = set(proto["scoring"]["category_families"])
    if cat != set(CATEGORY_FAMILIES["arithmetic"]):
        raise SystemExit("the arithmetic category set differs from the pre-registered one")

    def fam_of(x: dict) -> str:
        return F.TEMPLATE_FAMILY.get(x.get("template"), x.get("family"))

    units = {u["unit_id"]: u for u in _units()}
    labels = json.loads((BENCH / "labels.json").read_text())["labels"]
    pi = proto["sample"]["pool_prevalence"]["prevalence"]
    seed = int(hashlib.sha256(BOOT_SEED_TEXT.encode()).hexdigest()[:16], 16)
    rows, wrong_rules = [], []
    for uid in _ids("sample"):
        u = units[uid]
        row = {"unit_id": uid, "blind_id": u["blind_id"], "label": labels[uid]["label"],
               "datasets": u["datasets"], "contract_name": u["contract_name"], "solc": u["compiler"]["version"],
               "lines": u["lines"], "earlier_track": u["earlier_track"]}
        for arm in ARMS:
            d, src = _record(arm, uid, u, proto)
            if d is not None and arm in patchwarden_ARMS and d.get("child_rules") != proto["arms"][arm]["rules"]:
                wrong_rules.append({"unit_id": uid, "arm": arm, "child_rules": d.get("child_rules")})
                d = None  # not scored as this arm (counted as not run)
            row[arm] = T1._arm_row(d, fam_of, cat)
            row[arm]["record"] = src
            if arm == "patchwarden_v6":
                det = _v6_detail(d)
                row["v6_detail"] = det
                ran = d is not None
                row["patchwarden_v6_possible"] = {"status": row[arm]["status"] if ran else "not_run",
                                              "primary": ran and det["possible_confirmed"]}
                row["patchwarden_v6_union"] = {"status": row[arm]["status"] if ran else "not_run",
                                           "primary": ran and (row[arm]["primary"] or det["possible_confirmed"])}
        rows.append(row)

    def block(sel) -> dict:
        out = {arm: {k: T1.metrics([r[arm][k] for r in sel if r["label"] == "vulnerable"],
                                   [r[arm][k] for r in sel if r["label"] == "not_vulnerable"], pi, seed)
                     for k in T1.ANALYSES} for arm in ARMS}
        for row in ("patchwarden_v6_possible", "patchwarden_v6_union"):
            out[row] = {"primary": T1.metrics([r[row]["primary"] for r in sel if r["label"] == "vulnerable"],
                                              [r[row]["primary"] for r in sel if r["label"] == "not_vulnerable"],
                                              pi, seed)}
        return out

    def paired(x: str, y: str) -> dict:
        out = {}
        for k in T1.ANALYSES:
            out[k] = {}
            for lab in ("vulnerable", "not_vulnerable"):
                sel = [r for r in rows if r["label"] == lab]
                only_x = [r["unit_id"] for r in sel if r[x][k] and not r[y][k]]
                only_y = [r["unit_id"] for r in sel if r[y][k] and not r[x][k]]
                out[k][lab] = {f"only_{x}": len(only_x), f"only_{y}": len(only_y),
                               "both": sum(1 for r in sel if r[x][k] and r[y][k]),
                               "neither": sum(1 for r in sel if not r[x][k] and not r[y][k]),
                               "mcnemar_exact_p": T1.mcnemar_exact(len(only_x), len(only_y)),
                               f"units_only_{x}": only_x[:60], f"units_only_{y}": only_y[:60]}
        return out

    all_ran = [r for r in rows if all(r[arm]["status"] in T1.RAN for arm in ARMS)]
    datasets = sorted({d for r in rows for d in r["datasets"]})
    per_ds = {}
    for ds in datasets:
        sel = [r for r in rows if ds in r["datasets"]]
        per_ds[ds] = {"vulnerable": sum(r["label"] == "vulnerable" for r in sel),
                      "not_vulnerable": sum(r["label"] == "not_vulnerable" for r in sel),
                      **{row: {"detected": sum(r[row]["primary"] for r in sel if r["label"] == "vulnerable"),
                               "flagged_not_vulnerable": sum(r[row]["primary"] for r in sel
                                                             if r["label"] == "not_vulnerable")} for row in ROWS}}
    origin = Counter()
    for r in rows:
        det = r["v6_detail"]
        if r["patchwarden_v6"]["primary"]:
            origin[(r["label"], "both" if det["probe_finding"] and det["other_arithmetic_finding"] else
                    "probe only" if det["probe_finding"] else "v5's checks only")] += 1
    dets = [r["v6_detail"] for r in rows if r["v6_detail"]["recorded"]]
    phase = {"units_with_probe_candidates": sum(1 for x in dets if x["probe_candidates"]),
             "units_whose_copy_was_not_built": sum(1 for x in dets if x["probe_candidates"] and not x["copy_built"]),
             "copy_not_built_reasons": dict(Counter(str(x["copy_reason"])[:80] for x in dets
                                                    if x["probe_candidates"] and not x["copy_built"])),
             "phase_units_checked_total": sum(x["phase_units_checked"] for x in dets),
             "units_ended_at_first_confirmed": sum(1 for x in dets if x["phase_ended_at_first_confirmed"]),
             "phase_s_median": T1._q(sorted(x["phase_s"] for x in dets if x["phase_s"] is not None), 0.5)
             if any(x["phase_s"] is not None for x in dets) else None,
             "units_without_v6_record": sum(1 for r in rows if not r["v6_detail"]["recorded"]),
             "rule_errors": sum(x["rule_errors"] for x in dets)}
    possible = {lab: {"units": sum(1 for r in rows if r["label"] == lab),
                      "with_eligible_functions": sum(1 for r in rows if r["label"] == lab
                                                     and r["v6_detail"]["possible_eligible"]),
                      "confirmed": sum(1 for r in rows if r["label"] == lab and r["v6_detail"]["possible_confirmed"]),
                      "confirmed_without_proven_flag": sum(1 for r in rows if r["label"] == lab
                                                           and r["v6_detail"]["possible_confirmed"]
                                                           and not r["patchwarden_v6"]["primary"])}
                for lab in ("vulnerable", "not_vulnerable")}
    status = {arm: dict(Counter(r[arm]["status"] for r in rows)) for arm in ARMS}
    compile_fail = {arm: [r["unit_id"] for r in rows if r[arm]["compile_failure"]] for arm in ARMS}
    fam_counts = {arm: dict(Counter(f for r in rows for f in r[arm]["families"])) for arm in ARMS}
    walls = {arm: sorted(r[arm]["wall_s"] for r in rows if r[arm].get("wall_s") is not None
                         and r[arm]["record"] == "this track") for arm in ARMS}
    wall = {arm: {"runs": len(w), "total_h": round(sum(w) / 3600, 2), "median_s": T1._q(w, 0.5) if w else None,
                  "max_s": w[-1] if w else None} for arm, w in walls.items()}
    missing = {arm: sum(1 for r in rows if r[arm]["status"] == "not_run") for arm in ARMS}
    out = {"schema": "patchwarden.cgt3_score/1", "protocol_sha256": proto["protocol_sha256"], "scored_utc": m._utc(),
           "complete": not any(missing.values()), "units_not_run": missing, "records_with_other_rules": wrong_rules,
           "analyses": T1.ANALYSES, "pool_prevalence": pi,
           "all_test_units": {"units": len(rows), **block(rows)},
           "all_arms_ran": {"units": len(all_ran), **block(all_ran)},
           "paired": {f"{x}_vs_{y}": paired(x, y) for x, y in PAIRS},
           "per_dataset_primary": per_ds,
           "v6_flag_origin": [{"label": lab, "origin": o, "units": n} for (lab, o), n in sorted(origin.items())],
           "v6_phase_p": phase, "v6_possible_tier": possible,
           "run_status": status, "compile_failures": compile_fail, "claimed_families": fam_counts,
           "wall_time_this_track": wall, "code_deviations": proto.get("_code_deviations"), "rows": rows}
    OUT_MAIN.mkdir(parents=True, exist_ok=True)
    (OUT_MAIN / "score.json").write_text(json.dumps(out, indent=1) + "\n")
    (OUT_MAIN / "tables.md").write_text(_tables(out) + "\n")
    print(_tables(out))
    return 0


def _tables(s: dict) -> str:
    f = T1._fmt
    L = [f"Scored {s['scored_utc']} (protocol {s['protocol_sha256'][:16]}); "
         f"{'complete' if s['complete'] else 'INCOMPLETE: units not run ' + json.dumps(s['units_not_run'])}.", ""]
    for key, title in (("all_test_units", "All test units"), ("all_arms_ran", "Units on which all arms ran")):
        b = s[key]
        L += [f"**{title} ({b['units']}).**", "",
              "| Row | Analysis | TP | FP | FN | TN | Precision | Recall | F1 | Specificity | Precision at pool "
              "prevalence |", "|---|---|---|---|---|---|---|---|---|---|---|"]
        for row in ROWS:
            for k in (T1.ANALYSES if row in ARMS else ("primary",)):
                x = b[row][k]
                L.append(f"| {NAMES[row]} | {k} | {x['TP']} | {x['FP']} | {x['FN']} | {x['TN']} | "
                         f"{f(x['precision'], x['precision_ci'])} | {f(x['recall'], x['recall_ci'])} | "
                         f"{f(x['f1'], x.get('f1_ci'), pct=False)} | {f(x['specificity'], x['specificity_ci'])} | "
                         f"{f(x['precision_at_pool_prevalence'], x.get('precision_at_pool_prevalence_ci'))} |")
        L.append("")
    L += ["**Paired, primary analysis.**", "", "| Pair | Label | Only first | Only second | Both | Neither | "
          "McNemar exact p |", "|---|---|---|---|---|---|---|"]
    for pair, x in s["paired"].items():
        a_, b_ = pair.split("_vs_")
        for lab, y in x["primary"].items():
            L.append(f"| {NAMES[a_]} vs {NAMES[b_]} | {lab} | {y[f'only_{a_}']} | {y[f'only_{b_}']} | {y['both']} | "
                     f"{y['neither']} | {y['mcnemar_exact_p']} |")
    L += ["", "**Per CGT dataset (primary analysis).**", "", "| Dataset | Vulnerable | " +
          " | ".join(f"{NAMES[a]} detected" for a in ROWS) + " | Not vulnerable | " +
          " | ".join(f"{NAMES[a]} flagged" for a in ROWS) + " |", "|---|---|" + "---|" * (2 * len(ROWS) + 1)]
    for ds, x in s["per_dataset_primary"].items():
        L.append(f"| {ds} | {x['vulnerable']} | " + " | ".join(str(x[a]["detected"]) for a in ROWS) +
                 f" | {x['not_vulnerable']} | " + " | ".join(str(x[a]["flagged_not_vulnerable"]) for a in ROWS) +
                 " |")
    L += ["", "**Origin of v6's arithmetic flags.** " + ("; ".join(
        f"{x['label']}, {x['origin']}: {x['units']}" for x in s["v6_flag_origin"]) or "none"),
          "**Phase P.** " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in s["v6_phase_p"].items()),
          "**Possible-wrap tier.** " + "; ".join(
              f"{lab}: " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in x.items())
              for lab, x in s["v6_possible_tier"].items()),
          "**Run status.** " + "; ".join(f"{NAMES[a]}: " + ", ".join(f"{k} {v}" for k, v in
                                                                     sorted(s['run_status'][a].items()))
                                         for a in ARMS),
          "**Compile failures.** " + "; ".join(f"{NAMES[a]}: {len(s['compile_failures'][a])}" for a in ARMS),
          "**Wall time (runs of this track).** " + "; ".join(
              f"{NAMES[a]}: {w['total_h']} h over {w['runs']} runs (median {w['median_s']} s, max {w['max_s']} s)"
              for a, w in s["wall_time_this_track"].items())]
    if s["records_with_other_rules"]:
        L.append(f"**Records with other rules (not scored):** {len(s['records_with_other_rules'])}")
    return "\n".join(L)


# ------------------------------------------------------------------------------------------ entry point
def main() -> int:
    argv = sys.argv[1:]
    cmd = argv[0] if argv else ""
    if cmd not in ("build", "plumbing", "prereg", "detect", "score", "run-one"):
        raise SystemExit("command must be build, plumbing, prereg, detect, score or run-one")
    if cmd == "build":
        ap = argparse.ArgumentParser()
        ap.add_argument("cmd")
        ap.add_argument("--cgt", required=True, type=Path, help="CGT checkout at the pinned commit (partial is fine)")
        ap.add_argument("--mat", required=True, type=Path)
        return cmd_build(ap.parse_args(argv))
    if cmd == "plumbing":
        os.environ["patchwarden_CGT3_PLUMBING"] = "1"  # inherited by the children
    plumbing = os.environ.get("patchwarden_CGT3_PLUMBING") == "1"
    if plumbing and cmd in ("prereg", "detect", "score"):
        raise SystemExit("patchwarden_CGT3_PLUMBING is set: only plumbing (and its children) may run")
    missing = [f for f in BENCH_FILES if not (BENCH / f).is_file()]
    if missing:
        raise SystemExit(f"build the test set first (cgt3_track.py build); missing bench/cgt3/{missing}")
    m = _load_v4(OUT_PLUMBING if plumbing else OUT_MAIN)
    _install(m, plumbing)
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run-one")
    p.add_argument("--unit", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--work", default="")
    p.add_argument("--arm", required=True)
    p.add_argument("--kb", default="")
    p = sub.add_parser("plumbing")
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--work", required=True)
    p = sub.add_parser("prereg")
    p.add_argument("--mat", required=True, type=Path)
    p = sub.add_parser("detect")
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--work", required=True)
    p.add_argument("--only", default="")
    sub.add_parser("score")
    a = ap.parse_args(argv)
    return {"run-one": cmd_run_one, "plumbing": cmd_plumbing, "prereg": cmd_prereg, "detect": cmd_detect,
            "score": cmd_score}[a.cmd](m, a)


if __name__ == "__main__":
    raise SystemExit(main())
