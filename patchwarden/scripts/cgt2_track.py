#!/usr/bin/env python3
"""CGT track, sample 2: patchwarden rules v5 (widened arithmetic checks) against rules v4 and Slither, on CGT SWC-101
contracts that no arm has run, scored at contract level against CGT's own judgments (precision, recall, F1).

Rules v5 (src/patchwarden/rules_v5) was written after the exploratory analysis of rules v4's misses on sample 1
(results/cgt, scripts/cgt_coverage.py). Sample 1 has been seen; sample 2 has not been run by any arm, and its labels
were not read for any choice.

* Pool: the frozen SWC-101 pool of track 1 (bench/cgt/pool.json, built by scripts/cgt_build.py; neither is changed;
  its hash must equal the one track 1's protocol registered). Units, labels, exclusions and compilers are the pool's.
* Sample 2: among the pool's eligible units (no exclusion), those neither in sample 1 nor track 1's plumbing units:
  ``per_label`` = the smaller of the two remaining label counts units of each label (every remaining not-vulnerable
  unit), drawn with ``random.Random(SEED)`` (SEED from sha256 of SEED_TEXT) from the remaining units of each label
  sorted by unit id, vulnerable first, as scripts/cgt_build.py draws sample 1.
* Inputs: rebuilt from CGT at the pinned commit exactly as scripts/cgt_build.py builds them: the source's hash checked
  against the pool, comments blanked (``sanitize_for_blind``), ``Target.sol`` under the opaque id of track 1's scheme,
  the pool's compiler and contract candidates. Third-party code stays in scratch (``--mat``).
* Plumbing: track 1's two plumbing units, rebuilt the same way; their input hashes must equal track 1's (a check that
  the rebuild is track 1's procedure). Never scored.

Arms (one child process per unit and arm; track 1's constraints: 240 s hard budget, two Halmos workers, CPUs 0-3,
8 GiB address space, one child at a time; a claimed finding is a replay-confirmed violation):
  slither      Slither 0.11.6 through the Phase 6 adapter (scripts/cgt_track.py's child, unchanged)
  patchwarden_v4   rules v4, as in track 1 (scripts/pgpt_v4.py cmd_run_one, unchanged)
  patchwarden_v5   rules v5: the same child with the v5 overlay installed instead of v4 (``_run_one_v5``)
Order: Slither on every unit; then each unit in units.json order with both patchwarden arms, v4 first on even positions
and v5 first on odd ones (so neither arm always runs first).

Usage, from the repository root:
  .venv/bin/python -I scripts/cgt2_track.py build --cgt CGT --mat MAT            # once: units, labels, inputs
  .venv/bin/python -I scripts/cgt2_track.py plumbing --mat MAT --work WORK       # plumbing units, before prereg
  .venv/bin/python -I scripts/cgt2_track.py prereg --mat MAT                     # once, before any run on sample 2
  .venv/bin/python -I scripts/cgt2_track.py detect --mat MAT --work WORK [--only U1,U2]
  .venv/bin/python -I scripts/cgt2_track.py score
(``run-one`` is the per-unit child that ``detect`` and ``plumbing`` start.)
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import random
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

BENCH1 = ROOT / "bench" / "cgt"  # track 1 (read only)
BENCH = ROOT / "bench" / "cgt2"
OUT_MAIN = ROOT / "results" / "cgt2"
OUT_PLUMBING = OUT_MAIN / "plumbing"
PROTOCOL = BENCH / "protocol.json"
DEVIATIONS = BENCH / "deviations.json"
BENCH_FILES = ("units.json", "labels.json", "detector_inputs.json")
ARMS = ("slither", "patchwarden_v4", "patchwarden_v5")
patchwarden_ARMS = ("patchwarden_v4", "patchwarden_v5")
NAMES = {"slither": "Slither 0.11.6", "patchwarden_v4": "patchwarden rules v4", "patchwarden_v5": "patchwarden rules v5"}
SEED_TEXT = "patchwarden-cgt-swc101-sample-2"
SEED = int(hashlib.sha256(SEED_TEXT.encode()).hexdigest()[:16], 16)
BOOT_SEED_TEXT = "patchwarden-cgt-swc101-bootstrap-2"
PAIRS = (("patchwarden_v5", "patchwarden_v4"), ("patchwarden_v5", "slither"), ("patchwarden_v4", "slither"))


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


T1 = _load("cgt_track", "scripts/cgt_track.py")  # track 1's runner: helpers and the Slither child (unchanged)
_sha, _rel = T1._sha, T1._rel


def _load_v4(out: Path):
    """The v4 runner with its bench and output folders pointed at sample 2 (its documented overrides)."""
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
    """Points the v4 runner at sample 2's units, protocol and record format; its own code is not changed."""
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
        return {"schema": "patchwarden.cgt2_run/1", "protocol_sha256": proto.get("protocol_sha256"), "tool": arm,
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
        gone = T1._strip_sources(raw, unit["input_sha256"])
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
            raise SystemExit(f"bench/cgt2/{f} exists: sample 2 is drawn once")
    p1 = json.loads((BENCH1 / "protocol.json").read_text())
    if _sha(BENCH1 / "pool.json") != p1["sample"]["files"]["bench/cgt/pool.json"]:
        raise SystemExit("bench/cgt/pool.json differs from the pool track 1 registered")
    cgt = a.cgt.resolve()
    head = subprocess.run(["git", "-C", str(cgt), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != B.COMMIT:
        raise SystemExit(f"CGT checkout is at {head or '?'}, expected {B.COMMIT}")
    pool = json.loads((BENCH1 / "pool.json").read_text())
    units1 = {u["unit_id"]: u for u in json.loads((BENCH1 / "units.json").read_text())["units"]}
    eligible = [u for u in pool["units"] if not u["exclusions"]]
    unused = [u for u in eligible if not u["in_sample"] and not u["plumbing"]]
    if any(u["unit_id"] in units1 for u in unused):
        raise SystemExit("a track-1 unit is marked unused")
    per_label = min(sum(u["label"] == lab for u in unused) for lab in ("vulnerable", "not_vulnerable"))
    rng = random.Random(SEED)
    sample = []
    for lab in ("vulnerable", "not_vulnerable"):
        cands = sorted((u for u in unused if u["label"] == lab), key=lambda u: u["unit_id"])
        sample += rng.sample(cands, per_label)
    by_id = {u["unit_id"]: u for u in pool["units"]}
    plumbing = [by_id[uid] for uid, u in units1.items() if u["role"] == "plumbing"]
    B.checkout_sources(cgt, sorted({u["fp_sol"] for u in sample + plumbing}))

    a.mat.mkdir(parents=True, exist_ok=True)
    projection = {"schema": "patchwarden.cgt_detector_inputs/1", "inputs": {}}
    units_out, labels_out = [], {}
    for u in sorted(sample + plumbing, key=lambda x: B.bid(x["unit_id"])):  # run order: by opaque id
        raw = (cgt / u["source_file"]).read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        if sha256_bytes(raw.encode("utf-8")) != u["source_sha256"]:
            raise SystemExit(f"{u['unit_id']}: source differs from the pool's")
        san = sanitize_for_blind(raw)
        if leakage_scan(san.text):
            raise SystemExit(f"{u['unit_id']}: forbidden marker left after sanitization")
        data = san.text.encode("utf-8")
        role = "plumbing" if u in plumbing else "sample"
        if role == "plumbing" and sha256_bytes(data) != units1[u["unit_id"]]["input_sha256"]:
            raise SystemExit(f"{u['unit_id']}: rebuilt input differs from track 1's (not the same procedure)")
        b = B.bid(u["unit_id"])
        rec = {"blind_id": b, "case_id": u["unit_id"], "kind": "single_file",
               "files": [{"path": "Target.sol", "sha256": sha256_bytes(data)}], "entry_file": "Target.sol",
               "compiler": {k: u["compiler"][k] for k in ("version", "optimizer", "optimizer_runs", "evm_version")},
               "contract_candidates": u["target"]["contract_candidates"]}
        write_case(a.mat, rec, {"Target.sol": data})
        projection["inputs"][b] = {k: rec[k] for k in ("blind_id", "kind", "files", "entry_file", "compiler",
                                                         "contract_candidates")}
        units_out.append({"unit_id": u["unit_id"], "blind_id": b, "role": role, "datasets": u["datasets"],
                          "contract_name": u["contract_name"], "source_file": u["source_file"],
                          "source_sha256": u["source_sha256"], "input_sha256": rec["files"][0]["sha256"],
                          "compiler": u["compiler"], "contract_candidates": rec["contract_candidates"],
                          "lines": u["lines"], "label_words_in_identifiers": u["label_words_in_identifiers"]})
        labels_out[u["unit_id"]] = {"label": u["label"], "judgments": u["judgments"]}
    meta = {"benchmark": pool["benchmark"], "pool": {"file": "bench/cgt/pool.json", "sha256": _sha(BENCH1 / "pool.json")},
            "excluded_track1_units": sorted(units1), "salt": B.SALT, "seed_text": SEED_TEXT, "seed": SEED,
            "per_label": per_label, "built_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "remaining_eligible": dict(Counter(u["label"] for u in unused))}
    BENCH.mkdir(parents=True, exist_ok=True)
    (BENCH / "units.json").write_text(json.dumps({"schema": "patchwarden.cgt2_units/1", **meta, "units": units_out},
                                                 indent=1) + "\n")
    (BENCH / "labels.json").write_text(json.dumps({"schema": "patchwarden.cgt_labels/1", "benchmark": pool["benchmark"],
                                                   "note": "CGT's own judgments, never given to a detector",
                                                   "labels": labels_out}, indent=1) + "\n")
    (BENCH / "detector_inputs.json").write_text(json.dumps(projection, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"sample": dict(Counter(u["label"] for u in sample)), "per_label": per_label,
                      "remaining_eligible": meta["remaining_eligible"],
                      "plumbing": [u["unit_id"] for u in plumbing]}, indent=1))
    return 0


# ------------------------------------------------------------------------------------------ child process
def _run_one_v5(m, a) -> int:
    """Rules v5 on one unit: scripts/pgpt_v4.py's cmd_run_one with the v5 overlay instead of v4."""
    from patchwarden.rules_v5 import install

    v5 = install()  # installs v4, v3 and v2 first; refuses to run if the frozen v1 files changed
    from patchwarden.bench.phase6.adapters import registry
    from patchwarden.config import load_config

    unit = next(u for u in m._units() if u["unit_id"] == a.unit)
    inp = m._blind(unit, a.mat).tool_inputs()  # the only thing the adapter receives
    work = Path(a.work) / "patchwarden_v5" / unit["blind_id"]
    shutil.rmtree(work, ignore_errors=True)
    t0 = time.monotonic()
    try:
        rec = registry()["patchwarden"].detect(inp, ROOT, work, m.BUDGET_S, cfg=load_config(ROOT / "patchwarden.toml"))
    except Exception as exc:  # recorded, never hidden
        rec = {"run": {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]}, "findings": []}
    raw = m.V3._copy_raw(rec, m.OUT / "detection" / "patchwarden_v5" / "raw" / a.unit / "discovery")
    out = {"findings_record": rec, "raw": raw, "rules": v5, "tiers": m.V3._tiers(rec) if raw else None}
    Path(a.out).write_text(json.dumps(m.V3._usage_out(out, t0), indent=1))
    shutil.rmtree(work, ignore_errors=True)
    return 0


def cmd_run_one(m, a) -> int:
    if a.arm == "patchwarden_v5":
        return _run_one_v5(m, a)
    if a.arm in ("patchwarden_v4", "slither"):
        return T1.cmd_run_one(m, a)  # v4: scripts/pgpt_v4.py cmd_run_one; Slither: track 1's child
    raise SystemExit(f"unknown arm {a.arm}")


# ------------------------------------------------------------------------------------------ runs
def _detect(m, mat: Path, work: str, ids: list[str]) -> None:
    ns = lambda only: argparse.Namespace(mat=mat, work=work, only=only)  # noqa: E731
    m._detect_arm(ns(",".join(ids)), "slither")
    for i, uid in enumerate(ids):
        for arm in (patchwarden_ARMS if i % 2 == 0 else patchwarden_ARMS[::-1]):
            m._detect_arm(ns(uid), arm)


def cmd_detect(m, a) -> int:
    ids = _ids("sample")
    if a.only:
        keep = set(a.only.split(","))
        ids = [u for u in ids if u in keep]
    _detect(m, a.mat, a.work, ids)
    return 0


def cmd_plumbing(m, a) -> int:
    _detect(m, a.mat, a.work, _ids("plumbing"))
    return 0


# ------------------------------------------------------------------------------------------ pre-registration
def cmd_prereg(m, a) -> int:
    from patchwarden.bench.rootcause import CATEGORY_FAMILIES
    from patchwarden.discovery.run import rules_hash
    from patchwarden.rules_v4 import rules_v4_hash
    from patchwarden.rules_v5 import install

    if PROTOCOL.is_file():
        raise SystemExit("bench/cgt2/protocol.json exists: a pre-registration is written once")
    if any((OUT_MAIN / "detection").glob("*/*.json")):
        raise SystemExit("sample-2 results exist: the pre-registration must precede every run on the sample")
    v1 = rules_hash()
    if v1 != m.FROZEN_RULES_HASH:
        raise SystemExit(f"v1 rules hash {v1} != frozen {m.FROZEN_RULES_HASH}")
    v5 = install()
    v4 = rules_v4_hash()
    p1 = json.loads((BENCH1 / "protocol.json").read_text())
    if v4 != p1["arms"]["patchwarden_v4"]["rules"]:
        raise SystemExit(f"rules v4 is {v4}, not track 1's v4 {p1['arms']['patchwarden_v4']['rules']}")
    sv = subprocess.run([str(Path(sys.executable).parent / "slither"), "--version"], capture_output=True,
                        text=True).stdout.strip()
    if sv != T1.SLITHER_VERSION:
        raise SystemExit(f"slither {sv or '?'} found, {T1.SLITHER_VERSION} expected")
    units = {u["unit_id"]: u for u in _units()}
    sample = _ids("sample")
    for uid in sample:  # every input present and exact before anything is registered
        m._blind(units[uid], a.mat)
    meta = json.loads((BENCH / "units.json").read_text())
    pool = json.loads((BENCH1 / "pool.json").read_text())
    labels = json.loads((BENCH / "labels.json").read_text())["labels"]
    seen = {u["unit_id"] for u in json.loads((BENCH1 / "units.json").read_text())["units"]}
    if seen & set(sample):
        raise SystemExit("a track-1 unit is in sample 2")
    p_by = {u["unit_id"]: u for u in pool["units"]}
    fp1, nh1 = {p_by[x]["fp_sol"] for x in seen}, {p_by[x]["normalized_sha256"] for x in seen}
    overlap = {"same_source_file": sum(1 for x in sample if p_by[x]["fp_sol"] in fp1),
               "same_normalized_source": sum(1 for x in sample if p_by[x]["normalized_sha256"] in nh1)}
    by_label = Counter(labels[u]["label"] for u in sample)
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
    tests = ["tests/unit/test_rules_v5.py", "tests/integration/test_rules_v5_synthetic.py",
             *sorted(_rel(f) for f in (ROOT / "tests" / "fixtures" / "rules_v5").glob("*.sol"))]
    code = sorted({*m.CODE, *package, *tests, "scripts/cgt2_track.py", "scripts/cgt_track.py",
                   "scripts/cgt_build.py", "scripts/cgt_coverage.py", "patchwarden.toml", "bench/cgt/pool.json",
                   "bench/cgt/protocol.json", *(f"bench/cgt2/{f}" for f in BENCH_FILES)})
    proto = {
        "schema": "patchwarden.cgt2_protocol/1", "written_utc": m._utc(),
        "written_before_any_run_on_the_sample": True,
        "question": "On CGT SWC-101 contracts that no arm has run (sample 2: every remaining eligible contract "
                    "judged not vulnerable and as many drawn from those judged vulnerable), what precision, recall "
                    "and F1 do patchwarden with rules v5 (widened arithmetic checks), patchwarden with rules v4 and Slither "
                    "reach at contract level against CGT's own judgments, and how do rules v5 and v4 differ on the "
                    "same contracts?",
        "nature": "EVALUATION OF DEVELOPMENT RULES ON UNSEEN UNITS. Rules v5 was written after the exploratory "
                  "analysis of rules v4's misses on CGT sample 1 (results/cgt/exploratory_coverage.json, "
                  "scripts/cgt_coverage.py): 51 of v4's 121 missed vulnerable contracts had state updates outside "
                  "v1's wraparound pattern (an operand that is not a caller-supplied parameter, or a function that "
                  "sends ether or calls out). It uses no contract, function or variable name and no label as "
                  "evidence, and was tested only on synthetic contracts (tests/fixtures/rules_v5) before this "
                  "protocol. Sample 1's contracts have been seen (their results, sources of misses and scores); "
                  "sample 2's have not been run by any arm, and no sample-2 label or source was read for any "
                  "choice. No sample-2 contract has the source file or the normalized source (comments, pragma "
                  "lines and white space removed, as in the build) of a track-1 contract (checked by hash before "
                  "this protocol; sample.same_source_as_track1). Near-duplicates (the same template with small "
                  "changes) may occur and are not removed (finding them would need reading sample 2).",
        "benchmark": pool["benchmark"],
        "ground_truth": "CGT's own judgments (bench/cgt2/labels.json, copied from the frozen pool): vulnerable if "
                        "any SWC-101 judgment of the contract holds, not vulnerable if all are negative; no label is "
                        "added or changed",
        "sample": {"files": {f"bench/cgt2/{f}": _sha(BENCH / f) for f in BENCH_FILES},
                   "pool": meta["pool"], "rules": "scripts/cgt2_track.py docstring (sample 2, inputs, plumbing)",
                   "seed_text": SEED_TEXT, "per_label": meta["per_label"],
                   "remaining_eligible": meta["remaining_eligible"],
                   "pool_prevalence": T1._pool_prevalence(pool),
                   "units": len(sample), "by_label": dict(by_label),
                   "by_dataset_and_label": {f"{k[0]}:{k[1]}": v for k, v in sorted(by_ds.items())},
                   "plumbing_units": _ids("plumbing"),
                   "units_with_label_words_in_identifiers_by_label": dict(with_words),
                   "track1_units_excluded": len(seen), "same_source_as_track1": overlap},
        "arms": {
            "patchwarden_v5": {
                "rules": v5, "rules_v1_frozen": v1,
                "how": "registry()['patchwarden'].detect in a child process with the rules v5 overlay installed "
                       "(scripts/cgt2_track.py _run_one_v5: scripts/pgpt_v4.py's child with rules_v5.install "
                       "instead of rules_v4.install); the blind input only",
                "changes_from_v4": ["A1: v1's wraparound check for += and -= updates with any operand, and *= by "
                                    "a literal constant of at least 1",
                                    "A2: the same check in functions that send ether or call out (callees are "
                                    "EOAs or the neutral stub, which never call back)",
                                    "A3: the expression check for a - b (v3/v4: + and * only)",
                                    "the new checks run only after every v4 unit (both passes) under the same "
                                    "hard budget; v4's rankings and unit order are v4's exactly; the modular "
                                    "tier covers v4's candidates only"],
                "constraints": _constraints(m, "patchwarden_v5"),
                "claimed_finding": "replay-confirmed violation of an applicable inferred requirement, as in v4",
                "not_counted": "tier 2, static and modular tiers, as in track 1"},
            "patchwarden_v4": {
                "rules": v4, "rules_v1_frozen": v1,
                "how": "as in track 1 (scripts/pgpt_v4.py cmd_run_one, unchanged)",
                "constraints": _constraints(m, "patchwarden_v4"),
                "claimed_finding": "replay-confirmed violation of an applicable inferred requirement",
                "not_counted": "tier 2, static and modular tiers"},
            "slither": {
                "rules": f"slither-analyzer {T1.SLITHER_VERSION}, default detectors",
                "how": "as in track 1 (scripts/cgt_track.py's child, Phase 6 adapter, unchanged)",
                "constraints": _constraints(m, "slither"),
                "claimed_finding": "a High or Medium impact result; families from the adapter's SLITHER_FAMILY",
                "note": "no integer-overflow detector for this code (see track 1); the common baseline"}},
        "runs": "Slither on every sample-2 unit, then for each unit in units.json order both patchwarden arms, rules v4 "
                "first on even positions and rules v5 first on odd positions; one child at a time; one run per "
                "unit and arm; a unit is run again only if its child left no record (an interruption before the "
                "record was written), recorded in a run note; any other re-run is a deviation "
                "(bench/cgt2/deviations.json). Every record must carry the registered rules of its arm "
                "(child_rules); a record with other rules is reported and not scored as that arm",
        "scoring": {
            "unit": "one contract (a sample-2 unit); plumbing units are never scored",
            "flagged": dict(T1.ANALYSES), "primary_analysis": "primary",
            "category_families": sorted(CATEGORY_FAMILIES["arithmetic"]),
            "no_finding": "as in track 1: a run without a claimed finding of the analysis's families counts as not "
                          "flagged, whatever its status; a time-limited run with a claimed finding counts as "
                          "flagged",
            "metrics": "as in track 1 (scripts/cgt_track.py metrics): TP, FP, FN, TN, precision, recall, F1, "
                       "specificity, accuracy, balanced accuracy, MCC, and precision and F1 at the eligible pool's "
                       "prevalence",
            "intervals": f"95%: Wilson for precision, recall and specificity; stratified bootstrap "
                         f"({T1.BOOT_B} replicates, seed from sha256('{BOOT_SEED_TEXT}')) for F1 and the "
                         "prevalence-weighted values",
            "primary_comparison": "rules v5 against rules v4 on the same units, primary analysis: units flagged by "
                                  "one arm only, per label, with the exact two-sided McNemar p-value (descriptive; "
                                  "no claim rests on a significance test)",
            "secondary": ["the two other analyses (category, any)",
                          "the units on which all three arms ran (completed or time_limited)",
                          "per CGT dataset: detected / vulnerable and flagged / not vulnerable per arm",
                          "paired v5 against Slither and v4 against Slither",
                          "the claimed arithmetic findings of v5 that come from its new candidates, by rule "
                          "(A1, A2, A3) and label (tiers.json rules_v5)",
                          "how often v5's new checks ran: units whose tail started before the budget ran out, "
                          "tail units checked",
                          "run-to-run agreement: units on which v5's findings from v4's candidates differ from the "
                          "v4 run's (v4's checks run first in v5, so a difference is timing, not rules)"],
            "code": "scripts/cgt2_track.py cmd_score"},
        "reporting": ["the primary analysis for the three arms with intervals; the v5-v4 paired table",
                      "the secondary analyses; run status, compile failures, wall time; out-of-memory kills",
                      "that sample 1 shaped rules v5 (development) and sample 2 tests them; near-duplicates "
                      "across samples possible",
                      "that the result measures agreement with CGT's judgments, not exploitability",
                      "no claim of superiority or equivalence; deviations in bench/cgt2/deviations.json"],
        "plumbing_test": {"records": _rel(OUT_PLUMBING), "runs": plumbing,
                          "note": "the three arms on track 1's two plumbing units (never scored), before this "
                                  "protocol. Checked beyond run status (track 1's CGT-D1): Halmos ran every "
                                  "check (solver time recorded per check, no missing-forge error); Slither's and "
                                  "rules v4's results equal track 1's plumbing results (no claimed finding on "
                                  "either unit; v4 time-limited on MainstreetToken, completed on Remittances); in "
                                  "the v5 runs v4's rankings are an exact prefix of v5's for every strategy and "
                                  "every unit v4 checked was checked in v5's first phase; MainstreetToken got one "
                                  "new A1 candidate (14 units) whose phase started when the budget was spent (0 "
                                  "checked), Remittances none; no copy of an input in the results"},
        "code_sha256": {p: _sha(ROOT / p) for p in code},
    }
    proto["protocol_sha256"] = hashlib.sha256(json.dumps(proto, sort_keys=True).encode()).hexdigest()
    PROTOCOL.write_text(json.dumps(proto, indent=1, ensure_ascii=False) + "\n")
    print(f"pre-registered: {_rel(PROTOCOL)} ({proto['protocol_sha256'][:16]}) at {proto['written_utc']}; "
          f"rules v5 {v5}; {len(sample)} units {dict(by_label)}")
    return 0


# ------------------------------------------------------------------------------------------ scoring
def _v5_detail(d: dict | None) -> dict:
    """What the v5 record says about its new candidates: their findings (by rule) and the tail's reach."""
    tiers = (d or {}).get("tiers") or {}
    r5 = tiers.get("rules_v5") or {}
    rule_of = {c["id"]: c.get("rule") for c in r5.get("new_candidates") or []}
    claimed = [x for x in ((d or {}).get("findings_record") or {}).get("findings") or []
               if x.get("claim") == "finding"]
    tail = r5.get("tail") or {}
    return {"recorded": bool(r5), "new_candidates": len(rule_of),
            "new_proposed": sum(1 for c in r5.get("new_candidates") or [] if c.get("status") == "proposed"),
            "tail_units": tail.get("tail_units", 0), "tail_units_checked": tail.get("tail_units_checked", 0),
            "new_findings": sorted({str(rule_of[x.get("id")]) for x in claimed if x.get("id") in rule_of}),
            "head_arithmetic": any(x.get("family") == T1.PRIMARY_FAMILY and x.get("id") not in rule_of
                                   for x in claimed),
            "rule_errors": len(r5.get("rule_errors") or [])}


def cmd_score(m, a) -> int:
    from patchwarden.bench import findings as F
    from patchwarden.bench.rootcause import CATEGORY_FAMILIES
    from patchwarden.rules_v5 import install

    proto = _check_prereg(m)
    install()  # the template families of rules v2 to v5, for the tier evidence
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
        row = {"unit_id": uid, "blind_id": units[uid]["blind_id"], "label": labels[uid]["label"],
               "datasets": units[uid]["datasets"], "contract_name": units[uid]["contract_name"],
               "solc": units[uid]["compiler"]["version"], "lines": units[uid]["lines"]}
        for arm in ARMS:
            f = OUT_MAIN / "detection" / arm / f"{uid}.json"
            d = json.loads(f.read_text()) if f.is_file() else None
            if d is not None and d.get("protocol_sha256") != proto["protocol_sha256"]:
                raise SystemExit(f"{f}: recorded under another protocol")
            if d is not None and arm in patchwarden_ARMS and d.get("child_rules") != proto["arms"][arm]["rules"]:
                wrong_rules.append({"unit_id": uid, "arm": arm, "child_rules": d.get("child_rules")})
                d = None  # not scored as this arm (counted as not run)
            row[arm] = T1._arm_row(d, fam_of, cat)
            if arm == "patchwarden_v5":
                row["v5_detail"] = _v5_detail(d)
        rows.append(row)

    def block(sel) -> dict:
        return {arm: {k: T1.metrics([r[arm][k] for r in sel if r["label"] == "vulnerable"],
                                    [r[arm][k] for r in sel if r["label"] == "not_vulnerable"], pi, seed)
                      for k in T1.ANALYSES} for arm in ARMS}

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
                      **{arm: {"detected": sum(r[arm]["primary"] for r in sel if r["label"] == "vulnerable"),
                               "flagged_not_vulnerable": sum(r[arm]["primary"] for r in sel
                                                             if r["label"] == "not_vulnerable")} for arm in ARMS}}
    added = Counter()  # v5 flags whose arithmetic findings include one from a new candidate
    for r in rows:
        det = r["v5_detail"]
        if r["patchwarden_v5"]["primary"] and det["new_findings"]:
            added[(r["label"], "+".join(det["new_findings"]),
                   "also a finding from a v4 candidate" if det["head_arithmetic"] else "only new candidates")] += 1
    head_vs_v4 = Counter()
    for r in rows:
        if r["patchwarden_v4"]["status"] == "not_run" or r["patchwarden_v5"]["status"] == "not_run":
            continue
        head_vs_v4[(r["label"], "flag" if r["patchwarden_v4"]["primary"] else "no flag",
                    "flag" if r["v5_detail"]["head_arithmetic"] else "no flag")] += 1
    tail = {"units_with_new_candidates": sum(1 for r in rows if r["v5_detail"]["new_candidates"]),
            "units_with_proposed_new_candidates": sum(1 for r in rows if r["v5_detail"]["new_proposed"]),
            "units_whose_tail_checked_a_unit": sum(1 for r in rows if r["v5_detail"]["tail_units_checked"]),
            "units_with_tail_units_none_checked": sum(1 for r in rows if r["v5_detail"]["tail_units"]
                                                      and not r["v5_detail"]["tail_units_checked"]),
            "tail_units_checked_total": sum(r["v5_detail"]["tail_units_checked"] for r in rows),
            "units_without_v5_record": sum(1 for r in rows if not r["v5_detail"]["recorded"]),
            "rule_errors": sum(r["v5_detail"]["rule_errors"] for r in rows)}
    status = {arm: dict(Counter(r[arm]["status"] for r in rows)) for arm in ARMS}
    compile_fail = {arm: [r["unit_id"] for r in rows if r[arm]["compile_failure"]] for arm in ARMS}
    fam_counts = {arm: dict(Counter(f for r in rows for f in r[arm]["families"])) for arm in ARMS}
    walls = {arm: sorted(r[arm]["wall_s"] for r in rows if r[arm].get("wall_s") is not None) for arm in ARMS}
    wall = {arm: {"runs": len(w), "total_h": round(sum(w) / 3600, 2), "median_s": T1._q(w, 0.5) if w else None,
                  "max_s": w[-1] if w else None} for arm, w in walls.items()}
    missing = {arm: sum(1 for r in rows if r[arm]["status"] == "not_run") for arm in ARMS}
    out = {"schema": "patchwarden.cgt2_score/1", "protocol_sha256": proto["protocol_sha256"], "scored_utc": m._utc(),
           "complete": not any(missing.values()), "units_not_run": missing, "records_with_other_rules": wrong_rules,
           "analyses": T1.ANALYSES, "pool_prevalence": pi,
           "all_sample_units": {"units": len(rows), **block(rows)},
           "all_arms_ran": {"units": len(all_ran), **block(all_ran)},
           "paired": {f"{x}_vs_{y}": paired(x, y) for x, y in PAIRS},
           "per_dataset_primary": per_ds,
           "v5_flags_from_new_candidates": [{"label": l, "rules": rr, "with": w, "units": n}
                                            for (l, rr, w), n in sorted(added.items())],
           "v5_tail": tail,
           "run_to_run_v4_candidates": [{"label": l, "v4_run": a_, "v5_run_v4_candidates": b_, "units": n}
                                        for (l, a_, b_), n in sorted(head_vs_v4.items())],
           "run_status": status, "compile_failures": compile_fail, "claimed_families": fam_counts,
           "wall_time": wall, "code_deviations": proto.get("_code_deviations"), "rows": rows}
    OUT_MAIN.mkdir(parents=True, exist_ok=True)
    (OUT_MAIN / "score.json").write_text(json.dumps(out, indent=1) + "\n")
    (OUT_MAIN / "tables.md").write_text(_tables(out) + "\n")
    print(_tables(out))
    return 0


def _tables(s: dict) -> str:
    f = T1._fmt
    L = [f"Scored {s['scored_utc']} (protocol {s['protocol_sha256'][:16]}); "
         f"{'complete' if s['complete'] else 'INCOMPLETE: units not run ' + json.dumps(s['units_not_run'])}.", ""]
    for key, title in (("all_sample_units", "All sample-2 units"), ("all_arms_ran", "Units on which all arms ran")):
        b = s[key]
        L += [f"**{title} ({b['units']}).**", "",
              "| Arm | Analysis | TP | FP | FN | TN | Precision | Recall | F1 | Specificity | Precision at pool "
              "prevalence |", "|---|---|---|---|---|---|---|---|---|---|---|"]
        for arm in ARMS:
            for k in T1.ANALYSES:
                x = b[arm][k]
                L.append(f"| {NAMES[arm]} | {k} | {x['TP']} | {x['FP']} | {x['FN']} | {x['TN']} | "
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
          " | ".join(f"{NAMES[a]} detected" for a in ARMS) + " | Not vulnerable | " +
          " | ".join(f"{NAMES[a]} flagged" for a in ARMS) + " |", "|---|---|" + "---|" * (2 * len(ARMS) + 1)]
    for ds, x in s["per_dataset_primary"].items():
        L.append(f"| {ds} | {x['vulnerable']} | " + " | ".join(str(x[a]["detected"]) for a in ARMS) +
                 f" | {x['not_vulnerable']} | " + " | ".join(str(x[a]["flagged_not_vulnerable"]) for a in ARMS) + " |")
    L += ["", "**v5 flags with a finding from a new candidate.** " + ("; ".join(
        f"{x['label']}: {x['units']} ({x['rules']}, {x['with']})" for x in s["v5_flags_from_new_candidates"])
        or "none"),
          "**v5 tail.** " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in s["v5_tail"].items()),
          "**Run to run, v4's candidates (arithmetic).** " + "; ".join(
              f"{x['label']}, v4 run {x['v4_run']}, v5 run from v4's candidates {x['v5_run_v4_candidates']}: "
              f"{x['units']}" for x in s["run_to_run_v4_candidates"]),
          "**Run status.** " + "; ".join(f"{NAMES[a]}: " + ", ".join(f"{k} {v}" for k, v in
                                                                     sorted(s['run_status'][a].items()))
                                         for a in ARMS),
          "**Compile failures.** " + "; ".join(f"{NAMES[a]}: {len(s['compile_failures'][a])}" for a in ARMS),
          "**Wall time.** " + "; ".join(f"{NAMES[a]}: {w['total_h']} h over {w['runs']} runs (median {w['median_s']} "
                                        f"s, max {w['max_s']} s)" for a, w in s["wall_time"].items())]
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
        os.environ["patchwarden_CGT2_PLUMBING"] = "1"  # inherited by the children
    plumbing = os.environ.get("patchwarden_CGT2_PLUMBING") == "1"
    if plumbing and cmd in ("prereg", "detect", "score"):
        raise SystemExit("patchwarden_CGT2_PLUMBING is set: only plumbing (and its children) may run")
    missing = [f for f in BENCH_FILES if not (BENCH / f).is_file()]
    if missing:
        raise SystemExit(f"build sample 2 first (cgt2_track.py build); missing bench/cgt2/{missing}")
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
