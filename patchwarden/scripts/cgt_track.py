#!/usr/bin/env python3
"""CGT track (SWC-101, integer overflow and underflow): patchwarden with rules v4 and Slither on a seeded, stratified
sample of CGT contracts, scored at contract level against CGT's own judgments (precision, recall, F1).

The sample, the labels and the blind inputs come from ``scripts/cgt_build.py`` (``bench/cgt/``). This script reuses
the PropertyGPT v4 runner (``scripts/pgpt_v4.py``, loaded as a module, not changed): the same child process per unit,
the rules v4 overlay, v4's constraints (240 s hard budget, two Halmos workers, CPUs 0-3, 8 GiB address space, one
unit at a time) and v4's claimed finding (a replay-confirmed violation). Slither 0.11.6 runs through the Phase 6
adapter (High or Medium impact = claimed finding) in the same kind of child process, with the same CPU and memory
limits and a 240 s timeout.

Copies of the third-party input that patchwarden keeps in its raw output (the replay bundles' ``src/Target.sol``) are
removed from the copy in ``results/``; their paths and hashes are recorded, and the input itself can be rebuilt from
CGT at the pinned commit with ``scripts/cgt_build.py``.

Usage, from the repository root:
  .venv/bin/python -I scripts/cgt_track.py plumbing --mat MAT --work WORK   # the two plumbing units, before prereg
  .venv/bin/python -I scripts/cgt_track.py prereg --mat MAT                  # once, before any run on the sample
  .venv/bin/python -I scripts/cgt_track.py detect --arm slither --mat MAT --work WORK [--only U1,U2]
  .venv/bin/python -I scripts/cgt_track.py detect --arm patchwarden_v4 --mat MAT --work WORK [--only U1,U2]
  .venv/bin/python -I scripts/cgt_track.py score
(``run-one`` is the per-unit child that ``detect`` and ``plumbing`` start.)
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import random
import re
import shutil
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

BENCH = ROOT / "bench" / "cgt"
OUT_MAIN = ROOT / "results" / "cgt"
OUT_PLUMBING = OUT_MAIN / "plumbing"
PROTOCOL = BENCH / "protocol.json"
DEVIATIONS = BENCH / "deviations.json"
BENCH_FILES = ("pool.json", "units.json", "labels.json", "detector_inputs.json")
ARMS = ("slither", "patchwarden_v4")  # run order
NAMES = {"patchwarden_v4": "patchwarden rules v4", "slither": "Slither 0.11.6"}
SLITHER_VERSION = "0.11.6"
SLITHER_TIMEOUT_S = 240.0
PRIMARY_FAMILY = "arithmetic"
ANALYSES = {
    "primary": "a claimed finding of the arithmetic family",
    "category": "a claimed finding of a family in the frozen arithmetic category set (bench.rootcause "
                "CATEGORY_FAMILIES['arithmetic'], as in Phases 3 to 6)",
    "any": "any claimed finding",
}
COMPILE_ERROR_RE = re.compile(r"(?i)compil|forge build|solc|parsererror|syntaxerror|declarationerror|typeerror")
RAN = ("completed", "time_limited")
BOOT_B = 10000
BOOT_SEED_TEXT = "patchwarden-cgt-swc101-bootstrap-1"
Z95 = 1.959963984540054


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _rel(p: Path) -> str:
    return str(Path(p).resolve().relative_to(ROOT))


def _load_v4(out: Path):
    """The v4 runner with its bench and output folders pointed at the CGT track (its documented overrides)."""
    os.environ["patchwarden_PGPT_V4_BENCH"] = str(BENCH)
    os.environ["patchwarden_PGPT_V4_OUT"] = str(out)
    spec = importlib.util.spec_from_file_location("pgpt_v4", ROOT / "scripts" / "pgpt_v4.py")
    m = importlib.util.module_from_spec(spec)
    sys.modules["pgpt_v4"] = m
    spec.loader.exec_module(m)
    return m


def _units() -> list[dict]:
    return json.loads((BENCH / "units.json").read_text())["units"]


def _ids(role: str) -> list[str]:
    return [u["unit_id"] for u in _units() if u["role"] == role]  # units.json order = run order (by opaque id)


def _constraints(m, arm: str) -> dict:
    if arm == "patchwarden_v4":
        return dict(m.CONSTRAINTS)
    return {"sequential_units": True, "cpus": m.CPUS, "address_space_limit_bytes": m.AS_LIMIT,
            "timeout_s": SLITHER_TIMEOUT_S, "mode": "blind"}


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


def _strip_sources(raw_dir: Path, input_sha: str) -> list[dict]:
    """Removes copies of the third-party input from a run's raw output: every file with the input's hash and every
    ``.sol`` file under a ``src`` folder (where replay bundles keep the target). Returns what was removed."""
    gone = []
    if not raw_dir.is_dir():
        return gone
    for p in sorted(raw_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(raw_dir)
        h = _sha(p)
        if h == input_sha or (p.suffix == ".sol" and "src" in rel.parts[:-1]):
            gone.append({"path": str(rel), "sha256": h, "is_the_input": h == input_sha})
            p.unlink()
    return gone


def _install(m, plumbing: bool) -> None:
    """Points the v4 runner at the CGT units, protocol and record format; its own code is not changed."""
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
        return {"schema": "patchwarden.cgt_run/1", "protocol_sha256": proto.get("protocol_sha256"), "tool": arm,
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
        gone = _strip_sources(raw, unit["input_sha256"])
        fr = res.get("findings_record")
        if isinstance(fr, dict):
            fr["raw_sources_removed"] = gone
        else:
            res["findings_record"] = {"run": {"status": "error", "error": res.get("child_error")}, "findings": [],
                                      "raw_sources_removed": gone}
        return res

    m._spawn = _spawn


# ------------------------------------------------------------------------------------------ child process
def cmd_run_one(m, a) -> int:
    if a.arm == "patchwarden_v4":
        return m.cmd_run_one(a)
    if a.arm != "slither":
        raise SystemExit(f"unknown arm {a.arm}")
    from patchwarden.bench.phase6.adapters import registry

    # the adapter starts ``slither`` from PATH; it is installed in this virtualenv (where patchwarden also looks for its
    # tools), which the child's PATH does not include
    os.environ["PATH"] = str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", "")
    unit = next(u for u in m._units() if u["unit_id"] == a.unit)
    inp = m._blind(unit, a.mat).tool_inputs()  # the only thing the adapter receives
    work = Path(a.work) / "slither" / unit["blind_id"]
    shutil.rmtree(work, ignore_errors=True)
    t0 = time.monotonic()
    try:
        rec = registry()["slither"].detect(inp, ROOT, work, SLITHER_TIMEOUT_S)
    except Exception as exc:  # recorded, never hidden
        rec = {"run": {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]}, "findings": []}
    out = {"findings_record": rec, "raw": [], "rules": None, "tiers": None}
    Path(a.out).write_text(json.dumps(m.V3._usage_out(out, t0), indent=1))
    shutil.rmtree(work, ignore_errors=True)
    return 0


# ------------------------------------------------------------------------------------------ runs
def cmd_detect(m, a) -> int:
    if a.arm not in ARMS:
        raise SystemExit(f"--arm must be one of {list(ARMS)}")
    return m._detect_arm(a, a.arm)


def cmd_plumbing(m, a) -> int:
    for arm in ARMS:
        m._detect_arm(argparse.Namespace(mat=a.mat, work=a.work, only=""), arm)
    return 0


# ------------------------------------------------------------------------------------------ pre-registration
def _pool_prevalence(pool: dict) -> dict:
    el = [u for u in pool["units"] if not u["exclusions"]]
    v = sum(1 for u in el if u["label"] == "vulnerable")
    return {"eligible_units": len(el), "eligible_vulnerable": v, "prevalence": round(v / len(el), 6)}


def cmd_prereg(m, a) -> int:
    from patchwarden.bench.rootcause import CATEGORY_FAMILIES
    from patchwarden.discovery.run import rules_hash
    from patchwarden.rules_v4 import install

    if PROTOCOL.is_file():
        raise SystemExit("bench/cgt/protocol.json exists: a pre-registration is written once")
    if any((OUT_MAIN / "detection").glob("*/*.json")):
        raise SystemExit("CGT results exist: the pre-registration must precede every run on the sample")
    v1 = rules_hash()
    if v1 != m.FROZEN_RULES_HASH:
        raise SystemExit(f"v1 rules hash {v1} != frozen {m.FROZEN_RULES_HASH}")
    v4 = install()
    v4_registered = json.loads((ROOT / "bench" / "propertygpt" / "protocol_v4.json").read_text())["detector"]["rules_v4"]
    if v4 != v4_registered:
        raise SystemExit(f"rules v4 is {v4}, not the pre-registered v4 {v4_registered}")
    import subprocess

    sv = subprocess.run([str(Path(sys.executable).parent / "slither"), "--version"], capture_output=True,
                        text=True).stdout.strip()
    if sv != SLITHER_VERSION:
        raise SystemExit(f"slither {sv or '?'} found, {SLITHER_VERSION} expected")
    units = {u["unit_id"]: u for u in _units()}
    sample = _ids("sample")
    texts = {}
    for uid in sample:  # every input present and exact before anything is registered
        bi = m._blind(units[uid], a.mat)
        texts[uid] = (Path(bi.task_dir) / "src" / bi.entry_file).read_text(encoding="utf-8")
    pool = json.loads((BENCH / "pool.json").read_text())
    labels = json.loads((BENCH / "labels.json").read_text())["labels"]
    by_label = Counter(labels[u]["label"] for u in sample)
    by_ds = Counter((d, labels[u]["label"]) for u in sample for d in units[u]["datasets"])
    words = Counter(w for u in sample for w in {re.sub(r"\d+$", "N", x) for x in units[u]["label_words_in_identifiers"]})
    intou = Counter(f"{'+'.join(units[u]['datasets'])}:{labels[u]['label']}" for u in sample
                    if re.search(r"intou\d+\b", texts[u]))
    with_words = Counter(labels[u]["label"] for u in sample if units[u]["label_words_in_identifiers"])
    plumbing = {}
    for f in sorted((OUT_PLUMBING / "detection").glob("*/*.json")):
        d = json.loads(f.read_text())
        fr = d.get("findings_record") or {}
        plumbing[f"{d['tool']}:{d['unit_id']}"] = {"status": (fr.get("run") or {}).get("status"),
                                                  "wall_s": (d.get("usage") or {}).get("wall_s")}
    package = [_rel(f) for f in (ROOT / "src" / "patchwarden").rglob("*.py") if "__pycache__" not in f.parts]
    code = sorted({*m.CODE, *package, "scripts/cgt_track.py", "scripts/cgt_build.py", "patchwarden.toml",
                   *(f"bench/cgt/{f}" for f in BENCH_FILES)})
    proto = {
        "schema": "patchwarden.cgt_protocol/1", "written_utc": m._utc(),
        "written_before_any_run_on_the_sample": True,
        "question": "On a seeded, stratified random sample of CGT contracts with SWC-101 (integer overflow and "
                    "underflow) judgments, 150 judged vulnerable and 150 judged not vulnerable, none of them seen "
                    "by patchwarden before: what precision, recall and F1 do patchwarden with rules v4 and Slither reach at "
                    "contract level against CGT's own judgments?",
        "nature": "EVALUATION ON A NEW BENCHMARK. Rules v1 to v4 were written without reading any CGT contract, "
                  "and the build excludes every unit whose source (comments, white space and pragma lines "
                  "removed) or deployed address appears in this repository, in the earlier benchmark inputs or "
                  "in SmartBugs-curated. Near-duplicates (the same token template with small changes) are not "
                  "excluded. Fixed after looking at CGT, before this protocol and without labels or detector "
                  "output: the build's compiler rules (the white-space normalization of pragmas, the fallbacks "
                  "and the 0.4.11 floor), tried on the compile results of 30 randomly chosen CGT units; the "
                  "label counts per dataset were seen (CSV statistics), no unit's label was used for any choice. After the "
                  "build, the 38 first no-pragma compile failures were tried with 0.4.11 to check that no fallback "
                  "was missing (none compiled; no rule changed).",
        "benchmark": pool["benchmark"],
        "ground_truth": "CGT's own judgments (bench/cgt/labels.json): vulnerable if any SWC-101 judgment of the "
                        "contract holds, not vulnerable if all are negative (no CGT unit has both); no label is "
                        "added or changed",
        "sample": {"files": {f"bench/cgt/{f}": _sha(BENCH / f) for f in BENCH_FILES},
                   "rules": "scripts/cgt_build.py docstring (unit, label, exclusions, compiler, target, input, "
                            "sample)",
                   "seed_text": pool["seed_text"], "per_label": pool["per_label"],
                   "pool_summary": pool["summary"], "pool_prevalence": _pool_prevalence(pool),
                   "units": len(sample), "by_label": dict(by_label),
                   "by_dataset_and_label": {f"{k[0]}:{k[1]}": v for k, v in sorted(by_ds.items())},
                   "plumbing_units": _ids("plumbing"),
                   "residual_identifier_words": {
                       "note": "identifiers are code and are not changed; label-suggestive words in them "
                               "(phase61 LABEL_WORDS; 'safe' matches SafeMath) are listed per unit in units.json",
                       "units_with_any_by_label": dict(with_words),
                       "words_numbers_as_N_units": dict(words.most_common(20)),
                       "solidifi_injection_names": {
                           "units_by_dataset_and_label": dict(intou),
                           "note": "SolidiFI's injected integer-overflow code keeps its generated names "
                                   "(bug_intouN, transfer_intouN, lockTime_intouN, ...); neither arm reads names "
                                   "as evidence, and SolidiFI is reported separately"}}},
        "arms": {
            "patchwarden_v4": {
                "rules": v4, "rules_v1_frozen": v1,
                "how": "registry()['patchwarden'].detect in a child process with the rules v4 overlay installed "
                       "(scripts/pgpt_v4.py cmd_run_one, unchanged); the blind input only (sanitized source, "
                       "compiler, contract candidates)",
                "constraints": _constraints(m, "patchwarden_v4"),
                "claimed_finding": "replay-confirmed violation of an applicable inferred requirement "
                                   "(patchwarden.bench.findings FINDING_CONCLUSIONS), as in v4",
                "not_counted": "tier 2 (symbolic state), static and modular tiers: reported as evidence, never as "
                               "a flag",
                "no_model_arm": "the v4 model arm needs model calls and is not part of this track"},
            "slither": {
                "rules": f"slither-analyzer {SLITHER_VERSION}, default detectors",
                "how": "registry()['slither'].detect (Phase 6 adapter, unchanged) in a child process with the same "
                       "CPU and memory limits, on the same blind input and compiler",
                "constraints": _constraints(m, "slither"),
                "claimed_finding": "a High or Medium impact result; families from the adapter's SLITHER_FAMILY",
                "note": "Slither has no integer-overflow detector for this code: its arithmetic family is "
                        "divide-before-multiply, tautology, incorrect-shift and incorrect-exp. It is the common "
                        "baseline requested for this track; its expected recall on SWC-101 is near zero, so its "
                        "result mainly shows the false-flag rate and the share of contracts a standard tool runs "
                        "on"}},
        "runs": "Slither on every sample unit, then patchwarden rules v4 on every sample unit, one unit at a time, in "
                "units.json order (by opaque id); one run per unit and arm; a unit is run again only if its child "
                "left no record (an interruption before the record was written), recorded in a run note; any "
                "other re-run is a deviation (bench/cgt/deviations.json)",
        "scoring": {
            "unit": "one contract (a sample unit); plumbing units are never scored",
            "flagged": {k: v for k, v in ANALYSES.items()},
            "primary_analysis": "primary",
            "category_families": sorted(CATEGORY_FAMILIES["arithmetic"]),
            "no_finding": "a run without a claimed finding of the analysis's families counts as not flagged, "
                          "whatever its status: checks that ended inconclusive or at the time limit, time-limited "
                          "runs, errors (compile failures included) and units without a record; a time-limited "
                          "run with a claimed finding counts as flagged",
            "run_status": "per arm: completed, time_limited, error, unsupported, not run; compile failures (an "
                          f"error whose text matches {COMPILE_ERROR_RE.pattern!r}) reported separately",
            "metrics": "TP, FP, FN, TN; precision TP/(TP+FP) (none when nothing is flagged), recall TP/(TP+FN), "
                       "F1 2TP/(2TP+FP+FN), specificity, accuracy, balanced accuracy, MCC",
            "intervals": f"95%: Wilson for precision, recall and specificity; stratified bootstrap ({BOOT_B} "
                         f"replicates, the flagged counts redrawn within each label, seed from "
                         f"sha256('{BOOT_SEED_TEXT}')) for F1 and the prevalence-weighted values",
            "prevalence_weighted": "the sample is balanced (50% vulnerable); precision and F1 are also given at "
                                   "the eligible pool's prevalence (sample.pool_prevalence), from recall and the "
                                   "false-flag rate: P = pi R / (pi R + (1 - pi) FPR)",
            "secondary": ["the two other analyses (category, any)",
                          "the units on which both arms ran (status completed or time_limited)",
                          "per CGT dataset: detected / vulnerable and flagged / not vulnerable",
                          "paired: units flagged by one arm only, per label, with the exact two-sided McNemar "
                          "p-value (descriptive)"],
            "code": "scripts/cgt_track.py cmd_score"},
        "reporting": ["the primary analysis for both arms with intervals; the secondary analyses",
                      "run status and compile failures per arm; wall time; out-of-memory kills from the kernel log",
                      "claimed findings by family per arm; patchwarden tier evidence (arithmetic) per unit, never "
                      "counted",
                      "the dataset composition (Zeus dominates) and that the result measures agreement with CGT's "
                      "judgments, not exploitability",
                      "no claim of superiority or equivalence; deviations in bench/cgt/deviations.json"],
        "plumbing_test": {"records": _rel(OUT_PLUMBING), "runs": plumbing,
                          "note": "both arms on the two plumbing units (never scored), before this protocol. In "
                                  "the first attempt Slither did not start (the child's PATH did not include the "
                                  "virtualenv, where slither is installed; records kept in "
                                  "results/cgt/plumbing/attempt1_slither_not_on_path); the Slither child now puts "
                                  "the virtualenv's bin folder first on its PATH (patchwarden already looks there for "
                                  "its tools, so its children are unchanged), and the second attempt ran"},
        "code_sha256": {p: _sha(ROOT / p) for p in code},
    }
    proto["protocol_sha256"] = hashlib.sha256(json.dumps(proto, sort_keys=True).encode()).hexdigest()
    PROTOCOL.write_text(json.dumps(proto, indent=1, ensure_ascii=False) + "\n")
    print(f"pre-registered: {_rel(PROTOCOL)} ({proto['protocol_sha256'][:16]}) at {proto['written_utc']}; "
          f"rules {v4}; {len(sample)} units {dict(by_label)}")
    return 0


# ------------------------------------------------------------------------------------------ scoring
def wilson(k: int, n: int) -> list[float] | None:
    if n == 0:
        return None
    p, z2 = k / n, Z95 * Z95
    d = 1 + z2 / n
    c = (p + z2 / (2 * n)) / d
    h = Z95 * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def mcnemar_exact(b: int, c: int) -> float | None:
    n = b + c
    if n == 0:
        return None
    tail = sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n
    return float(f"{min(1.0, 2 * tail):.3g}")


def _weighted(r: float | None, fpr: float | None, pi: float) -> tuple[float | None, float | None]:
    if r is None or fpr is None or (pi * r + (1 - pi) * fpr) == 0:
        return None, None
    p = pi * r / (pi * r + (1 - pi) * fpr)
    return p, (2 * p * r / (p + r) if p + r else 0.0)


def _q(xs: list[float], q: float) -> float:
    return xs[min(len(xs) - 1, max(0, int(round(q * (len(xs) - 1)))))]


def metrics(flags_v: list[bool], flags_n: list[bool], pi: float, seed: int) -> dict:
    nv, nn = len(flags_v), len(flags_n)
    tp, fp = sum(flags_v), sum(flags_n)
    fn, tn = nv - tp, nn - fp
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / nv if nv else None
    f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else None
    fpr = fp / nn if nn else None
    den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    pw, fw = _weighted(rec, fpr, pi)
    out = {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "precision": prec, "precision_ci": wilson(tp, tp + fp),
           "recall": rec, "recall_ci": wilson(tp, nv), "f1": f1,
           "specificity": tn / nn if nn else None, "specificity_ci": wilson(tn, nn),
           "accuracy": (tp + tn) / (nv + nn) if nv + nn else None,
           "balanced_accuracy": ((rec or 0) + (tn / nn if nn else 0)) / 2 if nv and nn else None,
           "mcc": (tp * tn - fp * fn) / den if den else None,
           "pool_prevalence": pi, "precision_at_pool_prevalence": pw, "f1_at_pool_prevalence": fw}
    if nv and nn:
        rng = random.Random(seed)
        f1s, pws, fws = [], [], []
        for _ in range(BOOT_B):
            t = rng.binomialvariate(nv, tp / nv)
            f = rng.binomialvariate(nn, fp / nn)
            d = 2 * t + f + (nv - t)
            f1s.append(2 * t / d if d else 0.0)
            p2, f2 = _weighted(t / nv, f / nn, pi)
            if p2 is not None:
                pws.append(p2)
                fws.append(f2)
        f1s.sort(), pws.sort(), fws.sort()
        out["f1_ci"] = [round(_q(f1s, 0.025), 4), round(_q(f1s, 0.975), 4)]
        out["precision_at_pool_prevalence_ci"] = [round(_q(pws, 0.025), 4), round(_q(pws, 0.975), 4)] if pws else None
        out["f1_at_pool_prevalence_ci"] = [round(_q(fws, 0.025), 4), round(_q(fws, 0.975), 4)] if fws else None
    return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in out.items()}


def _arm_row(d: dict | None, fam_of, cat: set[str]) -> dict:
    if d is None:
        return {"status": "not_run", "compile_failure": False, "claimed": 0, "families": [],
                **{k: False for k in ANALYSES}}
    fr = d.get("findings_record") or {}
    run = fr.get("run") or {}
    status = run.get("status") or "error"
    err = str(run.get("error") or "")
    claimed = [x for x in fr.get("findings") or [] if x.get("claim") == "finding"]
    fams = sorted({x.get("family") or "?" for x in claimed})
    tiers = d.get("tiers") or {}
    tier_arith = {k: sum(1 for x in tiers.get(k) or [] if x.get("status") == "VIOLATED"
                         and fam_of(x) == PRIMARY_FAMILY) for k in ("symbolic_state", "modular")}
    tier_arith["static"] = sum(1 for x in tiers.get("static") or [] if fam_of(x) == PRIMARY_FAMILY)
    return {"status": status, "compile_failure": status == "error" and bool(COMPILE_ERROR_RE.search(err)),
            "error": err[:240] or None, "claimed": len(claimed), "families": fams,
            "primary": PRIMARY_FAMILY in fams, "category": any(f in cat for f in fams), "any": bool(claimed),
            "arithmetic_findings": [{"id": x.get("id"), "requirement": x.get("requirement"),
                                     "functions": x.get("functions")} for x in claimed
                                    if x.get("family") == PRIMARY_FAMILY][:5],
            "tier_evidence_arithmetic": tier_arith if tiers else None,
            "wall_s": (d.get("usage") or {}).get("wall_s"),
            "max_rss_kb": (d.get("usage") or {}).get("max_rss_kb")}


def _fmt(x, ci=None, pct=True) -> str:
    if x is None:
        return "n/a"
    s = f"{100 * x:.1f}%" if pct else f"{x:.3f}"
    if ci:
        s += f" [{100 * ci[0]:.1f}, {100 * ci[1]:.1f}]" if pct else f" [{ci[0]:.3f}, {ci[1]:.3f}]"
    return s


def cmd_score(m, a) -> int:
    from patchwarden.bench import findings as F
    from patchwarden.bench.rootcause import CATEGORY_FAMILIES
    from patchwarden.rules_v4 import install

    proto = _check_prereg(m)
    install()  # the template families of rules v2 to v4, for the tier evidence
    cat = set(proto["scoring"]["category_families"])
    if cat != set(CATEGORY_FAMILIES["arithmetic"]):
        raise SystemExit("the arithmetic category set differs from the pre-registered one")

    def fam_of(x: dict) -> str:
        return F.TEMPLATE_FAMILY.get(x.get("template"), x.get("family"))

    units = {u["unit_id"]: u for u in _units()}
    labels = json.loads((BENCH / "labels.json").read_text())["labels"]
    pi = proto["sample"]["pool_prevalence"]["prevalence"]
    seed = int(hashlib.sha256(BOOT_SEED_TEXT.encode()).hexdigest()[:16], 16)
    rows = []
    for uid in _ids("sample"):
        row = {"unit_id": uid, "blind_id": units[uid]["blind_id"], "label": labels[uid]["label"],
               "datasets": units[uid]["datasets"], "contract_name": units[uid]["contract_name"],
               "solc": units[uid]["compiler"]["version"], "lines": units[uid]["lines"]}
        for arm in ARMS:
            f = OUT_MAIN / "detection" / arm / f"{uid}.json"
            d = json.loads(f.read_text()) if f.is_file() else None
            if d is not None and d.get("protocol_sha256") != proto["protocol_sha256"]:
                raise SystemExit(f"{f}: recorded under another protocol")
            row[arm] = _arm_row(d, fam_of, cat)
        rows.append(row)

    def block(sel) -> dict:
        res = {}
        for arm in ARMS:
            res[arm] = {}
            for k in ANALYSES:
                fv = [r[arm][k] for r in sel if r["label"] == "vulnerable"]
                fn_ = [r[arm][k] for r in sel if r["label"] == "not_vulnerable"]
                res[arm][k] = metrics(fv, fn_, pi, seed)
        return res

    both = [r for r in rows if all(r[arm]["status"] in RAN for arm in ARMS)]
    datasets = sorted({d for r in rows for d in r["datasets"]})
    per_ds = {}
    for ds in datasets:
        sel = [r for r in rows if ds in r["datasets"]]
        per_ds[ds] = {"vulnerable": sum(r["label"] == "vulnerable" for r in sel),
                      "not_vulnerable": sum(r["label"] == "not_vulnerable" for r in sel),
                      **{arm: {"detected": sum(r[arm]["primary"] for r in sel if r["label"] == "vulnerable"),
                               "flagged_not_vulnerable": sum(r[arm]["primary"] for r in sel
                                                             if r["label"] == "not_vulnerable")} for arm in ARMS}}
    paired = {}
    for k in ANALYSES:
        paired[k] = {}
        for lab in ("vulnerable", "not_vulnerable"):
            sel = [r for r in rows if r["label"] == lab]
            only_a = [r["unit_id"] for r in sel if r["patchwarden_v4"][k] and not r["slither"][k]]
            only_s = [r["unit_id"] for r in sel if r["slither"][k] and not r["patchwarden_v4"][k]]
            paired[k][lab] = {"only_patchwarden_v4": len(only_a), "only_slither": len(only_s),
                              "both": sum(1 for r in sel if r["patchwarden_v4"][k] and r["slither"][k]),
                              "neither": sum(1 for r in sel if not r["patchwarden_v4"][k] and not r["slither"][k]),
                              "mcnemar_exact_p": mcnemar_exact(len(only_a), len(only_s)),
                              "units_only_patchwarden_v4": only_a[:40], "units_only_slither": only_s[:40]}
    status = {arm: dict(Counter(r[arm]["status"] for r in rows)) for arm in ARMS}
    compile_fail = {arm: [r["unit_id"] for r in rows if r[arm]["compile_failure"]] for arm in ARMS}
    fam_counts = {arm: dict(Counter(f for r in rows for f in r[arm]["families"])) for arm in ARMS}
    walls = {arm: sorted(r[arm]["wall_s"] for r in rows if r[arm].get("wall_s") is not None) for arm in ARMS}
    wall = {arm: {"runs": len(w), "total_h": round(sum(w) / 3600, 2), "median_s": _q(w, 0.5) if w else None,
                  "max_s": w[-1] if w else None} for arm, w in walls.items()}
    tier_units = sum(1 for r in rows if not r["patchwarden_v4"]["primary"]
                     and any((r["patchwarden_v4"].get("tier_evidence_arithmetic") or {}).values()))
    missing = {arm: sum(1 for r in rows if r[arm]["status"] == "not_run") for arm in ARMS}
    out = {"schema": "patchwarden.cgt_score/1", "protocol_sha256": proto["protocol_sha256"],
           "scored_utc": m._utc(), "complete": not any(missing.values()), "units_not_run": missing,
           "analyses": ANALYSES, "pool_prevalence": pi,
           "all_sample_units": {"units": len(rows), **block(rows)},
           "both_arms_ran": {"units": len(both), **block(both)},
           "per_dataset_primary": per_ds, "paired": paired, "run_status": status,
           "compile_failures": compile_fail, "claimed_families": fam_counts, "wall_time": wall,
           "patchwarden_tier_evidence_units_without_flag": tier_units,
           "code_deviations": proto.get("_code_deviations"), "rows": rows}
    OUT_MAIN.mkdir(parents=True, exist_ok=True)
    (OUT_MAIN / "score.json").write_text(json.dumps(out, indent=1) + "\n")
    (OUT_MAIN / "tables.md").write_text(_tables(out) + "\n")
    print(_tables(out))
    return 0


def _tables(s: dict) -> str:
    L = [f"Scored {s['scored_utc']} (protocol {s['protocol_sha256'][:16]}); "
         f"{'complete' if s['complete'] else 'INCOMPLETE: units not run ' + json.dumps(s['units_not_run'])}.", ""]
    for key, title in (("all_sample_units", "All sample units"), ("both_arms_ran", "Units on which both arms ran")):
        b = s[key]
        L += [f"**{title} ({b['units']}).**", "",
              "| Arm | Analysis | TP | FP | FN | TN | Precision | Recall | F1 | Specificity | Precision at pool "
              "prevalence |", "|---|---|---|---|---|---|---|---|---|---|---|"]
        for arm in ARMS:
            for k in ANALYSES:
                x = b[arm][k]
                L.append(f"| {NAMES[arm]} | {k} | {x['TP']} | {x['FP']} | {x['FN']} | {x['TN']} | "
                         f"{_fmt(x['precision'], x['precision_ci'])} | {_fmt(x['recall'], x['recall_ci'])} | "
                         f"{_fmt(x['f1'], x.get('f1_ci'), pct=False)} | "
                         f"{_fmt(x['specificity'], x['specificity_ci'])} | "
                         f"{_fmt(x['precision_at_pool_prevalence'], x.get('precision_at_pool_prevalence_ci'))} |")
        L.append("")
    L += ["**Per CGT dataset (primary analysis).**", "", "| Dataset | Vulnerable | " +
          " | ".join(f"{NAMES[a]} detected" for a in ARMS) + " | Not vulnerable | " +
          " | ".join(f"{NAMES[a]} flagged" for a in ARMS) + " |", "|---|---|" + "---|" * (2 * len(ARMS) + 1)]
    for ds, x in s["per_dataset_primary"].items():
        L.append(f"| {ds} | {x['vulnerable']} | " + " | ".join(str(x[a]["detected"]) for a in ARMS) +
                 f" | {x['not_vulnerable']} | " + " | ".join(str(x[a]["flagged_not_vulnerable"]) for a in ARMS) + " |")
    L += ["", "**Run status.** " + "; ".join(f"{NAMES[a]}: " + ", ".join(f"{k} {v}" for k, v in
                                                                       sorted(s['run_status'][a].items()))
                                             for a in ARMS),
          "**Compile failures.** " + "; ".join(f"{NAMES[a]}: {len(s['compile_failures'][a])}" for a in ARMS),
          "**Wall time.** " + "; ".join(f"{NAMES[a]}: {w['total_h']} h over {w['runs']} runs (median {w['median_s']} "
                                        f"s, max {w['max_s']} s)" for a, w in s["wall_time"].items())]
    return "\n".join(L)


# ------------------------------------------------------------------------------------------ entry point
def main() -> int:
    argv = sys.argv[1:]
    cmd = argv[0] if argv else ""
    if cmd not in ("plumbing", "prereg", "detect", "score", "run-one"):
        raise SystemExit("command must be plumbing, prereg, detect, score or run-one")
    if cmd == "plumbing":
        os.environ["patchwarden_CGT_PLUMBING"] = "1"  # inherited by the children
    plumbing = os.environ.get("patchwarden_CGT_PLUMBING") == "1"
    if plumbing and cmd in ("prereg", "detect", "score"):
        raise SystemExit("patchwarden_CGT_PLUMBING is set: only plumbing (and its children) may run")
    missing = [f for f in BENCH_FILES if not (BENCH / f).is_file()]
    if missing:
        raise SystemExit(f"build the pool first (scripts/cgt_build.py); missing bench/cgt/{missing}")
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
    p.add_argument("--arm", required=True, choices=ARMS)
    p.add_argument("--mat", required=True, type=Path)
    p.add_argument("--work", required=True)
    p.add_argument("--only", default="")
    sub.add_parser("score")
    a = ap.parse_args(argv)
    return {"run-one": cmd_run_one, "plumbing": cmd_plumbing, "prereg": cmd_prereg, "detect": cmd_detect,
            "score": cmd_score}[a.cmd](m, a)


if __name__ == "__main__":
    raise SystemExit(main())
