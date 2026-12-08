#!/usr/bin/env python3
"""CGT track, step 1: the SWC-101 (integer overflow and underflow) pool, blind inputs, compile check and the sample.

    .venv/bin/python -I scripts/cgt_build.py --cgt DIR --materialize DIR --refs DIR [DIR ...]

CGT, the Consolidated Ground Truth (di Angelo and Salzer, 2023; https://github.com/gsalzer/cgt, commit pinned below),
merges 13 published benchmark sets whose authors classified each contract by hand. Each row of ``consolidated.csv``
says whether a property holds (a positive judgment) or does not hold (a negative judgment) for one contract, with the
property mapped to the SWC registry. This script uses only CGT's own judgments as ground truth; it adds and changes no
label. Everything below is fixed before any detection run.

* Unit: one assessed contract, i.e. a (source file, CGT contract name) pair with at least one SWC-101 judgment and a
  source file in CGT.
* Label: vulnerable if any of the unit's SWC-101 judgments holds, not vulnerable if all of them are negative. A unit
  with conflicting judgments for the same property is excluded (there are none at the pinned commit).
* Exclusions, each recorded with its reason:
  - ``smartbugs_curated``: the unit has a SmartBugs-curated judgment (sb-heists, the source of patchwarden's development
    cases and of Phase 6's held-out cases, is built on SmartBugs-curated);
  - ``seen_source``: the source is identical, once comments, white space and ``pragma solidity`` lines are removed, to
    a Solidity file in the repository, in a ``--refs`` folder (the PropertyGPT and ACFix inputs in scratch) or in
    SmartBugs-curated;
  - ``seen_address``: the unit's deployed address appears in a file of the repository or of a ``--refs`` folder;
  - ``no_compiler``: no released solc version satisfies the file's pragmas;
  - ``compiler_too_old``: only versions before 0.4.11 satisfy the pragmas. The patchwarden pipeline builds the target
    with Foundry, which drives solc through its standard-JSON interface, first released in 0.4.11; both arms must be
    able to run on every evaluated contract;
  - ``does_not_compile``: the target does not compile with the chosen version or with either fallback.
* Compiler: the highest released solc version satisfying every pragma (``resolve_version``, the rule the sb-heists
  loader uses without a build configuration); 0.4.25 when the file has no pragma (the frozen benchmark's version for
  SmartBugs-era code, as in the PropertyGPT track). Pragmas are read with the white space inside a version removed
  (some sources write ``^ 0.4 .6``, which solc reads as ``^0.4.6``). Fallbacks, tried in order only when that version
  does not compile the target, among the versions satisfying every pragma and not older than 0.4.11: the highest
  version of the lowest minor release (code whose range starts at 0.4 is 0.4 code), then the lowest version (the one
  a caret pragma names). The compile check is ``solc --combined-json bin`` on the sanitized input, with the target
  required to have bytecode. Optimizer off, the compiler's default EVM version.
* Target: CGT's contract name when the file declares a contract of that name; otherwise patchwarden's default candidates
  (the contracts no other contract in the file inherits).
* Input: comments blanked with line numbers kept (``sanitize_for_blind``, as in Phases 6.1 and the PropertyGPT track),
  named ``Target.sol``, under an opaque id. Identifiers are code and are not changed; label-suggestive identifiers are
  listed per unit (``label_words_in_identifiers``) so the residual leakage is visible.
* Sample: seeded and stratified: up to 150 vulnerable and 150 not-vulnerable units among the eligible ones (not
  excluded, compiling), drawn with ``random.Random(SEED)`` from the units sorted by unit id, then 2 more eligible units
  (one of each label) for plumbing tests of the runner. Plumbing units are never part of the evaluation.

Third-party code stays in scratch: ``--materialize`` gets the blind inputs of the sampled and plumbing units. The
repository gets ``bench/cgt/pool.json`` (every unit: label, provenance, exclusion, compiler, compile result),
``units.json`` (sample and plumbing units, without labels), ``labels.json`` and ``detector_inputs.json`` (the blind
projection). The script refuses to overwrite them: the sample is drawn once.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from patchwarden.bench.phase61.blind import LABEL_WORDS  # noqa: E402
from patchwarden.bench.phase61.materialize import sha256_bytes, write_case  # noqa: E402
from patchwarden.datasets.base import contract_declarations, deployment_candidates  # noqa: E402
from patchwarden.datasets.sanitize import leakage_scan, sanitize_for_blind  # noqa: E402
from patchwarden.toolchain.pragma import PragmaError, Version, parse_range, satisfies_all  # noqa: E402
from patchwarden.toolchain.pragma import extract_pragmas  # noqa: E402
from patchwarden.toolchain.solc import available_versions, ensure_solc, resolve_version  # noqa: E402

BENCH = ROOT / "bench" / "cgt"
REPO_URL = "https://github.com/gsalzer/cgt"
COMMIT = "f8cd72cf7fbbfebc809c454667eee271706a4b2b"
CSV_SHA256 = "306f91a45c783494cbc9b6010c3e044ffcfcd9a67e80165f6d896528fa1d94ba"
PAPER = ("M. di Angelo, G. Salzer. Consolidation of Ground Truth Sets for Weakness Detection in Smart Contracts. "
         "FC 2023 Workshops, LNCS 13953 (arXiv:2304.11624)")
SMARTBUGS_CURATED = {"repository": "https://github.com/smartbugs/smartbugs-curated",
                     "commit": "230e649123477eff332742a59a1c7cc6dc286cab"}
SWC = "101"
SALT = "patchwarden-cgt-blind"
SEED_TEXT = "patchwarden-cgt-swc101-sample-1"
SEED = int(hashlib.sha256(SEED_TEXT.encode()).hexdigest()[:16], 16)
PER_LABEL = 150
NO_PRAGMA_VERSION = "0.4.25"
MIN_PIPELINE_SOLC = "0.4.11"  # first solc with --standard-json, which Foundry (the patchwarden pipeline's build) needs
COMPILE_TIMEOUT_S = 120
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
SKIP_DIRS = {".venv", ".git", "__pycache__", "node_modules"}


def norm_hash(text: str) -> str:
    """Comments, ``pragma solidity`` lines and all white space removed (applied identically to both sides)."""
    t = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    t = re.sub(r"//[^\n]*", "", t)
    t = re.sub(r"pragma\s+solidity[^;]*;", "", t)
    return hashlib.sha256(re.sub(r"\s+", "", t).encode("utf-8", "replace")).hexdigest()


def norm_pragma(c: str) -> str:
    """White space inside a version and after an operator removed (some sources write ``^ 0.4 .6``, which solc reads
    as ``^0.4.6``); used only to choose the compiler, the source keeps its text."""
    c = re.sub(r"\s*\.\s*", ".", c.strip())
    c = re.sub(r"([\^~<>=]+)\s+", r"\1", c)
    return re.sub(r"\s+", " ", c)


def bid(unit_id: str) -> str:
    return "cg-" + hashlib.sha256(f"{SALT}:{unit_id}".encode()).hexdigest()[:12]


def walk(base: Path, suffix: str | None = None):
    for p in base.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.is_file() and (suffix is None or p.suffix == suffix):
            yield p


def reference_hashes(dirs: list[Path]) -> dict[str, str]:
    out = {}
    for d in dirs:
        for p in walk(d, ".sol"):
            try:
                out.setdefault(norm_hash(p.read_text(encoding="utf-8", errors="replace")), str(p))
            except OSError:
                continue
    return out


def addresses_seen(addrs: set[str], dirs: list[Path]) -> dict[str, str]:
    """Deployed addresses (lower case) found in any file under ``dirs`` (grep, fixed strings, case-insensitive)."""
    if not addrs:
        return {}
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("\n".join(sorted(addrs)) + "\n")
        pat = f.name
    found = {}
    for d in dirs:
        excl = [f"--exclude-dir={x}" for x in sorted(SKIP_DIRS)]
        r = subprocess.run(["grep", "-r", "-o", "-i", "-F", "-I", *excl, "-f", pat, str(d)], capture_output=True,
                           text=True)
        for line in r.stdout.splitlines():
            path, _, hit = line.rpartition(":")
            found.setdefault(hit.lower(), path)
    Path(pat).unlink(missing_ok=True)
    return found


def checkout_sources(cgt: Path, hashes: list[str]) -> None:
    """The pinned checkout is partial (no file contents): fetch the needed ``source/<hash>.sol`` files only."""
    missing = [f"source/{h}.sol" for h in hashes if not (cgt / "source" / f"{h}.sol").is_file()]
    for i in range(0, len(missing), 200):
        subprocess.run(["git", "-C", str(cgt), "checkout", "-q", COMMIT, "--", *missing[i:i + 200]], check=True)


def fallback_versions(pragmas: list[str], released: list[str]) -> list[tuple[str, str]]:
    """The fallbacks, in order: the highest version of the lowest minor release, then the lowest version, both among
    the released versions satisfying every pragma and not older than ``MIN_PIPELINE_SOLC``."""
    floor = Version.parse(MIN_PIPELINE_SOLC)
    ranges = [parse_range(c) for c in pragmas]
    ok = sorted(v for v in (Version.parse(x) for x in released) if satisfies_all(v, ranges) and not v < floor)
    if not ok:
        return []
    minor = (ok[0].major, ok[0].minor)
    out = [(str(max(v for v in ok if (v.major, v.minor) == minor)),
            "fallback 1: highest version of the lowest minor release satisfying every pragma"),
           (str(ok[0]), "fallback 2: lowest version satisfying every pragma")]
    return [x for i, x in enumerate(out) if x[0] not in {y[0] for y in out[:i]}]


def compile_target(text: str, version: str, targets: list[str]) -> tuple[bool, str]:
    b = ensure_solc(version)
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "Target.sol").write_text(text, encoding="utf-8")
        try:
            r = subprocess.run([str(b.path), "--combined-json", "bin", "Target.sol"], cwd=d, capture_output=True,
                               text=True, timeout=COMPILE_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return False, f"solc {version} timed out after {COMPILE_TIMEOUT_S} s"
    if r.returncode != 0:
        err = [x for x in (r.stderr or "").splitlines() if "Error" in x]
        return False, (err[0] if err else (r.stderr or "").strip()[-300:])[:300]
    try:
        contracts = json.loads(r.stdout).get("contracts") or {}
    except json.JSONDecodeError:
        return False, "unreadable solc output"
    bins = {k.rsplit(":", 1)[-1]: v.get("bin") or "" for k, v in contracts.items()}
    missing = [t for t in targets if not bins.get(t)]
    return (not missing), (f"no bytecode for {', '.join(missing)}" if missing else "")


def label_identifiers(text: str) -> list[str]:
    idents = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text))
    return sorted(i for i in idents if any(w in i.lower() for w in LABEL_WORDS))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cgt", required=True, type=Path, help="CGT checkout (partial clone is fine) at the pinned commit")
    ap.add_argument("--materialize", required=True, type=Path)
    ap.add_argument("--refs", nargs="*", type=Path, default=[],
                    help="folders of earlier inputs (scratch) for the overlap check; SmartBugs-curated among them")
    a = ap.parse_args()
    for f in ("pool.json", "units.json", "labels.json", "detector_inputs.json"):
        if (BENCH / f).exists():
            raise SystemExit(f"bench/cgt/{f} exists: the pool and the sample are built once")
    cgt = a.cgt.resolve()
    head = subprocess.run(["git", "-C", str(cgt), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != COMMIT:
        raise SystemExit(f"CGT checkout is at {head or '?'}, expected {COMMIT}")
    subprocess.run(["git", "-C", str(cgt), "checkout", "-q", COMMIT, "--", "consolidated.csv"], check=True)
    csv_path = cgt / "consolidated.csv"
    if sha256_bytes(csv_path.read_bytes()) != CSV_SHA256:
        raise SystemExit("consolidated.csv does not match the pinned hash")
    sbc = next((d for d in a.refs if (d / ".git").exists() and subprocess.run(
        ["git", "-C", str(d), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        == SMARTBUGS_CURATED["commit"]), None)
    if sbc is None:
        raise SystemExit(f"--refs must include a SmartBugs-curated checkout at {SMARTBUGS_CURATED['commit']}")

    rows = [r for r in csv.DictReader(csv_path.open(newline=""), delimiter=";") if r["swc"] == SWC and r["fp_sol"]]
    groups = defaultdict(list)
    for r in rows:
        groups[(r["fp_sol"], r["contractname"])].append(r)
    checkout_sources(cgt, sorted({k[0] for k in groups}))

    t0 = time.monotonic()
    refs = reference_hashes([ROOT, *a.refs])
    addr_all = {r["addr"].lower() for rs in groups.values() for r in rs if ADDR_RE.match(r["addr"] or "")}
    seen_addr = addresses_seen(addr_all, [ROOT, *a.refs])
    print(f"reference sources: {len(refs)}; CGT addresses found in references: {len(seen_addr)} "
          f"({time.monotonic() - t0:.0f} s)", flush=True)
    released = available_versions(None)

    pool = []
    for (fp, cname), rs in sorted(groups.items()):
        uid = f"cgt-{fp[:12]}-{cname or '_'}"
        raw = (cgt / "source" / f"{fp}.sol").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        holds = {r["property_holds"] for r in rs}
        conflict = any(len({x["property_holds"] for x in rs if x["property"] == p and x["dataset"] == d}) > 1
                       for d, p in {(r["dataset"], r["property"]) for r in rs})
        addrs = sorted({r["addr"].lower() for r in rs if ADDR_RE.match(r["addr"] or "")})
        u = {"unit_id": uid, "label": "vulnerable" if "t" in holds else "not_vulnerable",
             "judgments": [{k: r[k] for k in ("dataset", "id", "property", "property_holds", "chain", "addr")}
                           for r in rs],
             "datasets": sorted({r["dataset"] for r in rs}), "contract_name": cname, "addresses": addrs,
             "fp_sol": fp, "source_file": f"source/{fp}.sol", "source_sha256": sha256_bytes(raw.encode("utf-8")),
             "normalized_sha256": norm_hash(raw), "lines": raw.count("\n") + 1, "exclusions": []}
        if conflict:
            u["exclusions"].append({"reason": "conflicting_judgments"})
        if "SBcurated" in u["datasets"]:
            u["exclusions"].append({"reason": "smartbugs_curated"})
        if u["normalized_sha256"] in refs:
            hit = refs[u["normalized_sha256"]]
            u["exclusions"].append({"reason": "seen_source", "match": str(Path(hit).relative_to(ROOT))
                                    if hit.startswith(str(ROOT)) else hit})
        for ad in addrs:
            if ad in seen_addr:
                hit = seen_addr[ad]
                u["exclusions"].append({"reason": "seen_address", "address": ad,
                                        "match": str(Path(hit).relative_to(ROOT)) if hit.startswith(str(ROOT))
                                        else hit})
        san = sanitize_for_blind(raw)
        if leakage_scan(san.text):
            raise SystemExit(f"{uid}: forbidden marker left after sanitization")
        decls = {d.name for d in contract_declarations(san.text) if d.kind == "contract"}
        cands = [cname] if cname and cname in decls else deployment_candidates(san.text)
        u["target"] = {"contract_candidates": cands,
                       "rule": "CGT contract name" if cname and cname in decls else "default candidates"}
        u["label_words_in_identifiers"] = label_identifiers(san.text)
        u["comments_removed"] = san.comments_removed
        u["pragmas_as_written"] = extract_pragmas(san.text)
        pragmas = sorted({norm_pragma(p) for p in u["pragmas_as_written"]})
        u["pragmas"] = pragmas
        try:
            if pragmas:
                ver, rule = resolve_version(pragmas)
                ver = str(ver)
            else:
                ver, rule = NO_PRAGMA_VERSION, f"no pragma: {NO_PRAGMA_VERSION}"
        except Exception as exc:  # recorded as an exclusion
            u["compiler"] = None
            u["compile"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}
            u["exclusions"].append({"reason": "no_compiler"})
            pool.append(u)
            continue
        if Version.parse(ver) < Version.parse(MIN_PIPELINE_SOLC):
            u["compiler"] = {"version": ver, "rule": rule}
            u["compile"] = {"ok": False, "error": f"solc {ver} is older than {MIN_PIPELINE_SOLC} (no standard JSON)"}
            u["exclusions"].append({"reason": "compiler_too_old"})
            pool.append(u)
            print(f"{uid:<60} {u['label']:<15} solc {ver:<7} OLD {','.join(e['reason'] for e in u['exclusions'])}",
                  flush=True)
            continue
        ok, err = compile_target(san.text, ver, cands) if cands else (False, "no deployable contract")
        tried = [{"version": ver, "rule": rule, "ok": ok, "error": err}]
        if not ok and pragmas and cands:
            try:
                fbs = fallback_versions(pragmas, released)
            except (PragmaError, ValueError):
                fbs = []
            for fb, fb_rule in fbs:
                if fb == ver:
                    continue
                ok2, err2 = compile_target(san.text, fb, cands)
                tried.append({"version": fb, "rule": fb_rule, "ok": ok2, "error": err2})
                if ok2:
                    ver, rule, ok = fb, fb_rule, True
                    break
        u["compiler"] = {"version": ver, "optimizer": False, "optimizer_runs": 200, "evm_version": None,
                         "rule": rule}
        u["compile"] = {"ok": ok, "attempts": tried}
        if not ok:
            u["exclusions"].append({"reason": "does_not_compile"})
        u["input_text"] = san.text  # dropped before writing
        pool.append(u)
        print(f"{uid:<60} {u['label']:<15} solc {ver:<7} {'ok ' if ok else 'ERR'} "
              f"{','.join(e['reason'] for e in u['exclusions'])}", flush=True)

    eligible = [u for u in pool if not u["exclusions"]]
    rng = random.Random(SEED)
    sample, plumbing = [], []
    for lab in ("vulnerable", "not_vulnerable"):
        cands = sorted((u for u in eligible if u["label"] == lab), key=lambda u: u["unit_id"])
        chosen = rng.sample(cands, min(PER_LABEL, len(cands)))
        sample += chosen
        rest = [u for u in cands if u not in chosen]
        if rest:
            plumbing.append(rng.choice(rest))
    for u in pool:
        u["in_sample"] = u in sample
        u["plumbing"] = u in plumbing

    a.materialize.mkdir(parents=True, exist_ok=True)
    projection = {"schema": "patchwarden.cgt_detector_inputs/1", "inputs": {}}
    units_out, labels_out = [], {}
    for u in sorted(sample + plumbing, key=lambda x: bid(x["unit_id"])):  # run order: by opaque id
        data = u["input_text"].encode("utf-8")
        b = bid(u["unit_id"])
        rec = {"blind_id": b, "case_id": u["unit_id"], "kind": "single_file",
               "files": [{"path": "Target.sol", "sha256": sha256_bytes(data)}], "entry_file": "Target.sol",
               "compiler": {k: u["compiler"][k] for k in ("version", "optimizer", "optimizer_runs", "evm_version")},
               "contract_candidates": u["target"]["contract_candidates"]}
        write_case(a.materialize, rec, {"Target.sol": data})
        projection["inputs"][b] = {k: rec[k] for k in ("blind_id", "kind", "files", "entry_file", "compiler",
                                                         "contract_candidates")}
        units_out.append({"unit_id": u["unit_id"], "blind_id": b, "role": "plumbing" if u["plumbing"] else "sample",
                          "datasets": u["datasets"], "contract_name": u["contract_name"],
                          "source_file": u["source_file"], "source_sha256": u["source_sha256"],
                          "input_sha256": rec["files"][0]["sha256"], "compiler": u["compiler"],
                          "contract_candidates": rec["contract_candidates"], "lines": u["lines"],
                          "label_words_in_identifiers": u["label_words_in_identifiers"]})
        labels_out[u["unit_id"]] = {"label": u["label"], "judgments": u["judgments"]}
    for u in pool:
        u.pop("input_text", None)

    BENCH.mkdir(parents=True, exist_ok=True)
    meta = {"benchmark": {"name": "CGT (Consolidated Ground Truth)", "repository": REPO_URL, "commit": COMMIT,
                          "consolidated_csv_sha256": CSV_SHA256, "paper": PAPER, "swc": int(SWC)},
            "smartbugs_curated_reference": SMARTBUGS_CURATED, "salt": SALT, "seed_text": SEED_TEXT, "seed": SEED,
            "per_label": PER_LABEL, "built_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "references": [str(p) for p in a.refs]}
    tally = Counter((u["label"], "eligible" if not u["exclusions"] else u["exclusions"][0]["reason"]) for u in pool)
    summary = {"units": len(pool), "by_label_and_first_exclusion": {f"{k[0]}:{k[1]}": v for k, v in sorted(tally.items())},
               "sample": dict(Counter(u["label"] for u in sample)), "plumbing": [u["unit_id"] for u in plumbing]}
    (BENCH / "pool.json").write_text(json.dumps({"schema": "patchwarden.cgt_pool/1", **meta, "summary": summary,
                                                 "units": pool}, indent=1) + "\n")
    (BENCH / "units.json").write_text(json.dumps({"schema": "patchwarden.cgt_units/1", **meta, "units": units_out},
                                                 indent=1) + "\n")
    (BENCH / "labels.json").write_text(json.dumps({"schema": "patchwarden.cgt_labels/1", "benchmark": meta["benchmark"],
                                                   "note": "CGT's own judgments, never given to a detector",
                                                   "labels": labels_out}, indent=1) + "\n")
    (BENCH / "detector_inputs.json").write_text(json.dumps(projection, indent=1, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
